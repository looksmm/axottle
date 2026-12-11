package flowtools

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/looksmm/axottle/internal/version"
)

const Repository = "looksmm/axottle"
const repositoryURL = "https://github.com/" + Repository

var statePath = "/var/lib/axottle-fork/status.json"
var requestPath = "/run/axottle-fork/request"

var releaseChannelURL = repositoryURL
var releaseKeyPath = "/usr/local/lib/axottle-fork/release.pub"
var errInvalidManifest = errors.New("release manifest verification failed")

type channelState struct {
	Latest  int       `json:"latest"`
	Status  string    `json:"status"`
	Base    string    `json:"base"`
	Checked time.Time `json:"-"`
}

func diskState() (channelState, error) {
	f, err := os.Open(statePath)
	if err != nil {
		return channelState{}, err
	}
	defer f.Close()
	var s channelState
	if err = json.NewDecoder(io.LimitReader(f, 8192)).Decode(&s); err != nil {
		return s, err
	}
	if s.Base != version.Current() || s.Latest < 1 || s.Latest > 999999 {
		return s, errors.New("incompatible fork channel")
	}
	info, err := f.Stat()
	if err == nil {
		s.Checked = info.ModTime().UTC()
	}
	return s, err
}

func tag(n int) string    { return "flow-" + strconv.Itoa(n) }
func installedBuild() int { n, _ := strconv.Atoi(Build); return n }

func versionInfo(s channelState) map[string]any {
	installed := installedBuild()
	stamped := installed > 0
	currentVersion := "dev"
	if stamped {
		currentVersion = tag(installed)
	}
	available := stamped && s.Latest > installed && s.Status != "offline"
	current := map[string]any{"stamped": stamped, "current_version": currentVersion,
		"update_available": available, "can_apply": available && s.Status == "available"}
	info := map[string]any{
		"build":   map[string]string{"release": "axottle@" + currentVersion, "commit": version.Commit, "dist": runtime.GOOS + "-" + runtime.GOARCH},
		"current": current,
	}
	if s.Latest == 0 {
		current["blocked_reason"] = "Состояние канала обновлений недоступно."
		return info
	}
	latest := tag(s.Latest)
	current["latest_version"] = latest
	current["latest"] = map[string]any{"version": latest, "type": "regular", "channel": "stable", "notes": repositoryURL + "/releases/tag/" + latest}
	if s.Status == "offline" {
		current["blocked_reason"] = "GitHub недоступен. Повторите проверку позже."
	}
	info["last_check"] = map[string]any{"status": s.Status, "created_at": s.Checked, "current_version": currentVersion, "latest_version": latest, "update_available": available}
	return info
}

// The native Check button uses the same pinned release and signature as the system updater.
// Parsing the untrusted head selects only a numeric tag on the fixed repository.
func fetchSmall(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Request.URL.Scheme != "https" {
		return nil, errors.New("release unavailable")
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("release metadata too large")
	}
	return b, err
}

type releaseManifest struct {
	Repository, Base string
	Sequence         int
}

func getLatest(ctx context.Context) (int, error) {
	raw, err := fetchSmall(ctx, releaseChannelURL+"/releases/latest/download/fork-manifest.json", 8192)
	if err != nil {
		return 0, err
	}
	var m releaseManifest
	if json.Unmarshal(raw, &m) != nil || m.Repository != Repository || m.Base != version.Current() || m.Sequence < 1 || m.Sequence > 999999 {
		return 0, errInvalidManifest
	}
	sig, err := fetchSmall(ctx, releaseChannelURL+"/releases/download/"+tag(m.Sequence)+"/fork-manifest.sig", 1024)
	if err != nil {
		return 0, err
	}
	pub, err := os.ReadFile(releaseKeyPath)
	if err != nil {
		return 0, err
	}
	block, _ := pem.Decode(pub)
	if block == nil {
		return 0, errors.New("invalid release key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return 0, err
	}
	k, ok := key.(*rsa.PublicKey)
	if !ok {
		return 0, errors.New("invalid release key")
	}
	h := sha256.Sum256(raw)
	if err = rsa.VerifyPKCS1v15(k, crypto.SHA256, h[:], sig); err != nil {
		return 0, errInvalidManifest
	}
	return m.Sequence, nil
}

var checks struct {
	sync.Mutex
	when   time.Time
	number int
	err    error
}

func checkedState(r *http.Request, s channelState, refresh bool) (channelState, error) {
	// Public version reads can use the on-disk signed state while a manual check is in flight.
	if refresh {
		checks.Lock()
	} else if !checks.TryLock() {
		return s, nil
	}
	defer checks.Unlock()
	if refresh && time.Since(checks.when) > 15*time.Second {
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		checks.number, checks.err = getLatest(ctx)
		checks.when = time.Now().UTC()
	}
	if checks.when.After(s.Checked) {
		if checks.err != nil {
			if refresh {
				return s, checks.err
			}
			return s, nil
		}
		if s.Status != "updating" {
			s.Latest = checks.number
			s.Checked = checks.when
			if s.Latest > installedBuild() {
				s.Status = "available"
			} else {
				s.Status = "current"
			}
		}
	}
	return s, nil
}

func nativeWrite(r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		return origin == r.URL.Scheme+"://"+r.Host
	}
	typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return typ == "application/json" || r.Header.Get("X-Axottle-Action") == "flow-tools" || r.Header.Get("Sec-Fetch-Site") == "same-origin"
}
func readOnlyJSON(r *http.Request, w http.ResponseWriter, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	return d.Decode(v) == nil && d.Decode(&struct{}{}) == io.EOF
}

// Publish the target atomically before systemd observes the request path.
func queueUpdate(target int) error {
	f, err := os.CreateTemp(filepath.Dir(requestPath), ".request-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(strconv.Itoa(target))
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	err = os.Link(f.Name(), requestPath)
	if os.IsExist(err) {
		return nil
	}
	return err
}
func nativeStatus(s channelState) map[string]any {
	status, phase := "", ""
	_, pending := os.Stat(requestPath)
	switch {
	case s.Status == "updating" || pending == nil:
		status, phase = "running", "running"
	case s.Status == "rolled_back" || s.Status == "failed":
		status, phase = "failed", "failed"
	case s.Status == "current" && s.Latest == installedBuild():
		status, phase = "succeeded", "done"
	}
	return map[string]any{"status": status, "phase": phase, "can_trigger": status != "running", "target_version": tag(s.Latest), "updated_at": s.Checked}
}
func PanelRoute(w http.ResponseWriter, r *http.Request, read Reader) bool {
	var method string
	switch r.URL.Path {
	case "/api/v1/panel/version", "/api/v1/panel/upgrade/status":
		method = "GET"
	case "/api/v1/panel/upgrade", "/api/v1/panel/check":
		method = "POST"
	case "/api/v1/panel/update-config":
		method = "GET, PUT"
	default:
		return false
	}
	if r.Method != method && !(method == "GET, PUT" && (r.Method == "GET" || r.Method == "PUT")) {
		w.Header().Set("Allow", method)
		w.WriteHeader(405)
		return true
	}
	if r.URL.Path != "/api/v1/panel/version" {
		if code := authorize(r, read, ""); code != 200 {
			w.WriteHeader(code)
			return true
		}
	}
	if r.Method != "GET" && !nativeWrite(r) {
		w.WriteHeader(403)
		return true
	}
	if strings.HasSuffix(r.URL.Path, "/update-config") {
		config := map[string]any{"mode": "github", "github_owner": "looksmm", "github_repo": "axottle", "github_asset_prefix": "", "channel": "stable", "poll_minutes": 15}
		if r.Method == "PUT" {
			var v struct{ Channel string }
			if !readOnlyJSON(r, w, &v) || v.Channel != "stable" {
				response(w, 400, map[string]string{"error": "Канал закреплён за looksmm/axottle."})
				return true
			}
		}
		response(w, 200, map[string]any{"config": config, "source_unpinned": false, "has_token": false, "beta_available": false})
		return true
	}
	s, err := diskState()
	if err != nil {
		if r.URL.Path == "/api/v1/panel/version" {
			// The running binary carries its build number independently of the updater.
			response(w, http.StatusOK, versionInfo(channelState{}))
		} else {
			response(w, http.StatusServiceUnavailable, map[string]string{"code": "channel_state_unavailable", "error": "Не удалось прочитать состояние канала обновлений."})
		}
		return true
	}
	if r.URL.Path == "/api/v1/panel/upgrade/status" {
		s, _ = checkedState(r, s, false)
		response(w, 200, nativeStatus(s))
		return true
	}
	s, err = checkedState(r, s, r.URL.Path == "/api/v1/panel/check")
	if err != nil {
		if errors.Is(err, errInvalidManifest) {
			response(w, 422, map[string]string{"code": "invalid_manifest", "error": "Манифест релиза отклонён."})
		} else {
			response(w, 502, map[string]string{"code": "channel_unavailable", "error": "Канал обновлений недоступен."})
		}
		return true
	}
	if r.URL.Path == "/api/v1/panel/upgrade" {
		var v struct {
			Target string `json:"target_version"`
		}
		if !readOnlyJSON(r, w, &v) || (v.Target != "" && v.Target != tag(s.Latest)) || installedBuild() <= 0 || s.Latest <= installedBuild() || s.Status != "available" {
			response(w, 409, map[string]string{"error": "Проверьте доступную версию форка."})
			return true
		}
		target := v.Target
		if target == "" {
			target = tag(s.Latest)
		}
		if queueUpdate(s.Latest) != nil {
			w.WriteHeader(503)
			return true
		}
		response(w, 202, map[string]string{"status": "running", "target_version": target})
		return true
	}
	response(w, 200, versionInfo(s))
	return true
}
