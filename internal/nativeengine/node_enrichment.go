package nativeengine

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type hostingProviderDef struct {
	ID      string
	Name    string
	Domain  string
	DocsURL string
	Aliases []string
}

var customHostingProviders = []hostingProviderDef{
	{
		ID:      "qwins-hoster",
		Name:    "QWINS hoster",
		Domain:  "qwins.co",
		DocsURL: "https://qwins.co/en",
		Aliases: []string{"qwins", "qwins.co", "qwins hoster"},
	},
	{
		ID:      "dhost-su",
		Name:    "dhost.su",
		Domain:  "dhost.su",
		DocsURL: "https://dhost.su",
		Aliases: []string{"dhost", "dhost.su"},
	},
	{
		ID:      "reg-ru",
		Name:    "REG.RU / Рег.ру",
		Domain:  "www.reg.ru",
		DocsURL: "https://www.reg.ru",
		Aliases: []string{"reg.ru", "regru", "рег.ру"},
	},
	{
		ID:      "serv-host",
		Name:    "Serv.Host",
		Domain:  "serv.host",
		DocsURL: "https://serv.host",
		Aliases: []string{"serv.host", "servhost"},
	},
	{
		ID:      "aeza",
		Name:    "Aeza",
		Domain:  "aeza.net",
		DocsURL: "https://aeza.net",
		Aliases: []string{"aeza", "aeza.net"},
	},
}

var extraProviderAliases = []hostingProviderDef{
	{ID: "ruvds", Name: "RUVDS", Domain: "ruvds.com", DocsURL: "https://ruvds.com", Aliases: []string{"ruvds"}},
	{ID: "astra", Name: "Astra", Domain: "astra.hosting", DocsURL: "", Aliases: []string{"astra"}},
	{ID: "takehost", Name: "TakeHost", Domain: "takehost.org", DocsURL: "", Aliases: []string{"takehost"}},
	{ID: "hetzner", Name: "Hetzner", Domain: "hetzner.com", DocsURL: "https://hetzner.com", Aliases: []string{"hetzner"}},
	{ID: "timeweb", Name: "Timeweb Cloud", Domain: "timeweb.cloud", DocsURL: "https://timeweb.cloud", Aliases: []string{"timeweb"}},
	{ID: "selectel", Name: "Selectel", Domain: "selectel.ru", DocsURL: "https://selectel.ru", Aliases: []string{"selectel"}},
}

func bundledProviderIcon(id string) string {
	switch id {
	case "dhost-su":
		return "/axottle-assets/provider-icon?domain=dhost.su"
	case "qwins-hoster":
		return "/axottle-assets/provider-icon?domain=qwins.co"
	}
	return ""
}

func normalizeProviderIcon(location map[string]any) {
	if icon := bundledProviderIcon(strField(location, "provider_id")); icon != "" {
		location["provider_logo_url"] = icon
		delete(location, "provider_logo_asset")
	}
}

func inferProviderFromName(name string) (id, display, logoURL string) {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" {
		return "", "", ""
	}
	all := make([]hostingProviderDef, 0, len(customHostingProviders)+len(extraProviderAliases))
	all = append(all, customHostingProviders...)
	all = append(all, extraProviderAliases...)
	for _, p := range all {
		for _, a := range p.Aliases {
			if strings.Contains(lower, "["+a+"]") || strings.Contains(lower, "("+a+")") || strings.Contains(lower, " "+a) || strings.HasPrefix(lower, a+" ") {
				logo := bundledProviderIcon(p.ID)
				if logo == "" && p.Domain != "" {
					logo = "https://www.google.com/s2/favicons?domain=" + p.Domain + "&sz=64"
				}
				return p.ID, p.Name, logo
			}
		}
	}
	return "", "", ""
}

var isoCountryNames = map[string]string{
	"RU": "Russia",
	"DE": "Germany",
	"NL": "Netherlands",
	"PL": "Poland",
	"FI": "Finland",
	"SE": "Sweden",
	"TR": "Turkey",
	"EE": "Estonia",
	"US": "United States",
	"GB": "United Kingdom",
	"FR": "France",
	"CZ": "Czechia",
	"LV": "Latvia",
	"LT": "Lithuania",
	"AT": "Austria",
	"CH": "Switzerland",
	"SG": "Singapore",
	"JP": "Japan",
	"KZ": "Kazakhstan",
	"UA": "Ukraine",
	"BY": "Belarus",
	"GE": "Georgia",
	"AM": "Armenia",
	"CA": "Canada",
	"IT": "Italy",
	"ES": "Spain",
	"RO": "Romania",
	"BG": "Bulgaria",
	"MD": "Moldova",
	"NO": "Norway",
	"DK": "Denmark",
	"IE": "Ireland",
	"HK": "Hong Kong",
	"KR": "South Korea",
	"BR": "Brazil",
	"AU": "Australia",
	"AE": "UAE",
	"IL": "Israel",
	"IN": "India",
	"HU": "Hungary",
	"SK": "Slovakia",
	"RS": "Serbia",
	"CY": "Cyprus",
	"PT": "Portugal",
	"BE": "Belgium",
	"LU": "Luxembourg",
}

func countryCodeToName(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if n, ok := isoCountryNames[cc]; ok {
		return n
	}
	return ""
}

func inferCountryFromName(name string) string {
	s := strings.TrimSpace(name)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	// Keyword matches first (unambiguous country/city names)
	keywordMap := []struct {
		kw string
		cc string
	}{
		{"frankfurt", "DE"}, {"germany", "DE"},
		{"finland", "FI"}, {"helsinki", "FI"},
		{"poland", "PL"}, {"warsaw", "PL"},
		{"sweden", "SE"}, {"stockholm", "SE"},
		{"turkey", "TR"}, {"istanbul", "TR"},
		{"estonia", "EE"}, {"tallinn", "EE"},
		{"netherlands", "NL"}, {"amsterdam", "NL"},
		{"russia", "RU"}, {"moscow", "RU"}, {"mscow", "RU"}, {"piter", "RU"}, {"spb", "RU"},
		{"usa", "US"}, {"united states", "US"},
		{"france", "FR"}, {"paris", "FR"},
		{"latvia", "LV"}, {"riga", "LV"},
		{"lithuania", "LT"}, {"vilnius", "LT"},
		{"singapore", "SG"}, {"japan", "JP"}, {"tokyo", "JP"},
		{"kazakhstan", "KZ"}, {"almaty", "KZ"},
		{"austria", "AT"}, {"vienna", "AT"},
		{"switzerland", "CH"}, {"zurich", "CH"},
		{"czech", "CZ"}, {"prague", "CZ"},
		{"uk ", "GB"}, {"london", "GB"},
	}
	for _, entry := range keywordMap {
		if strings.Contains(lower, entry.kw) {
			return entry.cc
		}
	}
	// Short prefix matches (e.g. RU-5, GE-4, NE-1, PO-1, DE-2, NL-3, FI-1)
	upper := strings.ToUpper(s)
	prefixMap := map[string]string{
		"RU-": "RU", "RU_": "RU",
		"GE-": "DE", "DE-": "DE", "DE_": "DE",
		"NE-": "NL", "NL-": "NL", "NL_": "NL",
		"PO-": "PL", "PL-": "PL", "PL_": "PL",
		"FI-": "FI", "SE-": "SE", "SW-": "SE",
		"TR-": "TR", "US-": "US", "EE-": "EE", "ES-": "ES",
		"FR-": "FR", "GB-": "GB", "UK-": "GB", "KZ-": "KZ",
		"SG-": "SG", "JP-": "JP", "AT-": "AT", "CH-": "CH",
		"CZ-": "CZ", "LV-": "LV", "LT-": "LT", "WL-": "RU",
	}
	for pref, cc := range prefixMap {
		if strings.HasPrefix(upper, pref) {
			return cc
		}
	}
	return ""
}

type geoIPResult struct {
	CountryCode string
	CountryName string
	City        string
	ISP         string
	ASN         int
	ExpiresAt   time.Time
}

var (
	geoIPMu    sync.RWMutex
	geoIPCache = map[string]geoIPResult{}
	geoHTTP    = &http.Client{Timeout: 2500 * time.Millisecond}
)

func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsUnspecified()
}

func resolvePublicIP(ctx context.Context, ipOrHost string) string {
	s := strings.TrimSpace(ipOrHost)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.Trim(s, "[]")
	if ip := net.ParseIP(s); ip != nil {
		if isPublicIP(ip) {
			return ip.String()
		}
		return ""
	}
	dCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(dCtx, s)
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ip := net.ParseIP(a); isPublicIP(ip) {
			return ip.String()
		}
	}
	return ""
}

func getCachedGeoIP(key string) (geoIPResult, bool) {
	if key == "" {
		return geoIPResult{}, false
	}
	geoIPMu.RLock()
	res, ok := geoIPCache[key]
	geoIPMu.RUnlock()
	if ok && time.Now().Before(res.ExpiresAt) {
		return res, true
	}
	return geoIPResult{}, false
}

func lookupGeoIP(ctx context.Context, ipOrHost string) (geoIPResult, bool) {
	key := strings.TrimSpace(ipOrHost)
	if key == "" {
		return geoIPResult{}, false
	}
	if cached, ok := getCachedGeoIP(key); ok {
		return cached, cached.CountryCode != ""
	}
	ipStr := resolvePublicIP(ctx, key)
	if ipStr == "" {
		return geoIPResult{}, false
	}
	if cached, ok := getCachedGeoIP(ipStr); ok {
		geoIPMu.Lock()
		geoIPCache[key] = cached
		geoIPMu.Unlock()
		return cached, cached.CountryCode != ""
	}

	reqCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://ipwho.is/"+ipStr, nil)
	if err != nil {
		return geoIPResult{}, false
	}
	req.Header.Set("User-Agent", "Axottle/2.0")
	resp, err := geoHTTP.Do(req)
	if err != nil {
		return geoIPResult{}, false
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if err != nil || resp.StatusCode != http.StatusOK {
		return geoIPResult{}, false
	}
	var parsed struct {
		Success     bool   `json:"success"`
		Country     string `json:"country"`
		CountryCode string `json:"country_code"`
		City        string `json:"city"`
		Connection  struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if json.Unmarshal(raw, &parsed) != nil || !parsed.Success || len(parsed.CountryCode) != 2 {
		return geoIPResult{}, false
	}
	isp := parsed.Connection.ISP
	if isp == "" {
		isp = parsed.Connection.Org
	}
	res := geoIPResult{
		CountryCode: strings.ToUpper(parsed.CountryCode),
		CountryName: parsed.Country,
		City:        parsed.City,
		ISP:         isp,
		ASN:         parsed.Connection.ASN,
		ExpiresAt:   time.Now().Add(24 * time.Hour),
	}
	geoIPMu.Lock()
	geoIPCache[ipStr] = res
	geoIPCache[key] = res
	geoIPMu.Unlock()
	return res, true
}

func (a *APIPlane) backfillNodeGeoAsync(nodeID, ipOrHost, name string) {
	if a == nil || a.db == nil || nodeID == "" || ipOrHost == "" {
		return
	}
	if _, seen := getCachedGeoIP(ipOrHost); seen {
		return
	}
	// Mark in-progress with short TTL so concurrent GET /nodes don't stampede
	geoIPMu.Lock()
	geoIPCache[ipOrHost] = geoIPResult{ExpiresAt: time.Now().Add(5 * time.Minute)}
	geoIPMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		geo, ok := lookupGeoIP(ctx, ipOrHost)
		if !ok || geo.CountryCode == "" {
			return
		}
		flag := countryCodeToFlag(geo.CountryCode)
		locPatch := map[string]any{
			"country":      geo.CountryCode,
			"country_code": geo.CountryCode,
			"country_name": geo.CountryName,
			"country_flag": flag,
		}
		if geo.City != "" {
			locPatch["city"] = geo.City
		}
		if geo.ASN > 0 {
			locPatch["asn"] = fmt.Sprintf("AS%d", geo.ASN)
		}
		patchBytes, _ := json.Marshal(locPatch)
		_, _ = a.db.ExecContext(ctx, `
			UPDATE nodes
			SET country_code = CASE WHEN coalesce(country_code,'') = '' THEN $2 ELSE country_code END,
			    country_name = CASE WHEN coalesce(country_name,'') = '' THEN $3 ELSE country_name END,
			    city = CASE WHEN coalesce(city,'') = '' THEN $4 ELSE city END,
			    location_json = COALESCE(location_json, '{}'::jsonb) || $5::jsonb,
			    updated_at = now()
			WHERE id = $1`, nodeID, geo.CountryCode, geo.CountryName, geo.City, string(patchBytes))
	}()
}

// computeNodeScore returns a health/readiness score object matching the exact
// frontend ScoreCard contract (score, grade, coverage, suppressed, components[])
// for active/managed nodes so the UI renders both the badge and detailed breakdown
// and keeps connected nodes at the top. Unmanaged imported nodes without an agent
// return nil so they stay below connected nodes.
func computeNodeScore(status, agStatus, rwStatus, healthSt, trafficSt string, hasFlow, isSuppressed bool, cpu, mem, disk float64) map[string]any {
	managed := status == "active" || agStatus == "online" || agStatus == "offline" || hasFlow
	if !managed {
		return nil
	}
	agPen := 0
	agTone := "ok"
	agDetail := "онлайн"
	agData := true
	if agStatus == "offline" {
		agPen = 40
		agTone = "crit"
		agDetail = "оффлайн"
	} else if agStatus != "online" {
		agPen = 25
		agTone = "warn"
		agDetail = "не установлен"
		agData = false
	}

	rwPen := 0
	rwTone := "ok"
	rwDetail := "в сети"
	rwData := true
	switch rwStatus {
	case "connected":
		rwDetail = "в сети"
	case "disconnected":
		rwPen = 30
		rwTone = "crit"
		rwDetail = "ошибка подключения"
	case "disabled":
		rwPen = 20
		rwTone = "warn"
		rwDetail = "отключена"
	default:
		rwTone = "muted"
		rwDetail = "нет данных"
		rwData = false
	}

	resPen := 0
	resTone := "ok"
	resData := agStatus == "online"
	resDetail := fmt.Sprintf("CPU %.0f%% · RAM %.0f%%", cpu, mem)
	if !resData {
		resTone = "muted"
		resDetail = "нет телеметрии"
	} else if cpu >= 90 || mem >= 90 || disk >= 95 {
		resPen = 20
		resTone = "crit"
	} else if cpu >= 75 || mem >= 80 || disk >= 85 {
		resPen = 10
		resTone = "warn"
	}

	flowPen := 0
	flowTone := "ok"
	flowDetail := "В трафике"
	switch {
	case trafficSt == "disabled":
		flowDetail = "Отключена"
		flowTone = "muted"
	case trafficSt == "draining":
		flowDetail = "Выводится"
		flowTone = "warn"
	case trafficSt != "active":
		flowDetail = "В резерве"
		flowTone = "muted"
	case healthSt == "critical" || healthSt == "down":
		flowPen = 10
		flowTone = "crit"
		flowDetail = "Проблема маршрута"
	case healthSt == "degraded" || healthSt == "warning":
		flowPen = 5
		flowTone = "warn"
		flowDetail = "Деградация"
	}

	sc := max(0, 100-agPen-rwPen-resPen-flowPen)
	grade := "ok"
	switch {
	case sc < 55:
		grade = "crit"
	case sc < 85:
		grade = "warn"
	}
	covCount := 0
	if agData {
		covCount++
	}
	if rwData {
		covCount++
	}
	if resData {
		covCount++
	}
	covCount++ // flow status always known
	coverage := (covCount * 100) / 4

	return map[string]any{
		"score":      sc,
		"grade":      grade,
		"coverage":   coverage,
		"suppressed": isSuppressed,
		"components": []map[string]any{
			{"key": "agent", "label": "Агент", "detail": agDetail, "penalty": agPen, "max_penalty": 40, "has_data": agData, "tone": agTone},
			{"key": "remnawave", "label": "Remnawave", "detail": rwDetail, "penalty": rwPen, "max_penalty": 30, "has_data": rwData, "tone": rwTone},
			{"key": "resources", "label": "Ресурсы", "detail": resDetail, "penalty": resPen, "max_penalty": 20, "has_data": resData, "tone": resTone},
			{"key": "flows", "label": "Конфиги", "detail": flowDetail, "penalty": flowPen, "max_penalty": 10, "has_data": true, "tone": flowTone},
		},
	}
}

var (
	rwSnapSyncMu   sync.Mutex
	rwSnapLastSync = map[string]time.Time{}
)

// syncRemnawaveNodesSnapshot fetches live /api/nodes from Remnawave and updates
// remnawave_nodes_snapshot + node_current_status.remnawave_status so RW status
// and country codes on /new/nodes stay live.
func (a *APIPlane) syncRemnawaveNodesSnapshot(ctx context.Context, projectID string, force bool) int {
	if a == nil || a.db == nil {
		return 0
	}
	rwSnapSyncMu.Lock()
	last := rwSnapLastSync[projectID]
	if !force && time.Since(last) < 45*time.Second {
		rwSnapSyncMu.Unlock()
		return 0
	}
	rwSnapLastSync[projectID] = time.Now()
	rwSnapSyncMu.Unlock()

	connID, apiURL, token, err := a.resolveRemnawaveConn(ctx, projectID, "")
	if err != nil || apiURL == "" || token == "" {
		return 0
	}
	doc, code, err := fetchRemnawaveJSON(ctx, apiURL, token, "/api/nodes")
	if err != nil || code != http.StatusOK {
		return 0
	}
	rawList, ok := doc["response"].([]any)
	if !ok {
		return 0
	}
	count, err := a.saveRemnawaveNodes(ctx, projectID, connID, rawList)
	if err != nil {
		return 0
	}
	return count
}

func (a *APIPlane) saveRemnawaveNodes(ctx context.Context, projectID, connID string, rawList []any) (int, error) {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var locked string
	if err := tx.QueryRowContext(ctx, "SELECT id FROM remnawave_connections WHERE id=$1 AND project_id=$2 FOR UPDATE", connID, projectID).Scan(&locked); err != nil {
		return 0, err
	}
	seen := make([]string, 0, len(rawList))
	for _, item := range rawList {
		m, _ := item.(map[string]any)

		rwUUID := strings.TrimSpace(strField(m, "uuid"))
		name := strings.TrimSpace(strField(m, "name"))
		if rwUUID == "" {
			return 0, fmt.Errorf("node snapshot missing uuid")
		}
		isConn, _ := m["isConnected"].(bool)
		isDis, _ := m["isDisabled"].(bool)
		rwStatus := "disconnected"
		if isDis {
			rwStatus = "disabled"
		} else if isConn {
			rwStatus = "connected"
		}
		rawBytes, _ := json.Marshal(m)
		res, err := tx.ExecContext(ctx, `
			UPDATE remnawave_nodes_snapshot
			SET name = $3, status = $4, raw_json = $5::jsonb, updated_at = now()
			WHERE connection_id = $1 AND remnawave_node_id = $2`,
			connID, rwUUID, name, rwStatus, string(rawBytes))
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			if _, err := tx.ExecContext(ctx, `INSERT INTO remnawave_nodes_snapshot (id, connection_id, remnawave_node_id, name, status, raw_json, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6::jsonb,now())`, randomHex(16), connID, rwUUID, name, rwStatus, string(rawBytes)); err != nil {
				return 0, err
			}
		}
		seen = append(seen, rwUUID)
		_, err = tx.ExecContext(ctx, `
			UPDATE node_current_status ncs
			SET remnawave_status = $2, updated_at = now()
			FROM nodes n
			WHERE n.id = ncs.node_id AND n.remnawave_node_id = $1 AND n.project_id=$3 AND n.connection_id=$4`, rwUUID, rwStatus, projectID, connID)
		if err != nil {
			return 0, err
		}
		if cc := strings.ToUpper(strings.TrimSpace(strField(m, "countryCode"))); len(cc) == 2 {
			_, err = tx.ExecContext(ctx, `
				UPDATE nodes
				SET country_code = $2, country_name = CASE WHEN coalesce(country_name,'') = '' THEN $3 ELSE country_name END
				WHERE remnawave_node_id = $1 AND coalesce(country_code,'') = '' AND project_id=$4 AND connection_id=$5`,
				rwUUID, cc, countryCodeToName(cc), projectID, connID)
			if err != nil {
				return 0, err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM remnawave_nodes_snapshot WHERE connection_id=$1 AND NOT(remnawave_node_id=ANY($2::text[]))`, connID, seen); err != nil {
		return 0, err
	}
	return len(seen), tx.Commit()
}
