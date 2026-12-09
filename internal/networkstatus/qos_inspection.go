package networkstatus

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// These are the JSON keys used by Agent v1.3.23 in the stable Engine protocol.
// Keep the Go names semantic and confine the wire compatibility to this type.
type NativeQoS struct {
	WAN     string   `json:"AWa0eM"`
	IFB     string   `json:"YItNaeU6h"`
	HTB     bool     `json:"ZwXKIaiu"`
	Classes []string `json:"PcVGMI"`
}

var qosDevice = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

func InspectNativeQoS(ctx context.Context) (NativeQoS, error) { return inspectNativeQoS(ctx, command) }
func inspectNativeQoS(ctx context.Context, run runner) (NativeQoS, error) {
	r := NativeQoS{IFB: "ifb0"}
	best := -1
	for _, family := range []string{"-4", "-6"} {
		routes, s := run(ctx, "ip", family, "route", "show", "default")
		if s != OK {
			return r, errors.New("QoS default route unavailable")
		}
		for line := range strings.SplitSeq(string(routes), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || f[0] != "default" {
				continue
			}
			var dev string
			metric := 0
			for i := 1; i+1 < len(f); i++ {
				switch f[i] {
				case "dev":
					dev = f[i+1]
				case "metric":
					m, e := strconv.Atoi(f[i+1])
					if e != nil || m < 0 {
						return r, errors.New("invalid default route metric")
					}
					metric = m
				}
			}
			if qosDevice.MatchString(dev) && (best < 0 || metric < best) {
				r.WAN = dev
				best = metric
			}
		}
		if r.WAN != "" {
			break
		}
	}
	if r.WAN == "" {
		return r, errors.New("no default WAN device found")
	}
	raw, s := run(ctx, "tc", "qdisc", "show", "dev", r.WAN)
	if s != OK {
		return r, errors.New("QoS queue discipline unavailable")
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "qdisc" && f[1] == "htb" && f[2] == "1:" {
			r.HTB = true
			break
		}
	}
	if !r.HTB {
		return r, nil
	}
	raw, s = run(ctx, "tc", "class", "show", "dev", r.WAN, "parent", "1:1")
	if s != OK {
		return r, errors.New("QoS class inventory unavailable")
	}
	for line := range strings.SplitSeq(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "class" || f[1] != "htb" {
			continue
		}
		id, ok := strings.CutPrefix(f[2], "1:")
		if !ok || id == "" || id == "1" {
			continue
		}
		if _, e := strconv.ParseUint(id, 16, 16); e != nil {
			return r, errors.New("invalid HTB class")
		}
		r.Classes = append(r.Classes, id)
	}
	return r, nil
}
