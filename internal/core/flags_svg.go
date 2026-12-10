package core

import (
	"fmt"
	"strings"
)

// flagSVGs holds crisp, self-contained 4:3 vector SVG flags (viewBox 0 0 64 48)
// served at /assets/flags/{cc}.svg so node location flags always render cleanly
// without external CDN or closed upstream asset dependencies.
var flagSVGs = map[string]string{
	"ru": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#fff"/><rect y="16" width="64" height="16" fill="#0039a6"/><rect y="32" width="64" height="16" fill="#d52b1e"/></svg>`,
	"de": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#000"/><rect y="16" width="64" height="16" fill="#dd0000"/><rect y="32" width="64" height="16" fill="#ffce00"/></svg>`,
	"nl": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#ae1c28"/><rect y="16" width="64" height="16" fill="#fff"/><rect y="32" width="64" height="16" fill="#21468b"/></svg>`,
	"pl": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="24" fill="#fff"/><rect y="24" width="64" height="24" fill="#dc143c"/></svg>`,
	"fi": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#fff"/><rect x="18" width="12" height="48" fill="#003580"/><rect y="18" width="64" height="12" fill="#003580"/></svg>`,
	"se": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#006aa7"/><rect x="18" width="10" height="48" fill="#fecc00"/><rect y="19" width="64" height="10" fill="#fecc00"/></svg>`,
	"tr": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#e30a17"/><circle cx="26" cy="24" r="12" fill="#fff"/><circle cx="29.5" cy="24" r="9.6" fill="#e30a17"/><polygon points="39,24 44.5,25.8 41.1,21.1 41.1,26.9 44.5,22.2" fill="#fff"/></svg>`,
	"ee": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#0072ce"/><rect y="16" width="64" height="16" fill="#000"/><rect y="32" width="64" height="16" fill="#fff"/></svg>`,
	"us": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#fff"/><g fill="#b22234"><rect width="64" height="3.7"/><rect y="7.4" width="64" height="3.7"/><rect y="14.8" width="64" height="3.7"/><rect y="22.2" width="64" height="3.7"/><rect y="29.6" width="64" height="3.7"/><rect y="37" width="64" height="3.7"/><rect y="44.3" width="64" height="3.7"/></g><rect width="28" height="25.9" fill="#3c3b6e"/><g fill="#fff"><circle cx="5" cy="5" r="1.2"/><circle cx="11" cy="5" r="1.2"/><circle cx="17" cy="5" r="1.2"/><circle cx="23" cy="5" r="1.2"/><circle cx="8" cy="10" r="1.2"/><circle cx="14" cy="10" r="1.2"/><circle cx="20" cy="10" r="1.2"/><circle cx="5" cy="15" r="1.2"/><circle cx="11" cy="15" r="1.2"/><circle cx="17" cy="15" r="1.2"/><circle cx="23" cy="15" r="1.2"/><circle cx="8" cy="20" r="1.2"/><circle cx="14" cy="20" r="1.2"/><circle cx="20" cy="20" r="1.2"/></g></svg>`,
	"gb": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#012169"/><path d="M0,0 L64,48 M64,0 L0,48" stroke="#fff" stroke-width="10"/><path d="M0,0 L64,48 M64,0 L0,48" stroke="#c8102e" stroke-width="5"/><path d="M32,0 V48 M0,24 H64" stroke="#fff" stroke-width="14"/><path d="M32,0 V48 M0,24 H64" stroke="#c8102e" stroke-width="8"/></svg>`,
	"fr": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="21.4" height="48" fill="#002395"/><rect x="21.3" width="21.4" height="48" fill="#fff"/><rect x="42.6" width="21.4" height="48" fill="#ed2939"/></svg>`,
	"cz": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="24" fill="#fff"/><rect y="24" width="64" height="24" fill="#d7141a"/><polygon points="0,0 32,24 0,48" fill="#11457e"/></svg>`,
	"lv": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#9e3039"/><rect y="19.2" width="64" height="9.6" fill="#fff"/></svg>`,
	"lt": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#fdb913"/><rect y="16" width="64" height="16" fill="#006a44"/><rect y="32" width="64" height="16" fill="#c1272d"/></svg>`,
	"at": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#ed2939"/><rect y="16" width="64" height="16" fill="#fff"/><rect y="32" width="64" height="16" fill="#ed2939"/></svg>`,
	"ch": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#d52b1e"/><rect x="27" y="10" width="10" height="28" fill="#fff"/><rect x="18" y="19" width="28" height="10" fill="#fff"/></svg>`,
	"sg": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="24" fill="#ef3340"/><rect y="24" width="64" height="24" fill="#fff"/><circle cx="16" cy="12" r="7.5" fill="#fff"/><circle cx="19" cy="12" r="6.5" fill="#ef3340"/></svg>`,
	"jp": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#fff"/><circle cx="32" cy="24" r="13" fill="#bc002d"/></svg>`,
	"kz": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#00afca"/><circle cx="32" cy="22" r="9" fill="#fec50c"/></svg>`,
	"ua": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="24" fill="#0057b7"/><rect y="24" width="64" height="24" fill="#ffd700"/></svg>`,
	"by": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="32" fill="#c8313e"/><rect y="32" width="64" height="16" fill="#4aa657"/><rect width="8" height="48" fill="#fff"/></svg>`,
	"ge": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#fff"/><rect x="27" width="10" height="48" fill="#ff0000"/><rect y="19" width="64" height="10" fill="#ff0000"/><g fill="#ff0000"><rect x="11" y="6" width="4" height="8"/><rect x="9" y="8" width="8" height="4"/><rect x="49" y="6" width="4" height="8"/><rect x="47" y="8" width="8" height="4"/><rect x="11" y="34" width="4" height="8"/><rect x="9" y="36" width="8" height="4"/><rect x="49" y="34" width="4" height="8"/><rect x="47" y="36" width="8" height="4"/></g></svg>`,
	"am": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#d90012"/><rect y="16" width="64" height="16" fill="#0033a0"/><rect y="32" width="64" height="16" fill="#f2a800"/></svg>`,
	"ca": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="16" height="48" fill="#ff0000"/><rect x="16" width="32" height="48" fill="#fff"/><rect x="48" width="16" height="48" fill="#ff0000"/><polygon points="32,12 35,20 42,19 37,25 40,31 33,29 33,37 31,37 31,29 24,31 27,25 22,19 29,20" fill="#ff0000"/></svg>`,
	"it": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="21.4" height="48" fill="#009246"/><rect x="21.3" width="21.4" height="48" fill="#fff"/><rect x="42.6" width="21.4" height="48" fill="#ce2b37"/></svg>`,
	"es": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="12" fill="#aa151b"/><rect y="12" width="64" height="24" fill="#f1bf00"/><rect y="36" width="64" height="12" fill="#aa151b"/></svg>`,
	"ro": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="21.4" height="48" fill="#002b7f"/><rect x="21.3" width="21.4" height="48" fill="#fcd116"/><rect x="42.6" width="21.4" height="48" fill="#ce1126"/></svg>`,
	"bg": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#fff"/><rect y="16" width="64" height="16" fill="#00966e"/><rect y="32" width="64" height="16" fill="#d62612"/></svg>`,
	"md": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="21.4" height="48" fill="#0046ae"/><rect x="21.3" width="21.4" height="48" fill="#ffd200"/><rect x="42.6" width="21.4" height="48" fill="#cc092f"/></svg>`,
	"no": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#ba0c2f"/><rect x="17" width="12" height="48" fill="#fff"/><rect y="18" width="64" height="12" fill="#fff"/><rect x="20" width="6" height="48" fill="#00205b"/><rect y="21" width="64" height="6" fill="#00205b"/></svg>`,
	"dk": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#c8102e"/><rect x="19" width="8" height="48" fill="#fff"/><rect y="20" width="64" height="8" fill="#fff"/></svg>`,
	"ie": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="21.4" height="48" fill="#169b62"/><rect x="21.3" width="21.4" height="48" fill="#fff"/><rect x="42.6" width="21.4" height="48" fill="#ff883e"/></svg>`,
	"hu": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#ce2939"/><rect y="16" width="64" height="16" fill="#fff"/><rect y="32" width="64" height="16" fill="#477050"/></svg>`,
	"sk": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#fff"/><rect y="16" width="64" height="16" fill="#0b4ea2"/><rect y="32" width="64" height="16" fill="#ee1c25"/></svg>`,
	"rs": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#c6363c"/><rect y="16" width="64" height="16" fill="#0c4076"/><rect y="32" width="64" height="16" fill="#fff"/></svg>`,
	"be": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="21.4" height="48" fill="#000"/><rect x="21.3" width="21.4" height="48" fill="#fae042"/><rect x="42.6" width="21.4" height="48" fill="#ed2939"/></svg>`,
	"lu": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#ef3340"/><rect y="16" width="64" height="16" fill="#fff"/><rect y="32" width="64" height="16" fill="#00a3e0"/></svg>`,
	"pt": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="25" height="48" fill="#006600"/><rect x="25" width="39" height="48" fill="#ff0000"/><circle cx="25" cy="24" r="8" fill="#ffcc00"/></svg>`,
	"ae": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#00732f"/><rect y="16" width="64" height="16" fill="#fff"/><rect y="32" width="64" height="16" fill="#000"/><rect width="16" height="48" fill="#ff0000"/></svg>`,
	"il": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#fff"/><rect y="5" width="64" height="6" fill="#0038b8"/><rect y="37" width="64" height="6" fill="#0038b8"/><polygon points="32,14 40,28 24,28" fill="none" stroke="#0038b8" stroke-width="2"/><polygon points="32,34 40,20 24,20" fill="none" stroke="#0038b8" stroke-width="2"/></svg>`,
	"in": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="16" fill="#ff9933"/><rect y="16" width="64" height="16" fill="#fff"/><rect y="32" width="64" height="16" fill="#138808"/><circle cx="32" cy="24" r="5" fill="none" stroke="#000080" stroke-width="1.5"/></svg>`,
	"kr": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#fff"/><circle cx="32" cy="24" r="11" fill="#cd2e3a"/><path d="M21,24 A11,11 0 0,0 43,24 A5.5,5.5 0 0,0 32,24 A5.5,5.5 0 0,1 21,24 Z" fill="#0047a0"/></svg>`,
	"hk": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#de2910"/><circle cx="32" cy="24" r="9" fill="#fff"/></svg>`,
	"br": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#009b3a"/><polygon points="32,6 56,24 32,42 8,24" fill="#fedf00"/><circle cx="32" cy="24" r="9" fill="#002776"/></svg>`,
	"au": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#00008b"/><rect width="28" height="22" fill="#012169"/><path d="M14,0 V22 M0,11 H28" stroke="#fff" stroke-width="5"/><path d="M14,0 V22 M0,11 H28" stroke="#c8102e" stroke-width="2.5"/><g fill="#fff"><circle cx="48" cy="14" r="2.2"/><circle cx="52" cy="24" r="2.2"/><circle cx="44" cy="27" r="2.2"/><circle cx="49" cy="36" r="2.2"/><circle cx="14" cy="34" r="3.2"/></g></svg>`,
	"cy": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" fill="#fff"/><ellipse cx="32" cy="22" rx="12" ry="7" fill="#d57800"/></svg>`,
	"unknown": `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" rx="6" fill="#272c35"/><circle cx="32" cy="24" r="14" fill="none" stroke="#8b949e" stroke-width="2"/><ellipse cx="32" cy="24" rx="7" ry="14" fill="none" stroke="#8b949e" stroke-width="1.6"/><line x1="18" y1="24" x2="46" y2="24" stroke="#8b949e" stroke-width="1.6"/></svg>`,
}

func renderFlagSVG(filename string) ([]byte, bool) {
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(filename), ".svg"))
	if base == "" {
		return nil, false
	}
	if svg, ok := flagSVGs[base]; ok {
		return []byte(svg), true
	}
	if len(base) == 2 && base[0] >= 'a' && base[0] <= 'z' && base[1] >= 'a' && base[1] <= 'z' {
		code := strings.ToUpper(base)
		svg := fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 48"><rect width="64" height="48" rx="6" fill="#1f2937"/><text x="32" y="30" text-anchor="middle" font-family="system-ui,sans-serif" font-size="20" font-weight="700" fill="#e5e7eb">%s</text></svg>`, code)
		return []byte(svg), true
	}
	return []byte(flagSVGs["unknown"]), true
}

func renderOSIconSVG(filename string) ([]byte, bool) {
	base := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(filename), ".svg"))
	if base == "" {
		return nil, false
	}
	color := "#64748b"
	label := "LNX"
	switch {
	case strings.Contains(base, "ubuntu"):
		color, label = "#e95420", "UBU"
	case strings.Contains(base, "debian"):
		color, label = "#a80030", "DEB"
	case strings.Contains(base, "alpine"):
		color, label = "#0d597f", "ALP"
	case strings.Contains(base, "rocky"):
		color, label = "#10b981", "RCK"
	case strings.Contains(base, "centos"):
		color, label = "#932279", "CNT"
	case strings.Contains(base, "fedora"):
		color, label = "#3c6eb4", "FED"
	case strings.Contains(base, "arch"):
		color, label = "#1793d1", "ARC"
	}
	svg := fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="%s"/><text x="16" y="20" text-anchor="middle" font-family="system-ui,sans-serif" font-size="9" font-weight="700" fill="#fff">%s</text></svg>`, color, label)
	return []byte(svg), true
}
