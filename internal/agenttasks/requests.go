// Package agenttasks defines requests shared by the panel and node agent.
package agenttasks

const GeoSync = "geo.sync"

type GeoFile struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	SHA  string `json:"sha256,omitempty"`
	Size int64  `json:"size_bytes,omitempty"`
}

type GeoRequest struct {
	Dir   string    `json:"dir,omitempty"`
	Files []GeoFile `json:"files"`
}

type SiteVerification struct {
	Slug       string `json:"slug"`
	Deployment string `json:"deployment_id"`
	Version    string `json:"expected_version,omitempty"`
	Domain     string `json:"domain,omitempty"`
	SHA        string `json:"expected_index_sha256,omitempty"`
}
