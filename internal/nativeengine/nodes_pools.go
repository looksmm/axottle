package nativeengine

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

func (a *APIPlane) handleNodesAndPools(w http.ResponseWriter, r *http.Request) bool {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodGet && p == "/api/v1/nodes":
		a.handleListNodes(w, r)
		return true
	case r.Method == http.MethodPost && p == "/api/v1/nodes":
		a.handleCreateNode(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/node-groups":
		a.handleListNodeGroups(w, r)
		return true
	case r.Method == http.MethodPost && p == "/api/v1/node-groups":
		a.handleCreateNodeGroup(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/decoy/deployments":
		a.handleListDecoyDeployments(w, r)
		return true
	case r.Method == http.MethodGet && p == "/api/v1/decoy/templates":
		a.handleListDecoyTemplates(w, r)
		return true
	}

	if rest, ok := strings.CutPrefix(p, "/api/v1/node-groups/"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) == 0 || !agentIDPattern.MatchString(parts[0]) {
			return false
		}
		gid := parts[0]
		switch {
		case len(parts) == 1 && r.Method == http.MethodGet:
			a.handleGetNodeGroup(w, r, gid)
			return true
		case len(parts) == 1 && (r.Method == http.MethodPatch || r.Method == http.MethodPut):
			a.handleUpdateNodeGroup(w, r, gid)
			return true
		case len(parts) == 1 && r.Method == http.MethodDelete:
			a.handleDeleteNodeGroup(w, r, gid)
			return true
		case len(parts) == 2 && parts[1] == "graph" && r.Method == http.MethodPut:
			a.handleUpdateNodeGroupGraph(w, r, gid)
			return true
		case len(parts) == 2 && parts[1] == "geo" && r.Method == http.MethodGet:
			a.handleGetNodeGroupGeo(w, r, gid)
			return true
		case len(parts) == 3 && parts[1] == "geo" && parts[2] == "check" && r.Method == http.MethodPost:
			a.handleCheckNodeGroupGeo(w, r, gid)
			return true
		}
		return false
	}

	if rest, ok := strings.CutPrefix(p, "/api/v1/nodes/"); ok {
		parts := strings.Split(rest, "/")
		if len(parts) == 0 || !agentIDPattern.MatchString(parts[0]) {
			return false
		}
		nodeID := parts[0]
		switch {
		case len(parts) == 1 && r.Method == http.MethodGet:
			a.handleGetNode(w, r, nodeID)
			return true
		case len(parts) == 1 && r.Method == http.MethodPatch:
			a.handlePatchNode(w, r, nodeID)
			return true
		case len(parts) == 1 && r.Method == http.MethodDelete:
			a.handleDeleteNode(w, r, nodeID)
			return true
		case len(parts) == 2 && parts[1] == "network" && r.Method == http.MethodGet:
			a.handleGetNodeNetwork(w, r, nodeID)
			return true
		case len(parts) == 3 && parts[1] == "agent" && parts[2] == "network" && r.Method == http.MethodGet:
			a.handleGetNodeNetwork(w, r, nodeID)
			return true
		case len(parts) == 3 && parts[1] == "network" && parts[2] == "refresh" && r.Method == http.MethodPost:
			a.handleRefreshNodeNetwork(w, r, nodeID)
			return true
		case len(parts) == 2 && parts[1] == "domains" && r.Method == http.MethodGet:
			a.handleGetNodeDomains(w, r, nodeID)
			return true
		case len(parts) == 3 && parts[1] == "recipes" && parts[2] == "latest" && r.Method == http.MethodGet:
			a.handleGetNodeLatestRecipe(w, r, nodeID)
			return true
		case len(parts) == 2 && parts[1] == "selfsteal" && r.Method == http.MethodGet:
			a.handleGetNodeSelfsteal(w, r, nodeID)
			return true
		case len(parts) == 3 && parts[1] == "selfsteal" && parts[2] == "existing" && r.Method == http.MethodGet:
			a.handleGetNodeExistingSelfsteal(w, r, nodeID)
			return true
		case len(parts) == 2 && parts[1] == "suppression" && r.Method == http.MethodPost:
			a.handleSetNodeSuppression(w, r, nodeID)
			return true
		case len(parts) == 2 && parts[1] == "suppression" && r.Method == http.MethodDelete:
			a.handleDeleteNodeSuppression(w, r, nodeID)
			return true
		case len(parts) == 3 && parts[1] == "agent" && (parts[2] == "enrollment-token" || parts[2] == "enroll-token") && r.Method == http.MethodPost:
			a.handleCreateNodeEnrollmentToken(w, r, nodeID)
			return true
		}
	}
	return false
}

const nodeSelectColumns = `
		SELECT n.id, n.name, coalesce(n.display_name,''), coalesce(n.ip,''), coalesce(n.domain,''),
		       coalesce(n.remnawave_node_id,''), coalesce(n.connection_id,''), coalesce(n.status,'active'),
		       coalesce(n.traffic_status,''), coalesce(n.source,'manual'), coalesce(n.management_mode,'managed'),
		       coalesce(n.runtime_mode,''), coalesce(n.node_type,''),
		       coalesce(n.country_code,''), coalesce(n.country_name,''), coalesce(n.city,''),
		       coalesce(n.location_json::text,'{}'),
		       coalesce(n.ssh_port,22), coalesce(n.ssh_user,'root'), coalesce(n.ssh_auth_mode,'key'),
		       coalesce(n.node_port,2222), coalesce(n.config_profile_uuid,''),
		       coalesce(n.dns_mode,'manual'), coalesce(n.cert_mode,'none'), coalesce(n.domain_source,''),
		       coalesce(n.domain_config_json::text,'{}'),
		       coalesce(n.security_profile_id,''),
		       coalesce(n.monitoring_config_json::text,'{}'), coalesce(n.recovery_config_json::text,'{}'),
		       coalesce(n.custom_geo_files::text,'[]'),
		       coalesce(n.weight,100), coalesce(n.priority,0), coalesce(n.uplink_mbps,0),
		       coalesce(n.provider_plugin_id,''), coalesce(n.provider_instance_id,''),
		       coalesce(n.provisioning_mode,'manual'), coalesce(n.provider_bundle_id,''),
		       coalesce(n.provider_account_id,''), coalesce(n.provider_resource_id,''), coalesce(n.provider_plan_code,''),
		       coalesce(n.notes,''), coalesce(n.tags_json::text,'[]'), coalesce(n.pools_json::text,'[]'),
		       coalesce(n.cert_issuer,''), n.cert_not_after, coalesce(n.cert_days_left, 0), coalesce(n.cert_source,''),
		       n.cert_checked_at, coalesce(n.cert_last_error,''),
		       coalesce(n.last_security_check_status,''), coalesce(n.last_security_check_error,''),
		       coalesce(n.last_security_services_overall,''), coalesce(n.last_security_services_report_json::text,'{}'),
		       coalesce(n.project_id,''), n.created_at, n.updated_at,
		       coalesce(a.status, ncs.agent_status, n.agent_status, 'not_installed') AS ag_status,
		       coalesce(a.agent_version, '') AS ag_version,
		       coalesce(a.os_family, n.os_family, '') AS os_family,
		       coalesce(a.os_distro, n.os_distro, '') AS os_distro,
		       coalesce(a.os_version, n.os_version, '') AS os_version,
		       coalesce(a.kernel_version, n.kernel_version, '') AS kernel_version,
		       coalesce(a.arch, n.arch, '') AS arch,
		       coalesce(a.capabilities_json::text, n.capabilities_json::text, '{}') AS caps_json,
		       coalesce(ncs.health_status, n.health_status, 'unknown') AS health_st,
		       coalesce(NULLIF(rns.status,''), NULLIF(ncs.remnawave_status,'unknown'), '') AS rw_status,
		       rns.updated_at AS rw_updated_at,
		       coalesce(rns.raw_json::text, '{}') AS rw_raw_json,
		       coalesce((
		         SELECT json_agg(json_build_object('id', c.bundle_id, 'name', coalesce(cb.name, c.bundle_id), 'role', c.profile_role))
		         FROM node_config_contributions c
		         LEFT JOIN connection_bundles cb ON cb.id = c.bundle_id
		         WHERE c.node_id = n.id AND c.status = 'active'
		       )::text, '[]') AS active_flows_json,
		       (EXISTS(SELECT 1 FROM node_group_members m WHERE m.node_id = n.id AND m.drained)
		        AND NOT EXISTS(SELECT 1 FROM node_group_members m WHERE m.node_id = n.id AND m.enabled AND NOT m.drained)) AS is_drained,
		       EXISTS(SELECT 1 FROM node_suppressions ns WHERE ns.node_id = n.id AND ns.state = 'active' AND (ns.expires_at IS NULL OR ns.expires_at > now())) AS is_suppressed,
		       coalesce(ncs.services_json::text, '{}') AS svcs_json,
		       coalesce(ncs.cpu_percent, 0), coalesce(ncs.mem_percent, 0), coalesce(ncs.disk_percent, 0),
		       coalesce(ncs.load_avg_1, 0), coalesce(ncs.uptime_seconds, 0),
		       coalesce(a.last_heartbeat_at, ncs.last_heartbeat_at, n.last_seen_at)
		FROM nodes n
		LEFT JOIN agents a ON a.node_id = n.id
		LEFT JOIN node_current_status ncs ON ncs.node_id = n.id
		LEFT JOIN LATERAL (
			SELECT status, raw_json, updated_at
			FROM remnawave_nodes_snapshot
			WHERE remnawave_node_id = n.remnawave_node_id AND n.remnawave_node_id <> ''
			  AND connection_id IN (SELECT c.id FROM remnawave_connections c WHERE c.project_id=n.project_id
			      AND (c.id=n.connection_id OR (coalesce(n.connection_id,'')='' AND NOT EXISTS
			          (SELECT 1 FROM remnawave_connections other WHERE other.project_id=n.project_id AND other.id<>c.id))))
			ORDER BY updated_at DESC LIMIT 1
		) rns ON true`

func (a *APIPlane) handleListNodes(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	// Trigger non-blocking background Remnawave status sync if snapshot is >45s old.
	go func(projectID string) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		a.syncRemnawaveNodesSnapshot(ctx, projectID, false)
	}(pid)

	rows, err := a.db.QueryContext(r.Context(), nodeSelectColumns+`
		WHERE n.status <> 'removed' AND ($1 = '' OR n.project_id = $1)
		ORDER BY
			CASE
				WHEN EXISTS(SELECT 1 FROM node_config_contributions c WHERE c.node_id = n.id AND c.status = 'active') AND coalesce(a.status,'') = 'online' THEN 0
				WHEN coalesce(a.status,'') = 'online' THEN 1
				WHEN n.status = 'active' THEN 2
				WHEN coalesce(rns.status,'') = 'connected' THEN 3
				ELSE 4
			END ASC,
			n.name ASC`, pid)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "nodes unavailable"})
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		if item, err := a.scanNodeSummaryRow(rows); err == nil {
			list = append(list, item)
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"nodes": list, "items": list})
}

func (a *APIPlane) handleGetNode(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	row := a.db.QueryRowContext(r.Context(), nodeSelectColumns+`
		WHERE n.id = $1 AND n.status <> 'removed'`, nodeID)
	item, err := a.scanNodeSummaryRow(row)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, item)
}

func countryCodeToFlag(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' {
		return ""
	}
	return string([]rune{rune(0x1F1E6 + int(cc[0]-'A')), rune(0x1F1E6 + int(cc[1]-'A'))})
}

func (a *APIPlane) scanNodeSummaryRow(s taskScanner) (map[string]any, error) {
	var id, name, displayName, ip, domain, rwID, connID, status string
	var trafficSt, source, mgmtMode, runtimeMode, nodeType, cc, cn, city, locRaw string
	var sshPort, nodePort, weight, priority, uplinkMbps, certDays int
	var sshUser, sshAuthMode, cfgProfUUID, dnsMode, certMode, domSource, domCfgRaw string
	var secProfID, monCfgRaw, recCfgRaw, geoFilesRaw string
	var provPluginID, provInstID, provMode, provBundleID, provAcctID, provResID, provPlanCode string
	var notes, tagsRaw, poolsRaw, certIssuer, certSource, certLastErr string
	var lastSecSt, lastSecErr, lastSecSvcOverall, lastSecSvcRepRaw, projID string
	var agStatus, agVer, osFamily, osDistro, osVersion, kernelVer, arch, capsRaw, healthSt, rwStatus, rwRawJSON, activeFlowsRaw, svcsRaw string
	var isDrained, isSuppressed bool
	var certNotAfter, certCheckedAt, rwUpdatedAt, lastHB sql.NullTime
	var createdAt, updatedAt time.Time
	var cpu, mem, disk, l1 float64
	var up int64
	err := s.Scan(
		&id, &name, &displayName, &ip, &domain, &rwID, &connID, &status,
		&trafficSt, &source, &mgmtMode, &runtimeMode, &nodeType,
		&cc, &cn, &city, &locRaw,
		&sshPort, &sshUser, &sshAuthMode, &nodePort, &cfgProfUUID,
		&dnsMode, &certMode, &domSource, &domCfgRaw,
		&secProfID, &monCfgRaw, &recCfgRaw, &geoFilesRaw,
		&weight, &priority, &uplinkMbps,
		&provPluginID, &provInstID, &provMode, &provBundleID, &provAcctID, &provResID, &provPlanCode,
		&notes, &tagsRaw, &poolsRaw,
		&certIssuer, &certNotAfter, &certDays, &certSource, &certCheckedAt, &certLastErr,
		&lastSecSt, &lastSecErr, &lastSecSvcOverall, &lastSecSvcRepRaw,
		&projID, &createdAt, &updatedAt,
		&agStatus, &agVer, &osFamily, &osDistro, &osVersion, &kernelVer, &arch, &capsRaw,
		&healthSt, &rwStatus, &rwUpdatedAt, &rwRawJSON, &activeFlowsRaw, &isDrained, &isSuppressed, &svcsRaw,
		&cpu, &mem, &disk, &l1, &up, &lastHB,
	)
	if err != nil {
		return nil, err
	}
	tags := []any{}
	pools := []any{}
	geoFiles := []any{}
	activeFlows := []map[string]any{}
	loc := map[string]any{}
	domCfg := map[string]any{}
	monCfg := map[string]any{}
	recCfg := map[string]any{}
	caps := map[string]any{}
	svcs := map[string]any{}
	secRep := map[string]any{}
	rwRaw := map[string]any{}
	_ = json.Unmarshal([]byte(tagsRaw), &tags)
	_ = json.Unmarshal([]byte(poolsRaw), &pools)
	_ = json.Unmarshal([]byte(geoFilesRaw), &geoFiles)
	_ = json.Unmarshal([]byte(activeFlowsRaw), &activeFlows)
	_ = json.Unmarshal([]byte(locRaw), &loc)
	_ = json.Unmarshal([]byte(domCfgRaw), &domCfg)
	_ = json.Unmarshal([]byte(monCfgRaw), &monCfg)
	_ = json.Unmarshal([]byte(recCfgRaw), &recCfg)
	_ = json.Unmarshal([]byte(capsRaw), &caps)
	_ = json.Unmarshal([]byte(svcsRaw), &svcs)
	_ = json.Unmarshal([]byte(lastSecSvcRepRaw), &secRep)
	_ = json.Unmarshal([]byte(rwRawJSON), &rwRaw)

	// Reconcile Remnawave live status & active inbounds from remnawave_nodes_snapshot.raw_json
	hasFlow := len(activeFlows) > 0
	inUse := hasFlow
	if len(rwRaw) > 0 {
		if isDis, ok := rwRaw["isDisabled"].(bool); ok && isDis {
			rwStatus = "disabled"
		} else if isConn, ok := rwRaw["isConnected"].(bool); ok {
			if isConn {
				rwStatus = "connected"
			} else if rwStatus == "" || rwStatus == "unknown" {
				rwStatus = "disconnected"
			}
		}
		if cp, ok := rwRaw["configProfile"].(map[string]any); ok {
			inbounds, _ := cp["activeInbounds"].([]any)
			for _, inbound := range inbounds {
				id, _ := inbound.(string)
				if ref, ok := inbound.(map[string]any); ok {
					id = strField(ref, "uuid")
				}
				if strings.TrimSpace(id) != "" {
					inUse = true
					break
				}
			}
			if cfgProfUUID == "" {
				if pu := strField(cp, "activeConfigProfileUuid"); pu != "" {
					cfgProfUUID = pu
				}
			}
		}
	}

	// Active and standby can predate the current configuration. Reconcile them
	// on read while preserving explicit traffic overrides.
	switch trafficSt {
	case "", "standby", "active":
		switch {
		case rwStatus == "disabled":
			trafficSt = "disabled"
		case isDrained:
			trafficSt = "draining"
		case inUse:
			trafficSt = "active"
		case trafficSt != "" || agStatus == "online" || rwStatus == "connected":
			trafficSt = "standby"
		}
	}

	// Reconcile country_code / country_name / country_flag with multi-source auto-detection.
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if cc == "" {
		if v, ok := loc["country_code"].(string); ok && len(strings.TrimSpace(v)) == 2 {
			cc = strings.ToUpper(strings.TrimSpace(v))
		} else if v, ok := loc["country"].(string); ok && len(strings.TrimSpace(v)) == 2 {
			cc = strings.ToUpper(strings.TrimSpace(v))
		}
	}
	if cc == "" {
		if rwCC := strings.ToUpper(strings.TrimSpace(strField(rwRaw, "countryCode"))); len(rwCC) == 2 {
			cc = rwCC
		}
	}
	if cc == "" {
		lookupKey := ip
		if lookupKey == "" {
			lookupKey = domain
		}
		if cached, ok := getCachedGeoIP(lookupKey); ok && cached.CountryCode != "" {
			cc = cached.CountryCode
			if cn == "" {
				cn = cached.CountryName
			}
			if city == "" {
				city = cached.City
			}
		} else if inferred := inferCountryFromName(name); inferred != "" {
			cc = inferred
		} else if lookupKey != "" {
			a.backfillNodeGeoAsync(id, lookupKey, name)
		}
	}
	if cn == "" && cc != "" {
		cn = countryCodeToName(cc)
	}
	flag := countryCodeToFlag(cc)
	if cc != "" {
		loc["country_code"] = cc
		loc["country"] = cc
	}
	if cn != "" {
		loc["country_name"] = cn
	}
	if flag != "" {
		loc["country_flag"] = flag
	}
	if city != "" {
		if _, ok := loc["city"]; !ok {
			loc["city"] = city
		}
	}

	// Auto-detect hosting provider from node name tag (e.g. [AEZA], [DHOST], [QWINS], [SERV.HOST], [REG.RU])
	// when location.provider is not explicitly set.
	if strings.TrimSpace(strField(loc, "provider")) == "" {
		if pID, pName, pLogo := inferProviderFromName(name); pName != "" {
			loc["provider"] = pName
			loc["provider_id"] = pID
			if pLogo != "" {
				loc["provider_logo_url"] = pLogo
			}
		}
	}
	normalizeProviderIcon(loc)

	scoreObj := computeNodeScore(status, agStatus, rwStatus, healthSt, trafficSt, hasFlow, isSuppressed, cpu, mem, disk)

	item := map[string]any{
		"id":                             id,
		"name":                           name,
		"display_name":                   displayName,
		"ip":                             ip,
		"domain":                         domain,
		"remnawave_node_id":              rwID,
		"connection_id":                  connID,
		"status":                         status,
		"traffic_status":                 trafficSt,
		"in_use":                         inUse,
		"flows":                          activeFlows,
		"connection_units":               activeFlows,
		"is_suppressed":                  isSuppressed,
		"source":                         source,
		"management_mode":                mgmtMode,
		"runtime_mode":                   runtimeMode,
		"node_type":                      nodeType,
		"country":                        cc,
		"country_code":                   cc,
		"country_name":                   cn,
		"country_flag":                   flag,
		"city":                           city,
		"location":                       loc,
		"ssh_port":                       sshPort,
		"ssh_user":                       sshUser,
		"ssh_auth_mode":                  sshAuthMode,
		"node_port":                      nodePort,
		"config_profile_uuid":            cfgProfUUID,
		"dns_mode":                       dnsMode,
		"cert_mode":                      certMode,
		"domain_source":                  domSource,
		"domain_config":                  domCfg,
		"security_profile_id":            secProfID,
		"monitoring_config":              monCfg,
		"recovery_config":                recCfg,
		"custom_geo_files":               geoFiles,
		"weight":                         weight,
		"priority":                       priority,
		"uplink_mbps":                    uplinkMbps,
		"provider_plugin_id":             provPluginID,
		"provider_instance_id":           provInstID,
		"provisioning_mode":              provMode,
		"provider_bundle_id":             provBundleID,
		"provider_account_id":            provAcctID,
		"provider_resource_id":           provResID,
		"provider_plan_code":             provPlanCode,
		"notes":                          notes,
		"tags":                           tags,
		"pools":                          pools,
		"cert_issuer":                    certIssuer,
		"cert_days_left":                 certDays,
		"cert_source":                    certSource,
		"cert_last_error":                certLastErr,
		"last_security_check_status":     lastSecSt,
		"last_security_check_error":      lastSecErr,
		"last_security_services_overall": lastSecSvcOverall,
		"last_security_services_report":  secRep,
		"project_id":                     projID,
		"agent_status":                   agStatus,
		"agent_version":                  agVer,
		"os_family":                      osFamily,
		"os_distro":                      osDistro,
		"os_version":                     osVersion,
		"kernel_version":                 kernelVer,
		"arch":                           arch,
		"capabilities":                   caps,
		"health_status":                  healthSt,
		"remnawave_status":               rwStatus,
		"services":                       svcs,
		"cpu_percent":                    cpu,
		"mem_percent":                    mem,
		"disk_percent":                   disk,
		"load_avg_1":                     l1,
		"uptime_seconds":                 up,
		"created_at":                     createdAt,
		"updated_at":                     updatedAt,
	}
	if scoreObj != nil {
		item["score"] = scoreObj
	}
	if rwUpdatedAt.Valid {
		item["remnawave_status_updated_at"] = rwUpdatedAt.Time
	}
	if certNotAfter.Valid {
		item["cert_not_after"] = certNotAfter.Time
	}
	if certCheckedAt.Valid {
		item["cert_checked_at"] = certCheckedAt.Time
	}
	if lastHB.Valid {
		item["last_heartbeat_at"] = lastHB.Time
		item["last_seen_at"] = lastHB.Time
	}
	return item, nil
}

func (a *APIPlane) handlePatchNode(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var body map[string]any
	if err := decodeJSONLimit(r, &body, 64<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	var tagsRaw, locRaw string
	if t, ok := body["tags"].([]any); ok {
		if b, err := json.Marshal(t); err == nil {
			tagsRaw = string(b)
		}
	}
	// Merge flat provider/country/city fields into location_json so both flat and nested edits persist cleanly.
	locObj, hasLoc := body["location"].(map[string]any)
	flatLocKeys := []string{"provider", "provider_id", "provider_logo_url", "provider_logo_asset", "country_code", "country_name", "country_flag", "city", "asn"}
	hasFlatLoc := false
	for _, k := range flatLocKeys {
		if hasKey(body, k) {
			hasFlatLoc = true
			break
		}
	}
	if hasLoc || hasFlatLoc {
		merged := map[string]any{}
		var existingLoc string
		if a.db.QueryRowContext(r.Context(), `SELECT coalesce(location_json::text,'{}') FROM nodes WHERE id = $1`, nodeID).Scan(&existingLoc) == nil {
			_ = json.Unmarshal([]byte(existingLoc), &merged)
		}
		for k, v := range locObj {
			merged[k] = v
		}
		for _, k := range flatLocKeys {
			if hasKey(body, k) {
				merged[k] = body[k]
			}
		}
		if cc := strings.ToUpper(strings.TrimSpace(strField(merged, "country_code"))); len(cc) == 2 {
			merged["country_code"] = cc
			merged["country"] = cc
			if strField(merged, "country_flag") == "" {
				merged["country_flag"] = countryCodeToFlag(cc)
			}
			if strField(merged, "country_name") == "" {
				merged["country_name"] = countryCodeToName(cc)
			}
		}
		normalizeProviderIcon(merged)
		if b, err := json.Marshal(merged); err == nil {
			locRaw = string(b)
		}
	}
	ccVal := strings.ToUpper(strings.TrimSpace(strField(body, "country_code")))
	hasCC := hasKey(body, "country_code")
	if !hasCC && locObj != nil && strField(locObj, "country_code") != "" {
		ccVal = strings.ToUpper(strings.TrimSpace(strField(locObj, "country_code")))
		hasCC = true
	}
	cnVal := strField(body, "country_name")
	hasCN := hasKey(body, "country_name")
	if hasCC && !hasCN && ccVal != "" {
		if autoName := countryCodeToName(ccVal); autoName != "" {
			cnVal = autoName
			hasCN = true
		}
	}
	intVal := func(k string) (int, bool) {
		v, ok := body[k].(float64)
		return int(v), ok
	}
	sshPort, hasSSHPort := intVal("ssh_port")
	nodePort, hasNodePort := intVal("node_port")
	uplinkMbps, hasUplink := intVal("uplink_mbps")
	weight, hasWeight := intVal("weight")
	priority, hasPriority := intVal("priority")

	_, err := a.db.ExecContext(r.Context(), `
		UPDATE nodes
		SET name = CASE WHEN $2 <> '' THEN $2 ELSE name END,
		    display_name = CASE WHEN $3 THEN $4 ELSE display_name END,
		    notes = CASE WHEN $5 THEN $6 ELSE notes END,
		    domain = CASE WHEN $7 THEN $8 ELSE domain END,
		    country_code = CASE WHEN $9 THEN $10 ELSE country_code END,
		    country_name = CASE WHEN $11 THEN $12 ELSE country_name END,
		    city = CASE WHEN $13 THEN $14 ELSE city END,
		    ssh_port = CASE WHEN $15 THEN $16 ELSE ssh_port END,
		    ssh_user = CASE WHEN $17 <> '' THEN $17 ELSE ssh_user END,
		    ssh_auth_mode = CASE WHEN $18 <> '' THEN $18 ELSE ssh_auth_mode END,
		    node_port = CASE WHEN $19 THEN $20 ELSE node_port END,
		    uplink_mbps = CASE WHEN $21 THEN $22 ELSE uplink_mbps END,
		    weight = CASE WHEN $23 THEN $24 ELSE weight END,
		    priority = CASE WHEN $25 THEN $26 ELSE priority END,
		    management_mode = CASE WHEN $27 <> '' THEN $27 ELSE management_mode END,
		    dns_mode = CASE WHEN $28 <> '' THEN $28 ELSE dns_mode END,
		    cert_mode = CASE WHEN $29 <> '' THEN $29 ELSE cert_mode END,
		    tags_json = CASE WHEN $30 <> '' THEN $30::jsonb ELSE tags_json END,
		    location_json = CASE WHEN $31 <> '' THEN $31::jsonb ELSE location_json END,
		    traffic_status = CASE WHEN $32 THEN $33 ELSE traffic_status END,
		    updated_at = now()
		WHERE id = $1`,
		nodeID,
		strField(body, "name"),
		hasKey(body, "display_name"), strField(body, "display_name"),
		hasKey(body, "notes"), strField(body, "notes"),
		hasKey(body, "domain"), strField(body, "domain"),
		hasCC, ccVal,
		hasCN, cnVal,
		hasKey(body, "city"), strField(body, "city"),
		hasSSHPort, sshPort,
		strField(body, "ssh_user"),
		strField(body, "ssh_auth_mode"),
		hasNodePort, nodePort,
		hasUplink, uplinkMbps,
		hasWeight, weight,
		hasPriority, priority,
		strField(body, "management_mode"),
		strField(body, "dns_mode"),
		strField(body, "cert_mode"),
		tagsRaw, locRaw,
		hasKey(body, "traffic_status"), strField(body, "traffic_status"),
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "update failed"})
		return
	}
	a.handleGetNode(w, r, nodeID)
}

func (a *APIPlane) handleDeleteNode(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.delete") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	_, err := a.db.ExecContext(r.Context(), `UPDATE nodes SET status = 'removed', updated_at = now() WHERE id = $1`, nodeID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "delete failed"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": nodeID})
}

func (a *APIPlane) handleGetNodeNetwork(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.view") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	a.writeNodeNetwork(w, r, nodeID, http.StatusOK, "")
}

func (a *APIPlane) writeNodeNetwork(w http.ResponseWriter, r *http.Request, nodeID string, code int, taskID string) {
	doc, err := a.buildNodeNetworkDoc(r.Context(), nodeID)
	if err != nil {
		storageFailure(w)
		return
	}
	if taskID != "" {
		if doc["checked_at"] == nil {
			writeJSON(w, 502, map[string]any{"task_id": taskID, "error": "network snapshot unavailable"})
			return
		}
		doc["task_id"] = taskID
		doc["refresh_status"] = "succeeded"
		if doc["status"] == "partial" {
			doc["refresh_status"] = "partial"
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, code, doc)
}

func (a *APIPlane) buildNodeNetworkDoc(ctx context.Context, nodeID string) (map[string]any, error) {
	var primaryIP string
	if err := a.db.QueryRowContext(ctx, `SELECT coalesce(ip,'') FROM nodes WHERE id = $1`, nodeID).Scan(&primaryIP); err != nil {
		return nil, err
	}

	rows, err := a.db.QueryContext(ctx, `
		SELECT ip, prefix_len, family, coalesce(iface,''), coalesce(gateway,''),
		       coalesce(source,'observed'), managed, coalesce(role,'none'),
		       present, is_primary, standby, last_seen_at
		FROM node_ips WHERE node_id = $1
		ORDER BY is_primary DESC, family ASC, ip ASC`, nodeID)
	addrs := make([]map[string]any, 0)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip, fam, iface, gw, src, role string
		var pref int
		var managed, present, isPrimary, standby bool
		var seen sql.NullTime
		if err := rows.Scan(&ip, &pref, &fam, &iface, &gw, &src, &managed, &role, &present, &isPrimary, &standby, &seen); err != nil {
			return nil, err
		}
		addrs = append(addrs, map[string]any{
			"ip":         ip,
			"prefix_len": pref,
			"family":     fam,
			"iface":      iface,
			"interface":  iface,
			"gateway":    gw,
			"source":     src,
			"managed":    managed,
			"role":       role,
			"present":    present,
			"is_primary": isPrimary,
			"standby":    standby,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Real interfaces, routes, rules from node_network_state
	var latest any
	availability := "unknown"
	netStatus := "unknown"
	netReason := ""
	interfaces := []any{}
	routes := []any{}
	rules := []any{}
	var ifaceRaw, routeRaw, ruleRaw string
	var netChecked sql.NullTime
	if err := a.db.QueryRowContext(ctx, `
		SELECT coalesce(status,'unknown'), coalesce(reason,''),
		       coalesce(interfaces_json::text,'[]'), coalesce(routes_json::text,'[]'),
		       coalesce(rules_json::text,'[]'), checked_at
		FROM node_network_state WHERE node_id = $1`, nodeID,
	).Scan(&netStatus, &netReason, &ifaceRaw, &routeRaw, &ruleRaw, &netChecked); err == nil {
		if json.Unmarshal([]byte(ifaceRaw), &interfaces) != nil || json.Unmarshal([]byte(routeRaw), &routes) != nil || json.Unmarshal([]byte(ruleRaw), &rules) != nil {
			return nil, errors.New("invalid network snapshot")
		}
		if netChecked.Valid {
			latest = netChecked.Time
			availability = "ready"
		} else {
			netStatus = "unknown"
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}

	// Real netaddr apply state from node_netaddr_state
	applyState := map[string]any{
		"status": "idle",
		"reason": "",
	}
	var aStatus, aDesHash, aAppHash, aBackend, aReason string
	var aVer int
	var aPersist bool
	var aChecked sql.NullTime
	if err := a.db.QueryRowContext(ctx, `
		SELECT coalesce(status,'idle'), coalesce(desired_hash,''), coalesce(applied_hash,''),
		       coalesce(version,0), coalesce(backend,''), persistent, coalesce(reason,''), checked_at
		FROM node_netaddr_state WHERE node_id = $1`, nodeID,
	).Scan(&aStatus, &aDesHash, &aAppHash, &aVer, &aBackend, &aPersist, &aReason, &aChecked); err == nil {
		applyState = map[string]any{
			"status":       aStatus,
			"desired_hash": aDesHash,
			"applied_hash": aAppHash,
			"version":      aVer,
			"backend":      aBackend,
			"persistent":   aPersist,
			"reason":       aReason,
		}
		if aChecked.Valid {
			applyState["checked_at"] = aChecked.Time
		}
	}

	return map[string]any{
		"node_id":      nodeID,
		"availability": availability,
		"status":       netStatus,
		"reason":       netReason,
		"primary_ip":   primaryIP,
		"checked_at":   latest,
		"addresses":    addrs,
		"interfaces":   interfaces,
		"rules":        rules,
		"routes":       routes,
		"apply":        applyState,
	}, nil
}

func (a *APIPlane) handleRefreshNodeNetwork(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	taskID, _, message, err := a.runAgentTaskSync(r.Context(), nodeID, "netaddr.inventory", map[string]any{"reason": "network_refresh"}, op.Username, 15*time.Second)
	if errors.Is(err, context.DeadlineExceeded) && taskID != "" {
		writeJSON(w, http.StatusAccepted, map[string]any{"status": "pending", "task_id": taskID})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": message, "task_id": taskID})
		return
	}
	a.writeNodeNetwork(w, r, nodeID, 200, taskID)
}

func (a *APIPlane) handleGetNodeDomains(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, domain, managed, coalesce(dns_mode,''), coalesce(cert_mode,''),
		       coalesce(cert_issuer,''), cert_not_after, cert_checked_at, coalesce(cert_last_error,''),
		       dns_ready, coalesce(dns_addresses::text,'[]'), coalesce(dns_last_error,''), dns_checked_at, created_at, updated_at
		FROM node_domains WHERE node_id = $1 ORDER BY created_at ASC`, nodeID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "domains unavailable"})
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id, dom, dnsMode, certMode, issuer, certErr, dnsAddrsRaw, dnsErr string
		var managed, dnsReady bool
		var certAfter, certChecked, dnsChecked sql.NullTime
		var created, updated time.Time
		if rows.Scan(&id, &dom, &managed, &dnsMode, &certMode, &issuer, &certAfter, &certChecked, &certErr, &dnsReady, &dnsAddrsRaw, &dnsErr, &dnsChecked, &created, &updated) == nil {
			addrs := []any{}
			_ = json.Unmarshal([]byte(dnsAddrsRaw), &addrs)
			item := map[string]any{
				"id":              id,
				"node_id":         nodeID,
				"domain":          dom,
				"managed":         managed,
				"dns_mode":        dnsMode,
				"cert_mode":       certMode,
				"cert_issuer":     issuer,
				"cert_last_error": certErr,
				"dns_ready":       dnsReady,
				"dns_addresses":   addrs,
				"dns_last_error":  dnsErr,
				"created_at":      created,
				"updated_at":      updated,
			}
			if certAfter.Valid {
				item["cert_not_after"] = certAfter.Time
			}
			if certChecked.Valid {
				item["cert_checked_at"] = certChecked.Time
			}
			if dnsChecked.Valid {
				item["dns_checked_at"] = dnsChecked.Time
			}
			list = append(list, item)
		}
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"domains": list, "items": list})
}

func (a *APIPlane) handleGetNodeLatestRecipe(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var id, mode, status, createdBy, errStr string
	var created, updated time.Time
	var finished sql.NullTime
	err := a.db.QueryRowContext(r.Context(), `
		SELECT id, coalesce(mode,''), coalesce(status,''), coalesce(created_by,''), coalesce(error,''), created_at, updated_at, finished_at
		FROM node_install_recipes WHERE node_id = $1 ORDER BY created_at DESC LIMIT 1`, nodeID,
	).Scan(&id, &mode, &status, &createdBy, &errStr, &created, &updated, &finished)
	w.Header().Set("X-Axottle-Engine", "native-go")
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusOK, map[string]any{"recipe": nil, "steps": []any{}})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "recipe lookup failed"})
		return
	}
	steps := make([]map[string]any, 0)
	sRows, err := a.db.QueryContext(r.Context(), `
		SELECT id, step_order, coalesce(type,''), coalesce(title,''), coalesce(description,''),
		       status, coalesce(result::text,'{}'), coalesce(error,''), started_at, finished_at
		FROM node_install_steps WHERE recipe_id = $1 ORDER BY step_order ASC`, id)
	if err == nil {
		for sRows.Next() {
			var sid, stype, title, desc, sst, resRaw, serr string
			var sorder int
			var stAt, finAt sql.NullTime
			if sRows.Scan(&sid, &sorder, &stype, &title, &desc, &sst, &resRaw, &serr, &stAt, &finAt) == nil {
				resObj := map[string]any{}
				_ = json.Unmarshal([]byte(resRaw), &resObj)
				st := map[string]any{
					"id":          sid,
					"step_order":  sorder,
					"step_number": sorder,
					"type":        stype,
					"title":       title,
					"name":        title,
					"description": desc,
					"status":      sst,
					"result":      resObj,
					"error":       serr,
				}
				if stAt.Valid {
					st["started_at"] = stAt.Time
				}
				if finAt.Valid {
					st["finished_at"] = finAt.Time
				}
				steps = append(steps, st)
			}
		}
		_ = sRows.Close()
	}
	rec := map[string]any{
		"id":         id,
		"node_id":    nodeID,
		"mode":       mode,
		"status":     status,
		"created_by": createdBy,
		"error":      errStr,
		"created_at": created,
		"updated_at": updated,
		"steps":      steps,
	}
	if finished.Valid {
		rec["finished_at"] = finished.Time
	}
	writeJSON(w, http.StatusOK, map[string]any{"recipe": rec, "steps": steps})
}

func (a *APIPlane) handleGetNodeSelfsteal(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, coalesce(template_id,''), coalesce(domain,''), enabled, coalesce(deploy_status,''),
		       coalesce(deployed_path,''), coalesce(service_type,''), coalesce(web_server,''),
		       last_deployed_at, last_checked_at, coalesce(metadata_json::text,'{}'), created_at, updated_at
		FROM decoy_site_deployments WHERE node_id = $1 ORDER BY created_at DESC`, nodeID)
	deps := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id, tid, dom, st, path, stype, ws, metaRaw string
			var enabled bool
			var depAt, chkAt sql.NullTime
			var cr, up time.Time
			if rows.Scan(&id, &tid, &dom, &enabled, &st, &path, &stype, &ws, &depAt, &chkAt, &metaRaw, &cr, &up) == nil {
				meta := map[string]any{}
				_ = json.Unmarshal([]byte(metaRaw), &meta)
				item := map[string]any{
					"id":            id,
					"node_id":       nodeID,
					"template_id":   tid,
					"domain":        dom,
					"enabled":       enabled,
					"deploy_status": st,
					"deployed_path": path,
					"service_type":  stype,
					"web_server":    ws,
					"metadata":      meta,
					"created_at":    cr,
					"updated_at":    up,
				}
				if depAt.Valid {
					item["last_deployed_at"] = depAt.Time
				}
				if chkAt.Valid {
					item["last_checked_at"] = chkAt.Time
				}
				deps = append(deps, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"deployments": deps, "items": deps})
}

func (a *APIPlane) handleGetNodeExistingSelfsteal(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var svc, path, label, rev, chkRev, chkErr string
	var valid bool
	var chkAt sql.NullTime
	err := a.db.QueryRowContext(r.Context(), `
		SELECT coalesce(service,''), coalesce(path,''), coalesce(label,''), coalesce(revision,''),
		       coalesce(checked_revision,''), valid, coalesce(check_error,''), checked_at
		FROM node_existing_selfsteal WHERE node_id = $1`, nodeID,
	).Scan(&svc, &path, &label, &rev, &chkRev, &valid, &chkErr, &chkAt)
	w.Header().Set("X-Axottle-Engine", "native-go")
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusOK, map[string]any{"existing": nil})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "selfsteal lookup failed"})
		return
	}
	obj := map[string]any{
		"node_id":          nodeID,
		"service":          svc,
		"path":             path,
		"label":            label,
		"revision":         rev,
		"checked_revision": chkRev,
		"valid":            valid,
		"check_error":      chkErr,
	}
	if chkAt.Valid {
		obj["checked_at"] = chkAt.Time
	}
	writeJSON(w, http.StatusOK, map[string]any{"existing": obj})
}

func (a *APIPlane) handleSetNodeSuppression(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	var req struct {
		SuppressHealth   bool       `json:"suppress_health"`
		SuppressCU       bool       `json:"suppress_cu"`
		SuppressAbuse    bool       `json:"suppress_abuse"`
		SuppressTelegram bool       `json:"suppress_telegram"`
		Reason           string     `json:"reason"`
		ExpiresAt        *time.Time `json:"expires_at"`
	}
	if err := decodeJSONLimit(r, &req, 16<<10); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid suppression body"})
		return
	}
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		storageFailure(w)
		return
	}
	defer tx.Rollback()
	var locked string
	if err := tx.QueryRowContext(ctx, `SELECT id FROM nodes WHERE id=$1 FOR UPDATE`, nodeID).Scan(&locked); err != nil {
		storageFailure(w)
		return
	}
	if _, err = tx.ExecContext(ctx, `
		UPDATE node_suppressions SET state = 'revoked', revoked_at = now(), revoked_by = $2, updated_at = now()
		WHERE node_id = $1 AND state = 'active'`, nodeID, op.Username); err != nil {
		storageFailure(w)
		return
	}
	supID := "sup_" + randomHex(12)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO node_suppressions (id, node_id, suppress_health, suppress_cu, suppress_abuse, suppress_telegram, reason, expires_at, created_by, state, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', now(), now())`,
		supID, nodeID, req.SuppressHealth, req.SuppressCU, req.SuppressAbuse, req.SuppressTelegram, req.Reason, req.ExpiresAt, op.Username,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "suppression save failed"})
		return
	}
	if err := tx.Commit(); err != nil {
		storageFailure(w)
		return
	}
	a.handleGetNodeSuppression(w, r, nodeID)
}

func (a *APIPlane) handleDeleteNodeSuppression(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	if _, code := a.verifyNodeAccess(r.Context(), op, r, nodeID); code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	_, err := a.db.ExecContext(r.Context(), `
		UPDATE node_suppressions SET state = 'revoked', revoked_at = now(), revoked_by = $2, updated_at = now()
		WHERE node_id = $1 AND state = 'active'`, nodeID, op.Username)
	if err != nil {
		storageFailure(w)
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"suppressed": false, "active": false, "suppression": nil})
}

func (a *APIPlane) handleListDecoyDeployments(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT d.id, d.node_id, coalesce(d.template_id,''), coalesce(d.domain,''), d.enabled,
		       coalesce(d.deploy_status,''), coalesce(d.deployed_path,''), coalesce(d.web_server,''),
		       d.last_deployed_at, d.last_checked_at, d.created_at, d.updated_at
		FROM decoy_site_deployments d
		JOIN nodes n ON n.id = d.node_id
		WHERE ($1 = '' OR n.project_id = $1)
		ORDER BY d.created_at DESC`, pid)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id, nid, tid, dom, st, path, ws string
			var enabled bool
			var depAt, chkAt sql.NullTime
			var cr, up time.Time
			if rows.Scan(&id, &nid, &tid, &dom, &enabled, &st, &path, &ws, &depAt, &chkAt, &cr, &up) == nil {
				item := map[string]any{
					"id": id, "node_id": nid, "template_id": tid, "domain": dom, "enabled": enabled,
					"deploy_status": st, "deployed_path": path, "web_server": ws, "created_at": cr, "updated_at": up,
				}
				if depAt.Valid {
					item["last_deployed_at"] = depAt.Time
				}
				if chkAt.Valid {
					item["last_checked_at"] = chkAt.Time
				}
				list = append(list, item)
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"deployments": list, "items": list})
}

func (a *APIPlane) handleListDecoyTemplates(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.requireOperator(w, r); !ok {
		return
	}
	rows, err := a.db.QueryContext(r.Context(), `
		SELECT id, slug, name, coalesce(description,''), coalesce(category,''), coalesce(preview_image,''),
		       coalesce(tags_json::text,'[]'), coalesce(status,'active'), sort_order
		FROM decoy_site_templates ORDER BY sort_order ASC, name ASC`)
	list := make([]map[string]any, 0)
	if err == nil {
		for rows.Next() {
			var id, slug, name, desc, cat, img, tagsRaw, st string
			var order int
			if rows.Scan(&id, &slug, &name, &desc, &cat, &img, &tagsRaw, &st, &order) == nil {
				tags := []any{}
				_ = json.Unmarshal([]byte(tagsRaw), &tags)
				list = append(list, map[string]any{
					"id": id, "slug": slug, "name": name, "description": desc, "category": cat,
					"preview_image": img, "tags": tags, "status": st, "sort_order": order,
				})
			}
		}
		_ = rows.Close()
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"templates": list, "items": list})
}

// --- Node Groups (Transit Pools) ---

const poolSelect = `SELECT g.id,g.name,coalesce(g.description,''),coalesce(g.type,'logical'),coalesce(g.policy_json::text,'{}'),coalesce(g.graph_json::text,'{}'),coalesce(g.project_id,''),g.created_at,g.updated_at,
 coalesce(m.items,'[]'::jsonb),coalesce(m.eligible,0),coalesce(m.healthy,0),coalesce(usage.count,0)
 FROM node_groups g
 LEFT JOIN (
 SELECT m.group_id,jsonb_agg(jsonb_build_object('node_id',m.node_id,'enabled',m.enabled,'drained',m.drained,'priority',m.priority,'weight',m.weight,'node_name',coalesce(n.name,''),'ip',coalesce(n.ip,''),'domain',coalesce(n.domain,''),'agent_status',coalesce(a.status,'offline')) ORDER BY m.priority,n.name,m.node_id) AS items,
 count(*) FILTER(WHERE m.enabled AND NOT m.drained) AS eligible,count(*) FILTER(WHERE m.enabled AND NOT m.drained AND a.status='online') AS healthy
 FROM node_group_members m LEFT JOIN nodes n ON n.id=m.node_id LEFT JOIN agents a ON a.node_id=m.node_id GROUP BY m.group_id
 ) m ON m.group_id=g.id
 LEFT JOIN (SELECT data_json->>'node_group_id' AS gid,count(DISTINCT bundle_id) AS count FROM flow_blocks WHERE data_json ? 'node_group_id' GROUP BY 1) usage ON usage.gid=g.id `

func (a *APIPlane) loadNodeGroupDoc(ctx context.Context, gid string) (map[string]any, string, error) {
	return scanPool(a.db.QueryRowContext(ctx, poolSelect+"WHERE g.id=$1", gid))
}
func scanPool(row taskScanner) (map[string]any, string, error) {
	var gid, name, desc, typ, polRaw, graphRaw, projID string
	var created, updated time.Time
	var membersRaw []byte
	var eligibleCount, healthyCount, usageCount int
	err := row.Scan(&gid, &name, &desc, &typ, &polRaw, &graphRaw, &projID, &created, &updated, &membersRaw, &eligibleCount, &healthyCount, &usageCount)
	if err != nil {
		return nil, "", err
	}
	policy := map[string]any{}
	if err := json.Unmarshal([]byte(polRaw), &policy); err != nil {
		return nil, "", err
	}
	graph := map[string]any{"blocks": []any{}, "edges": []any{}, "layout": map[string]any{}}
	if graphRaw != "{}" {
		if err := json.Unmarshal([]byte(graphRaw), &graph); err != nil {
			return nil, "", err
		}
	}
	var members []map[string]any
	if err := json.Unmarshal(membersRaw, &members); err != nil {
		return nil, "", err
	}
	revSum := sha256.Sum256([]byte(gid + "|" + updated.UTC().Format(time.RFC3339Nano) + "|" + graphRaw + "|" + polRaw))
	revision := hex.EncodeToString(revSum[:16])

	return map[string]any{
		"id":                      gid,
		"name":                    name,
		"description":             desc,
		"type":                    typ,
		"project_id":              projID,
		"policy":                  policy,
		"graph":                   graph,
		"members":                 members,
		"member_count":            len(members),
		"eligible_count":          eligibleCount,
		"healthy_count":           healthyCount,
		"healthy_runtime_members": healthyCount,
		"usage_count":             usageCount,
		"flow_usage_count":        usageCount,
		"revision":                revision,
		"created_at":              created,
		"updated_at":              updated,
	}, projID, nil
}

func (a *APIPlane) handleListNodeGroups(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	rows, err := a.db.QueryContext(r.Context(), poolSelect+"WHERE ($1='' OR g.project_id=$1 OR g.project_id IS NULL) ORDER BY g.name,g.id", pid)
	if err != nil {
		storageFailure(w)
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		doc, _, err := scanPool(rows)
		if err != nil {
			storageFailure(w)
			return
		}
		list = append(list, doc)
	}
	if rows.Err() != nil {
		storageFailure(w)
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"groups": list, "node_groups": list, "items": list, "count": len(list)})
}

func (a *APIPlane) handleGetNodeGroup(w http.ResponseWriter, r *http.Request, gid string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	doc, projID, err := a.loadNodeGroupDoc(r.Context(), gid)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pool not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "pool lookup failed"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, doc)
}

func (a *APIPlane) handleCreateNodeGroup(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed || pid == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project required"})
		return
	}
	var req struct {
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Type        string         `json:"type"`
		Policy      map[string]any `json:"policy"`
		Graph       map[string]any `json:"graph"`
	}
	if err := decodeJSONLimit(r, &req, 512<<10); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pool name is required"})
		return
	}
	gid := randomHex(8)
	typ := strings.TrimSpace(req.Type)
	if typ == "" {
		typ = "logical"
	}
	pol := req.Policy
	if pol == nil {
		pol = map[string]any{
			"strategy":               "leastPing",
			"probe_url":              "http://www.gstatic.com/generate_204",
			"failure_mode":           "fail_closed",
			"minimum_healthy":        1,
			"probe_timeout_seconds":  3,
			"probe_interval_seconds": 60,
		}
	}
	graph := req.Graph
	if graph == nil {
		graph = map[string]any{
			"blocks": []any{
				map[string]any{"id": "gateway", "type": "gateway_root", "status": "ok", "position_x": 80, "position_y": 284, "data": map[string]any{"label": "Gateway · hop 0"}},
				map[string]any{"id": "continue", "type": "pool_output", "status": "ok", "position_x": 790, "position_y": 180, "data": map[string]any{"label": "Продолжить flow"}},
				map[string]any{"id": "internet", "type": "internet", "status": "ok", "position_x": 790, "position_y": 430, "data": map[string]any{"label": "Internet"}},
			},
			"edges":  []any{},
			"layout": map[string]any{},
		}
	}
	polBytes, _ := json.Marshal(pol)
	graphBytes, _ := json.Marshal(graph)

	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		storageFailure(w)
		return
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(r.Context(), `
		INSERT INTO node_groups (id, name, description, type, policy_json, graph_json, project_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, $7, now(), now())`,
		gid, strings.TrimSpace(req.Name), req.Description, typ, string(polBytes), string(graphBytes), pid,
	); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "failed to create pool"})
		return
	}
	if err := syncPoolMembersFromGraph(r.Context(), tx, gid, graph); err != nil {
		if errors.Is(err, errBadPoolGraph) {
			badPoolGraph(w)
			return
		}
		storageFailure(w)
		return
	}
	if err := tx.Commit(); err != nil {
		storageFailure(w)
		return
	}
	doc, _, err := a.loadNodeGroupDoc(r.Context(), gid)
	if err != nil {
		storageFailure(w)
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusCreated, doc)
}

func (a *APIPlane) handleUpdateNodeGroup(w http.ResponseWriter, r *http.Request, gid string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	_, projID, err := a.loadNodeGroupDoc(r.Context(), gid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pool not found"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	var body map[string]any
	if err := decodeJSONLimit(r, &body, 2<<20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid pool payload"})
		return
	}
	var polRaw, graphRaw string
	if pol, ok := body["policy"].(map[string]any); ok {
		b, _ := json.Marshal(pol)
		polRaw = string(b)
	}
	var graphMap map[string]any
	if g, ok := body["graph"].(map[string]any); hasKey(body, "graph") {
		if !ok {
			badPoolGraph(w)
			return
		}
		b, _ := json.Marshal(g)
		graphRaw = string(b)
		graphMap = g
	}
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		storageFailure(w)
		return
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(r.Context(), `
		UPDATE node_groups
		SET name = CASE WHEN $2 <> '' THEN $2 ELSE name END,
		    description = CASE WHEN $3 THEN $4 ELSE description END,
		    policy_json = CASE WHEN $5 <> '' THEN $5::jsonb ELSE policy_json END,
		    graph_json = CASE WHEN $6 <> '' THEN $6::jsonb ELSE graph_json END,
		    updated_at = now()
		WHERE id = $1`,
		gid, strField(body, "name"), hasKey(body, "description"), strField(body, "description"), polRaw, graphRaw,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to update pool"})
		return
	}
	if graphMap != nil {
		if err := syncPoolMembersFromGraph(r.Context(), tx, gid, graphMap); err != nil {
			if errors.Is(err, errBadPoolGraph) {
				badPoolGraph(w)
				return
			}
			storageFailure(w)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		storageFailure(w)
		return
	}
	a.handleGetNodeGroup(w, r, gid)
}

func (a *APIPlane) handleUpdateNodeGroupGraph(w http.ResponseWriter, r *http.Request, gid string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	_, projID, err := a.loadNodeGroupDoc(r.Context(), gid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pool not found"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	var body map[string]any
	if err := decodeJSONLimit(r, &body, 2<<20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid graph body"})
		return
	}
	graphMap := body
	if nested, ok := body["graph"].(map[string]any); hasKey(body, "graph") {
		if !ok {
			badPoolGraph(w)
			return
		}
		graphMap = nested
	}
	b, _ := json.Marshal(graphMap)
	tx, err := a.db.BeginTx(r.Context(), nil)
	if err != nil {
		storageFailure(w)
		return
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(r.Context(), `UPDATE node_groups SET graph_json = $2::jsonb, updated_at = now() WHERE id = $1`, gid, string(b)); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to save pool graph"})
		return
	}
	if err := syncPoolMembersFromGraph(r.Context(), tx, gid, graphMap); err != nil {
		if errors.Is(err, errBadPoolGraph) {
			badPoolGraph(w)
			return
		}
		storageFailure(w)
		return
	}
	if err := tx.Commit(); err != nil {
		storageFailure(w)
		return
	}
	a.handleGetNodeGroup(w, r, gid)
}

func (a *APIPlane) handleDeleteNodeGroup(w http.ResponseWriter, r *http.Request, gid string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("connection_units.edit") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	_, projID, err := a.loadNodeGroupDoc(r.Context(), gid)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "pool not found"})
		return
	}
	if !op.allowsResource(r, projID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project access denied"})
		return
	}
	if _, err := a.db.ExecContext(r.Context(), `DELETE FROM node_groups WHERE id = $1`, gid); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "pool is in use and cannot be deleted"})
		return
	}
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": gid})
}

var errBadPoolGraph = errors.New("invalid pool blocks or node assignments")

func badPoolGraph(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": errBadPoolGraph.Error()})
}

// Validate the entire membership projection before treating an empty set as
// an instruction to remove all members.
func poolAssignments(graph map[string]any) ([]map[string]any, error) {
	blocks, ok := graph["blocks"].([]any)
	if !ok {
		return nil, errBadPoolGraph
	}
	var assignments []map[string]any
	for _, raw := range blocks {
		block, ok := raw.(map[string]any)
		if !ok || strField(block, "type") == "" {
			return nil, errBadPoolGraph
		}
		data, _ := block["data"].(map[string]any)
		switch strField(block, "type") {
		case "gateway_root", "pool_output", "warp", "internet":
			if _, present := data["assigned_node_ids"]; present {
				return nil, errBadPoolGraph
			}
			continue
		case "transit_node":
		default:
			return nil, errBadPoolGraph
		}
		list, ok := data["assigned_node_ids"].([]any)
		if !ok {
			return nil, errBadPoolGraph
		}
		for _, id := range list {
			if val, ok := id.(string); !ok || !agentIDPattern.MatchString(val) {
				return nil, errBadPoolGraph
			}
		}
		assignments = append(assignments, data)
	}
	return assignments, nil
}

func syncPoolMembersFromGraph(ctx context.Context, tx *sql.Tx, gid string, graph map[string]any) error {
	groups, err := poolAssignments(graph)
	if err != nil {
		return err
	}
	wanted := map[string]bool{}
	for _, data := range groups {
		for _, id := range data["assigned_node_ids"].([]any) {
			wanted[id.(string)] = true
		}
	}
	ids := make([]string, 0, len(wanted))
	for id := range wanted {
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		var invalid bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT 1 FROM nodes n JOIN node_groups g ON g.id=$1 WHERE n.id=ANY($2::text[])
 AND (n.project_id IS DISTINCT FROM g.project_id OR n.status='removed'))`, gid, ids).Scan(&invalid)
		if err != nil {
			return err
		}
		if invalid {
			return errBadPoolGraph
		}
	}
	// Serialize membership writes with the parent group update. Preserve overrides on retained nodes.
	if _, err := tx.ExecContext(ctx, `INSERT INTO node_group_members(node_id,group_id,enabled,drained,priority,weight,created_at)
 SELECT nid,$1,true,false,0,100,now() FROM unnest($2::text[]) nid ORDER BY nid
 ON CONFLICT(node_id,group_id) DO NOTHING`, gid, ids); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `DELETE FROM node_group_members WHERE group_id=$1 AND NOT(node_id=ANY($2::text[]))`, gid, ids)
	return err
}

func (a *APIPlane) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.create") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	pid, allowed := a.requestProjectID(r.Context(), op, r)
	if !allowed || pid == "" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "project required"})
		return
	}
	var req struct {
		Name              string         `json:"name"`
		DisplayName       string         `json:"display_name"`
		IP                string         `json:"ip"`
		Domain            string         `json:"domain"`
		Country           string         `json:"country"`
		CountryCode       string         `json:"country_code"`
		CountryName       string         `json:"country_name"`
		CountryFlag       string         `json:"country_flag"`
		City              string         `json:"city"`
		Provider          string         `json:"provider"`
		ProviderID        string         `json:"provider_id"`
		ProviderLogoURL   string         `json:"provider_logo_url"`
		ProviderLogoAsset string         `json:"provider_logo_asset"`
		TrafficStatus     string         `json:"traffic_status"`
		ManagementMode    string         `json:"management_mode"`
		DNSMode           string         `json:"dns_mode"`
		CertMode          string         `json:"cert_mode"`
		NodePort          int            `json:"node_port"`
		Notes             string         `json:"notes"`
		SSHPort           int            `json:"ssh_port"`
		SSHUser           string         `json:"ssh_user"`
		Location          map[string]any `json:"location"`
	}
	if err := decodeJSONLimit(r, &req, 64<<10); err != nil || strings.TrimSpace(req.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node name is required"})
		return
	}
	nodeID := randomHex(16)
	sshPort := req.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}
	nodePort := req.NodePort
	if nodePort <= 0 {
		nodePort = 2222
	}
	sshUser := strings.TrimSpace(req.SSHUser)
	if sshUser == "" {
		sshUser = "root"
	}
	display := strings.TrimSpace(req.DisplayName)
	if display == "" {
		display = strings.TrimSpace(req.Name)
	}
	ipStr := strings.TrimSpace(req.IP)
	domStr := strings.TrimSpace(req.Domain)

	// Auto-detect country, flag, city, and provider when omitted.
	cc := strings.ToUpper(strings.TrimSpace(req.CountryCode))
	if cc == "" && len(strings.TrimSpace(req.Country)) == 2 {
		cc = strings.ToUpper(strings.TrimSpace(req.Country))
	}
	if cc == "" && req.Location != nil {
		cc = strings.ToUpper(strings.TrimSpace(strField(req.Location, "country_code")))
	}
	cn := strings.TrimSpace(req.CountryName)
	city := strings.TrimSpace(req.City)
	asnStr := ""
	if cc == "" {
		lookupTarget := ipStr
		if lookupTarget == "" {
			lookupTarget = domStr
		}
		if geo, ok := lookupGeoIP(r.Context(), lookupTarget); ok && geo.CountryCode != "" {
			cc = geo.CountryCode
			if cn == "" {
				cn = geo.CountryName
			}
			if city == "" {
				city = geo.City
			}
			if geo.ASN > 0 {
				asnStr = fmt.Sprintf("AS%d", geo.ASN)
			}
		} else if inferred := inferCountryFromName(req.Name); inferred != "" {
			cc = inferred
		}
	}
	if cn == "" && cc != "" {
		cn = countryCodeToName(cc)
	}
	flag := strings.TrimSpace(req.CountryFlag)
	if flag == "" && cc != "" {
		flag = countryCodeToFlag(cc)
	}

	loc := map[string]any{}
	for k, v := range req.Location {
		loc[k] = v
	}
	if cc != "" {
		loc["country"] = cc
		loc["country_code"] = cc
	}
	if cn != "" {
		loc["country_name"] = cn
	}
	if flag != "" {
		loc["country_flag"] = flag
	}
	if city != "" {
		loc["city"] = city
	}
	if asnStr != "" && strField(loc, "asn") == "" {
		loc["asn"] = asnStr
	}
	prov := strings.TrimSpace(req.Provider)
	provID := strings.TrimSpace(req.ProviderID)
	provLogo := strings.TrimSpace(req.ProviderLogoURL)
	if prov == "" && strField(loc, "provider") == "" {
		if id2, name2, logo2 := inferProviderFromName(req.Name); name2 != "" {
			prov, provID, provLogo = name2, id2, logo2
		}
	}
	if prov != "" {
		loc["provider"] = prov
	}
	if provID != "" {
		loc["provider_id"] = provID
	}
	if provLogo != "" {
		loc["provider_logo_url"] = provLogo
	}
	if strings.TrimSpace(req.ProviderLogoAsset) != "" {
		loc["provider_logo_asset"] = strings.TrimSpace(req.ProviderLogoAsset)
	}
	normalizeProviderIcon(loc)
	locBytes, _ := json.Marshal(loc)
	mgmt := strings.TrimSpace(req.ManagementMode)
	if mgmt == "" {
		mgmt = "managed"
	}
	dnsMode := strings.TrimSpace(req.DNSMode)
	if dnsMode == "" {
		dnsMode = "manual"
	}
	certMode := strings.TrimSpace(req.CertMode)
	if certMode == "" {
		certMode = "none"
	}
	tStatus := strings.TrimSpace(req.TrafficStatus)
	if tStatus == "" {
		tStatus = "standby"
	}

	_, err := a.db.ExecContext(r.Context(), `
		INSERT INTO nodes (
			id, name, display_name, ip, domain, country_code, country_name, city, location_json, notes,
			ssh_port, ssh_user, node_port, management_mode, dns_mode, cert_mode, traffic_status,
			status, agent_status, health_status, project_id, created_at, updated_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10, $11, $12, $13, $14, $15, $16, $17, 'active', 'not_installed', 'unknown', $18, now(), now())`,
		nodeID, strings.TrimSpace(req.Name), display, ipStr, domStr,
		cc, cn, city, string(locBytes), req.Notes,
		sshPort, sshUser, nodePort, mgmt, dnsMode, certMode, tStatus, pid,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to create node"})
		return
	}
	a.handleGetNode(w, r, nodeID)
}

func (a *APIPlane) handleCreateNodeEnrollmentToken(w http.ResponseWriter, r *http.Request, nodeID string) {
	op, ok := a.requireOperator(w, r)
	if !ok {
		return
	}
	if !op.Can("nodes.operate") {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "permission required"})
		return
	}
	projID, code := a.verifyNodeAccess(r.Context(), op, r, nodeID)
	if code != http.StatusOK {
		writeJSON(w, code, map[string]string{"error": "node unavailable"})
		return
	}
	rawTok := "axe_" + randomHex(24)
	sum := sha256.Sum256([]byte(rawTok))
	tokHash := hex.EncodeToString(sum[:])
	tokID := "ae_" + randomHex(12)
	expires := time.Now().UTC().Add(24 * time.Hour)
	_, err := a.db.ExecContext(r.Context(), `
		INSERT INTO agent_enrollment_tokens (id, node_id, token_hash, token_prefix, expires_at, created_by, role, token_kind, project_id, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'node', 'single', NULLIF($7,''), now())`,
		tokID, nodeID, tokHash, rawTok[:12], expires, op.Username, projID,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue enrollment token"})
		return
	}
	scheme := "https"
	if r.TLS == nil && !strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "http"
	}
	host := strings.TrimSpace(r.Header.Get("X-Forwarded-Host"))
	if host == "" {
		host = r.Host
	}
	panelURL := scheme + "://" + host
	cmd := "curl -fsSL " + panelURL + "/install/axottle-agent.sh | AXE_URL=" + panelURL + " AXE_TOKEN=" + rawTok + " AXE_ROLE=node bash"
	w.Header().Set("X-Axottle-Engine", "native-go")
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":               tokID,
		"node_id":          nodeID,
		"token":            rawTok,
		"enrollment_token": rawTok,
		"expires_at":       expires,
		"install_command":  cmd,
	})
}

func hasKey(m map[string]any, key string) bool {
	_, ok := m[key]
	return ok
}

// All membership writers take the parent lock first, including graph PUT.
// An unqualified addition to a multi-block graph needs an explicit placement.
func changePoolGraphMember(graph map[string]any, nodeID string, add bool) error {
	if len(graph) == 0 {
		graph["blocks"] = []any{}
	}
	groups, err := poolAssignments(graph)
	if err != nil {
		return err
	}
	for _, data := range groups {
		ids := data["assigned_node_ids"].([]any)
		if add {
			for _, id := range ids {
				if id == nodeID {
					return nil
				}
			}
		} else {
			keep := ids[:0]
			for _, id := range ids {
				if id != nodeID {
					keep = append(keep, id)
				}
			}
			data["assigned_node_ids"] = keep
		}
	}
	if !add {
		return nil
	}
	switch len(groups) {
	case 0:
		graph["blocks"] = append(graph["blocks"].([]any), map[string]any{
			"id": "transit_" + randomHex(8), "type": "transit_node", "position_x": 400, "position_y": 284,
			"data": map[string]any{"assigned_node_ids": []any{nodeID}},
		})
	case 1:
		groups[0]["assigned_node_ids"] = append(groups[0]["assigned_node_ids"].([]any), nodeID)
	default:
		return errors.New("select a transit block using the pool graph")
	}
	return nil
}

func (a *APIPlane) mutatePoolMember(w http.ResponseWriter, r *http.Request, op *Operator, gid, nodeID, action string, attrs ...any) {
	ctx := r.Context()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		storageFailure(w)
		return
	}
	defer tx.Rollback()
	var project, raw string
	err = tx.QueryRowContext(ctx, `SELECT project_id, coalesce(graph_json::text,'{}') FROM node_groups WHERE id=$1 FOR UPDATE`, gid).Scan(&project, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, 404, map[string]string{"error": "pool not found"})
		return
	}
	if err != nil {
		storageFailure(w)
		return
	}
	if !op.allowsResource(r, project) {
		writeJSON(w, 403, map[string]string{"error": "project access denied"})
		return
	}
	if action == "add" {
		var valid bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1 AND project_id=$2 AND status<>'removed')`, nodeID, project).Scan(&valid); err != nil {
			storageFailure(w)
			return
		}
		if !valid {
			writeJSON(w, 404, map[string]string{"error": "node not found"})
			return
		}
	}
	if action != "update" {
		var graph map[string]any
		if json.Unmarshal([]byte(raw), &graph) != nil || graph == nil {
			storageFailure(w)
			return
		}
		if err := changePoolGraphMember(graph, nodeID, action == "add"); err != nil {
			writeJSON(w, 409, map[string]string{"error": err.Error()})
			return
		}
		b, err := json.Marshal(graph)
		if err != nil {
			storageFailure(w)
			return
		}
		raw = string(b)
	}
	var query string
	switch action {
	case "add":
		query = `INSERT INTO node_group_members(group_id,node_id,enabled,drained,priority,weight,created_at)
        VALUES($1,$2,$3,$4,$5,$6,now()) ON CONFLICT(node_id,group_id) DO UPDATE SET enabled=excluded.enabled,drained=excluded.drained,priority=excluded.priority,weight=excluded.weight`
	case "update":
		query = `UPDATE node_group_members SET enabled=coalesce($3,enabled),drained=coalesce($4,drained),priority=coalesce($5,priority),weight=coalesce($6,weight) WHERE group_id=$1 AND node_id=$2`
	case "delete":
		query = `DELETE FROM node_group_members WHERE group_id=$1 AND node_id=$2`
	default:
		storageFailure(w)
		return
	}
	result, err := tx.ExecContext(ctx, query, append([]any{gid, nodeID}, attrs...)...)
	if !changedRow(w, result, err) {
		return
	}
	if _, err = tx.ExecContext(ctx, `UPDATE node_groups SET graph_json=$2::jsonb, updated_at=clock_timestamp() WHERE id=$1`, gid, raw); err != nil || tx.Commit() != nil {
		storageFailure(w)
		return
	}
	a.handleGetNodeGroup(w, r, gid)
}
