package server

import (
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/casapps/casspeed/src/server/model"
	"github.com/casapps/casspeed/src/server/store"
)

var agentDashboardTemplate = template.Must(template.New("agent-dashboard").Parse(`<section class="section-card stack">{{if .Items}}<div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th>{{index .Labels "name"}}</th><th>{{index .Labels "status"}}</th><th>{{index .Labels "connected"}}</th><th>{{index .Labels "last_seen"}}</th><th>{{index .Labels "health"}}</th></tr></thead><tbody>{{range .Items}}<tr><td><a class="table-action-link" href="{{$.Path}}/{{.ID}}">{{.Name}}</a></td><td>{{.Status}}</td><td>{{.Connected}}</td><td>{{.LastSeen}}</td><td>{{.Health}}</td></tr>{{end}}</tbody></table></div><p>{{.Summary}}</p>{{else}}<p class="empty-state">{{index .Labels "empty"}}</p>{{end}}</section>`))

var agentDetailTemplate = template.Must(template.New("agent-detail").Parse(`<section class="section-card stack"><p><a href="{{.Path}}">{{index .Labels "back"}}</a></p>{{if .ShowAgentHeading}}<h2>{{.Agent.Name}}</h2>{{end}}<h3>{{index .Labels "system_info"}}</h3><dl><dt>{{index .Labels "status"}}</dt><dd>{{.Status}}</dd><dt>{{index .Labels "hostname"}}</dt><dd>{{.Agent.Hostname}}</dd><dt>{{index .Labels "operating_system"}}</dt><dd>{{.Agent.OS}} / {{.Agent.Arch}}</dd><dt>{{index .Labels "version"}}</dt><dd>{{.Agent.Version}}</dd><dt>{{index .Labels "uptime"}}</dt><dd>{{.Uptime}}</dd><dt>{{index .Labels "tags"}}</dt><dd>{{.Agent.Tags}}</dd><dt>{{index .Labels "connected"}}</dt><dd>{{.Connected}}</dd><dt>{{index .Labels "last_report"}}</dt><dd>{{.LastSeen}}</dd><dt>{{index .Labels "collection_interval"}}</dt><dd>{{.CollectionInterval}}</dd><dt>{{index .Labels "ip_address"}}</dt><dd>{{.Agent.IPAddress}}</dd><dt>{{index .Labels "health"}}</dt><dd>{{.Health}}</dd></dl><h3>{{index .Labels "latest_system"}}</h3>{{if .Latest}}<dl><dt>{{index .Labels "cpu"}}</dt><dd>{{.Latest.CPU}}</dd><dt>{{index .Labels "memory"}}</dt><dd>{{.Latest.Memory}}</dd><dt>{{index .Labels "disk"}}</dt><dd>{{.Latest.Disk}}</dd><dt>{{index .Labels "network_received"}}</dt><dd>{{.Latest.NetworkRX}}</dd><dt>{{index .Labels "network_sent"}}</dt><dd>{{.Latest.NetworkTX}}</dd><dt>{{index .Labels "system_load"}}</dt><dd>{{.Latest.Load}}</dd></dl>{{else}}<p>{{index .Labels "no_system_measurements"}}</p>{{end}}<h3>{{index .Labels "speed_history"}}</h3>{{if .Metrics}}<figure class="agent-chart"><svg viewBox="0 0 600 160" role="img" aria-labelledby="agent-chart-title agent-chart-description"><title id="agent-chart-title">{{index .Labels "chart_title"}}</title><desc id="agent-chart-description">{{index .Labels "chart_description"}}</desc><polyline fill="none" stroke="currentColor" stroke-width="3" points="{{.DownloadPoints}}"></polyline><polyline fill="none" stroke="currentColor" stroke-width="3" stroke-dasharray="6 4" points="{{.UploadPoints}}"></polyline></svg><figcaption>{{index .Labels "chart_caption"}}</figcaption></figure><div class="table-wrapper" tabindex="0"><table class="data-table"><thead><tr><th>{{index .Labels "recorded"}}</th><th>{{index .Labels "download_mbps"}}</th><th>{{index .Labels "upload_mbps"}}</th><th>{{index .Labels "ping_ms"}}</th><th>{{index .Labels "jitter_ms"}}</th><th>{{index .Labels "packet_loss"}}</th></tr></thead><tbody>{{range .Metrics}}<tr><td>{{.RecordedAt}}</td><td>{{index .CustomMetrics "download_mbps"}}</td><td>{{index .CustomMetrics "upload_mbps"}}</td><td>{{index .CustomMetrics "ping_ms"}}</td><td>{{index .CustomMetrics "jitter_ms"}}</td><td>{{index .CustomMetrics "packet_loss"}}</td></tr>{{end}}</tbody></table></div>{{else}}<p>{{index .Labels "no_speed_samples"}}</p>{{end}}</section>`))

func agentPageCatalog(r *http.Request) *i18n.Catalog {
	return serverAdminCatalog(r)
}

func agentPageLabels(catalog *i18n.Catalog) map[string]string {
	keys := strings.Fields("name status connected last_seen health empty back system_info hostname operating_system version uptime tags last_report collection_interval ip_address latest_system cpu memory disk network_received network_sent system_load no_system_measurements speed_history chart_title chart_description chart_caption recorded download_mbps upload_mbps ping_ms jitter_ms packet_loss no_speed_samples machine_name registration_window window_24_hours window_1_hour window_7_days window_no_limit create_credential edit_machine save_changes")
	labels := make(map[string]string, len(keys))
	for _, key := range keys {
		labels[key] = catalog.T("agent_pages."+key, nil)
	}
	labels["loading"] = catalog.T("common.loading", nil)
	return labels
}

type agentDashboardItem struct{ ID, Name, Status, Connected, LastSeen, Health string }

func (s *Server) handleAdminAgentsPage(w http.ResponseWriter, r *http.Request) {
	adminID, ok := adminIDFromRequest(r)
	if !ok {
		http.Error(w, agentPageCatalog(r).T("agent_pages.admin_auth_required", nil), http.StatusUnauthorized)
		return
	}
	identity := agentRequestIdentity{scope: "admin", ownerID: strconv.Itoa(adminID)}
	s.renderAgentDashboard(w, r, identity, "/server/"+configuredAdminPath(s.Config)+"/agents", true)
}

func (s *Server) handleUserAgentsPage(w http.ResponseWriter, r *http.Request) {
	page := pageIdentityFromRequest(r)
	if page == nil || page.User == nil {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/login?redirect=%2Fusers%2Fagents"), http.StatusSeeOther)
		return
	}
	identity := agentRequestIdentity{scope: "user", ownerID: model.UserIDString(page.User.ID)}
	s.renderAgentDashboard(w, r, identity, "/users/agents", false)
}

func (s *Server) renderAgentDashboard(w http.ResponseWriter, r *http.Request, identity agentRequestIdentity, path string, adminPage bool) {
	catalog := agentPageCatalog(r)
	st, ok := s.Store.(store.AgentStore)
	if !ok {
		http.Error(w, catalog.T("agent_pages.storage_unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	agents, err := st.ListManagedAgents(r.Context(), identity.scope, identity.ownerID, time.Now().UTC())
	if err != nil {
		http.Error(w, catalog.T("agent_pages.list_unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	items := make([]agentDashboardItem, 0, len(agents))
	now := time.Now().UTC()
	online, offline, pending := 0, 0, 0
	for _, agent := range agents {
		health := catalog.T("agent_pages.health_good", nil)
		last := formatAgentAge(catalog, agent.LastSeenAt, now)
		if agent.LastSeenAt.IsZero() {
			health = catalog.T("agent_pages.health_warning", nil)
		} else {
			if agent.Status == "offline" {
				health = catalog.T("agent_pages.health_error", nil)
			}
		}
		connected := catalog.T("agent_pages.not_connected", nil)
		status := catalog.T("agent_pages.status_"+agent.Status, nil)
		switch agent.Status {
		case "online":
			online++
			connected = formatAgentDurationLocalized(catalog, agent.ConnectedAt, now)
		case "offline":
			offline++
		case "pending":
			pending++
		}
		metrics, _, metricErr := st.ListAgentMetrics(r.Context(), identity.scope, identity.ownerID, agent.ID, time.Time{}, time.Time{}, 1, 0)
		if metricErr != nil || len(metrics) == 0 {
			health = catalog.T("agent_pages.health_warning", nil)
		} else {
			m := metrics[0]
			if m.CPUPercent != nil && *m.CPUPercent >= 95 || m.MemoryPercent != nil && *m.MemoryPercent >= 95 || m.DiskPercent != nil && *m.DiskPercent >= 95 {
				health = catalog.T("agent_pages.health_error", nil)
			} else if m.CPUPercent != nil && *m.CPUPercent >= 80 || m.MemoryPercent != nil && *m.MemoryPercent >= 80 || m.DiskPercent != nil && *m.DiskPercent >= 80 || now.Sub(m.RecordedAt) > time.Duration(max(agent.IntervalSeconds, 30))*3*time.Second {
				health = catalog.T("agent_pages.health_warning", nil)
			}
		}
		items = append(items, agentDashboardItem{agent.ID, agent.Name, status, connected, last, health})
	}
	data := map[string]any{"Items": items, "Path": prefixPagePath(requestPathPrefix(r), path), "Labels": agentPageLabels(catalog), "Summary": catalog.T("agent_pages.summary", map[string]string{"online": strconv.Itoa(online), "offline": strconv.Itoa(offline), "pending": strconv.Itoa(pending)})}
	content := executeTemplate(agentDashboardTemplate, data)
	if adminPage {
		content = `<h2>` + template.HTMLEscapeString(catalog.T("agent_pages.heading", nil)) + `</h2>` + content
		addPath := prefixPagePath(requestPathPrefix(r), path+"/add")
		content += `<p><a class="btn btn-primary" href="` + template.HTMLEscapeString(addPath) + `">` + template.HTMLEscapeString(catalog.T("agent_pages.add_machine", nil)) + `</a></p>`
		s.AdminHandler.RenderContentPage(w, r, catalog.T("agent_pages.agents", nil), catalog.T("agent_pages.monitor", nil), content)
		return
	}
	csrf := s.issuePreferenceCSRF(w, r)
	content += executeTemplate(agentEnrollmentForm, map[string]any{"Action": prefixPagePath(requestPathPrefix(r), "/users/agents"), "CSRF": csrf, "Labels": agentPageLabels(catalog)})
	pageData := publicPageTemplateData{Title: catalog.T("agent_pages.agents", nil), Lead: catalog.T("agent_pages.user_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "agent-dashboard", Title: catalog.T("agent_pages.heading", nil), Content: template.HTML(content)}}}
	s.writePrivateUserPage(w, r, &pageData)
}

func (s *Server) handleAdminAgentDetailPage(w http.ResponseWriter, r *http.Request) {
	adminID, ok := adminIDFromRequest(r)
	if !ok {
		http.Error(w, agentPageCatalog(r).T("agent_pages.admin_auth_required", nil), http.StatusUnauthorized)
		return
	}
	identity := agentRequestIdentity{scope: "admin", ownerID: strconv.Itoa(adminID)}
	s.renderAgentDetail(w, r, identity, "/server/"+configuredAdminPath(s.Config)+"/agents", true)
}

func (s *Server) handleUserAgentDetailPage(w http.ResponseWriter, r *http.Request) {
	page := pageIdentityFromRequest(r)
	if page == nil || page.User == nil {
		http.Redirect(w, r, prefixPagePath(requestPathPrefix(r), "/server/auth/login?redirect=%2Fusers%2Fagents"), http.StatusSeeOther)
		return
	}
	s.renderAgentDetail(w, r, agentRequestIdentity{scope: "user", ownerID: model.UserIDString(page.User.ID)}, "/users/agents", false)
}

func (s *Server) renderAgentDetail(w http.ResponseWriter, r *http.Request, identity agentRequestIdentity, path string, adminPage bool) {
	catalog := agentPageCatalog(r)
	st, ok := s.Store.(store.AgentStore)
	if !ok {
		http.Error(w, catalog.T("agent_pages.storage_unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	id := strings.TrimSpace(agentRouteName(r))
	agent, err := st.GetManagedAgent(r.Context(), identity.scope, identity.ownerID, id, time.Now().UTC())
	if err != nil || agent == nil {
		writeLocalizedPageHTTPError(w, r, http.StatusNotFound)
		return
	}
	metrics, _, err := st.ListAgentMetrics(r.Context(), identity.scope, identity.ownerID, agent.ID, time.Time{}, time.Time{}, 50, 0)
	if err != nil {
		http.Error(w, catalog.T("agent_pages.history_unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	customRows := make([]map[string]any, 0, len(metrics))
	for _, metric := range metrics {
		var custom map[string]any
		_ = json.Unmarshal(metric.CustomMetrics, &custom)
		customRows = append(customRows, map[string]any{"RecordedAt": metric.RecordedAt.Format(time.RFC3339), "CustomMetrics": custom})
	}
	var latest map[string]string
	if len(metrics) > 0 {
		latest = map[string]string{
			"CPU":       formatAgentPercentLocalized(catalog, metrics[0].CPUPercent),
			"Memory":    formatAgentStorageLocalized(catalog, metrics[0].MemoryPercent, metrics[0].MemoryUsedBytes, metrics[0].MemoryTotalBytes),
			"Disk":      formatAgentStorageLocalized(catalog, metrics[0].DiskPercent, metrics[0].DiskUsedBytes, metrics[0].DiskTotalBytes),
			"NetworkRX": formatAgentBytesLocalized(catalog, metrics[0].NetworkRXBytes),
			"NetworkTX": formatAgentBytesLocalized(catalog, metrics[0].NetworkTXBytes),
			"Load":      formatAgentLoadLocalized(catalog, metrics[0]),
		}
	}
	health := catalog.T("agent_pages.health_warning", nil)
	if agent.Status == "offline" {
		health = catalog.T("agent_pages.health_error", nil)
	}
	maxSpeed := agentSpeedScale(customRows)
	status := catalog.T("agent_pages.status_"+agent.Status, nil)
	content := executeTemplate(agentDetailTemplate, map[string]any{"Agent": agent, "ShowAgentHeading": adminPage, "Metrics": customRows, "Latest": latest, "DownloadPoints": agentSpeedPoints(customRows, "download_mbps", maxSpeed), "UploadPoints": agentSpeedPoints(customRows, "upload_mbps", maxSpeed), "Path": prefixPagePath(requestPathPrefix(r), path), "Connected": formatAgentDurationLocalized(catalog, agent.ConnectedAt, time.Now().UTC()), "LastSeen": formatAgentLastSeen(catalog, agent.LastSeenAt), "Health": health, "Status": status, "Uptime": catalog.T("agent_pages.seconds", map[string]string{"count": strconv.FormatInt(agent.UptimeSeconds, 10)}), "CollectionInterval": catalog.T("agent_pages.seconds", map[string]string{"count": strconv.Itoa(agent.IntervalSeconds)}), "Labels": agentPageLabels(catalog)})
	csrf := s.issuePreferenceCSRF(w, r)
	var tags []string
	_ = json.Unmarshal([]byte(agent.Tags), &tags)
	updatePath := "/users/agents/update"
	tokenPath := "/users/agents/token"
	if adminPage {
		updatePath = "/server/" + configuredAdminPath(s.Config) + "/agents/update"
		tokenPath = "/server/" + configuredAdminPath(s.Config) + "/agents/token"
	}
	content += executeTemplate(agentUpdateForm, map[string]any{"Action": prefixPagePath(requestPathPrefix(r), updatePath), "CSRF": csrf, "ID": agent.ID, "Name": agent.Name, "Tags": strings.Join(tags, ", "), "Labels": agentPageLabels(catalog)})
	content += `<section class="section-card stack"><h2>` + template.HTMLEscapeString(catalog.T("agent_pages.regenerate_heading", nil)) + `</h2><p>` + template.HTMLEscapeString(catalog.T("agent_pages.regenerate_description", nil)) + `</p><form method="post" action="` + template.HTMLEscapeString(prefixPagePath(requestPathPrefix(r), tokenPath)) + `"><input type="hidden" name="csrf_token" value="` + template.HTMLEscapeString(csrf) + `"><input type="hidden" name="agent_id" value="` + template.HTMLEscapeString(agent.ID) + `"><label for="agent-rotate-confirm">` + template.HTMLEscapeString(catalog.T("agent_pages.type_rotate", nil)) + `</label><input class="input" id="agent-rotate-confirm" name="confirm" required pattern="ROTATE"><button class="btn btn-secondary" type="submit" data-loading-text="` + template.HTMLEscapeString(catalog.T("common.loading", nil)) + `">` + template.HTMLEscapeString(catalog.T("agent_pages.regenerate_credential", nil)) + `</button></form></section>`
	removePath := prefixPagePath(requestPathPrefix(r), "/users/agents/remove")
	if adminPage {
		removePath = prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/agents/remove")
	}
	content += `<p><a class="btn btn-danger" href="` + template.HTMLEscapeString(removePath+"?agent_id="+url.QueryEscape(agent.ID)) + `">` + template.HTMLEscapeString(catalog.T("agent_pages.remove_machine", nil)) + `</a></p>`
	if adminPage {
		s.AdminHandler.RenderContentPage(w, r, catalog.T("agent_pages.detail_title", nil), catalog.T("agent_pages.detail_lead", nil), content)
		return
	}
	pageData := publicPageTemplateData{Title: catalog.T("agent_pages.detail_title", nil), Lead: catalog.T("agent_pages.detail_lead", nil), NoIndex: true, CSRFToken: csrf, Sections: []renderedPageSection{{ID: "agent-detail", Title: agent.Name, Content: template.HTML(content)}}}
	s.writePrivateUserPage(w, r, &pageData)
}

func formatAgentLastSeen(catalog *i18n.Catalog, at time.Time) string {
	if at.IsZero() {
		return catalog.T("agent_pages.never", nil)
	}
	return at.UTC().Format(time.RFC3339)
}

func formatAgentDuration(start, end time.Time) string {
	catalog, _ := i18n.Resolve("en")
	return formatAgentDurationLocalized(catalog, start, end)
}

func formatAgentDurationLocalized(catalog *i18n.Catalog, start, end time.Time) string {
	if start.IsZero() {
		return catalog.T("agent_pages.not_connected", nil)
	}
	duration := end.Sub(start)
	if duration < 0 {
		duration = 0
	}
	days := int(duration / (24 * time.Hour))
	duration %= 24 * time.Hour
	hours := int(duration / time.Hour)
	duration %= time.Hour
	minutes := int(duration / time.Minute)
	if days > 0 {
		return catalog.T("agent_pages.duration_days_hours", map[string]string{"days": strconv.Itoa(days), "hours": strconv.Itoa(hours)})
	}
	if hours > 0 {
		return catalog.T("agent_pages.duration_hours_minutes", map[string]string{"hours": strconv.Itoa(hours), "minutes": strconv.Itoa(minutes)})
	}
	if minutes > 0 {
		return catalog.T("agent_pages.duration_minutes", map[string]string{"minutes": strconv.Itoa(minutes)})
	}
	return catalog.T("agent_pages.duration_less_minute", nil)
}

func formatAgentAge(catalog *i18n.Catalog, at, now time.Time) string {
	if at.IsZero() {
		return catalog.T("agent_pages.never", nil)
	}
	age := now.Sub(at)
	if age < 5*time.Second {
		return catalog.T("agent_pages.just_now", nil)
	}
	if age < time.Minute {
		return catalog.T("agent_pages.seconds_ago", map[string]string{"count": strconv.Itoa(int(age.Seconds()))})
	}
	if age < time.Hour {
		return catalog.T("agent_pages.minutes_ago", map[string]string{"count": strconv.Itoa(int(age.Minutes()))})
	}
	if age < 24*time.Hour {
		return catalog.T("agent_pages.hours_ago", map[string]string{"count": strconv.Itoa(int(age.Hours()))})
	}
	return catalog.T("agent_pages.days_ago", map[string]string{"count": strconv.Itoa(int(age.Hours() / 24))})
}

func formatAgentPercentLocalized(catalog *i18n.Catalog, value *float64) string {
	if value == nil {
		return catalog.T("agent_pages.not_reported", nil)
	}
	return fmt.Sprintf("%.1f%%", *value)
}

func formatAgentStorageLocalized(catalog *i18n.Catalog, percent *float64, used, total *int64) string {
	parts := []string{formatAgentPercentLocalized(catalog, percent)}
	if used != nil && total != nil {
		parts = append(parts, formatAgentBytesLocalized(catalog, used)+" / "+formatAgentBytesLocalized(catalog, total))
	}
	return strings.Join(parts, " — ")
}

func formatAgentBytesLocalized(catalog *i18n.Catalog, value *int64) string {
	if value == nil || *value < 0 {
		return catalog.T("agent_pages.not_reported", nil)
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	amount := float64(*value)
	unit := 0
	for amount >= 1024 && unit < len(units)-1 {
		amount /= 1024
		unit++
	}
	return fmt.Sprintf("%.1f %s", amount, units[unit])
}

func formatAgentLoadLocalized(catalog *i18n.Catalog, metric store.AgentMetricSample) string {
	if metric.Load1 == nil || metric.Load5 == nil || metric.Load15 == nil {
		return catalog.T("agent_pages.not_reported", nil)
	}
	return fmt.Sprintf("%.2f / %.2f / %.2f", *metric.Load1, *metric.Load5, *metric.Load15)
}

func agentSpeedScale(rows []map[string]any) float64 {
	maximum := 0.0
	for _, row := range rows {
		custom, _ := row["CustomMetrics"].(map[string]any)
		for _, key := range []string{"download_mbps", "upload_mbps"} {
			if value, ok := custom[key].(float64); ok && value > maximum {
				maximum = value
			}
		}
	}
	if maximum < 1 {
		return 1
	}
	return maximum
}

func agentSpeedPoints(rows []map[string]any, key string, maximum float64) string {
	points := make([]string, 0, len(rows))
	count := len(rows)
	if count == 0 {
		return ""
	}
	if maximum <= 0 {
		maximum = 1
	}
	for index := count - 1; index >= 0; index-- {
		custom, _ := rows[index]["CustomMetrics"].(map[string]any)
		value, ok := custom[key].(float64)
		if !ok || value < 0 {
			continue
		}
		x := 0
		if count > 1 {
			x = (count - 1 - index) * 600 / (count - 1)
		}
		y := 150 - int(value*130/maximum)
		points = append(points, strconv.Itoa(x)+","+strconv.Itoa(y))
	}
	return strings.Join(points, " ")
}
