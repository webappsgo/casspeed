package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	requestutil "github.com/casapps/casspeed/src/common/httputil"
	"github.com/casapps/casspeed/src/common/i18n"
	"github.com/go-chi/chi/v5"
)

const maxAdminReportEntries = 250
const maxAdminReportLogBytes int64 = 4 << 20

var reportTypePattern = regexp.MustCompile(`^(csp|nel|error|default|crash|intervention|deprecation)$`)
var reportLocaleCache sync.Map

var adminRecentReportsTemplate = template.Must(template.New("admin-recent-reports").Funcs(template.FuncMap{
	"t": func(language, key string) string { return reportCatalog(language).T(key, nil) },
}).Parse(`<section class="section-card" aria-labelledby="admin-reports-filter-heading"><h2 id="admin-reports-filter-heading">{{t .Lang "admin.legacy.reports.filter"}}</h2><form class="stack" method="get" action="{{.Action}}"><label for="type">{{t .Lang "admin.legacy.reports.type"}}</label><select class="input" id="type" name="type"><option value="">{{t .Lang "admin.legacy.reports.all_types"}}</option>{{range .Types}}<option value="{{.}}" {{if eq $.Filter.Type .}}selected{{end}}>{{t $.Lang (printf "admin.legacy.reports.type_%s" .)}}</option>{{end}}</select><label for="from">{{t .Lang "admin.legacy.reports.from"}}</label><input class="input" id="from" name="from" value="{{.Filter.From}}"><label for="to">{{t .Lang "admin.legacy.reports.to"}}</label><input class="input" id="to" name="to" value="{{.Filter.To}}"><label for="source_ip">{{t .Lang "admin.legacy.reports.source_ip"}}</label><input class="input" id="source_ip" name="source_ip" value="{{.Filter.SourceIP}}"><label for="origin">{{t .Lang "admin.legacy.reports.origin"}}</label><input class="input" id="origin" name="origin" value="{{.Filter.Origin}}"><button class="btn btn-primary" type="submit" data-loading-text="{{$.Loading}}">{{t .Lang "admin.legacy.reports.filter"}}</button></form></section>
<section class="section-card" aria-labelledby="admin-reports-results-heading"><h2 id="admin-reports-results-heading">{{.CountLabel}}</h2>
<div class="table-wrapper" role="region" aria-label="{{.CountLabel}}" tabindex="0"><table class="data-table"><caption>{{.CountLabel}}</caption><thead><tr><th scope="col">{{t .Lang "admin.legacy.reports.time"}}</th><th scope="col">{{t .Lang "admin.legacy.reports.type"}}</th><th scope="col">{{t .Lang "admin.legacy.reports.source_ip"}}</th><th scope="col">{{t .Lang "admin.legacy.reports.origin"}}</th><th scope="col">{{t .Lang "admin.legacy.reports.report"}}</th></tr></thead><tbody>{{range .Entries}}<tr><td><time datetime="{{.Timestamp.Format "2006-01-02T15:04:05Z07:00"}}">{{.TimestampDisplay}}</time></td><td>{{t $.Lang (printf "admin.legacy.reports.type_%s" .Type)}}</td><td><code class="long-string">{{.SourceIP}}</code></td><td class="long-string">{{.Origin}}</td><td><pre class="long-string"><code>{{.Report}}</code></pre></td></tr>{{else}}<tr><td colspan="5">{{t $.Lang "admin.legacy.reports.empty"}}</td></tr>{{end}}</tbody></table></div></section>
`))

type adminReportFilter struct {
	Type     string
	From     string
	To       string
	SourceIP string
	Origin   string
}

type adminReportEntry struct {
	Timestamp        time.Time
	TimestampDisplay string
	Type             string
	SourceIP  string
	Origin    string
	Report    string
}

type adminReportsPage struct {
	Loading    string
	Action     string
	Types      []string
	Filter     adminReportFilter
	Count      int
	CountLabel string
	Entries    []adminReportEntry
	Lang       string
	Dir        string
}

func reportCatalog(language string) *i18n.Catalog {
	language = i18n.Normalize(language)
	if cached, ok := reportLocaleCache.Load(language); ok {
		return cached.(*i18n.Catalog)
	}
	catalog, err := i18n.Resolve(language)
	if err != nil {
		catalog, _ = i18n.Resolve("en")
	}
	if catalog == nil {
		return &i18n.Catalog{}
	}
	cached, _ := reportLocaleCache.LoadOrStore(language, catalog)
	return cached.(*i18n.Catalog)
}

func reportLanguage(r *http.Request) string {
	if language := strings.TrimSpace(r.URL.Query().Get("lang")); i18n.IsSupportedTag(language) {
		return i18n.Normalize(language)
	}
	if cookie, err := r.Cookie("lang"); err == nil && i18n.IsSupportedTag(cookie.Value) {
		return i18n.Normalize(cookie.Value)
	}
	acceptLanguage := strings.TrimSpace(strings.SplitN(r.Header.Get("Accept-Language"), ",", 2)[0])
	acceptLanguage = strings.TrimSpace(strings.SplitN(acceptLanguage, ";", 2)[0])
	if language := acceptLanguage; i18n.IsSupportedTag(language) {
		return i18n.Normalize(language)
	}
	return "en"
}

func (s *Server) requirePublicReportsAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		if header != "" {
			if !strings.HasPrefix(header, "Bearer ") {
				s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
				return
			}
			_, identity, valid := s.validateBearerToken(r.Context(), strings.TrimPrefix(header, "Bearer "))
			if !valid || !identity.Admin {
				s.writeBearerError(w, r, http.StatusUnauthorized, "invalid_token")
				return
			}
			next(w, r.WithContext(context.WithValue(r.Context(), apiTokenContextKey{}, identity)))
			return
		}
		cookie, err := r.Cookie("admin_session")
		if err != nil || cookie.Value == "" {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		session, err := s.Store.GetAdminSession(r.Context(), cookie.Value)
		if err != nil || session == nil || !session.ExpiresAt.After(time.Now()) {
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		if !requestutil.IsHeadRequest(r.Context()) {
			_ = s.Store.UpdateAdminSessionActivity(r.Context(), session.ID)
		}
		next(w, r)
	}
}

func (s *Server) handleAdminRecentReports(w http.ResponseWriter, r *http.Request) {
	filter := adminReportFilter{
		Type: strings.TrimSpace(r.URL.Query().Get("type")), From: strings.TrimSpace(r.URL.Query().Get("from")),
		To: strings.TrimSpace(r.URL.Query().Get("to")), SourceIP: strings.TrimSpace(r.URL.Query().Get("source_ip")),
		Origin: strings.TrimSpace(r.URL.Query().Get("origin")),
	}
	if routeType := strings.TrimSpace(chi.URLParam(r, "type")); routeType != "" {
		if filter.Type != "" && filter.Type != routeType {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			http.Error(w, reportCatalog(reportLanguage(r)).T("errors.report_type_invalid", nil), http.StatusBadRequest)
			return
		}
		filter.Type = routeType
	}
	if filter.Type != "" && !reportTypePattern.MatchString(filter.Type) {
		http.Error(w, reportCatalog(reportLanguage(r)).T("errors.report_type_invalid", nil), http.StatusBadRequest)
		return
	}
	if len(filter.SourceIP) > 64 || filter.SourceIP != "" && net.ParseIP(filter.SourceIP) == nil || len(filter.Origin) > 256 || len(filter.From) > 64 || len(filter.To) > 64 {
		http.Error(w, reportCatalog(reportLanguage(r)).T("errors.report_filters_invalid", nil), http.StatusBadRequest)
		return
	}
	from, err := parseAdminReportTime(filter.From)
	if err != nil {
		http.Error(w, reportCatalog(reportLanguage(r)).T("errors.report_time_invalid", nil), http.StatusBadRequest)
		return
	}
	to, err := parseAdminReportTime(filter.To)
	if err != nil {
		http.Error(w, reportCatalog(reportLanguage(r)).T("errors.report_time_invalid", nil), http.StatusBadRequest)
		return
	}
	if from.IsZero() {
		from = time.Now().UTC().Add(-24 * time.Hour)
	}
	if to.IsZero() {
		to = time.Now().UTC()
	}
	if to.Before(from) {
		http.Error(w, reportCatalog(reportLanguage(r)).T("errors.report_time_range_invalid", nil), http.StatusBadRequest)
		return
	}
	language := reportLanguage(r)
	catalog := reportCatalog(language)
	entries := readAdminPublicReports(s.LogDir)
	filtered := make([]adminReportEntry, 0, min(len(entries), maxAdminReportEntries))
	for _, entry := range entries {
		if entry.Timestamp.Before(from) || entry.Timestamp.After(to) || filter.Type != "" && entry.Type != filter.Type || filter.SourceIP != "" && entry.SourceIP != filter.SourceIP || filter.Origin != "" && !strings.Contains(strings.ToLower(entry.Origin), strings.ToLower(filter.Origin)) {
			continue
		}
		entry.TimestampDisplay = FormatTime(r, entry.Timestamp, catalog.Meta.Language)
		filtered = append(filtered, entry)
		if len(filtered) >= maxAdminReportEntries {
			break
		}
	}
	page := adminReportsPage{
		Loading: catalog.T("common.loading", nil),
		Action:  prefixPagePath(requestPathPrefix(r), requestRoutePath(r)),
		Types:   []string{"csp", "nel", "error", "default", "crash", "intervention", "deprecation"},
		Filter:  filter, Count: len(filtered), Entries: filtered, Lang: catalog.Meta.Language, Dir: catalog.Meta.Direction,
		CountLabel: catalog.T("admin.legacy.reports.count", map[string]string{"count": fmt.Sprint(len(filtered))}),
	}
	var content strings.Builder
	if err := adminRecentReportsTemplate.Execute(&content, page); err != nil {
		http.Error(w, catalog.T("errors.report_load_failed", nil), http.StatusInternalServerError)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.legacy.reports.title", nil), catalog.T("admin.legacy.reports.description", nil), content.String())
}

func parseAdminReportTime(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04", "2006-01-02"} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid report time")
}

func readAdminPublicReports(logDir string) []adminReportEntry {
	if strings.TrimSpace(logDir) == "" {
		return nil
	}
	files := []string{"security.log", "server.log"}
	entries := make([]adminReportEntry, 0)
	for _, name := range files {
		path := filepath.Join(logDir, name)
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		info, err := file.Stat()
		if err != nil {
			_ = file.Close()
			continue
		}
		offset := info.Size() - maxAdminReportLogBytes
		if offset < 0 {
			offset = 0
		}
		if _, err := file.Seek(offset, 0); err != nil {
			_ = file.Close()
			continue
		}
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 4096), 128<<10)
		for scanner.Scan() {
			line := scanner.Text()
			start := strings.IndexByte(line, '{')
			if start < 0 {
				continue
			}
			var record map[string]any
			if err := json.Unmarshal([]byte(line[start:]), &record); err != nil {
				continue
			}
			entries = append(entries, publicReportEntriesFromLog(record)...)
		}
		_ = file.Close()
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Timestamp.After(entries[j].Timestamp) })
	return entries
}

func publicReportEntriesFromLog(record map[string]any) []adminReportEntry {
	reportType, _ := record["type"].(string)
	if !reportTypePattern.MatchString(reportType) {
		return nil
	}
	event, _ := record["event"].(string)
	if event != publicReportEvent(reportType) {
		return nil
	}
	timestamp, _ := record["timestamp"].(string)
	parsedTime, err := time.Parse(time.RFC3339Nano, timestamp)
	if err != nil {
		return nil
	}
	sourceIP, _ := record["source_ip"].(string)
	if net.ParseIP(sourceIP) == nil {
		sourceIP = "[redacted]"
	}
	origin, _ := record["origin"].(string)
	origin = sanitizeReportURL(origin)
	reports, _ := record["reports"].([]any)
	entries := make([]adminReportEntry, 0, len(reports))
	for _, item := range reports {
		object, ok := item.(map[string]any)
		if !ok {
			continue
		}
		cleaned := sanitizeReportObject(object, reportType)
		encoded, err := json.MarshalIndent(cleaned, "", "  ")
		if err != nil {
			continue
		}
		entries = append(entries, adminReportEntry{Timestamp: parsedTime.UTC(), Type: reportType, SourceIP: sourceIP, Origin: origin, Report: string(encoded)})
	}
	return entries
}
