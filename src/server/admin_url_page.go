package server

import (
	"html/template"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

var adminURLDetectionPageTemplate = template.Must(template.New("admin-url-detection").Parse(`<div class="container container-lg stack">
<p>{{.Description}}</p>
{{if .Saved}}<p class="alert alert-success" role="status">{{.SavedText}}</p>{{end}}
{{if .Error}}<p class="alert alert-error" role="alert">{{.Error}}</p>{{end}}
{{if .ShowHTTPNotice}}<p class="alert alert-warning" role="status">{{.HTTPNotice}}</p>{{end}}
<form class="stack" method="post" action="{{.Path}}">
<input type="hidden" name="csrf_token" value="{{.CSRF}}">
<section class="section-card" aria-labelledby="url-detection-origin-heading">
<h2 id="url-detection-origin-heading">{{.OriginHeading}}</h2>
<label for="public-origin">{{.OriginLabel}}</label>
<input class="input long-string" id="public-origin" name="public_origin" type="url" inputmode="url" autocomplete="url" spellcheck="false" maxlength="512" value="{{.PublicOrigin}}" aria-describedby="public-origin-help{{if .InvalidOrigin}} public-origin-error{{end}}">
<p id="public-origin-help">{{.OriginHelp}}</p>
{{if .InvalidOrigin}}<p class="text-error" id="public-origin-error">{{.InvalidOriginText}}</p>{{end}}
</section>
<section class="section-card stack" aria-labelledby="url-detection-learning-heading">
<h2 id="url-detection-learning-heading">{{.LearningHeading}}</h2>
<label><input type="checkbox" name="learning" value="true" {{if .Learning}}checked{{end}}> {{.LearningLabel}}</label>
<label for="url-min-samples">{{.MinSamplesLabel}}</label>
<input class="input" id="url-min-samples" name="min_samples" type="number" min="1" max="1000" step="1" value="{{.MinSamples}}">
<label for="url-sample-window">{{.SampleWindowLabel}}</label>
<input class="input" id="url-sample-window" name="sample_window" type="text" inputmode="text" maxlength="32" value="{{.SampleWindow}}" aria-describedby="url-sample-window-help">
<p id="url-sample-window-help">{{.SampleWindowHelp}}</p>
<label><input type="checkbox" name="log_changes" value="true" {{if .LogChanges}}checked{{end}}> {{.LogChangesLabel}}</label>
<label><input type="checkbox" name="live_reload" value="true" {{if .LiveReload}}checked{{end}}> {{.LiveReloadLabel}}</label>
</section>
<button class="btn btn-primary" type="submit" data-loading-text="{{.Loading}}">{{.SaveLabel}}</button>
</form>
<section class="section-card" aria-labelledby="url-detection-observed-heading">
<h2 id="url-detection-observed-heading">{{.ObservedHeading}}</h2>
{{if .Domains}}<ul class="stack">{{range .Domains}}<li><code class="long-string">{{.}}</code></li>{{end}}</ul>{{else}}<p>{{.NoDomains}}</p>{{end}}
<p><strong>{{.WildcardLabel}}</strong> {{if .Wildcard}}<code class="long-string">{{.Wildcard}}</code>{{else}}{{.NoWildcard}}{{end}}</p>
</section>
</div>`))

type adminURLDetectionPageData struct {
	Path              string
	CSRF              string
	Title             string
	Description       string
	OriginHeading     string
	OriginLabel       string
	OriginHelp        string
	LearningHeading   string
	LearningLabel     string
	MinSamplesLabel   string
	SampleWindowLabel string
	SampleWindowHelp  string
	LogChangesLabel   string
	LiveReloadLabel   string
	SaveLabel         string
	Loading           string
	ObservedHeading   string
	NoDomains         string
	WildcardLabel     string
	NoWildcard        string
	HTTPNotice        string
	SavedText         string
	InvalidOriginText string
	Error             string
	PublicOrigin      string
	SampleWindow      string
	MinSamples        string
	Domains           []string
	Wildcard          string
	Learning          bool
	LogChanges        bool
	LiveReload        bool
	Saved             bool
	ShowHTTPNotice    bool
	InvalidOrigin     bool
}

func (s *Server) handleAdminURLDetectionPage(w http.ResponseWriter, r *http.Request) {
	labels := serverAdminLabels(r, "admin.url_detection", "title", "description", "origin_heading", "origin_label", "origin_help", "learning_heading", "learning", "min_samples", "sample_window", "sample_window_help", "log_changes", "live_reload", "save", "observed_heading", "no_domains", "wildcard", "no_wildcard", "http_notice", "saved", "invalid_origin", "save_failed", "csrf_error")
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			http.Error(w, labels["csrf_error"], http.StatusForbidden)
			return
		}
		status, err := s.savePublicURLSettings(r)
		if err != nil {
			if status < 400 || status > 599 {
				status = http.StatusInternalServerError
			}
			data := s.adminURLDetectionPageData(w, r, labels)
			data.PublicOrigin = strings.TrimSpace(r.FormValue("public_origin"))
			data.Learning = r.FormValue("learning") == "true"
			data.LogChanges = r.FormValue("log_changes") == "true"
			data.LiveReload = r.FormValue("live_reload") == "true"
			data.MinSamples = r.FormValue("min_samples")
			data.SampleWindow = r.FormValue("sample_window")
			if status == http.StatusUnprocessableEntity {
				data.InvalidOrigin = true
				data.Error = labels["invalid_origin"]
			} else {
				data.Error = labels["save_failed"]
			}
			s.renderAdminURLDetectionPage(w, r, labels["title"], status, data)
			return
		}
		target := prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/url")
		http.Redirect(w, r, target+"?saved=1", http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		methodNotAllowed(w, r, http.MethodGet+", "+http.MethodPost)
		return
	}
	data := s.adminURLDetectionPageData(w, r, labels)
	data.Saved = r.URL.Query().Get("saved") == "1"
	if data.Saved {
		data.SavedText = labels["saved"]
	}
	s.renderAdminURLDetectionPage(w, r, labels["title"], http.StatusOK, data)
}

func (s *Server) adminURLDetectionPageData(w http.ResponseWriter, r *http.Request, labels map[string]string) adminURLDetectionPageData {
	data := adminURLDetectionPageData{
		Title: labels["title"], Description: labels["description"], OriginHeading: labels["origin_heading"],
		OriginLabel: labels["origin_label"], OriginHelp: labels["origin_help"], LearningHeading: labels["learning_heading"],
		LearningLabel: labels["learning"], MinSamplesLabel: labels["min_samples"], SampleWindowLabel: labels["sample_window"],
		SampleWindowHelp: labels["sample_window_help"], LogChangesLabel: labels["log_changes"], LiveReloadLabel: labels["live_reload"],
		SaveLabel: labels["save"], Loading: serverAdminCatalog(r).T("common.loading", nil), ObservedHeading: labels["observed_heading"], NoDomains: labels["no_domains"],
		WildcardLabel: labels["wildcard"], NoWildcard: labels["no_wildcard"], HTTPNotice: labels["http_notice"],
		SavedText: labels["saved"], InvalidOriginText: labels["invalid_origin"], Path: prefixPagePath(requestPathPrefix(r), "/server/"+configuredAdminPath(s.Config)+"/url"),
		CSRF: s.issuePreferenceCSRF(w, r),
	}
	s.configMu.RLock()
	if s.Config != nil {
		data.PublicOrigin = s.Config.Server.PublicOrigin
		data.Learning = s.Config.Server.URLDetection.Learning
		data.MinSamples = strconv.Itoa(s.Config.Server.URLDetection.MinSamples)
		data.SampleWindow = s.Config.Server.URLDetection.SampleWindow
		data.LogChanges = s.Config.Server.URLDetection.LogChanges
		data.LiveReload = s.Config.Server.URLDetection.LiveReload
	}
	s.configMu.RUnlock()
	data.ShowHTTPNotice = strings.TrimSpace(data.PublicOrigin) == "" && s.schemeWithoutRequest() == "http"
	data.Domains = append(data.Domains, requestDomains()...)
	data.Domains = append(data.Domains, s.learnedDomainPatterns()...)
	for _, origin := range s.learnedOriginList() {
		if parsed, err := url.Parse(origin); err == nil && parsed.Host != "" {
			data.Domains = append(data.Domains, parsed.Host)
		}
	}
	seenDomains := make(map[string]struct{}, len(data.Domains))
	uniqueDomains := data.Domains[:0]
	for _, domain := range data.Domains {
		if _, exists := seenDomains[domain]; exists {
			continue
		}
		seenDomains[domain] = struct{}{}
		uniqueDomains = append(uniqueDomains, domain)
	}
	data.Domains = uniqueDomains
	sort.Strings(data.Domains)
	for _, domain := range data.Domains {
		if strings.HasPrefix(domain, "*.") {
			data.Wildcard = domain
			break
		}
	}
	return data
}

func (s *Server) renderAdminURLDetectionPage(w http.ResponseWriter, r *http.Request, title string, status int, data adminURLDetectionPageData) {
	var content strings.Builder
	if err := adminURLDetectionPageTemplate.Execute(&content, data); err != nil {
		http.Error(w, serverAdminText(r, "errors.http_500_message"), http.StatusInternalServerError)
		return
	}
	if s.AdminHandler == nil {
		http.Error(w, serverAdminText(r, "errors.http_503_message"), http.StatusServiceUnavailable)
		return
	}
	if status >= 400 {
		w.WriteHeader(status)
	}
	s.AdminHandler.RenderContentPage(w, r, title, data.Description, content.String())
}
