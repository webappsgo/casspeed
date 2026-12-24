package server

import (
	"database/sql"
	"errors"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server/store"
	"github.com/casapps/casspeed/src/update"
)

var adminUpdatesPageTemplate = template.Must(template.New("admin-updates-page").Parse(`<div class="stack">
<section class="section-card" aria-labelledby="update-overview-heading">
<h2 id="update-overview-heading">{{call .Text "overview"}}</h2>
{{if .Message}}<p class="alert alert-success" role="status">{{.Message}}</p>{{end}}
{{if .Error}}<p class="alert alert-danger" role="alert">{{.Error}}</p>{{if .ManualCommand}}<p>{{call .Text "apply_cli"}} <code class="long-string">{{.ManualCommand}}</code></p>{{end}}{{end}}
<dl><dt>{{call .Text "current_version"}}</dt><dd>{{.CurrentVersion}}</dd><dt>{{call .Text "channel"}}</dt><dd>{{.ChannelLabel}}</dd><dt>{{call .Text "update_status"}}</dt><dd>{{.UpdateStatus}}</dd><dt>{{call .Text "last_successful_check"}}</dt><dd>{{.CheckedAt}}</dd><dt>{{call .Text "latest_eligible_version"}}</dt><dd>{{.LatestVersion}}</dd><dt>{{call .Text "latest_scheduled_check"}}</dt><dd>{{.TaskStatus}}</dd></dl>
{{if .ClusterRollout}}<section aria-labelledby="cluster-update-rollout-heading"><h3 id="cluster-update-rollout-heading">{{call .Text "cluster_rollout"}}</h3><dl><dt>{{call .Text "rollout_status"}}</dt><dd>{{.ClusterRollout.Status}}</dd><dt>{{call .Text "rollout_version"}}</dt><dd>{{.ClusterRollout.Version}}</dd><dt>{{call .Text "rollout_target"}}</dt><dd>{{.ClusterRollout.TargetNodeID}}</dd><dt>{{call .Text "rollout_completed"}}</dt><dd>{{len .ClusterRollout.Completed}}</dd>{{if .ClusterRollout.WaitingReason}}<dt>{{call .Text "rollout_waiting"}}</dt><dd>{{.ClusterRollout.WaitingReason}}</dd>{{end}}{{if .ClusterRollout.FailureReason}}<dt>{{call .Text "rollout_failure"}}</dt><dd>{{.ClusterRollout.FailureReason}}</dd>{{end}}</dl></section>{{end}}
{{if .ClusterRolloutError}}<p role="alert">{{call .Text "cluster_rollout_unavailable"}}</p>{{end}}
<form class="stack" method="post" action="{{.Path}}/check"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "check_button"}}</button></form>
</section>
{{if and .UpdateAvailable (not .Dismissed)}}<section class="section-card" aria-labelledby="update-available-heading"><h2 id="update-available-heading">{{call .Text "update_available"}}</h2><form class="stack" method="post" action="{{.Path}}/apply"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><label for="update-confirm">{{call .Text "confirm_update"}}</label><input class="input" id="update-confirm" name="confirm" autocomplete="off" required><button class="btn btn-primary" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "apply_update"}}</button></form><form class="stack" method="post" action="{{.Path}}/dismiss"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="version" value="{{.LatestVersion}}"><button class="btn btn-secondary" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "dismiss_update"}}</button></form></section>{{end}}
<section class="section-card" aria-labelledby="update-settings-heading"><h2 id="update-settings-heading">{{call .Text "settings"}}</h2><form class="stack" method="post" action="{{.Path}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><fieldset><legend>{{call .Text "settings"}}</legend><label for="update-branch">{{call .Text "channel"}}</label><select class="input" id="update-branch" name="update.branch"><option value="stable" {{if eq .Channel "stable"}}selected{{end}}>{{call .Text "channel_stable"}}</option><option value="beta" {{if eq .Channel "beta"}}selected{{end}}>{{call .Text "channel_beta"}}</option><option value="devel" {{if eq .Channel "devel"}}selected{{end}}>{{call .Text "channel_devel"}}</option></select><label class="check"><input type="checkbox" name="update.auto_install" value="true" {{if .AutoInstall}}checked{{end}}> {{call .Text "auto_install"}}</label><label for="update-defer-days">{{call .Text "defer_days"}}</label><input class="input" id="update-defer-days" type="number" min="0" max="365" name="update.defer_days" value="{{.DeferDays}}" required><label for="update-cli-min-version">{{call .Text "cli_min_version"}}</label><input class="input" id="update-cli-min-version" name="server.update.cli_min_version" value="{{.CLIMinVersion}}"><label for="update-agent-min-version">{{call .Text "agent_min_version"}}</label><input class="input" id="update-agent-min-version" name="server.update.agent_min_version" value="{{.AgentMinVersion}}"></fieldset><button class="btn btn-primary" type="submit" data-loading-text="{{call .Text "loading"}}">{{call .Text "save_settings"}}</button></form><p>{{call .Text "apply_cli"}}</p></section>
</div>`))

type adminUpdatesPageData struct {
	Path                string
	CSRF                string
	Message             string
	Error               string
	ManualCommand       string
	CurrentVersion      string
	Channel             string
	ChannelLabel        string
	UpdateStatus        string
	CheckedAt           string
	LatestVersion       string
	TaskStatus          string
	ClusterRollout      *clusterUpdateRollout
	ClusterRolloutError bool
	AutoInstall         bool
	DeferDays           int
	CLIMinVersion       string
	AgentMinVersion     string
	UpdateAvailable     bool
	Dismissed           bool
	Text                func(string) string
}

func (s *Server) handleAdminUpdatesPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		s.renderPrivatePageError(w, r, http.StatusMethodNotAllowed)
		return
	}
	catalog := serverAdminCatalog(r)
	data := adminUpdatesPageData{}
	data.Text = func(key string) string {
		if key == "loading" {
			return catalog.T("common.loading", nil)
		}
		return catalog.T("admin.updates_page."+key, nil)
	}
	data.Path = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(r.URL.Path, "/check"), "/apply"), "/dismiss")
	data.CurrentVersion = s.version
	data.UpdateStatus = data.Text("unknown")
	data.CheckedAt = data.Text("never")
	data.LatestVersion = data.Text("unknown")
	data.TaskStatus = data.Text("no_scheduled_check")
	if r.Method == http.MethodPost {
		if !sameOriginPageRequest(r) || r.ParseForm() != nil || !validPreferenceCSRF(r) {
			s.renderPrivatePageError(w, r, http.StatusForbidden)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, "/check"):
			if _, err := s.checkAdminUpdates(r.Context(), false); err != nil {
				http.Redirect(w, r, data.Path+"?update_check=failed", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, data.Path+"?update_check=success", http.StatusSeeOther)
			return
		case strings.HasSuffix(r.URL.Path, "/apply"):
			s.applyAdminUpdate(w, r, false)
			return
		case strings.HasSuffix(r.URL.Path, "/dismiss"):
			s.dismissAdminUpdate(w, r, false)
			return
		default:
			if err := s.saveAdminUpdateSettings(r); err != nil {
				s.renderPrivatePageError(w, r, http.StatusBadRequest)
				return
			}
			http.Redirect(w, r, data.Path, http.StatusSeeOther)
			return
		}
	}
	data.CSRF = s.issuePreferenceCSRF(w, r)
	if s.Config != nil {
		s.configMu.RLock()
		settings := s.Config.Server.Update
		data.Channel = settings.Branch
		data.AutoInstall = settings.AutoInstall
		data.DeferDays = settings.DeferDays
		data.CLIMinVersion = settings.CLIMinVersion
		data.AgentMinVersion = settings.AgentMinVersion
		s.configMu.RUnlock()
	}
	if data.Channel == "" {
		data.Channel = "stable"
	}
	data.ChannelLabel = data.Text("channel_" + data.Channel)
	if s.SchedulerStore != nil {
		if state, err := s.SchedulerStore.GetUpdateCheckState(r.Context()); err == nil {
			data.CheckedAt = formatRequestTime(r, state.CheckedAt)
			data.LatestVersion = state.LatestVersion
			currentState := state.CurrentVersion == s.version && state.Channel == data.Channel
			if currentState && state.Available && state.LatestVersion != "" && state.LatestVersion != s.version {
				data.UpdateAvailable = true
			}
			if currentState && state.CheckedAt.After(time.Now().UTC().Add(-48*time.Hour)) {
				if state.Available {
					data.UpdateStatus = data.Text("available")
				} else {
					data.UpdateStatus = data.Text("current")
				}
			}
			if data.UpdateAvailable {
				if adminID, ok := adminIDFromRequest(r); ok {
					if preferences, ok := s.Store.(store.AdminPreferenceStore); ok {
						if dismissed, err := preferences.GetAdminPreference(r.Context(), adminID, "update_dismissed_version"); err == nil {
							data.Dismissed = dismissed == data.LatestVersion
						}
					}
				}
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			data.TaskStatus = data.Text("state_unavailable")
		}
		if history, err := s.SchedulerStore.ListHistory(r.Context(), "update_check", 1); err == nil && len(history) > 0 {
			data.TaskStatus = data.Text("task_" + history[0].Status)
		}
	}
	var rolloutErr error
	data.ClusterRollout, rolloutErr = s.getClusterUpdateRollout(r.Context())
	data.ClusterRolloutError = rolloutErr != nil
	if r.Method == http.MethodGet {
		switch r.URL.Query().Get("update_check") {
		case "failed":
			data.Error = data.Text("check_failed")
		case "success":
			data.Message = data.Text("check_completed")
		}
	}
	var content strings.Builder
	if err := adminUpdatesPageTemplate.Execute(&content, data); err != nil {
		s.renderPrivatePageError(w, r, http.StatusInternalServerError)
		return
	}
	if s.AdminHandler == nil {
		s.renderPrivatePageError(w, r, http.StatusServiceUnavailable)
		return
	}
	s.AdminHandler.RenderContentPage(w, r, data.Text("title"), data.Text("description"), content.String())
}

func (s *Server) saveAdminUpdateSettings(r *http.Request) error {
	if s.Config == nil {
		return errors.New("update settings are unavailable")
	}
	branch := strings.TrimSpace(r.FormValue("update.branch"))
	deferDays, err := strconv.Atoi(r.FormValue("update.defer_days"))
	if (branch != "stable" && branch != "beta" && branch != "devel") || err != nil || deferDays < 0 || deferDays > 365 {
		return errors.New("invalid update settings")
	}
	cliVersion := strings.TrimSpace(r.FormValue("server.update.cli_min_version"))
	agentVersion := strings.TrimSpace(r.FormValue("server.update.agent_min_version"))
	if len(cliVersion) > 64 || len(agentVersion) > 64 || update.ValidateMinimumVersion(branch, cliVersion) != nil || update.ValidateAgentMinimumVersion(branch, agentVersion) != nil {
		return errors.New("minimum version is too long")
	}
	s.configMu.Lock()
	previous := *s.Config
	s.Config.Server.Update.Branch = branch
	s.Config.Server.Update.AutoInstall = r.FormValue("update.auto_install") == "true"
	s.Config.Server.Update.DeferDays = deferDays
	s.Config.Server.Update.CLIMinVersion = cliVersion
	s.Config.Server.Update.AgentMinVersion = agentVersion
	if err := s.Config.Validate(); err != nil {
		*s.Config = previous
		s.configMu.Unlock()
		return err
	}
	if err := config.Save(s.Config, s.ConfigPath); err != nil {
		*s.Config = previous
		s.configMu.Unlock()
		return err
	}
	s.configMu.Unlock()
	return nil
}
