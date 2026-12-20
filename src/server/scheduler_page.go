package server

import (
	"crypto/subtle"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/casapps/casspeed/src/scheduler"
	"github.com/go-chi/chi/v5"
)

type schedulerPageData struct {
	Tasks        []*scheduler.Task
	Selected     *scheduler.Task
	History      []scheduler.RunRecord
	CSRF         string
	Action       string
	Notice       string
	HistoryError string
	Labels       map[string]string
}

var schedulerPageTemplate = template.Must(template.New("scheduler-page").Funcs(template.FuncMap{"schedulerStatus": schedulerStatusLabel}).Parse(`
<section aria-labelledby="scheduler-tasks-title">
  <h2 id="scheduler-tasks-title">{{index .Labels "task_list"}}</h2>
  <div class="table-wrapper"><table class="data-table"><caption>{{index .Labels "tasks"}}</caption><thead><tr><th scope="col">{{index .Labels "task"}}</th><th scope="col">{{index .Labels "status"}}</th><th scope="col">{{index .Labels "schedule"}}</th><th scope="col">{{index .Labels "last_run"}}</th><th scope="col">{{index .Labels "next_run"}}</th><th scope="col">{{index .Labels "actions"}}</th></tr></thead><tbody>
  {{range .Tasks}}<tr><th scope="row"><a class="scheduler-task-link" href="?task={{urlquery .ID}}">{{if .Name}}{{.Name}}{{else}}<span class="long-string">{{.ID}}</span>{{end}}</a></th><td>{{if .Running}}{{index $.Labels "running"}}{{else if .LastStatus}}{{schedulerStatus .LastStatus $.Labels}}{{else}}{{index $.Labels "pending"}}{{end}}</td><td><code>{{.Schedule}}</code></td><td>{{if .LastRun.IsZero}}—{{else}}{{.LastRun.Format "2006-01-02 15:04:05 MST"}}{{end}}</td><td>{{if .NextRun.IsZero}}—{{else}}{{.NextRun.Format "2006-01-02 15:04:05 MST"}}{{end}}</td><td><a class="btn btn-secondary" href="?task={{urlquery .ID}}">{{index $.Labels "details"}}</a></td></tr>{{else}}<tr><td colspan="6">{{index $.Labels "empty_tasks"}}</td></tr>{{end}}
  </tbody></table></div>
</section>
{{if .Selected}}
<section aria-labelledby="scheduler-detail-title">
  <h2 id="scheduler-detail-title">{{if .Selected.Name}}{{.Selected.Name}}{{else}}<span class="long-string">{{.Selected.ID}}</span>{{end}}</h2>
  <dl><dt>{{index .Labels "task_id"}}</dt><dd><code class="long-string">{{.Selected.ID}}</code></dd><dt>{{index .Labels "status"}}</dt><dd>{{if .Selected.Running}}{{index .Labels "running"}}{{else if .Selected.LastStatus}}{{schedulerStatus .Selected.LastStatus .Labels}}{{else}}{{index .Labels "pending"}}{{end}}</dd><dt>{{index .Labels "enabled"}}</dt><dd>{{if .Selected.Enabled}}{{index .Labels "enabled"}}{{else}}{{index .Labels "disabled"}}{{end}}</dd><dt>{{index .Labels "last_result"}}</dt><dd>{{if .Selected.LastError}}{{schedulerStatus "failed" .Labels}}{{else if .Selected.LastStatus}}{{schedulerStatus .Selected.LastStatus .Labels}}{{else}}{{index .Labels "no_run"}}{{end}}</dd><dt>{{index .Labels "successful_runs"}}</dt><dd>{{.Selected.RunCount}}</dd><dt>{{index .Labels "failed_runs"}}</dt><dd>{{.Selected.FailCount}}</dd></dl>
  <form class="stack" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="task_id" value="{{.Selected.ID}}"><label for="scheduler-schedule">{{index .Labels "schedule"}}</label><input class="input" id="scheduler-schedule" name="schedule" value="{{.Selected.Schedule}}" required><button class="btn btn-primary" name="action" value="update">{{index .Labels "save_schedule"}}</button></form>
  <form class="cluster" method="post" action="{{.Action}}"><input type="hidden" name="csrf_token" value="{{.CSRF}}"><input type="hidden" name="task_id" value="{{.Selected.ID}}">{{if .Selected.Enabled}}<button class="btn btn-secondary" name="action" value="disable">{{index .Labels "disable_task"}}</button>{{else}}<button class="btn btn-secondary" name="action" value="enable">{{index .Labels "enable_task"}}</button>{{end}}<button class="btn btn-primary" name="action" value="run" {{if not .Selected.Enabled}}disabled{{end}}>{{index .Labels "run_now"}}</button></form>
  <h3>{{index .Labels "history"}}</h3>
  {{if .HistoryError}}<p role="alert">{{.HistoryError}}</p>{{else}}<div class="table-wrapper"><table class="data-table"><caption>{{index .Labels "history"}}</caption><thead><tr><th scope="col">{{index .Labels "started"}}</th><th scope="col">{{index .Labels "finished"}}</th><th scope="col">{{index .Labels "duration"}}</th><th scope="col">{{index .Labels "status"}}</th><th scope="col">{{index .Labels "details_label"}}</th></tr></thead><tbody>{{range .History}}<tr><td>{{.StartedAt.Format "2006-01-02 15:04:05 MST"}}</td><td>{{if .FinishedAt}}{{.FinishedAt.Format "2006-01-02 15:04:05 MST"}}{{else}}{{index $.Labels "running"}}{{end}}</td><td>{{.DurationMS}} ms</td><td>{{schedulerStatus .Status $.Labels}}</td><td>{{if .Error}}{{schedulerStatus "failed" $.Labels}}{{else}}{{schedulerStatus .Status $.Labels}}{{end}}</td></tr>{{else}}<tr><td colspan="5">{{index $.Labels "empty_history"}}</td></tr>{{end}}</tbody></table></div>{{end}}
</section>
{{end}}
`))

func (s *Server) handleSchedulerPage(w http.ResponseWriter, r *http.Request) {
	catalog := serverAdminCatalog(r)
	if s.Scheduler == nil {
		http.Error(w, catalog.T("admin.scheduler_page.unavailable", nil), http.StatusServiceUnavailable)
		return
	}
	if r.Method == http.MethodPost {
		if err := s.applySchedulerPageAction(r); err != nil {
			status := http.StatusBadRequest
			if strings.Contains(err.Error(), "is running") {
				status = http.StatusConflict
			}
			message := catalog.T("admin.scheduler_page.action_failed", nil)
			switch {
			case errors.Is(err, errSchedulerPageCSRF):
				message = catalog.T("admin.scheduler_page.invalid_request", nil)
			case errors.Is(err, errSchedulerTaskRequired):
				message = catalog.T("admin.scheduler_page.task_required", nil)
			case errors.Is(err, errSchedulerScheduleRequired):
				message = catalog.T("admin.scheduler_page.schedule_required", nil)
			case errors.Is(err, errSchedulerActionInvalid):
				message = catalog.T("admin.scheduler_page.invalid_action", nil)
			}
			s.renderSchedulerPage(w, r, message, status)
			return
		}
		target := &url.URL{Path: "/server/" + configuredAdminPath(s.Config) + "/scheduler", RawQuery: url.Values{"task": {r.FormValue("task_id")}, "saved": {"1"}}.Encode()}
		http.Redirect(w, r, target.String(), http.StatusSeeOther)
		return
	}
	s.renderSchedulerPage(w, r, "", http.StatusOK)
}

func (s *Server) applySchedulerPageAction(r *http.Request) error {
	if err := r.ParseForm(); err != nil {
		return err
	}
	cookie, err := r.Cookie("admin_session")
	if err != nil || cookie.Value == "" || len(cookie.Value) != len(r.FormValue("csrf_token")) || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(r.FormValue("csrf_token"))) != 1 {
		return errSchedulerPageCSRF
	}
	id := chi.URLParam(r, "task")
	if id == "" {
		id = r.FormValue("task_id")
	} else if postedID := r.FormValue("task_id"); postedID != "" && postedID != id {
		return errSchedulerTaskRequired
	}
	if id == "" {
		return errSchedulerTaskRequired
	}
	switch r.FormValue("action") {
	case "run":
		if err := s.Scheduler.RunTaskNow(id); err != nil {
			return err
		}
		_ = s.NotifyAdminEvent(r.Context(), "scheduler_manual_run", "info", "Scheduled task started manually", "The scheduled task "+id+" was started manually.", "/server/"+configuredAdminPath(s.Config)+"/scheduler/"+id)
		return nil
	case "enable":
		return s.Scheduler.EnableTask(id)
	case "disable":
		return s.Scheduler.DisableTask(id)
	case "update":
		schedule := strings.TrimSpace(r.FormValue("schedule"))
		if schedule == "" {
			return errSchedulerScheduleRequired
		}
		_, err := s.Scheduler.UpdateTask(id, scheduler.TaskUpdate{Schedule: &schedule})
		return err
	default:
		return errSchedulerActionInvalid
	}
}

func (s *Server) renderSchedulerPage(w http.ResponseWriter, r *http.Request, pageError string, status int) {
	catalog := serverAdminCatalog(r)
	data := schedulerPageData{Tasks: s.Scheduler.GetAllTasks(), CSRF: schedulerPageCSRF(r), Notice: r.URL.Query().Get("saved"), Labels: serverAdminLabels(r, "admin.scheduler_page", "task_list", "tasks", "task", "status", "schedule", "last_run", "next_run", "actions", "details", "empty_tasks", "task_id", "enabled", "disabled", "last_result", "no_run", "successful_runs", "failed_runs", "save_schedule", "disable_task", "enable_task", "run_now", "history", "started", "finished", "duration", "details_label", "empty_history", "running", "pending", "success", "failed", "skipped", "updated", "unavailable", "description", "invalid_request", "task_required", "schedule_required", "invalid_action", "action_failed", "task_not_found", "history_unavailable", "render_failed")}
	selectedID := chi.URLParam(r, "task")
	if selectedID == "" {
		selectedID = r.URL.Query().Get("task")
	}
	if selectedID != "" {
		data.Action = "/server/" + configuredAdminPath(s.Config) + "/scheduler/" + url.PathEscape(selectedID)
		selected, err := s.Scheduler.GetTask(selectedID)
		if err != nil {
			pageError = serverAdminCatalog(r).T("admin.scheduler_page.task_not_found", nil)
			status = http.StatusNotFound
		} else {
			data.Selected = selected
			data.History, err = s.Scheduler.History(r.Context(), selectedID, 100)
			if err != nil {
				data.HistoryError = serverAdminCatalog(r).T("admin.scheduler_page.history_unavailable", nil)
			}
		}
	}
	var content strings.Builder
	if pageError != "" {
		content.WriteString(`<p role="alert">` + template.HTMLEscapeString(pageError) + `</p>`)
	}
	if data.Notice == "1" {
		content.WriteString(`<p role="status">` + template.HTMLEscapeString(data.Labels["updated"]) + `</p>`)
	}
	if err := schedulerPageTemplate.Execute(&content, data); err != nil {
		http.Error(w, catalog.T("admin.scheduler_page.render_failed", nil), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(status)
	s.AdminHandler.RenderContentPage(w, r, catalog.T("admin.scheduler_page.title", nil), catalog.T("admin.scheduler_page.description", nil), content.String())
}

func schedulerPageCSRF(r *http.Request) string {
	cookie, err := r.Cookie("admin_session")
	if err != nil {
		return ""
	}
	return cookie.Value
}

var (
	errSchedulerPageCSRF         = errors.New("invalid CSRF token")
	errSchedulerTaskRequired     = errors.New("a scheduler task is required")
	errSchedulerScheduleRequired = errors.New("a task schedule is required")
	errSchedulerActionInvalid    = errors.New("unsupported scheduler action")
)

func schedulerStatusLabel(status string, labels map[string]string) string {
	switch status {
	case "running":
		return labels["running"]
	case "success":
		return labels["success"]
	case "failed":
		return labels["failed"]
	case "skipped":
		return labels["skipped"]
	default:
		return labels["pending"]
	}
}
