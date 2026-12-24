package server

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/scheduler"
	"github.com/go-chi/chi/v5"
)

type schedulerTaskResponse struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Schedule    string     `json:"schedule"`
	Enabled     bool       `json:"enabled"`
	Running     bool       `json:"running"`
	LastRun     *time.Time `json:"last_run"`
	LastStatus  string     `json:"last_status"`
	LastError   string     `json:"last_error,omitempty"`
	NextRun     *time.Time `json:"next_run"`
	RunCount    int        `json:"run_count"`
	FailCount   int        `json:"fail_count"`
	RetryOnFail bool       `json:"retry_on_fail"`
	RetryDelay  string     `json:"retry_delay"`
	MaxRetries  int        `json:"max_retries"`
}

type schedulerTaskPatch struct {
	Schedule    *string `json:"schedule"`
	Enabled     *bool   `json:"enabled"`
	RetryOnFail *bool   `json:"retry_on_fail"`
	RetryDelay  *string `json:"retry_delay"`
}

func (s *Server) handleSchedulerAPI(w http.ResponseWriter, r *http.Request) {
	if s.Scheduler == nil {
		writeUserJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusServiceUnavailable)})
		return
	}
	id := chi.URLParam(r, "id")
	path := strings.TrimSuffix(r.URL.Path, "/")
	if r.Method == http.MethodGet {
		if id == "" {
			tasks := s.Scheduler.GetAllTasks()
			items := make([]schedulerTaskResponse, 0, len(tasks))
			for _, task := range tasks {
				items = append(items, schedulerTaskView(task))
			}
			writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"tasks": items}})
			return
		}
		if strings.HasSuffix(path, "/scheduler/"+id+"/history") {
			if _, err := s.Scheduler.GetTask(id); err != nil {
				writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
				return
			}
			history, err := s.Scheduler.History(r.Context(), id, 100)
			if err != nil {
				writeUserJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusInternalServerError)})
				return
			}
			writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"runs": history}})
			return
		}
		task, err := s.Scheduler.GetTask(id)
		if err != nil {
			writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
			return
		}
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": schedulerTaskView(task)})
		return
	}
	if id == "" {
		w.Header().Set("Allow", "GET")
		writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
		return
	}
	if r.Method == http.MethodPatch && strings.HasSuffix(path, "/scheduler/"+id) {
		s.patchSchedulerTask(w, r, id)
		return
	}
	if r.Method == http.MethodPost {
		action := path[strings.LastIndex(path, "/")+1:]
		var err error
		switch action {
		case "run":
			task, getErr := s.Scheduler.GetTask(id)
			if getErr != nil {
				writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
				return
			}
			if !task.Enabled {
				writeUserJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusConflict)})
				return
			}
			err = s.Scheduler.RunTaskNow(id)
			if err == nil {
				_ = s.NotifyAdminEvent(r.Context(), "scheduler_manual_run", "info", "Scheduled task started manually", "The scheduled task "+id+" was started manually.", "/server/"+configuredAdminPath(s.Config)+"/scheduler/"+id)
				writeUserJSON(w, http.StatusAccepted, map[string]any{"ok": true, "data": map[string]string{"status": "queued"}})
				return
			}
		case "enable":
			err = s.Scheduler.EnableTask(id)
		case "disable":
			err = s.Scheduler.DisableTask(id)
		default:
			w.Header().Set("Allow", "GET, PATCH")
			writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
			return
		}
		if err != nil {
			_, getErr := s.Scheduler.GetTask(id)
			if getErr != nil {
				writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
				return
			}
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		task, _ := s.Scheduler.GetTask(id)
		writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": schedulerTaskView(task)})
		return
	}
	w.Header().Set("Allow", "GET, PATCH, POST")
	writeUserJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusMethodNotAllowed)})
}

func (s *Server) patchSchedulerTask(w http.ResponseWriter, r *http.Request, id string) {
	if _, err := s.Scheduler.GetTask(id); err != nil {
		writeUserJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusNotFound)})
		return
	}
	var request schedulerTaskPatch
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	if request.Schedule == nil && request.Enabled == nil && request.RetryOnFail == nil && request.RetryDelay == nil {
		writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
		return
	}
	update := scheduler.TaskUpdate{Schedule: request.Schedule, Enabled: request.Enabled, RetryOnFail: request.RetryOnFail}
	if request.RetryDelay != nil {
		delay, err := time.ParseDuration(*request.RetryDelay)
		if err != nil || delay < 0 {
			writeUserJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": localizedHTTPMessage(r, http.StatusBadRequest)})
			return
		}
		update.RetryDelay = &delay
	}
	task, err := s.Scheduler.UpdateTask(id, update)
	if err != nil {
		status := http.StatusBadRequest
		if strings.Contains(err.Error(), "is running") {
			status = http.StatusConflict
		}
		writeUserJSON(w, status, map[string]any{"ok": false, "error": localizedHTTPMessage(r, status)})
		return
	}
	writeUserJSON(w, http.StatusOK, map[string]any{"ok": true, "data": schedulerTaskView(task)})
}

func schedulerTaskView(task *scheduler.Task) schedulerTaskResponse {
	view := schedulerTaskResponse{
		ID: task.ID, Name: task.Name, Schedule: task.Schedule, Enabled: task.Enabled,
		Running: task.Running, LastStatus: task.LastStatus, LastError: task.LastError,
		RunCount: task.RunCount, FailCount: task.FailCount, RetryOnFail: task.RetryOnFail,
		RetryDelay: task.RetryDelay.String(), MaxRetries: task.MaxRetries,
	}
	if !task.LastRun.IsZero() {
		lastRun := task.LastRun
		view.LastRun = &lastRun
	}
	if !task.NextRun.IsZero() {
		nextRun := task.NextRun
		view.NextRun = &nextRun
	}
	return view
}
