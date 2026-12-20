package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/casapps/casspeed/src/scheduler"
	"github.com/go-chi/chi/v5"
)

func TestHandleSchedulerAPIListDetailsAndAvailability(t *testing.T) {
	server := minimalServer()
	unavailable := httptest.NewRecorder()
	server.handleSchedulerAPI(unavailable, schedulerAPIRequest(http.MethodGet, "/scheduler", "", ""))
	if unavailable.Code != http.StatusServiceUnavailable {
		t.Fatalf("scheduler unavailable status = %d, want %d", unavailable.Code, http.StatusServiceUnavailable)
	}

	schedulerInstance, err := scheduler.New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(schedulerInstance.Stop)
	if err := schedulerInstance.AddTask(&scheduler.Task{ID: "cleanup", Name: "Cleanup", Schedule: "@hourly", Handler: func(context.Context) error { return nil }, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	server.Scheduler = schedulerInstance

	listed := httptest.NewRecorder()
	server.handleSchedulerAPI(listed, schedulerAPIRequest(http.MethodGet, "/scheduler", "", ""))
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"id":"cleanup"`) {
		t.Fatalf("scheduler list = %d %s", listed.Code, listed.Body.String())
	}

	detail := httptest.NewRecorder()
	server.handleSchedulerAPI(detail, schedulerAPIRequest(http.MethodGet, "/scheduler/cleanup", "cleanup", ""))
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), `"name":"Cleanup"`) {
		t.Fatalf("scheduler detail = %d %s", detail.Code, detail.Body.String())
	}

	missing := httptest.NewRecorder()
	server.handleSchedulerAPI(missing, schedulerAPIRequest(http.MethodGet, "/scheduler/missing", "missing", ""))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("unknown scheduler task status = %d, want %d", missing.Code, http.StatusNotFound)
	}

	method := httptest.NewRecorder()
	server.handleSchedulerAPI(method, schedulerAPIRequest(http.MethodPut, "/scheduler/cleanup", "cleanup", ""))
	if method.Code != http.StatusMethodNotAllowed || method.Header().Get("Allow") != "GET, PATCH, POST" {
		t.Fatalf("unsupported scheduler method = %d, Allow=%q", method.Code, method.Header().Get("Allow"))
	}
}

func TestHandleSchedulerAPIPatchAndActionsValidateState(t *testing.T) {
	server := minimalServer()
	schedulerInstance, err := scheduler.New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(schedulerInstance.Stop)
	finished := make(chan struct{}, 1)
	if err := schedulerInstance.AddTask(&scheduler.Task{ID: "cleanup", Name: "Cleanup", Schedule: "@hourly", Handler: func(context.Context) error { finished <- struct{}{}; return nil }, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	server.Scheduler = schedulerInstance

	for _, test := range []struct {
		name   string
		body   string
		status int
	}{
		{name: "malformed JSON", body: `{"schedule":`, status: http.StatusBadRequest},
		{name: "unknown field", body: `{"unknown":true}`, status: http.StatusBadRequest},
		{name: "empty patch", body: `{}`, status: http.StatusBadRequest},
		{name: "negative retry delay", body: `{"retry_delay":"-1s"}`, status: http.StatusBadRequest},
		{name: "invalid retry delay", body: `{"retry_delay":"soon"}`, status: http.StatusBadRequest},
		{name: "invalid schedule", body: `{"schedule":"not-a-cron-expression"}`, status: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			server.handleSchedulerAPI(response, schedulerAPIRequest(http.MethodPatch, "/scheduler/cleanup", "cleanup", test.body))
			if response.Code != test.status {
				t.Fatalf("PATCH status = %d, want %d: %s", response.Code, test.status, response.Body.String())
			}
		})
	}

	patched := httptest.NewRecorder()
	server.handleSchedulerAPI(patched, schedulerAPIRequest(http.MethodPatch, "/scheduler/cleanup", "cleanup", `{"schedule":"@daily","retry_on_fail":true,"retry_delay":"2s"}`))
	if patched.Code != http.StatusOK || !strings.Contains(patched.Body.String(), `"schedule":"@daily"`) {
		t.Fatalf("valid scheduler PATCH = %d %s", patched.Code, patched.Body.String())
	}

	missing := httptest.NewRecorder()
	server.handleSchedulerAPI(missing, schedulerAPIRequest(http.MethodPatch, "/scheduler/missing", "missing", `{"enabled":true}`))
	if missing.Code != http.StatusNotFound {
		t.Fatalf("PATCH of unknown task = %d, want %d", missing.Code, http.StatusNotFound)
	}

	queuedWhileDisabled := httptest.NewRecorder()
	server.handleSchedulerAPI(queuedWhileDisabled, schedulerAPIRequest(http.MethodPost, "/scheduler/cleanup/run", "cleanup", ""))
	if queuedWhileDisabled.Code != http.StatusConflict {
		t.Fatalf("disabled task run status = %d, want %d", queuedWhileDisabled.Code, http.StatusConflict)
	}

	enabled := httptest.NewRecorder()
	server.handleSchedulerAPI(enabled, schedulerAPIRequest(http.MethodPost, "/scheduler/cleanup/enable", "cleanup", ""))
	if enabled.Code != http.StatusOK || !strings.Contains(enabled.Body.String(), `"enabled":true`) {
		t.Fatalf("enable task = %d %s", enabled.Code, enabled.Body.String())
	}

	queued := httptest.NewRecorder()
	server.handleSchedulerAPI(queued, schedulerAPIRequest(http.MethodPost, "/scheduler/cleanup/run", "cleanup", ""))
	if queued.Code != http.StatusAccepted || !strings.Contains(queued.Body.String(), `"status":"queued"`) {
		t.Fatalf("run task = %d %s", queued.Code, queued.Body.String())
	}
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("queued task handler did not run")
	}

	disabled := httptest.NewRecorder()
	server.handleSchedulerAPI(disabled, schedulerAPIRequest(http.MethodPost, "/scheduler/cleanup/disable", "cleanup", ""))
	if disabled.Code != http.StatusOK || !strings.Contains(disabled.Body.String(), `"enabled":false`) {
		t.Fatalf("disable task = %d %s", disabled.Code, disabled.Body.String())
	}

	unknownAction := httptest.NewRecorder()
	server.handleSchedulerAPI(unknownAction, schedulerAPIRequest(http.MethodPost, "/scheduler/cleanup/unknown", "cleanup", ""))
	if unknownAction.Code != http.StatusMethodNotAllowed {
		t.Fatalf("unknown scheduler action = %d, want %d", unknownAction.Code, http.StatusMethodNotAllowed)
	}
}

func TestHandleSchedulerAPIHistoryReportsStorageResults(t *testing.T) {
	server := minimalServer()
	schedulerInstance, err := scheduler.New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(schedulerInstance.Stop)
	if err := schedulerInstance.AddTask(&scheduler.Task{ID: "cleanup", Schedule: "@hourly", Handler: func(context.Context) error { return nil }, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	server.Scheduler = schedulerInstance

	noPersistence := httptest.NewRecorder()
	server.handleSchedulerAPI(noPersistence, schedulerAPIRequest(http.MethodGet, "/scheduler/cleanup/history", "cleanup", ""))
	if noPersistence.Code != http.StatusInternalServerError {
		t.Fatalf("history without persistence = %d, want %d", noPersistence.Code, http.StatusInternalServerError)
	}

	persistence := &schedulerCoveragePersistence{}
	if err := schedulerInstance.SetPersistence(context.Background(), persistence); err == nil {
		// Scheduler requires persistence to be set before task registration; this assertion guards against an invalid setup.
		t.Fatal("SetPersistence accepted persistence after task registration")
	}

	other, err := scheduler.New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Stop)
	if err := other.SetPersistence(context.Background(), persistence); err != nil {
		t.Fatal(err)
	}
	if err := other.AddTask(&scheduler.Task{ID: "cleanup", Schedule: "@hourly", Handler: func(context.Context) error { return nil }, Enabled: false}); err != nil {
		t.Fatal(err)
	}
	server.Scheduler = other

	failed := httptest.NewRecorder()
	persistence.historyErr = errors.New("history store offline")
	server.handleSchedulerAPI(failed, schedulerAPIRequest(http.MethodGet, "/scheduler/cleanup/history", "cleanup", ""))
	if failed.Code != http.StatusInternalServerError || strings.Contains(failed.Body.String(), "history store offline") {
		t.Fatalf("history storage failure = %d %s", failed.Code, failed.Body.String())
	}

	persistence.historyErr = nil
	persistence.records = []scheduler.RunRecord{{TaskID: "cleanup", Status: "success", StartedAt: time.Now().UTC()}}
	listed := httptest.NewRecorder()
	server.handleSchedulerAPI(listed, schedulerAPIRequest(http.MethodGet, "/scheduler/cleanup/history", "cleanup", ""))
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"Status":"success"`) {
		t.Fatalf("scheduler history = %d %s", listed.Code, listed.Body.String())
	}
}

type schedulerCoveragePersistence struct {
	historyErr error
	records    []scheduler.RunRecord
}

func (*schedulerCoveragePersistence) LoadTasks(context.Context) ([]scheduler.PersistedTask, error) {
	return nil, nil
}

func (*schedulerCoveragePersistence) SaveTask(context.Context, scheduler.PersistedTask) error {
	return nil
}

func (*schedulerCoveragePersistence) DeleteTask(context.Context, string) error {
	return nil
}

func (*schedulerCoveragePersistence) BeginRun(context.Context, string, time.Time) (string, error) {
	return "run", nil
}

func (*schedulerCoveragePersistence) FinishRun(context.Context, string, string, string, time.Time, int64) error {
	return nil
}

func (p *schedulerCoveragePersistence) ListHistory(_ context.Context, _ string, limit int) ([]scheduler.RunRecord, error) {
	if p.historyErr != nil {
		return nil, p.historyErr
	}
	if limit != 100 {
		return nil, errors.New("unexpected history limit")
	}
	return p.records, nil
}

func schedulerAPIRequest(method, path, id, body string) *http.Request {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if id == "" {
		return request
	}
	route := chi.NewRouteContext()
	route.URLParams.Add("id", id)
	return request.WithContext(context.WithValue(request.Context(), chi.RouteCtxKey, route))
}
