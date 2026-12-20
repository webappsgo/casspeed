package scheduler

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGlobalTaskLockPreventsConcurrentNodeExecution(t *testing.T) {
	persistence := newClusterLockTestPersistence()
	first, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Stop()
	second, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Stop()
	if err := first.SetPersistence(context.Background(), persistence); err != nil {
		t.Fatal(err)
	}
	if err := second.SetPersistence(context.Background(), persistence); err != nil {
		t.Fatal(err)
	}
	if err := first.SetClusterExecution(true, "node-1"); err != nil {
		t.Fatal(err)
	}
	if err := second.SetClusterExecution(true, "node-2"); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var executions atomic.Int32
	globalTask := func() *Task {
		return &Task{ID: "privacy_request_worker", TaskType: "global", Enabled: true, Schedule: "@hourly", Handler: func(context.Context) error {
			executions.Add(1)
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			return nil
		}}
	}
	if err := first.AddTask(globalTask()); err != nil {
		t.Fatal(err)
	}
	if err := second.AddTask(globalTask()); err != nil {
		t.Fatal(err)
	}
	firstDone := make(chan struct{})
	go func() {
		first.runTask(first.tasks["privacy_request_worker"])
		close(firstDone)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("first node did not start the global task")
	}
	second.runTask(second.tasks["privacy_request_worker"])
	if executions.Load() != 1 {
		t.Fatalf("global task executions while lock held = %d, want 1", executions.Load())
	}
	close(release)
	select {
	case <-firstDone:
	case <-time.After(time.Second):
		t.Fatal("first node did not release the global task")
	}
	second.runTask(second.tasks["privacy_request_worker"])
	if executions.Load() != 2 {
		t.Fatalf("global task executions after lock release = %d, want 2", executions.Load())
	}
	if got := second.tasks["privacy_request_worker"].LastStatus; got != "success" {
		t.Fatalf("second node status after acquiring released lock = %q, want success", got)
	}
}

func TestTaskOwnershipGuardSkipsNonPrimaryWithoutRunningHandler(t *testing.T) {
	instance, err := New("UTC")
	if err != nil {
		t.Fatal(err)
	}
	defer instance.Stop()
	if err := instance.SetClusterExecution(true, "node-secondary"); err != nil {
		t.Fatal(err)
	}
	var executions atomic.Int32
	if err := instance.AddTask(&Task{
		ID: "cluster-wide", TaskType: "global", Enabled: true, Schedule: "@hourly",
		ShouldRun: func(context.Context) (bool, string, error) {
			return false, "cluster-wide scheduled tasks run only on the elected primary", nil
		},
		Handler: func(context.Context) error {
			executions.Add(1)
			return nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	instance.runTask(instance.tasks["cluster-wide"])
	if got := executions.Load(); got != 0 {
		t.Fatalf("non-primary task executions = %d, want 0", got)
	}
	if task := instance.tasks["cluster-wide"]; task.Running || task.LastStatus != "skipped" || task.LastError != "cluster-wide scheduled tasks run only on the elected primary" {
		t.Fatalf("non-primary task state = running:%t status:%q error:%q", task.Running, task.LastStatus, task.LastError)
	}
}

func TestLocalTaskUsesNodeSpecificPersistentRows(t *testing.T) {
	persistence := newClusterLockTestPersistence()
	persistence.tasks["backup_daily"] = PersistedTask{ID: "backup_daily", Name: "Daily backup", TaskType: "global", Enabled: true, Schedule: "@daily"}
	for _, nodeID := range []string{"node-1", "node-2"} {
		instance, err := New("UTC")
		if err != nil {
			t.Fatal(err)
		}
		if err := instance.SetPersistence(context.Background(), persistence); err != nil {
			t.Fatal(err)
		}
		if err := instance.SetClusterExecution(true, nodeID); err != nil {
			t.Fatal(err)
		}
		if err := instance.AddTask(&Task{ID: "backup_daily", TaskType: "local", Enabled: true, Schedule: "@daily", Handler: func(context.Context) error { return nil }}); err != nil {
			t.Fatal(err)
		}
		instance.Stop()
	}
	if _, exists := persistence.tasks["backup_daily@node-1"]; !exists {
		t.Fatal("first node local task row is missing")
	}
	if _, exists := persistence.tasks["backup_daily@node-2"]; !exists {
		t.Fatal("second node local task row is missing")
	}
	if _, exists := persistence.tasks["backup_daily"]; exists {
		t.Fatal("legacy shared backup row was not migrated to node-specific rows")
	}
}

type clusterLockTestPersistence struct {
	mu      sync.Mutex
	tasks   map[string]PersistedTask
	locks   map[string]testTaskLock
	history map[string]RunRecord
	nextID  int
}

type testTaskLock struct {
	owner   string
	expires time.Time
}

func newClusterLockTestPersistence() *clusterLockTestPersistence {
	return &clusterLockTestPersistence{tasks: make(map[string]PersistedTask), locks: make(map[string]testTaskLock), history: make(map[string]RunRecord)}
}

func (p *clusterLockTestPersistence) LoadTasks(context.Context) ([]PersistedTask, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tasks := make([]PersistedTask, 0, len(p.tasks))
	for _, task := range p.tasks {
		tasks = append(tasks, task)
	}
	return tasks, nil
}

func (p *clusterLockTestPersistence) SaveTask(_ context.Context, task PersistedTask) error {
	p.mu.Lock()
	p.tasks[task.ID] = task
	p.mu.Unlock()
	return nil
}

func (p *clusterLockTestPersistence) DeleteTask(_ context.Context, id string) error {
	p.mu.Lock()
	delete(p.tasks, id)
	p.mu.Unlock()
	return nil
}

func (p *clusterLockTestPersistence) BeginRun(_ context.Context, taskID string, startedAt time.Time) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nextID++
	id := fmt.Sprint(p.nextID)
	p.history[id] = RunRecord{ID: id, TaskID: taskID, StartedAt: startedAt, Status: "running"}
	return id, nil
}

func (p *clusterLockTestPersistence) FinishRun(_ context.Context, id, status, errorMessage string, finishedAt time.Time, durationMS int64) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	entry, ok := p.history[id]
	if !ok {
		return errors.New("run not found")
	}
	entry.Status, entry.Error, entry.FinishedAt, entry.DurationMS = status, errorMessage, &finishedAt, durationMS
	p.history[id] = entry
	return nil
}

func (p *clusterLockTestPersistence) ListHistory(_ context.Context, taskID string, _ int) ([]RunRecord, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	records := make([]RunRecord, 0)
	for _, record := range p.history {
		if record.TaskID == taskID {
			records = append(records, record)
		}
	}
	return records, nil
}

func (p *clusterLockTestPersistence) AcquireTaskLock(_ context.Context, taskID, nodeID string, now time.Time, lease time.Duration) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if lock, exists := p.locks[taskID]; exists && now.Before(lock.expires) {
		return false, nil
	}
	p.locks[taskID] = testTaskLock{owner: nodeID, expires: now.Add(lease)}
	return true, nil
}

func (p *clusterLockTestPersistence) ReleaseTaskLock(_ context.Context, taskID, nodeID string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	lock, exists := p.locks[taskID]
	if !exists || lock.owner != nodeID {
		return errors.New("lock owner mismatch")
	}
	delete(p.locks, taskID)
	return nil
}
