package scheduler

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/casapps/casspeed/src/metrics"
)

// Task represents a scheduled task
type Task struct {
	ID            string
	persistenceID string
	Name          string
	TaskType      string
	Schedule      string
	Handler       func(context.Context) error
	ShouldRun     func(context.Context) (bool, string, error)
	ShouldRetry   func(error) bool
	Timeout       time.Duration
	Enabled       bool
	Running       bool
	LastRun       time.Time
	LastStatus    string
	LastError     string
	NextRun       time.Time
	RunCount      int
	FailCount     int
	RetryOnFail   bool
	RetryDelay    time.Duration
	MaxRetries    int
}

// PersistedTask is the scheduler state stored across process restarts.
type PersistedTask struct {
	ID          string
	Name        string
	TaskType    string
	Enabled     bool
	Schedule    string
	RetryOnFail bool
	RetryDelay  time.Duration
	LastRun     *time.Time
	NextRun     *time.Time
	LastStatus  string
	LastError   string
	RunCount    int
	FailCount   int
}

// RunRecord describes one persisted scheduler execution.
type RunRecord struct {
	ID         string
	TaskID     string
	StartedAt  time.Time
	FinishedAt *time.Time
	Status     string
	Error      string
	DurationMS int64
}

// Persistence stores scheduler configuration and execution history.
type Persistence interface {
	LoadTasks(context.Context) ([]PersistedTask, error)
	SaveTask(context.Context, PersistedTask) error
	DeleteTask(context.Context, string) error
	BeginRun(context.Context, string, time.Time) (string, error)
	FinishRun(context.Context, string, string, string, time.Time, int64) error
	ListHistory(context.Context, string, int) ([]RunRecord, error)
}

type ClusterLockPersistence interface {
	AcquireTaskLock(context.Context, string, string, time.Time, time.Duration) (bool, error)
	ReleaseTaskLock(context.Context, string, string) error
}

// TaskUpdate contains optional task settings that can be changed at runtime.
type TaskUpdate struct {
	Schedule    *string
	Enabled     *bool
	RetryOnFail *bool
	RetryDelay  *time.Duration
}

// Scheduler manages scheduled tasks with an in-process timer loop.
type Scheduler struct {
	tasks          map[string]*Task
	jobIDs         map[string]struct{}
	mu             sync.RWMutex
	timezone       *time.Location
	ctx            context.Context
	cancel         context.CancelFunc
	persistence    Persistence
	persistedTasks map[string]PersistedTask
	catchUpWindow  time.Duration
	runObserver    func(RunRecord)
	clusterMode    bool
	nodeID         string
	started        bool
	wake           chan struct{}
	logger         *log.Logger
}

// New creates a new Scheduler.
func New(timezone string) (*Scheduler, error) {
	return newWithLocation(timezone, time.LoadLocation, func(message string) { log.Printf("WARN: %s", message) })
}

func newWithLocation(timezone string, load func(string) (*time.Location, error), warn func(string)) (*Scheduler, error) {
	loc, err := load(timezone)
	if err != nil {
		if warn != nil {
			warn(fmt.Sprintf("invalid server.scheduler.timezone %q; using default America/New_York", timezone))
		}
		loc, err = load("America/New_York")
		if err != nil {
			if warn != nil {
				warn("default server.scheduler.timezone America/New_York is unavailable; using UTC")
			}
			loc = time.UTC
		}
	}

	ctx, cancel := context.WithCancel(context.Background())

	return &Scheduler{
		tasks:          make(map[string]*Task),
		jobIDs:         make(map[string]struct{}),
		persistedTasks: make(map[string]PersistedTask),
		timezone:       loc,
		ctx:            ctx,
		cancel:         cancel,
		catchUpWindow:  time.Hour,
		wake:           make(chan struct{}, 1),
	}, nil
}

// SetLogger directs scheduler diagnostics to the application's log file.
func (s *Scheduler) SetLogger(logger *log.Logger) {
	s.mu.Lock()
	s.logger = logger
	s.mu.Unlock()
}

func (s *Scheduler) logf(format string, values ...any) {
	s.mu.RLock()
	logger := s.logger
	s.mu.RUnlock()
	if logger != nil {
		logger.Printf(format, values...)
	}
}

// SetCatchUpWindow controls how old a missed task may be before it is skipped.
func (s *Scheduler) SetCatchUpWindow(window time.Duration) error {
	if window < 0 {
		return fmt.Errorf("catch-up window must not be negative")
	}
	s.mu.Lock()
	s.catchUpWindow = window
	s.mu.Unlock()
	return nil
}

// SetPersistence loads stored task state before task handlers are registered.
func (s *Scheduler) SetPersistence(ctx context.Context, persistence Persistence) error {
	if persistence == nil {
		return fmt.Errorf("scheduler persistence is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tasks) != 0 {
		return fmt.Errorf("scheduler persistence must be configured before adding tasks")
	}
	tasks, err := persistence.LoadTasks(ctx)
	if err != nil {
		return fmt.Errorf("loading scheduler state: %w", err)
	}
	s.persistence = persistence
	for _, task := range tasks {
		s.persistedTasks[task.ID] = task
	}
	return nil
}

func (s *Scheduler) SetClusterExecution(enabled bool, nodeID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.tasks) != 0 {
		return fmt.Errorf("cluster execution must be configured before adding tasks")
	}
	if enabled {
		if strings.TrimSpace(nodeID) == "" {
			return fmt.Errorf("cluster task execution requires a node ID")
		}
		if s.persistence != nil {
			if _, ok := s.persistence.(ClusterLockPersistence); !ok {
				return fmt.Errorf("scheduler persistence does not support cluster task locks")
			}
		}
	}
	s.clusterMode = enabled
	s.nodeID = strings.TrimSpace(nodeID)
	return nil
}

// History returns the most recent persisted executions for a task.
func (s *Scheduler) History(ctx context.Context, taskID string, limit int) ([]RunRecord, error) {
	s.mu.RLock()
	persistence := s.persistence
	if task := s.tasks[taskID]; task != nil && task.persistenceID != "" {
		taskID = task.persistenceID
	}
	s.mu.RUnlock()
	if persistence == nil {
		return nil, fmt.Errorf("scheduler persistence is unavailable")
	}
	return persistence.ListHistory(ctx, taskID, limit)
}

// SetRunObserver registers a callback invoked after each task result is persisted.
func (s *Scheduler) SetRunObserver(observer func(RunRecord)) {
	s.mu.Lock()
	s.runObserver = observer
	s.mu.Unlock()
}

// AddTask adds a task to the scheduler.
func (s *Scheduler) AddTask(task *Task) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if task == nil || task.ID == "" || task.Handler == nil {
		return fmt.Errorf("task ID and handler are required")
	}

	if _, exists := s.tasks[task.ID]; exists {
		return fmt.Errorf("task %s already exists", task.ID)
	}
	task = cloneTask(task)
	task.persistenceID = s.persistenceID(task.ID, task.TaskType)
	legacyLocalRow := ""
	persisted, hasPersisted := s.persistedTasks[task.persistenceID]
	if !hasPersisted && s.clusterMode && task.TaskType == "local" {
		if legacy, ok := s.persistedTasks[task.ID]; ok {
			persisted, hasPersisted = legacy, true
			legacyLocalRow = task.ID
		}
	}
	if hasPersisted {
		if task.Name == "" {
			task.Name = persisted.Name
		}
		if task.Name == "" {
			task.Name = persisted.ID
		}
		if persisted.TaskType != "" && legacyLocalRow == "" {
			task.TaskType = persisted.TaskType
		}
		if persisted.Schedule != "" {
			task.Schedule = persisted.Schedule
		}
		task.RetryOnFail = persisted.RetryOnFail
		if persisted.RetryDelay > 0 {
			task.RetryDelay = persisted.RetryDelay
		}
		task.Enabled = persisted.Enabled
		if persisted.LastRun != nil {
			task.LastRun = *persisted.LastRun
		}
		if persisted.NextRun != nil {
			task.NextRun = *persisted.NextRun
		}
		task.LastStatus = persisted.LastStatus
		task.LastError = persisted.LastError
		task.RunCount = persisted.RunCount
		task.FailCount = persisted.FailCount
	}

	if task.Enabled {
		if err := s.addJobLocked(task); err != nil {
			return err
		}
	}

	s.tasks[task.ID] = task
	if err := s.saveTask(task); err != nil {
		delete(s.jobIDs, task.ID)
		delete(s.tasks, task.ID)
		return fmt.Errorf("persisting task %s: %w", task.ID, err)
	}
	if legacyLocalRow != "" && s.persistence != nil {
		if err := s.persistence.DeleteTask(context.Background(), legacyLocalRow); err != nil {
			return fmt.Errorf("removing legacy scheduler row %s: %w", legacyLocalRow, err)
		}
	}
	delete(s.persistedTasks, task.persistenceID)
	if legacyLocalRow != "" {
		delete(s.persistedTasks, legacyLocalRow)
	}
	return nil
}

func (s *Scheduler) saveTask(task *Task) error {
	if s.persistence == nil {
		return nil
	}
	return s.persistence.SaveTask(context.Background(), persistedTask(task))
}

func persistedTask(task *Task) PersistedTask {
	id := task.persistenceID
	if id == "" {
		id = task.ID
	}
	state := PersistedTask{
		ID: id, Name: task.Name, TaskType: task.TaskType, Enabled: task.Enabled,
		Schedule: task.Schedule, RetryOnFail: task.RetryOnFail, RetryDelay: task.RetryDelay,
		LastStatus: task.LastStatus, LastError: task.LastError,
		RunCount: task.RunCount, FailCount: task.FailCount,
	}
	if !task.LastRun.IsZero() {
		lastRun := task.LastRun
		state.LastRun = &lastRun
	}
	if !task.NextRun.IsZero() {
		nextRun := task.NextRun
		state.NextRun = &nextRun
	}
	return state
}

func (s *Scheduler) persistenceID(taskID, taskType string) string {
	if s.clusterMode && taskType == "local" {
		return taskID + "@" + s.nodeID
	}
	return taskID
}

func (s *Scheduler) addJobLocked(task *Task) error {
	if _, err := nextScheduledTime(task.Schedule, time.Now(), s.timezone); err != nil {
		return fmt.Errorf("invalid schedule %s: %w", task.Schedule, err)
	}
	if task.NextRun.IsZero() {
		nextRun, err := nextScheduledTime(task.Schedule, time.Now(), s.timezone)
		if err != nil {
			return fmt.Errorf("invalid schedule %s: %w", task.Schedule, err)
		}
		task.NextRun = nextRun.UTC()
	}
	s.jobIDs[task.ID] = struct{}{}
	s.notifyLoop()
	return nil
}

// RemoveTask removes a task from the scheduler.
func (s *Scheduler) RemoveTask(taskID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, exists := s.tasks[taskID]
	if !exists {
		return fmt.Errorf("task %s not found", taskID)
	}
	if task.Running {
		return fmt.Errorf("task %s is running", taskID)
	}
	delete(s.jobIDs, taskID)
	if s.persistence != nil {
		persistedID := task.persistenceID
		if persistedID == "" {
			persistedID = task.ID
		}
		if err := s.persistence.DeleteTask(context.Background(), persistedID); err != nil {
			var restoreErr error
			if task.Enabled {
				restoreErr = s.addJobLocked(task)
			}
			return errors.Join(fmt.Errorf("removing persisted task %s: %w", taskID, err), restoreErr)
		}
	}

	delete(s.tasks, taskID)
	s.notifyLoop()
	return nil
}

// GetTask returns a task by ID.
func (s *Scheduler) GetTask(taskID string) (*Task, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	task, exists := s.tasks[taskID]
	if !exists {
		return nil, fmt.Errorf("task %s not found", taskID)
	}

	return cloneTask(task), nil
}

// GetAllTasks returns all registered tasks.
func (s *Scheduler) GetAllTasks() []*Task {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tasks := make([]*Task, 0, len(s.tasks))
	for _, task := range s.tasks {
		tasks = append(tasks, cloneTask(task))
	}
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].ID < tasks[j].ID })

	return tasks
}

func cloneTask(task *Task) *Task {
	if task == nil {
		return nil
	}
	copy := *task
	return &copy
}

// UpdateTask validates and atomically replaces a task's schedule and settings.
func (s *Scheduler) UpdateTask(taskID string, update TaskUpdate) (*Task, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	current, exists := s.tasks[taskID]
	if !exists {
		return nil, fmt.Errorf("task %s not found", taskID)
	}
	if current.Running {
		return nil, fmt.Errorf("task %s is running", taskID)
	}
	updated := cloneTask(current)
	if update.Schedule != nil {
		if *update.Schedule == "" {
			return nil, fmt.Errorf("schedule must not be empty")
		}
		updated.Schedule = *update.Schedule
	}
	if update.Enabled != nil {
		updated.Enabled = *update.Enabled
	}
	if update.RetryOnFail != nil {
		updated.RetryOnFail = *update.RetryOnFail
	}
	if update.RetryDelay != nil {
		if *update.RetryDelay < 0 {
			return nil, fmt.Errorf("retry delay must not be negative")
		}
		updated.RetryDelay = *update.RetryDelay
	}

	if _, err := nextScheduledTime(updated.Schedule, time.Now(), s.timezone); err != nil {
		return nil, fmt.Errorf("invalid schedule %s: %w", updated.Schedule, err)
	}
	delete(s.jobIDs, taskID)
	if updated.Enabled {
		if update.Schedule != nil || updated.NextRun.IsZero() {
			nextRun, err := nextScheduledTime(updated.Schedule, time.Now(), s.timezone)
			if err != nil {
				return nil, fmt.Errorf("invalid schedule %s: %w", updated.Schedule, err)
			}
			updated.NextRun = nextRun.UTC()
		}
		s.jobIDs[taskID] = struct{}{}
	} else {
		updated.NextRun = time.Time{}
	}
	s.tasks[taskID] = updated
	if err := s.saveTask(updated); err != nil {
		delete(s.jobIDs, taskID)
		s.tasks[taskID] = current
		if current.Enabled {
			if restoreErr := s.addJobLocked(current); restoreErr != nil {
				return nil, fmt.Errorf("persisting task %s: %v; restoring schedule: %w", taskID, err, restoreErr)
			}
		}
		return nil, fmt.Errorf("persisting task %s: %w", taskID, err)
	}
	s.notifyLoop()
	return cloneTask(updated), nil
}

// RunTaskNow triggers immediate execution of a task.
func (s *Scheduler) RunTaskNow(taskID string) error {
	s.mu.RLock()
	task, exists := s.tasks[taskID]
	s.mu.RUnlock()

	if !exists {
		return fmt.Errorf("task %s not found", taskID)
	}

	go s.runTask(task)
	return nil
}

// runTask executes a task handler with timeout and updates its status.
func (s *Scheduler) runTask(task *Task) {
	s.runTaskAttempt(task, false)
}

func (s *Scheduler) runTaskAttempt(task *Task, retry bool) {
	s.mu.Lock()
	if !task.Enabled || task.Running || s.tasks[task.ID] != task {
		s.mu.Unlock()
		return
	}
	if !retry {
		task.FailCount = 0
	}
	task.Running = true
	task.LastRun = time.Now().UTC()
	task.LastStatus = "running"
	startedAt := task.LastRun
	state := cloneTask(task)
	persistence := s.persistence
	clusterMode, nodeID := s.clusterMode, s.nodeID
	shouldRun := task.ShouldRun
	s.mu.Unlock()
	lockAcquired := false
	var taskErr error
	if shouldRun != nil {
		guardContext, cancel := context.WithTimeout(s.ctx, 10*time.Second)
		allowed, reason, guardErr := shouldRun(guardContext)
		cancel()
		if guardErr != nil {
			taskErr = fmt.Errorf("checking scheduled task ownership: %w", guardErr)
		} else if !allowed {
			if reason == "" {
				reason = "scheduled task is not assigned to this node"
			}
			s.completeClusterTaskSkip(task, startedAt, reason)
			return
		}
	}
	if clusterMode {
		lockStore, ok := persistence.(ClusterLockPersistence)
		if !ok {
			taskErr = errors.New("scheduler persistence does not support cluster task locks")
		} else {
			timeout := task.Timeout
			if timeout <= 0 {
				timeout = 5 * time.Minute
			}
			lease := timeout
			if timeout <= time.Duration(1<<62-1) {
				lease = timeout * 2
			}
			if lease < 10*time.Minute {
				lease = 10 * time.Minute
			}
			acquired, lockErr := lockStore.AcquireTaskLock(s.ctx, task.persistenceID, nodeID, startedAt, lease)
			if lockErr != nil {
				taskErr = lockErr
			} else if !acquired {
				s.completeClusterTaskSkip(task, startedAt, "cluster task lock is held by another node")
				return
			} else {
				lockAcquired = true
			}
		}
	}
	var historyID string
	if persistence != nil {
		var err error
		historyID, err = persistence.BeginRun(context.Background(), task.persistenceID, startedAt)
		if err != nil {
			s.logf("scheduler: could not persist start for task %s: %v", task.ID, err)
		}
		if err := persistence.SaveTask(context.Background(), persistedTask(state)); err != nil {
			s.logf("scheduler: could not persist running state for task %s: %v", task.ID, err)
		}
	}
	taskName := task.Name
	if taskName == "" {
		taskName = task.ID
	}
	metrics.SchedulerTaskStarted(taskName)

	timeout := task.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(s.ctx, timeout)
	defer cancel()
	started := startedAt
	defer func() {
		status := "success"
		if taskErr != nil {
			status = "error"
		}
		metrics.SchedulerTaskFinished(taskName)
		metrics.RecordScheduler(taskName, status, time.Since(started).Seconds())
	}()
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				taskErr = fmt.Errorf("task panicked: %v", recovered)
			}
		}()
		if taskErr == nil {
			taskErr = task.Handler(ctx)
		}
	}()
	if lockAcquired {
		if lockErr := persistence.(ClusterLockPersistence).ReleaseTaskLock(context.Background(), task.persistenceID, nodeID); lockErr != nil {
			taskErr = errors.Join(taskErr, lockErr)
		}
	}

	s.mu.Lock()
	if s.tasks[task.ID] != task {
		s.mu.Unlock()
		return
	}
	task.Running = false
	if taskErr != nil {
		task.LastStatus = "failed"
		task.LastError = taskErr.Error()
		task.FailCount++
		retry := task.RetryOnFail && task.FailCount < task.MaxRetries && (task.ShouldRetry == nil || task.ShouldRetry(taskErr))
		level := "WARN"
		if !retry {
			level = "ERROR"
		}
		finishedTask := cloneTask(task)
		s.mu.Unlock()
		s.logf("%s: task %s failed after %s: %v", level, task.ID, time.Since(started).Round(time.Millisecond), taskErr)
		s.persistRunResult(historyID, task.ID, "failed", taskErr.Error(), started, finishedTask)
		finished := time.Now().UTC()
		s.notifyRunObserver(RunRecord{ID: historyID, TaskID: task.ID, StartedAt: started, FinishedAt: &finished, Status: "failed", Error: taskErr.Error(), DurationMS: finished.Sub(started).Milliseconds()})
		if retry {
			go s.retryTask(task)
		}
		return
	} else {
		task.LastStatus = "success"
		task.LastError = ""
		task.RunCount++
		task.FailCount = 0
	}
	finishedTask := cloneTask(task)
	s.mu.Unlock()
	s.logf("DEBUG: task %s completed successfully in %s", task.ID, time.Since(started).Round(time.Millisecond))
	s.persistRunResult(historyID, task.ID, "success", "", started, finishedTask)
	finished := time.Now().UTC()
	s.notifyRunObserver(RunRecord{ID: historyID, TaskID: task.ID, StartedAt: started, FinishedAt: &finished, Status: "success", DurationMS: finished.Sub(started).Milliseconds()})
}

func (s *Scheduler) completeClusterTaskSkip(task *Task, scheduledAt time.Time, reason string) {
	s.mu.Lock()
	if s.tasks[task.ID] != task {
		s.mu.Unlock()
		return
	}
	task.Running = false
	task.LastStatus = "skipped"
	task.LastError = reason
	finished := time.Now().UTC()
	state := cloneTask(task)
	persistence := s.persistence
	s.mu.Unlock()
	if persistence != nil {
		historyID, err := persistence.BeginRun(context.Background(), task.persistenceID, scheduledAt)
		if err != nil {
			s.logf("scheduler: could not persist skipped run for task %s: %v", task.ID, err)
		} else if err := persistence.FinishRun(context.Background(), historyID, "skipped", state.LastError, finished, 0); err != nil {
			s.logf("scheduler: could not finish skipped run for task %s: %v", task.ID, err)
		}
		if err := persistence.SaveTask(context.Background(), persistedTask(state)); err != nil {
			s.logf("scheduler: could not persist skipped task %s: %v", task.ID, err)
		}
	}
	s.logf("DEBUG: task %s skipped: %s", task.ID, reason)
	s.notifyRunObserver(RunRecord{TaskID: task.persistenceID, StartedAt: scheduledAt, FinishedAt: &finished, Status: "skipped", Error: state.LastError})
}

func (s *Scheduler) notifyRunObserver(record RunRecord) {
	s.mu.RLock()
	observer := s.runObserver
	s.mu.RUnlock()
	if observer != nil {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.logf("scheduler: run observer panicked for task %s: %v", record.TaskID, recovered)
			}
		}()
		observer(record)
	}
}

func (s *Scheduler) persistRunResult(historyID, taskID, status, errorMessage string, started time.Time, task *Task) {
	if s.persistence == nil {
		return
	}
	finished := time.Now().UTC()
	if historyID != "" {
		if err := s.persistence.FinishRun(context.Background(), historyID, status, errorMessage, finished, finished.Sub(started).Milliseconds()); err != nil {
			s.logf("scheduler: could not persist result for task %s: %v", taskID, err)
		}
	}
	if err := s.saveTask(task); err != nil {
		s.logf("scheduler: could not persist task state for %s: %v", taskID, err)
	}
}

// retryTask retries a failed task after the configured delay.
func (s *Scheduler) retryTask(task *Task) {
	s.mu.RLock()
	if s.tasks[task.ID] != task || !task.Enabled {
		s.mu.RUnlock()
		return
	}
	retryDelay := task.RetryDelay
	if retryDelay <= 0 {
		retryDelay = 5 * time.Minute
	}
	attempt := task.FailCount - 1
	if attempt > 0 {
		for range min(attempt, 20) {
			if retryDelay > time.Duration(1<<63-1)/2 {
				break
			}
			retryDelay *= 2
		}
	}
	s.mu.RUnlock()
	timer := time.NewTimer(retryDelay)
	defer timer.Stop()
	select {
	case <-s.ctx.Done():
		return
	case <-timer.C:
	}
	s.mu.RLock()
	retry := s.tasks[task.ID] == task && task.Enabled && task.FailCount < task.MaxRetries
	s.mu.RUnlock()
	if retry {
		s.runTaskAttempt(task, true)
	}
}

// Start starts the scheduler.
func (s *Scheduler) Start() {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	now := time.Now().UTC()
	window := s.catchUpWindow
	type missedRun struct {
		task      *Task
		scheduled time.Time
	}
	var missed []missedRun
	var skipped []missedRun
	var rescheduled []*Task
	for _, task := range s.tasks {
		if !task.Enabled || task.NextRun.IsZero() || !task.NextRun.Before(now) {
			continue
		}
		if now.Sub(task.NextRun) <= window {
			missed = append(missed, missedRun{task: task, scheduled: task.NextRun})
			next, err := nextScheduledTime(task.Schedule, now, s.timezone)
			if err == nil {
				task.NextRun = next.UTC()
				rescheduled = append(rescheduled, cloneTask(task))
			}
		} else {
			scheduled := task.NextRun
			task.LastStatus = "skipped"
			task.LastError = "missed execution exceeded the catch-up window"
			next, err := nextScheduledTime(task.Schedule, now, s.timezone)
			if err == nil {
				task.NextRun = next.UTC()
				rescheduled = append(rescheduled, cloneTask(task))
			}
			skipped = append(skipped, missedRun{task: cloneTask(task), scheduled: scheduled})
		}
	}
	s.mu.Unlock()
	for _, task := range rescheduled {
		if err := s.saveTask(task); err != nil {
			s.logf("scheduler: could not persist catch-up state for task %s: %v", task.ID, err)
		}
	}
	sort.Slice(missed, func(i, j int) bool { return missed[i].scheduled.Before(missed[j].scheduled) })
	for _, run := range skipped {
		s.recordSkipped(run.task.ID, run.scheduled, now, run.task.LastError)
	}
	go s.runLoop()
	if len(missed) > 0 {
		go func() {
			for _, run := range missed {
				s.runTask(run.task)
			}
		}()
	}
}

func (s *Scheduler) notifyLoop() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Scheduler) runLoop() {
	for {
		wait := s.nextWait()
		timer := time.NewTimer(wait)
		select {
		case <-s.ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return
		case <-s.wake:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		case <-timer.C:
			s.dispatchDue()
		}
	}
}

func (s *Scheduler) nextWait() time.Duration {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	wait := 24 * time.Hour
	for taskID := range s.jobIDs {
		task := s.tasks[taskID]
		if task == nil || !task.Enabled || task.NextRun.IsZero() {
			continue
		}
		if remaining := task.NextRun.Sub(now); remaining < wait {
			wait = remaining
		}
	}
	if wait < 0 {
		return 0
	}
	return wait
}

func (s *Scheduler) dispatchDue() {
	now := time.Now()
	var due []*Task
	var changed []*Task
	s.mu.Lock()
	for taskID := range s.jobIDs {
		task := s.tasks[taskID]
		if task == nil || !task.Enabled || task.NextRun.IsZero() || task.NextRun.After(now) {
			continue
		}
		next, err := nextScheduledTime(task.Schedule, now, s.timezone)
		if err != nil {
			task.Enabled = false
			task.LastStatus = "failed"
			task.LastError = err.Error()
			delete(s.jobIDs, taskID)
			changed = append(changed, cloneTask(task))
			continue
		}
		task.NextRun = next.UTC()
		due = append(due, task)
		changed = append(changed, cloneTask(task))
	}
	s.mu.Unlock()
	for _, task := range changed {
		if task.LastStatus == "failed" {
			s.logf("scheduler: disabled task %s after schedule error: %s", task.ID, task.LastError)
		}
		if err := s.saveTask(task); err != nil {
			s.logf("scheduler: could not persist next run for task %s: %v", task.ID, err)
		}
	}
	for _, task := range due {
		go s.runTask(task)
	}
}

type cronField struct {
	values   map[int]struct{}
	wildcard bool
}

// ValidateSchedule reports whether a cron expression can be scheduled.
func ValidateSchedule(expression string) error {
	_, err := nextScheduledTime(expression, time.Now(), time.UTC)
	return err
}

func nextScheduledTime(expression string, after time.Time, location *time.Location) (time.Time, error) {
	if location == nil {
		location = time.UTC
	}
	expression = strings.TrimSpace(expression)
	if strings.HasPrefix(expression, "@every ") {
		interval, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(expression, "@every ")))
		if err != nil || interval < 10*time.Second {
			return time.Time{}, fmt.Errorf("@every interval must be at least 10 seconds")
		}
		return after.Add(interval), nil
	}
	aliases := map[string]string{
		"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *",
		"@monthly": "0 0 1 * *", "@weekly": "0 0 * * 0",
		"@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *",
	}
	if expanded, ok := aliases[expression]; ok {
		expression = expanded
	}
	parts := strings.Fields(expression)
	if len(parts) != 5 {
		return time.Time{}, fmt.Errorf("schedule must contain five cron fields")
	}
	monthNames := map[string]int{"JAN": 1, "FEB": 2, "MAR": 3, "APR": 4, "MAY": 5, "JUN": 6, "JUL": 7, "AUG": 8, "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12}
	weekdayNames := map[string]int{"SUN": 0, "MON": 1, "TUE": 2, "WED": 3, "THU": 4, "FRI": 5, "SAT": 6}
	minute, err := parseCronField(parts[0], 0, 59, nil)
	if err != nil {
		return time.Time{}, err
	}
	hour, err := parseCronField(parts[1], 0, 23, nil)
	if err != nil {
		return time.Time{}, err
	}
	day, err := parseCronField(parts[2], 1, 31, nil)
	if err != nil {
		return time.Time{}, err
	}
	month, err := parseCronField(parts[3], 1, 12, monthNames)
	if err != nil {
		return time.Time{}, err
	}
	weekday, err := parseCronField(parts[4], 0, 7, weekdayNames)
	if err != nil {
		return time.Time{}, err
	}
	if _, exists := weekday.values[7]; exists {
		weekday.values[0] = struct{}{}
		delete(weekday.values, 7)
	}
	localAfter := after.In(location)
	firstDay := time.Date(localAfter.Year(), localAfter.Month(), localAfter.Day(), 0, 0, 0, 0, location)
	hours := sortedCronValues(hour.values)
	minutes := sortedCronValues(minute.values)
	for dayOffset := 0; dayOffset < 366*8; dayOffset++ {
		date := firstDay.AddDate(0, 0, dayOffset)
		if _, ok := month.values[int(date.Month())]; !ok {
			continue
		}
		dayMatch := cronDayMatches(day, weekday, date)
		if !dayMatch {
			continue
		}
		for _, hourValue := range hours {
			for _, minuteValue := range minutes {
				candidate := cronWallTime(date, hourValue, minuteValue, location)
				if candidate.IsZero() || !candidate.After(localAfter) {
					continue
				}
				return candidate, nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("schedule has no occurrence in the next eight years")
}

func cronWallTime(date time.Time, hour, minute int, location *time.Location) time.Time {
	candidate := time.Date(date.Year(), date.Month(), date.Day(), hour, minute, 0, 0, location)
	local := candidate.In(location)
	if local.Year() == date.Year() && local.Month() == date.Month() && local.Day() == date.Day() && local.Hour() == hour && local.Minute() == minute {
		_, beforeOffset := candidate.Add(-4 * time.Hour).In(location).Zone()
		_, afterOffset := candidate.Add(4 * time.Hour).In(location).Zone()
		if beforeOffset == afterOffset {
			return candidate
		}
		first := candidate
		for probe := candidate.Add(-4 * time.Hour); probe.Before(candidate); probe = probe.Add(time.Minute) {
			wall := probe.In(location)
			if sameLocalDate(wall, date) && wall.Hour() == hour && wall.Minute() == minute {
				first = probe
				break
			}
		}
		return first
	}

	targetMinute := hour*60 + minute
	for probe := candidate.Add(-4 * time.Hour); !probe.After(candidate.Add(4 * time.Hour)); probe = probe.Add(time.Minute) {
		wall := probe.In(location)
		if sameLocalDate(wall, date) && wall.Hour()*60+wall.Minute() > targetMinute {
			return probe
		}
	}
	return time.Time{}
}

func sameLocalDate(left, right time.Time) bool {
	return left.Year() == right.Year() && left.Month() == right.Month() && left.Day() == right.Day()
}

func parseCronField(raw string, minimum, maximum int, names map[string]int) (cronField, error) {
	field := cronField{values: make(map[int]struct{}), wildcard: raw == "*" || raw == "?" || strings.HasPrefix(raw, "*/")}
	for _, segment := range strings.Split(strings.ToUpper(raw), ",") {
		if segment == "" {
			return cronField{}, fmt.Errorf("empty cron field component")
		}
		base, stepRaw, hasStep := strings.Cut(segment, "/")
		step := 1
		if hasStep {
			parsed, err := strconv.Atoi(stepRaw)
			if err != nil || parsed < 1 {
				return cronField{}, fmt.Errorf("invalid cron step %q", stepRaw)
			}
			step = parsed
		}
		start, end := minimum, maximum
		switch {
		case base == "*" || base == "?":
		case strings.Contains(base, "-"):
			left, right, _ := strings.Cut(base, "-")
			var err error
			start, err = cronValue(left, names)
			if err != nil {
				return cronField{}, err
			}
			end, err = cronValue(right, names)
			if err != nil {
				return cronField{}, err
			}
		case base != "":
			value, err := cronValue(base, names)
			if err != nil {
				return cronField{}, err
			}
			start, end = value, value
			if hasStep {
				end = maximum
			}
		default:
			return cronField{}, fmt.Errorf("invalid cron field %q", segment)
		}
		if start < minimum || end > maximum || start > end {
			return cronField{}, fmt.Errorf("cron field value out of range: %q", segment)
		}
		for value := start; value <= end; value += step {
			field.values[value] = struct{}{}
		}
	}
	if len(field.values) == 0 {
		return cronField{}, fmt.Errorf("cron field %q selects no values", raw)
	}
	return field, nil
}

func cronValue(raw string, names map[string]int) (int, error) {
	if value, ok := names[raw]; ok {
		return value, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid cron value %q", raw)
	}
	return value, nil
}

func cronDayMatches(day, weekday cronField, date time.Time) bool {
	dayMatch := containsCronValue(day.values, date.Day())
	weekdayMatch := containsCronValue(weekday.values, int(date.Weekday()))
	if day.wildcard && weekday.wildcard {
		return true
	}
	if day.wildcard {
		return weekdayMatch
	}
	if weekday.wildcard {
		return dayMatch
	}
	return dayMatch || weekdayMatch
}

func containsCronValue(values map[int]struct{}, value int) bool {
	_, ok := values[value]
	return ok
}

func sortedCronValues(values map[int]struct{}) []int {
	result := make([]int, 0, len(values))
	for value := range values {
		result = append(result, value)
	}
	sort.Ints(result)
	return result
}

func (s *Scheduler) recordSkipped(taskID string, scheduledAt, finishedAt time.Time, reason string) {
	if s.persistence == nil {
		return
	}
	historyID, err := s.persistence.BeginRun(context.Background(), taskID, scheduledAt)
	if err != nil {
		s.logf("scheduler: could not persist skipped run for task %s: %v", taskID, err)
		return
	}
	if err := s.persistence.FinishRun(context.Background(), historyID, "skipped", reason, finishedAt, 0); err != nil {
		s.logf("scheduler: could not finish skipped run for task %s: %v", taskID, err)
	}
	s.mu.Lock()
	if task, exists := s.tasks[taskID]; exists && task.LastStatus == "skipped" {
		_ = s.saveTask(task)
	}
	s.mu.Unlock()
}

// Started reports whether the scheduler has begun running.
func (s *Scheduler) Started() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.started
}

// Stop stops the scheduler gracefully.
func (s *Scheduler) Stop() {
	s.cancel()
}

// EnableTask enables a task by ID.
func (s *Scheduler) EnableTask(taskID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, exists := s.tasks[taskID]
	if !exists {
		return fmt.Errorf("task %s not found", taskID)
	}

	if task.Enabled {
		return nil
	}
	if err := s.addJobLocked(task); err != nil {
		return err
	}
	task.Enabled = true
	if err := s.saveTask(task); err != nil {
		task.Enabled = false
		task.NextRun = time.Time{}
		delete(s.jobIDs, taskID)
		return fmt.Errorf("persisting task %s: %w", taskID, err)
	}
	return nil
}

// DisableTask disables a task by ID.
func (s *Scheduler) DisableTask(taskID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	task, exists := s.tasks[taskID]
	if !exists {
		return fmt.Errorf("task %s not found", taskID)
	}

	if !task.Enabled {
		return nil
	}
	previousNextRun := task.NextRun
	task.Enabled = false
	task.NextRun = time.Time{}
	if err := s.saveTask(task); err != nil {
		task.Enabled = true
		task.NextRun = previousNextRun
		return fmt.Errorf("persisting task %s: %w", taskID, err)
	}
	delete(s.jobIDs, taskID)
	s.notifyLoop()
	return nil
}

// GetStatus returns a summary of scheduler state.
func (s *Scheduler) GetStatus() map[string]interface{} {
	s.mu.RLock()
	defer s.mu.RUnlock()

	taskStatuses := make([]map[string]interface{}, 0, len(s.tasks))
	for _, task := range s.tasks {
		taskStatuses = append(taskStatuses, map[string]interface{}{
			"id":          task.ID,
			"name":        task.Name,
			"enabled":     task.Enabled,
			"running":     task.Running,
			"last_run":    task.LastRun,
			"last_status": task.LastStatus,
			"last_error":  task.LastError,
			"next_run":    task.NextRun,
			"run_count":   task.RunCount,
			"fail_count":  task.FailCount,
		})
	}

	return map[string]interface{}{
		"timezone": s.timezone.String(),
		"tasks":    taskStatuses,
	}
}
