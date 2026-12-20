//go:build performance

package performance

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type capacityConnection struct {
	connection net.Conn
	reader     *bufio.Reader
}

func TestConnectionCapacity(t *testing.T) {
	if os.Getenv("CASPEED_CAPACITY_RUN") != "1" {
		t.Skip("set CASPEED_CAPACITY_RUN=1 to start the explicit connection-capacity acceptance run")
	}
	endpoint := strings.TrimSpace(os.Getenv("CASPEED_CAPACITY_URL"))
	if endpoint == "" {
		t.Fatal("CASPEED_CAPACITY_URL is required")
	}
	parsedURL, err := url.Parse(endpoint)
	if err != nil || parsedURL.Scheme != "http" || parsedURL.Host == "" || parsedURL.User != nil {
		t.Fatalf("CASPEED_CAPACITY_URL must be an absolute HTTP URL: %q", endpoint)
	}
	connections := 0
	if value := os.Getenv("CASPEED_CAPACITY_CONNECTIONS"); value != "" {
		connections, err = strconv.Atoi(value)
		if err != nil || connections < 1 {
			t.Fatal("CASPEED_CAPACITY_CONNECTIONS must be a positive integer")
		}
	} else {
		t.Fatal("CASPEED_CAPACITY_CONNECTIONS is required")
	}
	duration, err := time.ParseDuration(os.Getenv("CASPEED_CAPACITY_DURATION"))
	if err != nil || duration <= 0 {
		t.Fatal("CASPEED_CAPACITY_DURATION must be an explicitly selected positive duration")
	}
	idleTimeout := durationFromEnvironment(t, "CASPEED_CAPACITY_IDLE_TIMEOUT", 120*time.Second)
	requestInterval := durationFromEnvironment(t, "CASPEED_CAPACITY_REQUEST_INTERVAL", 30*time.Second)
	if requestInterval <= 0 || requestInterval >= idleTimeout/2 {
		t.Fatalf("request interval %s must be shorter than half the idle timeout %s", requestInterval, idleTimeout)
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	connectionsByID := make([]*capacityConnection, connections)
	requestLimit := 3
	requestSlots := make(chan struct{}, requestLimit)
	jobs := make(chan int)
	var opened atomic.Int64
	var openWorkers sync.WaitGroup
	var holdWorkers sync.WaitGroup
	var failureOnce sync.Once
	failures := make(chan error, 1)
	fail := func(err error) {
		if err == nil {
			return
		}
		failureOnce.Do(func() {
			failures <- err
			cancel()
		})
	}
	workerCount := requestLimit
	if workerCount < 16 {
		workerCount = 16
	}
	if workerCount > 512 {
		workerCount = 512
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	for range workerCount {
		openWorkers.Add(1)
		go func() {
			defer openWorkers.Done()
			for index := range jobs {
				select {
				case requestSlots <- struct{}{}:
				case <-ctx.Done():
					return
				}
				connection, dialErr := dialer.DialContext(ctx, "tcp", parsedURL.Host)
				if dialErr != nil {
					<-requestSlots
					fail(fmt.Errorf("open connection %d: %w", index+1, dialErr))
					return
				}
				trackedConnection := &capacityConnection{connection: connection, reader: bufio.NewReader(connection)}
				if requestErr := checkHealth(trackedConnection, parsedURL); requestErr != nil {
					_ = trackedConnection.connection.Close()
					<-requestSlots
					fail(fmt.Errorf("initial health request on connection %d: %w", index+1, requestErr))
					return
				}
				<-requestSlots
				connectionsByID[index] = trackedConnection
				opened.Add(1)
				holdWorkers.Add(1)
				go maintainConnection(ctx, holdWorkers.Done, trackedConnection, parsedURL, requestInterval, time.Duration(index%1000)*requestInterval/1000, requestSlots, fail)
			}
		}()
	}

	started := time.Now()
	for index := range connections {
		select {
		case jobs <- index:
		case <-ctx.Done():
			break
		}
		if ctx.Err() != nil {
			break
		}
		if (index+1)%10_000 == 0 {
			t.Logf("opened %d of %d connections", opened.Load(), connections)
		}
	}
	close(jobs)
	openWorkers.Wait()
	if err := firstFailure(failures); err != nil {
		closeCapacityConnections(connectionsByID)
		holdWorkers.Wait()
		t.Fatal(err)
	}
	if got := opened.Load(); got != int64(connections) {
		closeCapacityConnections(connectionsByID)
		holdWorkers.Wait()
		t.Fatalf("opened %d connections, want %d", got, connections)
	}
	barrierDirectory := strings.TrimSpace(os.Getenv("CASPEED_CAPACITY_BARRIER_DIR"))
	shard, err := strconv.Atoi(os.Getenv("CASPEED_CAPACITY_SHARD"))
	if barrierDirectory == "" || err != nil || shard < 0 {
		closeCapacityConnections(connectionsByID)
		holdWorkers.Wait()
		t.Fatal("CASPEED_CAPACITY_BARRIER_DIR and a nonnegative CASPEED_CAPACITY_SHARD are required")
	}
	readyFile := filepath.Join(barrierDirectory, fmt.Sprintf("READY.%d", shard))
	if err := os.WriteFile(readyFile, []byte("ready\n"), 0600); err != nil {
		cancel()
		closeCapacityConnections(connectionsByID)
		holdWorkers.Wait()
		t.Fatalf("signal capacity readiness: %v", err)
	}
	if err := waitForCapacityStart(ctx, barrierDirectory); err != nil {
		cancel()
		closeCapacityConnections(connectionsByID)
		holdWorkers.Wait()
		t.Fatal(err)
	}
	t.Logf("all %d HTTP/1.1 keep-alive connections passed their initial health request in %s; holding for %s", connections, time.Since(started).Round(time.Second), duration)
	deadline := time.NewTimer(duration)
	select {
	case <-deadline.C:
	case err := <-failures:
		deadline.Stop()
		cancel()
		closeCapacityConnections(connectionsByID)
		holdWorkers.Wait()
		t.Fatalf("connection failed during the hold period: %v", err)
	case <-ctx.Done():
		deadline.Stop()
		closeCapacityConnections(connectionsByID)
		holdWorkers.Wait()
		t.Fatal("capacity run was cancelled")
	}
	cancel()
	closeCapacityConnections(connectionsByID)
	holdWorkers.Wait()
	if err := firstFailure(failures); err != nil {
		t.Fatal(err)
	}
	t.Logf("capacity acceptance passed: %d connections held for %s", connections, duration)
}

func waitForCapacityStart(ctx context.Context, barrierDirectory string) error {
	timer := time.NewTicker(500 * time.Millisecond)
	defer timer.Stop()
	deadline := time.NewTimer(55 * time.Minute)
	defer deadline.Stop()
	startFile := filepath.Join(barrierDirectory, "START")
	for {
		if _, err := os.Stat(startFile); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read capacity start barrier: %w", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("timed out waiting for all capacity clients to reach the start barrier")
		case <-timer.C:
		}
	}
}

func durationFromEnvironment(t *testing.T, name string, fallback time.Duration) time.Duration {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		return fallback
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		t.Fatalf("%s must be a positive duration", name)
	}
	return duration
}

func maintainConnection(ctx context.Context, done func(), connection *capacityConnection, endpoint *url.URL, interval, initialDelay time.Duration, requestSlots chan struct{}, fail func(error)) {
	defer done()
	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			select {
			case requestSlots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			err := checkHealth(connection, endpoint)
			<-requestSlots
			if err != nil {
				fail(fmt.Errorf("keep-alive health request: %w", err))
				_ = connection.connection.Close()
				return
			}
		}
	}
}

func checkHealth(connection *capacityConnection, endpoint *url.URL) error {
	if err := connection.connection.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(connection.connection, "GET /server/healthz HTTP/1.1\r\nHost: %s\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n", endpoint.Host); err != nil {
		return err
	}
	response, err := http.ReadResponse(connection.reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		return err
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return fmt.Errorf("health endpoint returned %s", response.Status)
	}
	bodyBytes, copyErr := io.Copy(io.Discard, response.Body)
	closeErr := response.Body.Close()
	if err := errors.Join(copyErr, closeErr); err != nil {
		return err
	}
	if bodyBytes == 0 {
		return errors.New("health endpoint returned an empty body")
	}
	return connection.connection.SetDeadline(time.Time{})
}

func closeCapacityConnections(connections []*capacityConnection) {
	for _, connection := range connections {
		if connection != nil {
			_ = connection.connection.Close()
		}
	}
}

func firstFailure(failures <-chan error) error {
	select {
	case err := <-failures:
		return err
	default:
		return nil
	}
}
