//go:build linux

package i2p

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestI2PProcessOwnershipHelper(t *testing.T) {
	if os.Getenv("CASSPEED_I2P_PROCESS_HELPER") != "1" {
		return
	}
	for {
		time.Sleep(time.Minute)
	}
}

func TestLinuxProcessHelpers(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "i2p-data")
	command := exec.Command(os.Args[0], "-test.run=TestI2PProcessOwnershipHelper", "--", "--datadir", dataDir)
	command.Env = append(os.Environ(), "CASSPEED_I2P_PROCESS_HELPER=1")
	setParentDeathSignal(command)
	if command.SysProcAttr == nil || command.SysProcAttr.Pdeathsig != syscall.SIGTERM {
		t.Fatalf("parent death signal = %#v, want SIGTERM", command.SysProcAttr)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = command.Wait(); close(done) }()
	t.Cleanup(func() { stopProcess(command, done) })
	deadline := time.Now().Add(time.Second)
	for !isOwnedI2PD(command.Process.Pid, dataDir) && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !isOwnedI2PD(command.Process.Pid, dataDir) {
		_ = command.Process.Kill()
		<-done
		t.Fatal("helper process did not expose its owned i2pd data directory")
	}
	if !processAlive(command.Process.Pid) {
		t.Fatal("helper process exited before shutdown")
	}
	stopProcess(command, done)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("owned process did not stop after SIGTERM")
	}
	if isOwnedI2PD(os.Getpid(), dataDir) {
		t.Fatal("current test process was incorrectly identified as i2pd")
	}
	if isOwnedI2PD(-1, dataDir) {
		t.Fatal("negative PID was incorrectly identified as i2pd")
	}
	if processAlive(os.Getpid()) != true || processAlive(-1) {
		t.Fatal("processAlive returned an unexpected result")
	}
	if got := itoa(123); got != "123" {
		t.Fatalf("itoa(123) = %q", got)
	}
	if got := terminationSignal(); got != syscall.SIGTERM {
		t.Fatalf("terminationSignal() = %v, want SIGTERM", got)
	}
}

func TestReapStaleI2PDIgnoresInvalidAndForeignProcessIDs(t *testing.T) {
	pidPath := filepath.Join(t.TempDir(), "i2pd.pid")
	for _, content := range []string{"not-a-pid", "1", strings.TrimSpace(itoa(os.Getpid()))} {
		if err := os.WriteFile(pidPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		reapStaleI2PD(pidPath, t.TempDir())
		if _, err := os.Stat(pidPath); err != nil {
			t.Fatalf("reapStaleI2PD removed PID file %q: %v", content, err)
		}
	}
}
