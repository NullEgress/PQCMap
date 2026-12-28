//go:build unix

package safefile

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestReadRegularFileBoundedFIFONonBlocking(t *testing.T) {
	tmpDir := t.TempDir()
	fifoPath := filepath.Join(tmpDir, "hazard.fifo")
	if err := exec.Command("mkfifo", fifoPath).Run(); err != nil {
		t.Fatalf("mkfifo %q: %v", fifoPath, err)
	}
	info, err := os.Lstat(fifoPath)
	if err != nil {
		t.Fatalf("lstat FIFO: %v", err)
	}
	if info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("expected %q to have ModeNamedPipe, got %v", fifoPath, info.Mode())
	}

	type res struct {
		err     error
		elapsed time.Duration
	}
	ch := make(chan res, 1)
	go func() {
		start := time.Now()
		_, rerr := ReadRegularFileBounded(fifoPath, 64)
		ch <- res{err: rerr, elapsed: time.Since(start)}
	}()

	select {
	case got := <-ch:
		if got.err == nil {
			t.Fatal("expected FIFO target rejected")
		}
		if got.elapsed >= 500*time.Millisecond {
			t.Fatalf("FIFO rejection took %v; expected < 500ms", got.elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("ReadRegularFileBounded blocked on FIFO (>=500ms)")
	}
}
