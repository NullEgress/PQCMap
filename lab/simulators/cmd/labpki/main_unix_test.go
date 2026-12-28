//go:build unix

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRun_ExactModeTighteningAndUmask0077(t *testing.T) {
	t.Parallel()

	t.Run("tightens_preexisting_0755_subdirs", func(t *testing.T) {
		t.Parallel()
		outDir := t.TempDir()

		subdirs := []string{
			"certs",
			filepath.Join("certs", "dormant"),
			"cbom",
			"private",
			"ssh",
		}
		for _, sub := range subdirs {
			path := filepath.Join(outDir, sub)
			if err := os.MkdirAll(path, 0o755); err != nil {
				t.Fatalf("MkdirAll %q: %v", path, err)
			}
			if err := os.Chmod(path, 0o755); err != nil {
				t.Fatalf("Chmod %q to 0755: %v", path, err)
			}
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("Lstat %q: %v", path, err)
			}
			if info.Mode().Perm() != 0o755 {
				t.Fatalf("pre-condition: %q perm is 0%o, want 0755", path, info.Mode().Perm())
			}
		}

		if err := run(outDir); err != nil {
			t.Fatalf("run(%q) unexpected error: %v", outDir, err)
		}

		checkDirPerm := func(path string, expectedPerm os.FileMode) {
			t.Helper()
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("lstat %q: %v", path, err)
			}
			if !info.IsDir() {
				t.Fatalf("expected %q to be a real directory, mode=%v", path, info.Mode())
			}
			got := info.Mode().Perm()
			if got != expectedPerm {
				t.Fatalf("perm mismatch for %q: got 0%o, want 0%o", path, got, expectedPerm)
			}
		}

		checkDirPerm(filepath.Join(outDir, "certs"), 0o750)
		checkDirPerm(filepath.Join(outDir, "certs", "dormant"), 0o750)
		checkDirPerm(filepath.Join(outDir, "cbom"), 0o750)
		checkDirPerm(filepath.Join(outDir, "private"), 0o700)
		checkDirPerm(filepath.Join(outDir, "ssh"), 0o700)
	})

	t.Run("binary_under_umask_0077_enforces_exact_modes", func(t *testing.T) {
		t.Parallel()
		goBin := os.Getenv("GO_BIN")
		if goBin == "" {
			candidate := filepath.Join(runtime.GOROOT(), "bin", "go")
			if _, err := os.Stat(candidate); err == nil {
				goBin = candidate
			} else {
				goBin = "go"
			}
		}

		buildDir := t.TempDir()
		binOut := filepath.Join(buildDir, "labpki")
		buildCmd := exec.Command(goBin, "build", "-o", binOut, ".")
		buildCmd.Env = append(os.Environ(), "GOTOOLCHAIN=local")
		if out, err := buildCmd.CombinedOutput(); err != nil {
			t.Fatalf("go build labpki: %v\n%s", err, out)
		}

		umaskOutDir := filepath.Join(t.TempDir(), "umask_out")
		cmd := exec.Command("sh", "-c", `umask 0077 && exec "$1" --out "$2"`, "_", binOut, umaskOutDir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("run binary under umask 0077: %v\n%s", err, out)
		}

		checkDirPerm := func(path string, expectedPerm os.FileMode) {
			t.Helper()
			info, err := os.Lstat(path)
			if err != nil {
				t.Fatalf("lstat %q: %v", path, err)
			}
			if !info.IsDir() {
				t.Fatalf("expected %q to be a real directory, mode=%v", path, info.Mode())
			}
			got := info.Mode().Perm()
			if got != expectedPerm {
				t.Fatalf("perm mismatch for %q: got 0%o, want 0%o", path, got, expectedPerm)
			}
		}

		checkDirPerm(filepath.Join(umaskOutDir, "certs"), 0o750)
		checkDirPerm(filepath.Join(umaskOutDir, "certs", "dormant"), 0o750)
		checkDirPerm(filepath.Join(umaskOutDir, "cbom"), 0o750)
		checkDirPerm(filepath.Join(umaskOutDir, "private"), 0o700)
		checkDirPerm(filepath.Join(umaskOutDir, "ssh"), 0o700)
	})
}
