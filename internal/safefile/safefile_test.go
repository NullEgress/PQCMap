//go:build unix

package safefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestOpenRegularReadOnlyHardening(t *testing.T) {
	dir := t.TempDir()
	regPath := filepath.Join(dir, "regular.txt")
	const want = "example.com:443\n"
	if err := os.WriteFile(regPath, []byte(want), 0o600); err != nil {
		t.Fatal(err)
	}

	// Regular file must succeed and read cleanly.
	f, err := OpenRegularReadOnly(regPath)
	if err != nil {
		t.Fatalf("expected regular file accepted, got %v", err)
	}
	data, rerr := io.ReadAll(f)
	_ = f.Close()
	if rerr != nil || string(data) != want {
		t.Fatalf("unexpected regular file content %q err=%v", string(data), rerr)
	}

	// Symlink must be rejected immediately without following.
	linkPath := filepath.Join(dir, "link.txt")
	if err := os.Symlink(regPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenRegularReadOnly(linkPath); err == nil {
		_ = f.Close()
		t.Fatal("expected symlink rejected by O_NOFOLLOW")
	}

	// Directory must be rejected as non-regular file.
	if f, err := OpenRegularReadOnly(dir); err == nil {
		_ = f.Close()
		t.Fatal("expected directory rejected as non-regular file")
	}

	// FIFO (named pipe) with no writer must reject immediately (<500ms) without blocking.
	fifoPath := filepath.Join(dir, "targets.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("syscall.Mkfifo: %v", err)
	}
	type openRes struct {
		f       *os.File
		err     error
		elapsed time.Duration
	}
	resCh := make(chan openRes, 1)
	go func() {
		start := time.Now()
		ff, oerr := OpenRegularReadOnly(fifoPath)
		resCh <- openRes{f: ff, err: oerr, elapsed: time.Since(start)}
	}()

	select {
	case res := <-resCh:
		if res.err == nil {
			_ = res.f.Close()
			t.Fatal("expected FIFO rejected as non-regular file")
		}
		if res.elapsed >= 500*time.Millisecond {
			t.Fatalf("expected FIFO rejection in <500ms, took %v", res.elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("OpenRegularReadOnly blocked on FIFO (>=500ms)")
	}

	// R8C-P1-01: Component-wise ancestor-symlink rejection and physical ".." acceptance.
	victimSub := filepath.Join(dir, "victim", "sub")
	if err := os.MkdirAll(victimSub, 0o750); err != nil {
		t.Fatal(err)
	}
	victimTopFile := filepath.Join(dir, "victim", "secret.txt")
	if err := os.WriteFile(victimTopFile, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	victimSubFile := filepath.Join(victimSub, "ca.pem")
	if err := os.WriteFile(victimSubFile, []byte("CA_PEM"), 0o600); err != nil {
		t.Fatal(err)
	}

	workDir := filepath.Join(dir, "work")
	realDir := filepath.Join(workDir, "real")
	if err := os.MkdirAll(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	siblingFile := filepath.Join(workDir, "sibling.txt")
	if err := os.WriteFile(siblingFile, []byte("SIBLING_OK"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "victim"), filepath.Join(workDir, "link")); err != nil {
		t.Fatal(err)
	}

	for _, badPath := range []string{
		"",
		regPath + "/",
		workDir + "/link/secret.txt",
		workDir + "/link/sub/ca.pem",
		workDir + "/link/../sibling.txt",
		workDir + "/nonexistent/../sibling.txt",
		workDir + "/bad\x00name.txt",
	} {
		if ff, oerr := OpenRegularReadOnly(badPath); oerr == nil {
			_ = ff.Close()
			t.Fatalf("expected OpenRegularReadOnly(%q) rejected, got nil", badPath)
		}
	}

	// Real physical work/real/../sibling.txt must succeed (both absolute and relative).
	physAbs := workDir + "/real/../sibling.txt"
	pf, perr := OpenRegularReadOnly(physAbs)
	if perr != nil {
		t.Fatalf("expected physical parent traversal %q accepted, got %v", physAbs, perr)
	}
	pdata, prerr := io.ReadAll(pf)
	_ = pf.Close()
	if prerr != nil || string(pdata) != "SIBLING_OK" {
		t.Fatalf("unexpected physical sibling content %q err=%v", string(pdata), prerr)
	}

	t.Run("relative_ancestor_symlink_and_physical_dotdot", func(t *testing.T) {
		t.Chdir(dir)
		for _, relBad := range []string{
			"work/link/secret.txt",
			"work/link/sub/ca.pem",
			"work/link/../sibling.txt",
			"regular.txt/",
		} {
			if ff, oerr := OpenRegularReadOnly(relBad); oerr == nil {
				_ = ff.Close()
				t.Fatalf("expected relative OpenRegularReadOnly(%q) rejected, got nil", relBad)
			}
		}
		rf, rerr := OpenRegularReadOnly("work/real/../sibling.txt")
		if rerr != nil {
			t.Fatalf("expected relative work/real/../sibling.txt accepted, got %v", rerr)
		}
		rdata, rderr := io.ReadAll(rf)
		_ = rf.Close()
		if rderr != nil || string(rdata) != "SIBLING_OK" {
			t.Fatalf("unexpected relative physical sibling content %q err=%v", string(rdata), rderr)
		}
	})
}

func TestSyncDirAndWriteAtomicFileHardening(t *testing.T) {
	dir := t.TempDir()

	// SyncDir must succeed on a real directory.
	if err := SyncDir(dir); err != nil {
		t.Fatalf("expected SyncDir to succeed on real directory, got %v", err)
	}

	// SyncDir must reject a regular file.
	regFile := filepath.Join(dir, "notadir.txt")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SyncDir(regFile); err == nil {
		t.Fatal("expected SyncDir to reject regular file")
	}

	// SyncDir must reject a symlinked directory via O_NOFOLLOW.
	realSub := filepath.Join(dir, "real-sub")
	if err := os.Mkdir(realSub, 0o750); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link-sub")
	if err := os.Symlink(realSub, linkDir); err != nil {
		t.Fatal(err)
	}
	if err := SyncDir(linkDir); err == nil {
		t.Fatal("expected SyncDir to reject symlinked directory")
	}

	// WriteAtomicFile writes atomically with exact permissions and zero leftover temp files.
	outDir := filepath.Join(dir, "atomic")
	if err := os.Mkdir(outDir, 0o750); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(outDir, "output.jsonl")
	if err := WriteAtomicFile(target, 0o600, func(w io.Writer) error {
		_, err := w.Write([]byte("first\n"))
		return err
	}); err != nil {
		t.Fatalf("WriteAtomicFile initial write failed: %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != "first\n" {
		t.Fatalf("unexpected content %q err=%v", string(data), err)
	}
	fi, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected perm 0600, got %#o", fi.Mode().Perm())
	}

	// Atomic overwrite with new permissions leaves zero temp files.
	if err := WriteAtomicFile(target, 0o640, func(w io.Writer) error {
		_, err := w.Write([]byte("second\n"))
		return err
	}); err != nil {
		t.Fatalf("WriteAtomicFile overwrite failed: %v", err)
	}
	data, err = os.ReadFile(target)
	if err != nil || string(data) != "second\n" {
		t.Fatalf("unexpected overwritten content %q err=%v", string(data), err)
	}
	fi, err = os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o640 {
		t.Fatalf("expected perm 0640, got %#o", fi.Mode().Perm())
	}

	// Failing writeFn must propagate error, leave existing target untouched, and remove temp file.
	sentinel := errors.New("write failure sentinel")
	err = WriteAtomicFile(target, 0o600, func(w io.Writer) error {
		_, _ = w.Write([]byte("partial"))
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error propagated, got %v", err)
	}
	data, err = os.ReadFile(target)
	if err != nil || string(data) != "second\n" {
		t.Fatalf("failed WriteAtomicFile corrupted target: %q err=%v", string(data), err)
	}

	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".pqcmap-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file %q in %s", e.Name(), outDir)
		}
	}
	if len(entries) != 1 || entries[0].Name() != "output.jsonl" {
		t.Fatalf("expected only output.jsonl in %s, got %d entries", outDir, len(entries))
	}

	// WriteAtomicFile into a symlinked parent dir must fail BEFORE writing anything.
	if err := WriteAtomicFile(filepath.Join(linkDir, "via-symlink.txt"), 0o600, func(w io.Writer) error {
		_, werr := w.Write([]byte("payload"))
		return werr
	}); err == nil {
		t.Fatal("expected WriteAtomicFile to fail on symlinked parent directory")
	}
	subEntries, err := os.ReadDir(realSub)
	if err != nil {
		t.Fatal(err)
	}
	if len(subEntries) != 0 {
		t.Fatalf("expected zero files created inside realSub via symlinked parent, got %d", len(subEntries))
	}
}

func TestWriteAtomicFilePreWriteSymlinkAndLeafHardening(t *testing.T) {
	dir := t.TempDir()

	victimDir := filepath.Join(dir, "victim")
	if err := os.Mkdir(victimDir, 0o750); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(victimDir, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("KEEP"), 0o600); err != nil {
		t.Fatal(err)
	}

	linkDir := filepath.Join(dir, "link-victim")
	if err := os.Symlink(victimDir, linkDir); err != nil {
		t.Fatal(err)
	}

	realDir := filepath.Join(dir, "real")
	if err := os.Mkdir(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	leafLink := filepath.Join(realDir, "leaf-link.txt")
	if err := os.Symlink(secretPath, leafLink); err != nil {
		t.Fatal(err)
	}
	danglingLink := filepath.Join(realDir, "dangling-link.txt")
	if err := os.Symlink(filepath.Join(victimDir, "dangling.txt"), danglingLink); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(realDir, "subdir")
	if err := os.Mkdir(subDir, 0o750); err != nil {
		t.Fatal(err)
	}

	assertRejectedBeforeWrite := func(name, target string, wantErr error) {
		t.Helper()
		called := false
		err := WriteAtomicFile(target, 0o600, func(w io.Writer) error {
			called = true
			_, werr := w.Write([]byte("OVERWRITTEN"))
			return werr
		})
		if err == nil {
			t.Fatalf("%s: expected error for %q, got nil", name, target)
		}
		if wantErr != nil && !errors.Is(err, wantErr) {
			t.Fatalf("%s: expected error wrapping %v, got %v", name, wantErr, err)
		}
		if called {
			t.Fatalf("%s: writeFn must not be called when target/parent %q is rejected", name, target)
		}
	}

	assertRejectedBeforeWrite("symlink_parent_existing", filepath.Join(linkDir, "secret.txt"), nil)
	assertRejectedBeforeWrite("symlink_parent_new", filepath.Join(linkDir, "new.txt"), nil)
	assertRejectedBeforeWrite("symlink_parent_double_slash", linkDir+"//secret.txt", nil)
	assertRejectedBeforeWrite("symlink_parent_dot_segment", linkDir+"/./new.txt", nil)
	assertRejectedBeforeWrite("leaf_symlink_existing", leafLink, syscall.ELOOP)
	assertRejectedBeforeWrite("leaf_symlink_dangling", danglingLink, syscall.ELOOP)
	assertRejectedBeforeWrite("leaf_directory", subDir, syscall.EISDIR)
	assertRejectedBeforeWrite("empty_path", "", nil)
	assertRejectedBeforeWrite("trailing_slash", realDir+"/", nil)
	assertRejectedBeforeWrite("dot_leaf", realDir+"/.", nil)
	assertRejectedBeforeWrite("dotdot_leaf", realDir+"/..", nil)
	assertRejectedBeforeWrite("bare_dot", ".", nil)
	assertRejectedBeforeWrite("bare_dotdot", "..", nil)

	if err := WriteAtomicFile(filepath.Join(realDir, "nil-fn.txt"), 0o600, nil); err == nil {
		t.Fatal("expected error when writeFn is nil")
	}

	// FIFO parent directory must fail immediately (<500ms) without blocking.
	fifoPath := filepath.Join(dir, "parent.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("syscall.Mkfifo: %v", err)
	}
	fifoDone := make(chan error, 1)
	go func() {
		fifoDone <- WriteAtomicFile(filepath.Join(fifoPath, "out.txt"), 0o600, func(w io.Writer) error {
			_, werr := w.Write([]byte("nope"))
			return werr
		})
	}()
	select {
	case err := <-fifoDone:
		if err == nil {
			t.Fatal("expected WriteAtomicFile with FIFO parent to fail")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("WriteAtomicFile blocked on FIFO parent (>=500ms)")
	}

	// Victim file must remain completely untouched, new.txt/dangling.txt absent, zero .tmp files.
	got, err := os.ReadFile(secretPath)
	if err != nil || string(got) != "KEEP" {
		t.Fatalf("victimDir/secret.txt mutated: got %q err=%v", string(got), err)
	}
	if _, err := os.Lstat(filepath.Join(victimDir, "new.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected victimDir/new.txt absent, got err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(victimDir, "dangling.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected victimDir/dangling.txt absent, got err=%v", err)
	}
	lfi, err := os.Lstat(leafLink)
	if err != nil || lfi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected leafLink to remain a symlink, got mode=%v err=%v", lfi, err)
	}

	for _, checkDir := range []string{victimDir, realDir} {
		entries, rerr := os.ReadDir(checkDir)
		if rerr != nil {
			t.Fatal(rerr)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".pqcmap-") || strings.HasSuffix(e.Name(), ".tmp") {
				t.Fatalf("unexpected temp file %q in %s", e.Name(), checkDir)
			}
		}
	}
	victimEntries, err := os.ReadDir(victimDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(victimEntries) != 1 || victimEntries[0].Name() != "secret.txt" {
		t.Fatalf("expected only secret.txt in victimDir, got %d entries", len(victimEntries))
	}

	// Panic inside writeFn must clean up temp file without touching existing target.
	keepPath := filepath.Join(realDir, "keep.txt")
	if err := os.WriteFile(keepPath, []byte("STABLE"), 0o600); err != nil {
		t.Fatal(err)
	}
	panicked := false
	func() {
		defer func() {
			if r := recover(); r != nil {
				panicked = true
			}
		}()
		_ = WriteAtomicFile(keepPath, 0o600, func(w io.Writer) error {
			_, _ = w.Write([]byte("partial"))
			panic("simulated writeFn panic")
		})
	}()
	if !panicked {
		t.Fatal("expected writeFn panic to propagate")
	}
	got, err = os.ReadFile(keepPath)
	if err != nil || string(got) != "STABLE" {
		t.Fatalf("panic corrupted keep.txt: got %q err=%v", string(got), err)
	}
	realEntries, err := os.ReadDir(realDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range realEntries {
		if strings.HasPrefix(e.Name(), ".pqcmap-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file %q after panic in %s", e.Name(), realDir)
		}
	}
}

func TestSyncDirTrailingSlashDotAndFIFOHardening(t *testing.T) {
	dir := t.TempDir()

	realSub := filepath.Join(dir, "real-sub")
	if err := os.Mkdir(realSub, 0o750); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(dir, "link-sub")
	if err := os.Symlink(realSub, linkDir); err != nil {
		t.Fatal(err)
	}

	if err := SyncDir(""); err == nil {
		t.Fatal("expected SyncDir(\"\") to return error")
	}

	for _, symPath := range []string{
		linkDir,
		linkDir + "/",
		linkDir + "//",
		linkDir + "/.",
	} {
		if err := SyncDir(symPath); err == nil {
			t.Fatalf("expected SyncDir(%q) to reject symlinked directory", symPath)
		}
	}

	for _, okPath := range []string{
		realSub,
		realSub + "/",
		realSub + "/.",
	} {
		if err := SyncDir(okPath); err != nil {
			t.Fatalf("expected SyncDir(%q) to succeed on real directory, got %v", okPath, err)
		}
	}

	// SyncDir on a FIFO must fail immediately (<500ms) without blocking.
	fifoPath := filepath.Join(dir, "sync.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("syscall.Mkfifo: %v", err)
	}
	for _, p := range []string{fifoPath, fifoPath + "/"} {
		type syncRes struct {
			err     error
			elapsed time.Duration
		}
		resCh := make(chan syncRes, 1)
		go func(target string) {
			start := time.Now()
			serr := SyncDir(target)
			resCh <- syncRes{err: serr, elapsed: time.Since(start)}
		}(p)
		select {
		case res := <-resCh:
			if res.err == nil {
				t.Fatalf("expected SyncDir(%q) to reject FIFO", p)
			}
			if res.elapsed >= 500*time.Millisecond {
				t.Fatalf("expected SyncDir(%q) FIFO rejection in <500ms, took %v", p, res.elapsed)
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatalf("SyncDir(%q) blocked on FIFO (>=500ms)", p)
		}
	}
}

func TestComponentWiseDirTraversalAndMkdirAllNoFollow(t *testing.T) {
	base := t.TempDir()

	victimDir := filepath.Join(base, "victim")
	existingSub := filepath.Join(victimDir, "existing_sub")
	if err := os.MkdirAll(existingSub, 0o750); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(existingSub, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("KEEP"), 0o600); err != nil {
		t.Fatal(err)
	}

	workDir := filepath.Join(base, "work")
	if err := os.Mkdir(workDir, 0o750); err != nil {
		t.Fatal(err)
	}
	siblingPath := filepath.Join(workDir, "sibling.txt")
	if err := os.WriteFile(siblingPath, []byte("SIBLING_KEEP"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(workDir, "link")
	if err := os.Symlink(victimDir, linkPath); err != nil {
		t.Fatal(err)
	}
	danglingLink := filepath.Join(workDir, "dangling_link")
	if err := os.Symlink(filepath.Join(victimDir, "dangling_target"), danglingLink); err != nil {
		t.Fatal(err)
	}

	assertWriteRejected := func(name, target string) {
		t.Helper()
		called := false
		err := WriteAtomicFile(target, 0o600, func(w io.Writer) error {
			called = true
			_, werr := w.Write([]byte("PWNED"))
			return werr
		})
		if err == nil {
			t.Fatalf("%s: expected WriteAtomicFile(%q) to fail, got nil", name, target)
		}
		if called {
			t.Fatalf("%s: writeFn must not be invoked for rejected path %q", name, target)
		}
	}

	// Absolute attack paths (raw strings so filepath.Join never collapses "..").
	assertWriteRejected("abs_link_new_sub", workDir+"/link/new_sub/out.jsonl")
	assertWriteRejected("abs_link_existing_sub", workDir+"/link/existing_sub/secret.txt")
	assertWriteRejected("abs_link_dotdot_sibling", workDir+"/link/../sibling.txt")
	assertWriteRejected("abs_link_dotdot_new_sibling", workDir+"/link/../new_sibling.txt")
	assertWriteRejected("abs_nonexistent_dotdot_sibling", workDir+"/nonexistent/../sibling.txt")
	assertWriteRejected("abs_trailing_slash_dir", workDir+"/trailing_slash_dir/")
	assertWriteRejected("abs_new_dir_dot_leaf", workDir+"/new_dir/.")
	assertWriteRejected("abs_new_dir_dotdot_leaf", workDir+"/new_dir/..")
	assertWriteRejected("abs_dangling_link_new_sub", workDir+"/dangling_link/new_sub/out.jsonl")
	assertWriteRejected("abs_nul_dir", workDir+"/nul\x00dir/out.jsonl")
	assertWriteRejected("abs_nul_leaf", workDir+"/bad\x00leaf")

	// Relative attack paths from base directory.
	t.Run("relative_paths", func(t *testing.T) {
		t.Chdir(base)
		assertWriteRejected("rel_link_new_sub", "work/link/new_sub/out.jsonl")
		assertWriteRejected("rel_link_existing_sub", "work/link/existing_sub/secret.txt")
		assertWriteRejected("rel_link_dotdot_sibling", "work/link/../sibling.txt")
		assertWriteRejected("rel_trailing_slash_dir", "work/trailing_slash_dir/")
		assertWriteRejected("rel_nonexistent_dotdot", "work/nonexistent/../sibling.txt")
	})

	// MkdirAllNoFollow must fail closed without creating dirs through symlinks, "..", or files.
	for _, badDir := range []string{
		"",
		workDir + "/bad\x00dir",
		workDir + "/link",
		workDir + "/link/",
		workDir + "/link/sub_pki",
		workDir + "/link/..",
		workDir + "/nonexistent/..",
		workDir + "/dangling_link/sub",
		siblingPath,
		siblingPath + "/child",
	} {
		if err := MkdirAllNoFollow(badDir, 0o750); err == nil {
			t.Fatalf("expected MkdirAllNoFollow(%q) to fail, got nil", badDir)
		}
	}

	// SyncDir must never lexically collapse ".." across symlinks, missing dirs, or non-dirs.
	for _, badSync := range []string{
		workDir + "/link/..",
		workDir + "/link/existing_sub",
		workDir + "/link/existing_sub/..",
		workDir + "/nonexistent/..",
		siblingPath + "/..",
		workDir + "/bad\x00dir",
	} {
		if err := SyncDir(badSync); err == nil {
			t.Fatalf("expected SyncDir(%q) to fail, got nil", badSync)
		}
	}

	// Legitimate nested non-symlink directory creation + atomic write + physical ".." SyncDir succeed.
	nestedOut := filepath.Join(workDir, "fresh", "nested", "out.jsonl")
	if err := WriteAtomicFile(nestedOut, 0o600, func(w io.Writer) error {
		_, err := w.Write([]byte("{\"ok\":true}\n"))
		return err
	}); err != nil {
		t.Fatalf("expected WriteAtomicFile into new non-symlink nested dir to succeed, got %v", err)
	}
	gotOut, err := os.ReadFile(nestedOut)
	if err != nil || string(gotOut) != "{\"ok\":true}\n" {
		t.Fatalf("unexpected nestedOut content %q err=%v", string(gotOut), err)
	}
	if err := MkdirAllNoFollow(filepath.Join(workDir, "mk", "nested")+"/", 0o750); err != nil {
		t.Fatalf("expected MkdirAllNoFollow on real nested path to succeed, got %v", err)
	}
	if err := MkdirAllNoFollow(filepath.Join(workDir, "mk", "nested"), 0o750); err != nil {
		t.Fatalf("expected idempotent MkdirAllNoFollow to succeed, got %v", err)
	}
	if err := SyncDir(workDir + "/fresh/.."); err != nil {
		t.Fatalf("expected SyncDir on real physical parent traversal to succeed, got %v", err)
	}

	// Assert ZERO unwanted directories/files were created and victim/sibling stayed untouched.
	for _, absent := range []string{
		filepath.Join(victimDir, "new_sub"),
		filepath.Join(victimDir, "sub_pki"),
		filepath.Join(victimDir, "dangling_target"),
		filepath.Join(workDir, "new_sibling.txt"),
		filepath.Join(workDir, "nonexistent"),
		filepath.Join(workDir, "trailing_slash_dir"),
		filepath.Join(workDir, "new_dir"),
	} {
		if _, lerr := os.Lstat(absent); !errors.Is(lerr, os.ErrNotExist) {
			t.Fatalf("expected %q to remain absent, got err=%v", absent, lerr)
		}
	}
	if data, rerr := os.ReadFile(secretPath); rerr != nil || string(data) != "KEEP" {
		t.Fatalf("victim secret.txt mutated: got %q err=%v", string(data), rerr)
	}
	if data, rerr := os.ReadFile(siblingPath); rerr != nil || string(data) != "SIBLING_KEEP" {
		t.Fatalf("work sibling.txt mutated: got %q err=%v", string(data), rerr)
	}
	victimEntries, err := os.ReadDir(victimDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(victimEntries) != 1 || victimEntries[0].Name() != "existing_sub" {
		t.Fatalf("expected only existing_sub in victimDir, got %d entries", len(victimEntries))
	}
	for _, checkDir := range []string{victimDir, existingSub, workDir} {
		entries, rerr := os.ReadDir(checkDir)
		if rerr != nil {
			t.Fatal(rerr)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".pqcmap-") || strings.HasSuffix(e.Name(), ".tmp") {
				t.Fatalf("unexpected temp file %q in %s", e.Name(), checkDir)
			}
		}
	}
}

func TestReadRegularDirFilesHardeningUnix(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "certs")
	if err := os.Mkdir(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(base, "secret.pem")
	if err := os.WriteFile(outsideFile, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "01.pem"), []byte("ONE"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Unrelated non-matching subdir/symlink is ignored when exts filter excludes it.
	if err := os.Mkdir(filepath.Join(realDir, "ignored_subdir"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(realDir, "ignored.txt")); err != nil {
		t.Fatal(err)
	}

	files, err := ReadRegularDirFiles(realDir, []string{".pem", ".crt"}, 10, 1024)
	if err != nil {
		t.Fatalf("expected valid dir read to succeed, got %v", err)
	}
	if len(files) != 1 || files[0].Name != "01.pem" || string(files[0].Data) != "ONE" {
		t.Fatalf("unexpected files: %+v", files)
	}

	// Empty exts filter includes every entry, so symlink/subdir fails closed.
	if _, err := ReadRegularDirFiles(realDir, nil, 10, 1024); err == nil {
		t.Fatal("expected non-regular entries rejected when exts is empty")
	}

	// Symlinked directory itself must fail closed.
	linkDir := filepath.Join(base, "certs-link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularDirFiles(linkDir, []string{".pem"}, 10, 1024); err == nil {
		t.Fatal("expected symlinked directory rejected")
	}
	if _, err := ReadRegularDirFiles(linkDir+"/", []string{".pem"}, 10, 1024); err == nil {
		t.Fatal("expected symlinked directory with trailing slash rejected")
	}

	// Matching symlink entry inside real directory must fail closed (never silently skipped).
	symDir := filepath.Join(base, "with-sym")
	if err := os.Mkdir(symDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(symDir, "a.pem"), []byte("A"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(symDir, "b.pem")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularDirFiles(symDir, []string{".pem"}, 10, 1024); err == nil {
		t.Fatal("expected matching symlink entry inside dir to fail closed")
	}

	// Matching subdirectory named evil.pem must fail closed.
	subMatchDir := filepath.Join(base, "with-subdir-pem")
	if err := os.MkdirAll(filepath.Join(subMatchDir, "evil.pem"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRegularDirFiles(subMatchDir, []string{".pem"}, 10, 1024); err == nil {
		t.Fatal("expected matching subdirectory evil.pem to fail closed")
	}

	// Matching FIFO inside dir must fail closed immediately (<500ms) without blocking.
	fifoDir := filepath.Join(base, "with-fifo")
	if err := os.Mkdir(fifoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(fifoDir, "trap.crt"), 0o600); err != nil {
		t.Fatalf("syscall.Mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, ferr := ReadRegularDirFiles(fifoDir, []string{".pem", ".crt"}, 10, 1024)
		done <- ferr
	}()
	select {
	case ferr := <-done:
		if ferr == nil {
			t.Fatal("expected FIFO matching .crt to fail closed")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("ReadRegularDirFiles blocked on FIFO (>=500ms)")
	}
}
