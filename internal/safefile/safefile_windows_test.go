//go:build windows

package safefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestReadRegularDirFiles_ValidSortedCaseInsensitive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// Create files with mixed-case extensions plus unrelated file and subdirectory.
	if err := os.WriteFile(filepath.Join(dir, "b_cert.PEM"), []byte("PEM1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a_cert.crt"), []byte("CRT1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "c_cert.CER"), []byte("CER1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ignore.txt"), []byte("TXT"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "subdir", "nested.pem"), []byte("SUB"), 0o600); err != nil {
		t.Fatal(err)
	}

	files, err := ReadRegularDirFiles(dir, []string{".pem", ".crt", ".cer"}, 10, 1024)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(files) != 3 {
		t.Fatalf("expected 3 files, got %d: %+v", len(files), files)
	}
	if files[0].Name != "a_cert.crt" || string(files[0].Data) != "CRT1" ||
		files[1].Name != "b_cert.PEM" || string(files[1].Data) != "PEM1" ||
		files[2].Name != "c_cert.CER" || string(files[2].Data) != "CER1" {
		t.Fatalf("unexpected sorted files: %+v", files)
	}

	// Empty exts filter includes subdir and must fail closed.
	if _, err := ReadRegularDirFiles(dir, nil, 10, 1024); err == nil {
		t.Fatal("expected non-regular subdirectory rejected when exts is empty")
	}
}

func TestReadRegularDirFiles_SymlinkFailClosed(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(base, "outside.pem")
	if err := os.WriteFile(outsideFile, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "ok.pem"), []byte("OK"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Symlinked directory must fail closed (when host permits symlink creation).
	symlinkDir := filepath.Join(base, "symdir")
	if err := os.Symlink(realDir, symlinkDir); err == nil {
		if _, rerr := ReadRegularDirFiles(symlinkDir, []string{".pem"}, 10, 1024); rerr == nil {
			t.Fatal("expected error when reading from symlinked directory")
		}
	} else if !errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
		t.Fatalf("unexpected symlink dir error: %v", err)
	}

	// Symlinked matching file inside a real directory must fail closed.
	symFileDir := filepath.Join(base, "withsym")
	if err := os.Mkdir(symFileDir, 0o750); err != nil {
		t.Fatal(err)
	}
	symlinkFile := filepath.Join(symFileDir, "link.pem")
	if err := os.Symlink(outsideFile, symlinkFile); err == nil {
		if _, rerr := ReadRegularDirFiles(symFileDir, []string{".pem"}, 10, 1024); rerr == nil {
			t.Fatal("expected error when reading directory containing symlinked file")
		}
	} else if !errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
		t.Fatalf("unexpected symlink file error: %v", err)
	}
}

func TestReadRegularDirFiles_SubdirEvilPemRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	evilDir := filepath.Join(dir, "evil.pem")
	if err := os.Mkdir(evilDir, 0o750); err != nil {
		t.Fatal(err)
	}

	if _, err := ReadRegularDirFiles(dir, []string{".pem"}, 10, 1024); err == nil {
		t.Fatal("expected error when reading directory with subdir matching ext")
	}
}

func TestReadRegularDirFiles_NTFSADSRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	regFile := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(regFile, []byte("DATA"), 0o600); err != nil {
		t.Fatal(err)
	}

	// NTFS ADS ':' in directory path, directory segment, or target filename must fail closed.
	if _, err := ReadRegularDirFiles(dir+":stream", []string{".pem"}, 10, 1024); err == nil {
		t.Fatal("expected error for directory path containing NTFS ADS ':'")
	}
	if _, err := ReadRegularDirFiles(filepath.Join(dir, "sub:ads"), []string{".pem"}, 10, 1024); err == nil {
		t.Fatal("expected error for directory segment containing NTFS ADS ':'")
	}
	if f, err := OpenRegularReadOnly(regFile + ":stream"); err == nil {
		_ = f.Close()
		t.Fatal("expected OpenRegularReadOnly to reject NTFS ADS ':'")
	}
}

func TestReadRegularDirFiles_MaxFilesAndTotalBytes(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	for i := range 5 {
		name := filepath.Join(dir, fmt.Sprintf("cert%d.PEM", i))
		if err := os.WriteFile(name, []byte("DATA"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// Invalid caps must fail closed.
	if _, err := ReadRegularDirFiles(dir, []string{".pem"}, 0, 1024); err == nil {
		t.Fatal("expected error for maxFiles <= 0")
	}
	if _, err := ReadRegularDirFiles(dir, []string{".pem"}, 10, 0); err == nil {
		t.Fatal("expected error for maxTotalBytes <= 0")
	}

	// Exceeding maxFiles must fail closed.
	if _, err := ReadRegularDirFiles(dir, []string{".pem"}, 3, 1024); err == nil {
		t.Fatal("expected error when exceeding maxFiles")
	}

	// Cumulative maxTotalBytes cap (5 files * 4 bytes = 20 bytes > 10 bytes) must fail closed.
	if _, err := ReadRegularDirFiles(dir, []string{".pem"}, 10, 10); err == nil {
		t.Fatal("expected error when exceeding maxTotalBytes")
	}

	// Exact boundary (5 files, 20 bytes) must succeed.
	files, err := ReadRegularDirFiles(dir, []string{".pem"}, 5, 20)
	if err != nil || len(files) != 5 {
		t.Fatalf("expected exact boundary read to succeed, got len=%d err=%v", len(files), err)
	}
}

func TestReadRegularDirFiles_DirHOpenWithoutShareDelete(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	dir := filepath.Join(base, "pinned")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	filePath := filepath.Join(dir, "cert.PEM")
	if err := os.WriteFile(filePath, []byte("DATA"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Open the directory handle without FILE_SHARE_DELETE (matching ReadRegularDirFiles).
	dirH, _, err := openDirNoFollowWithShare(dir, false, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(dirH) }()

	// Renaming the pinned directory while dirH is open must fail.
	movedDir := filepath.Join(base, "moved")
	if err := os.Rename(dir, movedDir); err == nil {
		t.Fatal("expected rename to fail when dir is open without FILE_SHARE_DELETE")
	}

	// Verify finalPathByHandle returns the canonical path matching child final path.
	dirFinal, err := finalPathByHandle(dirH)
	if err != nil || dirFinal == "" {
		t.Fatalf("finalPathByHandle(dirH) = %q, err=%v", dirFinal, err)
	}
	childPtr, err := windows.UTF16PtrFromString(joinWindowsSegment(dirFinal, "cert.PEM"))
	if err != nil {
		t.Fatal(err)
	}
	childH, err := windows.CreateFile(
		childPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(childH) }()
	childFinal, err := finalPathByHandle(childH)
	if err != nil {
		t.Fatal(err)
	}
	wantChild := joinWindowsSegment(dirFinal, "cert.PEM")
	if !strings.EqualFold(childFinal, wantChild) {
		t.Fatalf("child final path = %q, want %q", childFinal, wantChild)
	}
}

func TestOpenDirNoFollowWithShare_CanonicalFinalPathAndParentTraversal(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	deepDir := filepath.Join(base, "alpha", "beta", "gamma")
	siblingDir := filepath.Join(base, "alpha", "sibling")
	if err := os.MkdirAll(deepDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siblingDir, 0o750); err != nil {
		t.Fatal(err)
	}

	const noShareDelete uint32 = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE

	// Multi-segment traversal returns canonical \\?\ final path and pins final directory.
	dirH, gotFinal, err := openDirNoFollowWithShare(deepDir, false, noShareDelete)
	if err != nil {
		t.Fatalf("openDirNoFollowWithShare(%q): %v", deepDir, err)
	}
	if !strings.HasPrefix(gotFinal, `\\?\`) {
		_ = windows.CloseHandle(dirH)
		t.Fatalf("expected canonical \\\\?\\ final path, got %q", gotFinal)
	}
	handleFinal, err := finalPathByHandle(dirH)
	if err != nil {
		_ = windows.CloseHandle(dirH)
		t.Fatalf("finalPathByHandle(dirH): %v", err)
	}
	if !sameWindowsFinalPath(gotFinal, handleFinal) {
		_ = windows.CloseHandle(dirH)
		t.Fatalf("returned final path %q != handle final path %q", gotFinal, handleFinal)
	}
	if err := os.Rename(deepDir, filepath.Join(base, "alpha", "beta", "gamma_moved")); err == nil {
		_ = windows.CloseHandle(dirH)
		t.Fatal("expected rename of pinned leaf directory to fail without FILE_SHARE_DELETE")
	}
	if err := windows.CloseHandle(dirH); err != nil {
		t.Fatal(err)
	}

	// Physical ".." traversal computes parent of canonical \\?\ path (never appends \.. onto \\?\).
	// Use raw backslash concatenation (not filepath.Join, which lexically cleans "..").
	dotDotPath := deepDir + `\..\..\sibling`
	sibH, sibFinal, err := openDirNoFollowWithShare(dotDotPath, false, noShareDelete)
	if err != nil {
		t.Fatalf("openDirNoFollowWithShare(%q) with physical .. failed: %v", dotDotPath, err)
	}
	expectedSibH, expectedSibFinal, err := openDirNoFollowWithShare(siblingDir, false, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		_ = windows.CloseHandle(sibH)
		t.Fatal(err)
	}
	_ = windows.CloseHandle(expectedSibH)
	if !strings.HasPrefix(sibFinal, `\\?\`) || !sameWindowsFinalPath(sibFinal, expectedSibFinal) {
		_ = windows.CloseHandle(sibH)
		t.Fatalf("physical .. resolved to %q, want %q", sibFinal, expectedSibFinal)
	}
	if err := os.Rename(siblingDir, filepath.Join(base, "alpha", "sibling_moved")); err == nil {
		_ = windows.CloseHandle(sibH)
		t.Fatal("expected rename of physical .. target dir to fail while pinned")
	}
	_ = windows.CloseHandle(sibH)

	// Volume root ".." stays cleanly at the canonical volume root.
	if vol := filepath.VolumeName(base); len(vol) == 2 && vol[1] == ':' {
		rootH, rootFinal, rerr := openDirNoFollowWithShare(vol+`\..`, false, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
		if rerr != nil {
			t.Fatalf("openDirNoFollowWithShare(%q) at volume root failed: %v", vol+`\..`, rerr)
		}
		_ = windows.CloseHandle(rootH)
		wantRoot := `\\?\` + vol + `\`
		if !sameWindowsFinalPath(rootFinal, wantRoot) {
			t.Fatalf("volume root .. resolved to %q, want %q", rootFinal, wantRoot)
		}
	}

	// create=true must still reject ".." before creating anything (raw uncleaned path).
	if h, _, cerr := openDirNoFollowWithShare(base+`\alpha\..\forbidden`, true, noShareDelete); cerr == nil {
		_ = windows.CloseHandle(h)
		t.Fatal("expected create=true to reject .. segment")
	}
	if _, statErr := os.Stat(filepath.Join(base, "forbidden")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected forbidden directory not created, statErr=%v", statErr)
	}

	// create=true multi-segment creation returns canonical \\?\ final path and pins leaf.
	createdDir := filepath.Join(base, "created", "nested", "leaf")
	crH, crFinal, err := openDirNoFollowWithShare(createdDir, true, noShareDelete)
	if err != nil {
		t.Fatalf("openDirNoFollowWithShare(create=true) failed: %v", err)
	}
	if !strings.HasPrefix(crFinal, `\\?\`) {
		_ = windows.CloseHandle(crH)
		t.Fatalf("expected canonical \\\\?\\ final path on create, got %q", crFinal)
	}
	if err := os.Rename(createdDir, filepath.Join(base, "created", "nested", "leaf_moved")); err == nil {
		_ = windows.CloseHandle(crH)
		t.Fatal("expected rename of newly created pinned directory to fail")
	}
	_ = windows.CloseHandle(crH)

	// Symlink directory followed by ".." must fail closed (never lexically collapsed).
	symAlpha := filepath.Join(base, "sym_alpha")
	if err := os.Symlink(filepath.Join(base, "alpha"), symAlpha); err == nil {
		if h, _, serr := openDirNoFollowWithShare(symAlpha+`\..\alpha`, false, noShareDelete); serr == nil {
			_ = windows.CloseHandle(h)
			t.Fatal("expected symlink segment preceding .. to be rejected")
		}
	} else if !errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
		t.Fatalf("unexpected symlink dir error: %v", err)
	}
}

func TestVerifyWindowsFinalPathContinuity_RejectsMismatches(t *testing.T) {
	t.Parallel()

	// Valid parent/child relationships (including case-insensitive, volume root, UNC, and verified 8.3).
	validChildCases := []struct {
		name        string
		parentFinal string
		seg         string
		childFinal  string
		childOpened string
	}{
		{
			name:        "direct_child_exact",
			parentFinal: `\\?\C:\Users\alice`,
			seg:         "work",
			childFinal:  `\\?\C:\Users\alice\work`,
		},
		{
			name:        "direct_child_case_insensitive",
			parentFinal: `\\?\C:\Users\Alice`,
			seg:         "CERT.PEM",
			childFinal:  `\\?\c:\users\alice\cert.pem`,
		},
		{
			name:        "volume_root_child",
			parentFinal: `\\?\C:\`,
			seg:         "Users",
			childFinal:  `\\?\C:\Users`,
		},
		{
			name:        "unc_share_root_child",
			parentFinal: `\\?\UNC\filesrv\share`,
			seg:         "certs",
			childFinal:  `\\?\UNC\filesrv\share\certs`,
		},
		{
			name:        "short_8_3_name_with_matching_opened_and_direct_parent",
			parentFinal: `\\?\C:\Users`,
			seg:         "RUNNER~1",
			childFinal:  `\\?\C:\Users\runneradmin`,
			childOpened: `\\?\C:\Users\RUNNER~1`,
		},
	}
	for _, tc := range validChildCases {
		if err := verifyChildFinalPath(tc.parentFinal, tc.seg, tc.childFinal, tc.childOpened); err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
	}

	// Mismatched / escaped / malformed parent-child final paths must all be rejected.
	invalidChildCases := []struct {
		name        string
		parentFinal string
		seg         string
		childFinal  string
		childOpened string
	}{
		{
			name:        "swapped_parent_escape",
			parentFinal: `\\?\C:\safe`,
			seg:         "cert.pem",
			childFinal:  `\\?\C:\evil\cert.pem`,
			childOpened: `\\?\C:\safe\cert.pem`,
		},
		{
			name:        "renamed_sibling_child",
			parentFinal: `\\?\C:\safe`,
			seg:         "cert.pem",
			childFinal:  `\\?\C:\safe\other.pem`,
			childOpened: `\\?\C:\safe\other.pem`,
		},
		{
			name:        "grandchild_extra_depth",
			parentFinal: `\\?\C:\safe`,
			seg:         "sub",
			childFinal:  `\\?\C:\safe\sub\nested`,
			childOpened: `\\?\C:\safe\sub`,
		},
		{
			name:        "prefix_collision_dir",
			parentFinal: `\\?\C:\safe`,
			seg:         "cert.pem",
			childFinal:  `\\?\C:\safe2\cert.pem`,
		},
		{
			name:        "cross_volume_escape",
			parentFinal: `\\?\C:\safe`,
			seg:         "cert.pem",
			childFinal:  `\\?\D:\safe\cert.pem`,
		},
		{
			name:        "non_extended_path_rejected",
			parentFinal: `\\?\C:\safe`,
			seg:         "cert.pem",
			childFinal:  `C:\safe\cert.pem`,
		},
		{
			name:        "dotdot_in_final_path_rejected",
			parentFinal: `\\?\C:\safe`,
			seg:         "cert.pem",
			childFinal:  `\\?\C:\safe\..\evil\cert.pem`,
		},
		{
			name:        "invalid_dotdot_segment",
			parentFinal: `\\?\C:\safe`,
			seg:         "..",
			childFinal:  `\\?\C:\`,
		},
	}
	for _, tc := range invalidChildCases {
		if err := verifyChildFinalPath(tc.parentFinal, tc.seg, tc.childFinal, tc.childOpened); err == nil {
			t.Fatalf("%s: expected mismatch error, got nil", tc.name)
		}
	}

	// Physical ".." parent-step verification: accept direct parent & volume root, reject mismatches.
	parent, atRoot, err := windowsParentFinalPath(`\\?\C:\Users\alice`)
	if err != nil || atRoot || parent != `\\?\C:\Users` {
		t.Fatalf("windowsParentFinalPath subdir = (%q, %v, %v), want (\\\\?\\C:\\Users, false, nil)", parent, atRoot, err)
	}
	parent, atRoot, err = windowsParentFinalPath(`\\?\C:\`)
	if err != nil || !atRoot || parent != `\\?\C:\` {
		t.Fatalf("windowsParentFinalPath root = (%q, %v, %v), want (\\\\?\\C:\\, true, nil)", parent, atRoot, err)
	}
	parent, atRoot, err = windowsParentFinalPath(`\\?\UNC\srv\shr\dir`)
	if err != nil || atRoot || parent != `\\?\UNC\srv\shr\` {
		t.Fatalf("windowsParentFinalPath UNC child = (%q, %v, %v), want (\\\\?\\UNC\\srv\\shr\\, false, nil)", parent, atRoot, err)
	}
	if err := verifyParentStepFinalPath(`\\?\C:\Users\alice`, `\\?\C:\Users`, false); err != nil {
		t.Fatalf("expected valid parent step to pass, got %v", err)
	}
	if err := verifyParentStepFinalPath(`\\?\C:\`, `\\?\C:\`, true); err != nil {
		t.Fatalf("expected matching volume root step to pass, got %v", err)
	}
	if err := verifyParentStepFinalPath(`\\?\C:\Users\alice`, `\\?\C:\Other`, false); err == nil {
		t.Fatal("expected mismatched parent step to fail")
	}
	if err := verifyParentStepFinalPath(`\\?\C:\Users\alice`, `\\?\C:\`, false); err == nil {
		t.Fatal("expected grandparent step to fail")
	}
	if err := verifyParentStepFinalPath(`\\?\C:\`, `\\?\D:\`, true); err == nil {
		t.Fatal("expected cross-volume root mismatch to fail")
	}
}

func TestOpenRegularReadOnly_PinnedParentAndRejections(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	pinnedDir := filepath.Join(base, "pinned")
	subDir := filepath.Join(pinnedDir, "sub")
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(pinnedDir, "cert.pem")
	if err := os.WriteFile(certPath, []byte("CERT-BODY"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(base, "outside.pem")
	if err := os.WriteFile(outsideFile, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pin pinnedDir without FILE_SHARE_DELETE (same share mode as OpenRegularReadOnly):
	// concurrent directory rename must fail while OpenRegularReadOnly still succeeds concurrently.
	dirH, expectedDirFinal, err := openDirNoFollowWithShare(pinnedDir, false, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(dirH) }()

	if err := os.Rename(pinnedDir, filepath.Join(base, "renamed")); err == nil {
		t.Fatal("expected rename of pinned parent directory to fail while held without FILE_SHARE_DELETE")
	}

	f, err := OpenRegularReadOnly(certPath)
	if err != nil {
		t.Fatalf("OpenRegularReadOnly(%q) failed while parent pinned: %v", certPath, err)
	}
	childFinal, err := finalPathByHandle(windows.Handle(f.Fd()))
	if err != nil {
		_ = f.Close()
		t.Fatalf("finalPathByHandle on opened file: %v", err)
	}
	wantChildFinal := joinWindowsSegment(expectedDirFinal, "cert.pem")
	if !sameWindowsFinalPath(childFinal, wantChildFinal) {
		_ = f.Close()
		t.Fatalf("opened file final path = %q, want %q", childFinal, wantChildFinal)
	}
	gotBytes, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil || string(gotBytes) != "CERT-BODY" {
		t.Fatalf("OpenRegularReadOnly read = (%q, %v), want (%q, nil)", string(gotBytes), err, "CERT-BODY")
	}

	// Physical ".." path through a real child directory back to pinnedDir succeeds.
	fDotDot, err := OpenRegularReadOnly(subDir + `\..\cert.pem`)
	if err != nil {
		t.Fatalf("OpenRegularReadOnly via physical .. failed: %v", err)
	}
	gotDotDot, err := io.ReadAll(fDotDot)
	_ = fDotDot.Close()
	if err != nil || string(gotDotDot) != "CERT-BODY" {
		t.Fatalf("OpenRegularReadOnly via .. read = (%q, %v), want (%q, nil)", string(gotDotDot), err, "CERT-BODY")
	}

	// Reject directory target and NTFS ADS ':'.
	if dirFile, err := OpenRegularReadOnly(subDir); err == nil {
		_ = dirFile.Close()
		t.Fatal("expected OpenRegularReadOnly to reject directory target")
	}
	if adsFile, err := OpenRegularReadOnly(certPath + ":stream"); err == nil {
		_ = adsFile.Close()
		t.Fatal("expected OpenRegularReadOnly to reject NTFS ADS")
	}

	// Reject symlink file and symlink parent directory when host permits symlink creation.
	symFile := filepath.Join(pinnedDir, "link.pem")
	if err := os.Symlink(outsideFile, symFile); err == nil {
		if lf, lerr := OpenRegularReadOnly(symFile); lerr == nil {
			_ = lf.Close()
			t.Fatal("expected OpenRegularReadOnly to reject symlink file")
		}
	} else if !errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
		t.Fatalf("unexpected symlink file error: %v", err)
	}
	symParent := filepath.Join(base, "sym_parent")
	if err := os.Symlink(pinnedDir, symParent); err == nil {
		if lf, lerr := OpenRegularReadOnly(filepath.Join(symParent, "cert.pem")); lerr == nil {
			_ = lf.Close()
			t.Fatal("expected OpenRegularReadOnly to reject file beneath symlink parent")
		}
	} else if !errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
		t.Fatalf("unexpected symlink parent error: %v", err)
	}

	// WriteAtomicFile inside pinned directory succeeds cleanly (child create/MoveFileEx works
	// while parent dirH is pinned without FILE_SHARE_DELETE).
	atomicTarget := filepath.Join(pinnedDir, "atomic.json")
	if err := WriteAtomicFile(atomicTarget, 0o600, func(w io.Writer) error {
		_, werr := w.Write([]byte(`{"ok":true}`))
		return werr
	}); err != nil {
		t.Fatalf("WriteAtomicFile inside pinned dir failed: %v", err)
	}
	gotAtomic, err := os.ReadFile(atomicTarget)
	if err != nil || string(gotAtomic) != `{"ok":true}` {
		t.Fatalf("atomic target content = (%q, %v), want (%q, nil)", string(gotAtomic), err, `{"ok":true}`)
	}
}
