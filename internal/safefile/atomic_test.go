package safefile

import (
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestSplitAtomicPathAndWindowsVolumePrefix(t *testing.T) {
	sep := string(os.PathSeparator)

	for _, tc := range []struct {
		name     string
		in       string
		wantDir  string
		wantBase string
	}{
		{"bare_file", "report.jsonl", ".", "report.jsonl"},
		{"nested_rel", "work" + sep + "sub" + sep + "out.json", "work" + sep + "sub", "out.json"},
		{"physical_dotdot_parent", "work" + sep + "real" + sep + ".." + sep + "sibling.txt", "work" + sep + "real" + sep + "..", "sibling.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotDir, gotBase, err := splitAtomicPath(tc.in)
			if err != nil {
				t.Fatalf("splitAtomicPath(%q) unexpected error: %v", tc.in, err)
			}
			if gotDir != tc.wantDir || gotBase != tc.wantBase {
				t.Fatalf("splitAtomicPath(%q) = (%q, %q), want (%q, %q)",
					tc.in, gotDir, gotBase, tc.wantDir, tc.wantBase)
			}
		})
	}

	for _, bad := range []string{
		"",
		".",
		"..",
		"bad\x00file.txt",
		"dir" + sep,
		"regular.txt" + sep,
		"dir" + sep + ".",
		"dir" + sep + "..",
	} {
		if d, b, err := splitAtomicPath(bad); err == nil {
			t.Errorf("expected splitAtomicPath(%q) error, got (%q, %q)", bad, d, b)
		}
	}

	// Platform-neutral coverage of Windows drive/UNC/ADS volume prefix validation.
	for _, okVol := range []string{
		"",
		"C:",
		"z:",
		`\\?\C:`,
		`\\.\d:`,
		`//?/C:`,
		`\\server\share`,
		`\\?\UNC\server\share`,
		`\\?\Volume{b75e2c83-0000-0000-0000-602f00000000}`,
	} {
		if err := validateWindowsVolumePrefix(okVol, okVol+`\file.txt`); err != nil {
			t.Errorf("expected validateWindowsVolumePrefix(%q) accepted, got %v", okVol, err)
		}
	}

	for _, badVol := range []string{
		"1:",
		".:",
		"::",
		`\\server\share:ads`,
		`\\?\C:ads`,
		`\\.\C:ads`,
		`\\?\UNC\server\share:ads`,
		`\\?\Volume{guid}:ads`,
	} {
		if err := validateWindowsVolumePrefix(badVol, badVol+`\file.txt`); err == nil {
			t.Errorf("expected validateWindowsVolumePrefix(%q) rejected for ADS/invalid colon, got nil", badVol)
		}
	}
}

func TestPlatformNeutralOpenAndWriteRegularFiles(t *testing.T) {
	base := t.TempDir()
	workDir := filepath.Join(base, "work")
	realDir := filepath.Join(workDir, "real")
	if err := os.MkdirAll(realDir, 0o750); err != nil {
		t.Fatal(err)
	}
	siblingPath := filepath.Join(workDir, "sibling.txt")
	if err := WriteAtomicFile(siblingPath, 0o600, func(w io.Writer) error {
		_, err := w.Write([]byte("platform-ok"))
		return err
	}); err != nil {
		t.Fatalf("WriteAtomicFile(%q): %v", siblingPath, err)
	}

	sep := string(os.PathSeparator)
	physDotDot := workDir + sep + "real" + sep + ".." + sep + "sibling.txt"
	f, err := OpenRegularReadOnly(physDotDot)
	if err != nil {
		t.Fatalf("expected physical .. path %q accepted, got %v", physDotDot, err)
	}
	got, rerr := io.ReadAll(f)
	_ = f.Close()
	if rerr != nil || string(got) != "platform-ok" {
		t.Fatalf("unexpected content %q err=%v", string(got), rerr)
	}

	for _, bad := range []string{
		"",
		siblingPath + sep,
		workDir,
		workDir + sep + "nonexistent" + sep + ".." + sep + "sibling.txt",
	} {
		if bf, berr := OpenRegularReadOnly(bad); berr == nil {
			_ = bf.Close()
			t.Fatalf("expected OpenRegularReadOnly(%q) rejected, got nil", bad)
		}
	}
}

func TestPlatformNeutralReadRegularDirFiles(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"z.PEM":     "Z-CERT",
		"a.crt":     "A-CERT",
		"m.cer":     "M-CERT",
		"notes.txt": "IGNORE-ME",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	files, err := ReadRegularDirFiles(dir, []string{".pem", ".crt", ".cer"}, 10, 1024)
	if err != nil {
		t.Fatalf("ReadRegularDirFiles unexpected error: %v", err)
	}
	if len(files) != 3 {
		t.Fatalf("expected 3 matched files, got %d", len(files))
	}
	if files[0].Name != "a.crt" || files[1].Name != "m.cer" || files[2].Name != "z.PEM" {
		t.Fatalf("expected deterministic sorted order [a.crt, m.cer, z.PEM], got %v", []string{files[0].Name, files[1].Name, files[2].Name})
	}
	if string(files[0].Data) != "A-CERT" || string(files[1].Data) != "M-CERT" || string(files[2].Data) != "Z-CERT" {
		t.Fatalf("unexpected file contents: %+v", files)
	}

	// Enforce maxFiles fail-closed.
	if _, err := ReadRegularDirFiles(dir, []string{".pem", ".crt", ".cer"}, 2, 1024); err == nil {
		t.Fatal("expected error when matched files exceed maxFiles")
	}
	// Enforce cumulative maxTotalBytes fail-closed (total is 18 bytes).
	if _, err := ReadRegularDirFiles(dir, []string{".pem", ".crt", ".cer"}, 10, 17); err == nil {
		t.Fatal("expected error when cumulative bytes exceed maxTotalBytes")
	}
	if _, err := ReadRegularDirFiles(dir, []string{".pem", ".crt", ".cer"}, 10, 18); err != nil {
		t.Fatalf("expected exact cumulative byte boundary (18) accepted, got %v", err)
	}
	// Invalid limits fail closed.
	if _, err := ReadRegularDirFiles(dir, nil, 0, 1024); err == nil {
		t.Fatal("expected maxFiles=0 rejected")
	}
	if _, err := ReadRegularDirFiles(dir, nil, 10, 0); err == nil {
		t.Fatal("expected maxTotalBytes=0 rejected")
	}
}
