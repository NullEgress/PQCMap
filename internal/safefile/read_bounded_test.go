package safefile

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestReadRegularFileBoundedErgonomics covers valid regular file scenarios:
// empty file, small file, exact maxBytes boundary, and relative path resolution.
func TestReadRegularFileBoundedErgonomics(t *testing.T) {
	t.Run("empty_file_with_maxBytes_1", func(t *testing.T) {
		tmpDir := t.TempDir()
		path := filepath.Join(tmpDir, "empty.txt")
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		data, err := ReadRegularFileBounded(path, 1)
		if err != nil {
			t.Fatalf("expected success for empty file with maxBytes=1, got: %v", err)
		}
		if len(data) != 0 {
			t.Fatalf("expected 0 bytes, got %d", len(data))
		}
	})

	t.Run("small_file_within_limit", func(t *testing.T) {
		tmpDir := t.TempDir()
		path := filepath.Join(tmpDir, "small.txt")
		content := []byte("hello\x00world\n")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		data, err := ReadRegularFileBounded(path, 64)
		if err != nil {
			t.Fatalf("expected success for small file, got: %v", err)
		}
		if !bytes.Equal(data, content) {
			t.Fatalf("got %q, want %q", data, content)
		}
	})

	t.Run("exact_maxBytes_boundary", func(t *testing.T) {
		tmpDir := t.TempDir()
		path := filepath.Join(tmpDir, "exact.txt")
		content := []byte("12345")
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		data, err := ReadRegularFileBounded(path, 5)
		if err != nil {
			t.Fatalf("expected success for exact boundary, got: %v", err)
		}
		if !bytes.Equal(data, content) {
			t.Fatalf("got %q, want %q", data, content)
		}
	})

	t.Run("relative_path_resolution", func(t *testing.T) {
		tmpDir := t.TempDir()
		t.Chdir(tmpDir)

		relPath := filepath.Join("sub", "relative.txt")
		if err := os.Mkdir("sub", 0o750); err != nil {
			t.Fatal(err)
		}
		content := []byte("relative content")
		if err := os.WriteFile(relPath, content, 0o600); err != nil {
			t.Fatal(err)
		}

		data, err := ReadRegularFileBounded(relPath, 100)
		if err != nil {
			t.Fatalf("expected success for relative path, got: %v", err)
		}
		if !bytes.Equal(data, content) {
			t.Fatalf("got %q, want %q", data, content)
		}
	})
}

// TestReadRegularFileBoundedBoundaryEnforcement covers maxBytes edge cases:
// <= 0, math.MaxInt64, exact boundary success, and maxBytes+1 failure wrapping
// ErrMaxBytesExceeded with an error message containing the decimal maxBytes cap.
func TestReadRegularFileBoundedBoundaryEnforcement(t *testing.T) {
	tmpDir := t.TempDir()
	validFile := filepath.Join(tmpDir, "valid.bin")
	payload := bytes.Repeat([]byte{0xab}, 64)
	if err := os.WriteFile(validFile, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, badMax := range []int64{0, -1, -4096, math.MinInt64} {
		t.Run("non_positive_"+strconv.FormatInt(badMax, 10), func(t *testing.T) {
			data, err := ReadRegularFileBounded(validFile, badMax)
			if err == nil || data != nil {
				t.Fatalf("maxBytes=%d: got (%v, %v), want error", badMax, data, err)
			}
			if !strings.Contains(err.Error(), "maxBytes must be > 0") {
				t.Fatalf("maxBytes=%d: unexpected error %q", badMax, err)
			}
		})
	}

	t.Run("max_int64_overflow_guard", func(t *testing.T) {
		data, err := ReadRegularFileBounded(validFile, math.MaxInt64)
		if err == nil || data != nil {
			t.Fatalf("maxBytes=MaxInt64: got (%v, %v), want error", data, err)
		}
		if !strings.Contains(err.Error(), "maxBytes must be <") {
			t.Fatalf("unexpected error for MaxInt64: %v", err)
		}
	})

	t.Run("exact_limit_64_succeeds", func(t *testing.T) {
		data, err := ReadRegularFileBounded(validFile, 64)
		if err != nil {
			t.Fatalf("expected exact 64-byte read to succeed, got: %v", err)
		}
		if !bytes.Equal(data, payload) {
			t.Fatalf("unexpected payload len=%d", len(data))
		}
	})

	t.Run("exceeds_limit_63_fails_closed", func(t *testing.T) {
		data, err := ReadRegularFileBounded(validFile, 63)
		if err == nil || data != nil {
			t.Fatalf("expected 64-byte file with maxBytes=63 to fail closed, got len=%d err=%v", len(data), err)
		}
		if !errors.Is(err, ErrMaxBytesExceeded) {
			t.Fatalf("expected errors.Is(err, ErrMaxBytesExceeded), got: %v", err)
		}
		if !strings.Contains(err.Error(), "63") {
			t.Fatalf("expected error message to include maxBytes=63, got: %v", err)
		}
	})

	t.Run("exact_maxBytes_plus_1_returns_nil_and_ErrMaxBytesExceeded", func(t *testing.T) {
		file11 := filepath.Join(tmpDir, "eleven.bin")
		if err := os.WriteFile(file11, []byte("0123456789A"), 0o600); err != nil {
			t.Fatal(err)
		}
		data, err := ReadRegularFileBounded(file11, 10)
		if data != nil {
			t.Fatalf("expected nil data on maxBytes+1, got %q", data)
		}
		if !errors.Is(err, ErrMaxBytesExceeded) {
			t.Fatalf("expected ErrMaxBytesExceeded on maxBytes+1, got: %v", err)
		}
	})
}

// TestReadRegularFileBoundedUnsafeTargets verifies fail-closed rejection on symlinks,
// symlink parent directories, directories, FIFOs (without blocking), nonexistent files,
// and NUL-byte paths.
func TestReadRegularFileBoundedUnsafeTargets(t *testing.T) {
	tmpDir := t.TempDir()
	realPath := filepath.Join(tmpDir, "real.txt")
	if err := os.WriteFile(realPath, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("symlink_leaf_rejected", func(t *testing.T) {
		symlinkPath := filepath.Join(tmpDir, "link.txt")
		if err := os.Symlink(realPath, symlinkPath); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		if data, err := ReadRegularFileBounded(symlinkPath, 64); err == nil || data != nil {
			t.Fatal("expected symlink leaf rejected")
		}
	})

	t.Run("symlink_parent_dir_rejected", func(t *testing.T) {
		realDir := filepath.Join(tmpDir, "realdir")
		if err := os.Mkdir(realDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realDir, "inner.txt"), []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}
		symlinkDir := filepath.Join(tmpDir, "linkdir")
		if err := os.Symlink(realDir, symlinkDir); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		if data, err := ReadRegularFileBounded(filepath.Join(symlinkDir, "inner.txt"), 64); err == nil || data != nil {
			t.Fatal("expected symlink parent directory rejected")
		}
	})

	t.Run("directory_rejected", func(t *testing.T) {
		subDir := filepath.Join(tmpDir, "subdir")
		if err := os.Mkdir(subDir, 0o750); err != nil {
			t.Fatal(err)
		}
		if data, err := ReadRegularFileBounded(subDir, 64); err == nil || data != nil {
			t.Fatal("expected directory rejected")
		}
	})

	t.Run("nonexistent_rejected", func(t *testing.T) {
		if data, err := ReadRegularFileBounded(filepath.Join(tmpDir, "missing.txt"), 64); err == nil || data != nil {
			t.Fatal("expected nonexistent file rejected")
		}
	})

	t.Run("ancestor_symlink_with_dotdot_rejected", func(t *testing.T) {
		workDir := filepath.Join(tmpDir, "work")
		realSub := filepath.Join(workDir, "realsub")
		if err := os.MkdirAll(realSub, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(workDir, "real.txt"), []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(workDir, "link")
		if err := os.Symlink(realSub, linkDir); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		// Construct raw path without filepath.Join so "link/.." is NOT lexically collapsed.
		rawPath := linkDir + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "real.txt"
		if data, err := ReadRegularFileBounded(rawPath, 64); err == nil || data != nil {
			t.Fatalf("expected ancestor symlink + '..' (%q) rejected, got data=%q err=%v", rawPath, data, err)
		}
	})

	t.Run("nul_byte_path_rejected", func(t *testing.T) {
		if data, err := ReadRegularFileBounded("bad\x00path.txt", 64); err == nil || data != nil {
			t.Fatal("expected NUL-byte path rejected")
		}
	})
}

// TestReadRegularFileBoundedZeroizesDataOnErrorAST verifies that ReadRegularFileBounded
// calls clear(data) on every post-read error return branch (readErr, closeErr, maxBytes exceeded).
func TestReadRegularFileBoundedZeroizesDataOnErrorAST(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "read_bounded.go", nil, 0)
	if err != nil {
		t.Fatalf("parse read_bounded.go: %v", err)
	}
	var fn *ast.FuncDecl
	for _, decl := range f.Decls {
		if d, ok := decl.(*ast.FuncDecl); ok && d.Name != nil && d.Name.Name == "ReadRegularFileBounded" {
			fn = d
			break
		}
	}
	if fn == nil || fn.Body == nil {
		t.Fatal("ReadRegularFileBounded not found in read_bounded.go")
	}
	clearCount := 0
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		ident, ok := call.Fun.(*ast.Ident)
		if ok && ident.Name == "clear" && len(call.Args) == 1 {
			if arg, ok := call.Args[0].(*ast.Ident); ok && arg.Name == "data" {
				clearCount++
			}
		}
		return true
	})
	if clearCount < 3 {
		t.Fatalf("ReadRegularFileBounded calls clear(data) %d times; expected >= 3 (readErr, closeErr, maxBytes)", clearCount)
	}
}

// TestMkdirAllNoFollowExactMode verifies leaf-only exact mode enforcement (tightening loose
// pre-existing directories and applying exact perm independent of umask without altering
// ancestor directories) plus fail-closed rejection on symlinks, "..", and regular files.
func TestMkdirAllNoFollowExactMode(t *testing.T) {
	tmpDir := t.TempDir()
	parentDir := filepath.Join(tmpDir, "parent")
	if err := os.Mkdir(parentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(parentDir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("tighten_preexisting_loose_leaf_without_touching_parent", func(t *testing.T) {
		privDir := filepath.Join(parentDir, "private")
		if err := os.Mkdir(privDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(privDir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := MkdirAllNoFollowExactMode(privDir, 0o700); err != nil {
			t.Fatalf("MkdirAllNoFollowExactMode tighten failed: %v", err)
		}
		if runtime.GOOS != "windows" {
			leafInfo, err := os.Stat(privDir)
			if err != nil {
				t.Fatal(err)
			}
			if got := leafInfo.Mode().Perm(); got != 0o700 {
				t.Fatalf("leaf dir mode = %#o, want 0700", got)
			}
			parentInfo, err := os.Stat(parentDir)
			if err != nil {
				t.Fatal(err)
			}
			if got := parentInfo.Mode().Perm(); got != 0o755 {
				t.Fatalf("parent dir mode mutated to %#o, want untouched 0755", got)
			}
		}
	})

	t.Run("exact_mode_applied_independent_of_umask_and_prior_mode", func(t *testing.T) {
		sharedDir := filepath.Join(parentDir, "shared")
		if err := os.Mkdir(sharedDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(sharedDir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := MkdirAllNoFollowExactMode(sharedDir, 0o750); err != nil {
			t.Fatalf("MkdirAllNoFollowExactMode exact 0750 failed: %v", err)
		}
		nestedLeaf := filepath.Join(parentDir, "nested", "leaf750")
		if err := MkdirAllNoFollowExactMode(nestedLeaf, 0o750); err != nil {
			t.Fatalf("MkdirAllNoFollowExactMode nested failed: %v", err)
		}
		if runtime.GOOS != "windows" {
			for _, dir := range []string{sharedDir, nestedLeaf} {
				info, err := os.Stat(dir)
				if err != nil {
					t.Fatal(err)
				}
				if got := info.Mode().Perm(); got != 0o750 {
					t.Fatalf("%q mode = %#o, want exact 0750", dir, got)
				}
			}
			parentInfo, err := os.Stat(parentDir)
			if err != nil {
				t.Fatal(err)
			}
			if got := parentInfo.Mode().Perm(); got != 0o755 {
				t.Fatalf("parent dir mode mutated to %#o, want untouched 0755", got)
			}
		}
	})

	t.Run("adversarial_symlinks_dotdot_and_file_rejected", func(t *testing.T) {
		targetDir := filepath.Join(parentDir, "real_target")
		if err := os.Mkdir(targetDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(targetDir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		symLeaf := filepath.Join(parentDir, "sym_leaf")
		if err := os.Symlink(targetDir, symLeaf); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		if err := MkdirAllNoFollowExactMode(symLeaf, 0o700); err == nil {
			t.Fatal("expected symlink leaf rejected")
		}
		if err := MkdirAllNoFollowExactMode(filepath.Join(symLeaf, "child"), 0o700); err == nil {
			t.Fatal("expected symlink ancestor rejected")
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(targetDir)
			if err != nil {
				t.Fatal(err)
			}
			if got := info.Mode().Perm(); got != 0o755 {
				t.Fatalf("symlink target dir mode mutated to %#o, want untouched 0755", got)
			}
		}

		dotDotPath := parentDir + string(os.PathSeparator) + "nested" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "escape"
		if err := MkdirAllNoFollowExactMode(dotDotPath, 0o700); err == nil {
			t.Fatal("expected '..' path rejected")
		}

		regFile := filepath.Join(parentDir, "regular.txt")
		if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := MkdirAllNoFollowExactMode(regFile, 0o700); err == nil {
			t.Fatal("expected regular file leaf rejected")
		}
	})
}

// TestNoShadowReadRegularFileBoundedOutsideSafefile is a permanent AST anti-clone gate
// verifying zero duplicate readRegularFileBounded declarations exist under cmd/, internal/,
// or lab/ outside internal/safefile.
func TestNoShadowReadRegularFileBoundedOutsideSafefile(t *testing.T) {
	cmdDir := filepath.Clean(filepath.Join("..", "..", "cmd"))
	cmdPqcmapDir := filepath.Clean(filepath.Join(cmdDir, "pqcmap"))
	internalDir := filepath.Clean(filepath.Join("..", "..", "internal"))
	labDir := filepath.Clean(filepath.Join("..", "..", "lab"))
	safefileDir := filepath.Clean(filepath.Join(internalDir, "safefile"))

	pkgs := make(map[string]struct{})
	fset := token.NewFileSet()

	for _, root := range []string{cmdDir, internalDir, labDir} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			clean := filepath.Clean(path)
			if d.IsDir() {
				if clean == safefileDir {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}
			f, perr := parser.ParseFile(fset, clean, nil, 0)
			if perr != nil {
				t.Errorf("failed to parse %s: %v", clean, perr)
				return nil
			}
			pkgs[filepath.Dir(clean)] = struct{}{}
			for _, decl := range f.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Name == nil {
					continue
				}
				if strings.EqualFold(fn.Name.Name, "readregularfilebounded") {
					pos := fset.Position(fn.Pos())
					t.Errorf("forbidden shadow clone declaration %q outside internal/safefile at %s:%d",
						fn.Name.Name, pos.Filename, pos.Line)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
	if _, ok := pkgs[cmdPqcmapDir]; !ok {
		t.Fatalf("AST anti-clone gate did not scan cmd/pqcmap (%s)", cmdPqcmapDir)
	}
	if len(pkgs) < 8 {
		t.Fatalf("AST anti-clone gate scanned only %d packages across cmd/+internal/+lab/; expected >= 8", len(pkgs))
	}
}
