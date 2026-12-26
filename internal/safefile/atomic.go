package safefile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const tempNameAttempts = 64

// WriteAtomicFile validates path without collapsing ".." segments lexically, pins and
// verifies (or creates with 0750) every parent directory component without following
// symlinks/reparse points, rejects existing symlink/non-regular targets before creating
// any temp file, writes via an exclusive temp file inside the verified directory, applies
// perm, invokes writeFn, fsyncs and closes the temp file safely, atomically renames it
// into place, cleans up uncommitted temp files on error/panic, and fsyncs the parent
// directory.
func WriteAtomicFile(path string, perm os.FileMode, writeFn func(io.Writer) error) error {
	if writeFn == nil {
		return errors.New("writeFn must not be nil")
	}
	rawDir, baseName, err := splitAtomicPath(path)
	if err != nil {
		return err
	}
	return writeAtomicFile(path, rawDir, baseName, perm, writeFn)
}

func splitAtomicPath(path string) (string, string, error) {
	if path == "" {
		return "", "", errors.New("file path must not be empty")
	}
	if strings.IndexByte(path, 0) >= 0 {
		return "", "", fmt.Errorf("file path %q must not contain NUL byte", path)
	}
	if os.IsPathSeparator(path[len(path)-1]) {
		return "", "", fmt.Errorf("file path %q must not end with a path separator", path)
	}
	vol := filepath.VolumeName(path)
	if len(path) == len(vol) {
		return "", "", fmt.Errorf("invalid target file path %q", path)
	}
	sepIdx := -1
	for i := len(path) - 1; i >= len(vol); i-- {
		if os.IsPathSeparator(path[i]) {
			sepIdx = i
			break
		}
	}
	var rawDir, baseName string
	if sepIdx < 0 {
		if vol != "" {
			rawDir = vol
		} else {
			rawDir = "."
		}
		baseName = path[len(vol):]
	} else {
		if sepIdx == len(vol) {
			rawDir = path[:sepIdx+1]
		} else {
			rawDir = path[:sepIdx]
		}
		baseName = path[sepIdx+1:]
	}
	if baseName == "" || baseName == "." || baseName == ".." || filepath.VolumeName(baseName) != "" {
		return "", "", fmt.Errorf("invalid target file name %q in path %q", baseName, path)
	}
	for i := 0; i < len(baseName); i++ {
		if os.IsPathSeparator(baseName[i]) || baseName[i] == 0 {
			return "", "", fmt.Errorf("invalid target file name %q in path %q", baseName, path)
		}
	}
	return rawDir, baseName, nil
}

func randomTempName() (string, error) {
	var rnd [12]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return "", fmt.Errorf("generate temp file name: %w", err)
	}
	return ".pqcmap-" + hex.EncodeToString(rnd[:]) + ".tmp", nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isWinSlash(b byte) bool {
	return b == '\\' || b == '/'
}

// validateWindowsVolumePrefix rejects NTFS Alternate Data Streams or stray colons inside
// a Windows volume prefix, allowing ':' strictly in a leading drive volume ("C:", "\\?\C:",
// or "\\.\C:"). Non-drive UNC or volume-GUID prefixes must contain zero ':' characters.
func validateWindowsVolumePrefix(vol, fullPath string) error {
	if vol == "" {
		return nil
	}
	if len(vol) == 2 && isASCIIAlpha(vol[0]) && vol[1] == ':' {
		return nil
	}
	if len(vol) == 6 &&
		isWinSlash(vol[0]) &&
		isWinSlash(vol[1]) &&
		(vol[2] == '?' || vol[2] == '.') &&
		isWinSlash(vol[3]) &&
		isASCIIAlpha(vol[4]) &&
		vol[5] == ':' {
		return nil
	}
	if strings.ContainsRune(vol, ':') {
		return fmt.Errorf("invalid volume prefix %q in %q", vol, fullPath)
	}
	return nil
}
