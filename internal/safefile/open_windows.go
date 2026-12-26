//go:build windows

package safefile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// OpenRegularReadOnly opens path read-only by traversing every ancestor directory
// component without following reparse points/symlinks or lexically collapsing "..",
// rejecting NTFS Alternate Data Streams (":"), and verifying on the open handle that
// the target is a regular disk file (not a reparse point, directory, or pipe/device).
func OpenRegularReadOnly(path string) (*os.File, error) {
	rawDir, baseName, err := splitAtomicPath(path)
	if err != nil {
		return nil, err
	}
	if strings.ContainsRune(baseName, ':') {
		return nil, fmt.Errorf("invalid target file name %q in path %q", baseName, path)
	}
	dirH, verifiedDir, err := openDirNoFollow(rawDir, false)
	if err != nil {
		return nil, fmt.Errorf("open parent dir %s: %w", rawDir, err)
	}
	defer func() {
		_ = windows.CloseHandle(dirH)
	}()

	targetPath := joinWindowsSegment(verifiedDir, baseName)
	pathPtr, err := windows.UTF16PtrFromString(targetPath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, err
	}
	ft, err := windows.GetFileType(h)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	f := os.NewFile(uintptr(h), path)
	if f == nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("failed to wrap file handle for %q", path)
	}
	return f, nil
}

// MkdirAllNoFollow creates dir and any missing parent directories segment-by-segment
// without following reparse points/symlinks or collapsing ".." segments lexically. Any
// ".." component is rejected before creating directories.
func MkdirAllNoFollow(dir string, _ os.FileMode) error {
	h, _, err := openDirNoFollow(dir, true)
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}

// SyncDir traverses every component of dir without following reparse points/symlinks or
// collapsing ".." lexically, verifies every traversed segment and final target is a real
// disk directory (FILE_ATTRIBUTE_DIRECTORY set and FILE_ATTRIBUTE_REPARSE_POINT clear),
// and flushes directory metadata where supported, ignoring only unsupported directory-flush
// errors.
func SyncDir(dir string) error {
	h, _, err := openDirNoFollow(dir, false)
	if err != nil {
		return err
	}
	return flushAndCloseDirHandle(h)
}

func parseWindowsDirPath(dir string, allowDotDot bool) (string, []string, error) {
	if dir == "" {
		return "", nil, errors.New("directory path must not be empty")
	}
	if strings.IndexByte(dir, 0) >= 0 {
		return "", nil, fmt.Errorf("directory path %q must not contain NUL byte", dir)
	}
	vol := filepath.VolumeName(dir)
	if err := validateWindowsVolumePrefix(vol, dir); err != nil {
		return "", nil, err
	}
	rest := dir[len(vol):]
	hasRootSep := len(rest) > 0 && (rest[0] == '\\' || rest[0] == '/')

	var root string
	switch {
	case vol == "" && hasRootSep:
		root = `\`
	case vol == "":
		root = "."
	case hasRootSep || strings.HasPrefix(vol, `\\`) || strings.HasPrefix(vol, `//`):
		root = vol + `\`
	default:
		// Drive-relative path (e.g., "C:" or "C:work\sub"): anchor to C:. rather than raw C: device.
		root = vol + "."
	}

	rawParts := strings.FieldsFunc(rest, func(r rune) bool { return r == '\\' || r == '/' })
	segments := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "." {
			continue
		}
		if seg == ".." {
			if !allowDotDot {
				return "", nil, fmt.Errorf("refusing parent-directory traversal %q in %q", "..", dir)
			}
			segments = append(segments, seg)
			continue
		}
		if strings.ContainsRune(seg, ':') {
			return "", nil, fmt.Errorf("invalid directory segment %q in %q", seg, dir)
		}
		segments = append(segments, seg)
	}
	return root, segments, nil
}

func joinWindowsSegment(base, seg string) string {
	if base == "" {
		return seg
	}
	last := base[len(base)-1]
	if last == '\\' || last == '/' {
		return base + seg
	}
	return base + `\` + seg
}

// openDirNoFollow traverses dir component-by-component without lexical filepath.Clean ".."
// collapse, verifying each segment with FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT
// and FILE_ATTRIBUTE_REPARSE_POINT == 0. When create is true, any ".." segment is rejected
// before touching the filesystem, and missing segments are created via CreateDirectory and
// re-verified with FILE_FLAG_OPEN_REPARSE_POINT (handling ERROR_ALREADY_EXISTS races safely).
func openDirNoFollow(dir string, create bool) (windows.Handle, string, error) {
	root, segments, err := parseWindowsDirPath(dir, !create)
	if err != nil {
		return windows.InvalidHandle, "", err
	}

	curPath := root
	curH, err := openVerifiedDirHandle(curPath)
	if err != nil {
		return windows.InvalidHandle, "", fmt.Errorf("open base dir %q for %q: %w", curPath, dir, err)
	}

	for _, seg := range segments {
		nextPath := joinWindowsSegment(curPath, seg)
		nextH, oerr := openVerifiedDirHandle(nextPath)
		if oerr != nil {
			if create && (errors.Is(oerr, windows.ERROR_FILE_NOT_FOUND) || errors.Is(oerr, windows.ERROR_PATH_NOT_FOUND)) {
				nextPtr, perr := windows.UTF16PtrFromString(nextPath)
				if perr != nil {
					_ = windows.CloseHandle(curH)
					return windows.InvalidHandle, "", fmt.Errorf("invalid dir segment %q in %q: %w", seg, dir, perr)
				}
				mkErr := windows.CreateDirectory(nextPtr, nil)
				if mkErr != nil && !errors.Is(mkErr, windows.ERROR_ALREADY_EXISTS) {
					_ = windows.CloseHandle(curH)
					return windows.InvalidHandle, "", fmt.Errorf("mkdir %q in %q: %w", seg, dir, mkErr)
				}
				nextH, oerr = openVerifiedDirHandle(nextPath)
				if oerr != nil {
					_ = windows.CloseHandle(curH)
					return windows.InvalidHandle, "", fmt.Errorf("open dir segment %q in %q: %w", seg, dir, oerr)
				}
			} else {
				_ = windows.CloseHandle(curH)
				return windows.InvalidHandle, "", fmt.Errorf("open dir segment %q in %q: %w", seg, dir, oerr)
			}
		}
		_ = windows.CloseHandle(curH)
		curH = nextH
		curPath = nextPath
	}
	return curH, curPath, nil
}

func openVerifiedDirHandle(dirPath string) (windows.Handle, error) {
	pathPtr, err := windows.UTF16PtrFromString(dirPath)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, err
	}
	ft, err := windows.GetFileType(h)
	if err != nil || ft != windows.FILE_TYPE_DISK {
		_ = windows.CloseHandle(h)
		if err != nil {
			return windows.InvalidHandle, err
		}
		return windows.InvalidHandle, fmt.Errorf("%q must be a disk directory", dirPath)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, fmt.Errorf("%q must be a non-symlink directory", dirPath)
	}
	return h, nil
}

func flushAndCloseDirHandle(h windows.Handle) error {
	syncErr := windows.FlushFileBuffers(h)
	closeErr := windows.CloseHandle(h)
	if syncErr != nil && !isIgnorableWindowsDirSyncErr(syncErr) {
		return syncErr
	}
	return closeErr
}

func isIgnorableWindowsDirSyncErr(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_INVALID_FUNCTION) ||
		errors.Is(err, windows.ERROR_NOT_SUPPORTED) ||
		errors.Is(err, windows.ERROR_INVALID_PARAMETER)
}
