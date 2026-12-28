//go:build windows

package safefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/windows"
)

const (
	winFileNameNormalized uint32 = 0x0
	winFileNameOpened     uint32 = 0x8
	winVolumeNameDOS      uint32 = 0x0
)

// NamedFile holds the base filename and bounded contents of one regular directory entry.
type NamedFile struct {
	Name string
	Data []byte
}

// ReadRegularDirFiles traverses dir without following reparse points/symlinks or lexically
// collapsing "..", enumerates entries sorted deterministically by name, filters by
// case-insensitive exts (if non-empty), rejects NTFS ADS (":") and any reparse point,
// directory, or non-disk matching entry via FILE_FLAG_OPEN_REPARSE_POINT, and enforces
// maxFiles and cumulative maxTotalBytes across all matched files (failing closed if exceeded).
func ReadRegularDirFiles(dir string, exts []string, maxFiles int, maxTotalBytes int64) ([]NamedFile, error) {
	if maxFiles <= 0 {
		return nil, fmt.Errorf("maxFiles must be > 0 (got %d)", maxFiles)
	}
	if maxTotalBytes <= 0 {
		return nil, fmt.Errorf("maxTotalBytes must be > 0 (got %d)", maxTotalBytes)
	}
	normExts, err := normalizeWindowsExts(exts)
	if err != nil {
		return nil, err
	}

	// Pin dirH WITHOUT FILE_SHARE_DELETE so concurrent rename/junction swaps are blocked
	// while held open, using its canonical final path for post-open child verification.
	dirH, expectedDirFinal, err := openDirNoFollowWithShare(dir, false, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		return nil, fmt.Errorf("open dir %q: %w", dir, err)
	}
	defer func() {
		_ = windows.CloseHandle(dirH)
	}()

	// Win32 FindFirstFile directory enumeration mask (not a policy allowlist).
	pattern := joinWindowsSegment(expectedDirFinal, string(rune('*')))
	patternPtr, err := windows.UTF16PtrFromString(pattern)
	if err != nil {
		return nil, err
	}

	var findData windows.Win32finddata
	findH, err := windows.FindFirstFile(patternPtr, &findData)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return nil, nil
		}
		return nil, fmt.Errorf("list dir %q: %w", dir, err)
	}

	maxScanEntries := max(65536, maxFiles*16)
	var matchedNames []string
	scanned := 0
	for {
		name := windows.UTF16ToString(findData.FileName[:])
		if name != "." && name != ".." {
			scanned++
			if scanned > maxScanEntries {
				_ = windows.FindClose(findH)
				return nil, fmt.Errorf("directory %q exceeds maximum entry scan cap (%d)", dir, maxScanEntries)
			}
			if matchesWindowsExts(name, normExts) {
				if strings.ContainsRune(name, ':') || strings.IndexByte(name, 0) >= 0 || strings.ContainsAny(name, `/\`) {
					_ = windows.FindClose(findH)
					return nil, fmt.Errorf("invalid directory entry name %q in %q", name, dir)
				}
				matchedNames = append(matchedNames, name)
			}
		}
		nerr := windows.FindNextFile(findH, &findData)
		if nerr != nil {
			if errors.Is(nerr, windows.ERROR_NO_MORE_FILES) {
				break
			}
			_ = windows.FindClose(findH)
			return nil, fmt.Errorf("list dir %q: %w", dir, nerr)
		}
	}
	if cerr := windows.FindClose(findH); cerr != nil {
		return nil, fmt.Errorf("close dir listing %q: %w", dir, cerr)
	}
	curDirFinal, err := finalPathByHandle(dirH)
	if err != nil {
		return nil, fmt.Errorf("re-verify final path for dir %q: %w", dir, err)
	}
	if !sameWindowsFinalPath(curDirFinal, expectedDirFinal) {
		return nil, fmt.Errorf("directory %q moved or swapped during enumeration", dir)
	}

	slices.Sort(matchedNames)
	if len(matchedNames) > maxFiles {
		return nil, fmt.Errorf("directory %q matched %d files, exceeding limit %d", dir, len(matchedNames), maxFiles)
	}

	out := make([]NamedFile, 0, len(matchedNames))
	var totalBytes int64
	for _, name := range matchedNames {
		if strings.ContainsRune(name, ':') {
			return nil, fmt.Errorf("invalid target file name %q in %q", name, dir)
		}
		targetPath := joinWindowsSegment(expectedDirFinal, name)
		pathPtr, perr := windows.UTF16PtrFromString(targetPath)
		if perr != nil {
			return nil, perr
		}
		h, oerr := windows.CreateFile(
			pathPtr,
			windows.GENERIC_READ,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if oerr != nil {
			return nil, fmt.Errorf("open %q in %q: %w", name, dir, oerr)
		}
		ft, terr := windows.GetFileType(h)
		if terr != nil {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("get file type %q in %q: %w", name, dir, terr)
		}
		if ft != windows.FILE_TYPE_DISK {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("%q in %q must be a regular file", name, dir)
		}
		var info windows.ByHandleFileInformation
		if ierr := windows.GetFileInformationByHandle(h, &info); ierr != nil {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("stat %q in %q: %w", name, dir, ierr)
		}
		if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("%q in %q must be a regular file", name, dir)
		}
		childFinal, ferr := finalPathByHandle(h)
		if ferr != nil {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("resolve final path for %q in %q: %w", name, dir, ferr)
		}
		wantChildFinal := joinWindowsSegment(expectedDirFinal, name)
		if !sameWindowsFinalPath(childFinal, wantChildFinal) {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("%q in %q resolved outside verified directory", name, dir)
		}
		curDirFinal, derr := finalPathByHandle(dirH)
		if derr != nil {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("re-verify final path for dir %q: %w", dir, derr)
		}
		if !sameWindowsFinalPath(curDirFinal, expectedDirFinal) {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("directory %q moved or swapped during read", dir)
		}
		f := os.NewFile(uintptr(h), targetPath)
		if f == nil {
			_ = windows.CloseHandle(h)
			return nil, fmt.Errorf("wrap file handle for %q in %q", name, dir)
		}

		remaining := maxTotalBytes - totalBytes
		if remaining < 0 {
			_ = f.Close()
			return nil, fmt.Errorf("directory %q exceeds %d-byte cumulative limit", dir, maxTotalBytes)
		}
		data, rerr := io.ReadAll(io.LimitReader(f, remaining+1))
		cerr := f.Close()
		if rerr != nil {
			return nil, fmt.Errorf("read %q in %q: %w", name, dir, rerr)
		}
		if cerr != nil {
			return nil, fmt.Errorf("close %q in %q: %w", name, dir, cerr)
		}
		if int64(len(data)) > remaining {
			return nil, fmt.Errorf("directory %q exceeds %d-byte cumulative limit", dir, maxTotalBytes)
		}
		totalBytes += int64(len(data))
		out = append(out, NamedFile{Name: name, Data: data})
	}
	return out, nil
}

func normalizeWindowsExts(exts []string) ([]string, error) {
	if len(exts) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(exts))
	for _, raw := range exts {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" || e == "." {
			return nil, fmt.Errorf("invalid extension filter %q", raw)
		}
		if e[0] != '.' {
			e = "." + e
		}
		out = append(out, e)
	}
	return out, nil
}

func matchesWindowsExts(name string, normExts []string) bool {
	if len(normExts) == 0 {
		return true
	}
	lower := strings.ToLower(name)
	for _, ext := range normExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

// OpenRegularReadOnly opens path read-only by traversing every ancestor directory
// component without following reparse points/symlinks or lexically collapsing "..",
// pinning the parent directory without FILE_SHARE_DELETE, rejecting NTFS Alternate Data
// Streams (":"), verifying on the open handle that the target is a regular disk file
// (not a reparse point, directory, or pipe/device), and verifying both child-within-parent
// and parent final path continuity before returning.
func OpenRegularReadOnly(path string) (*os.File, error) {
	rawDir, baseName, err := splitAtomicPath(path)
	if err != nil {
		return nil, err
	}
	if strings.ContainsRune(baseName, ':') {
		return nil, fmt.Errorf("invalid target file name %q in path %q", baseName, path)
	}
	// Pin parent dirH WITHOUT FILE_SHARE_DELETE so concurrent parent renames or junction
	// swaps fail while the leaf handle is opened and verified.
	dirH, expectedDirFinal, err := openDirNoFollowWithShare(rawDir, false, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		return nil, fmt.Errorf("open parent dir %s: %w", rawDir, err)
	}
	defer func() {
		_ = windows.CloseHandle(dirH)
	}()

	targetPath := joinWindowsSegment(expectedDirFinal, baseName)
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
	childFinal, err := finalPathByHandle(h)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("resolve final path for %q: %w", path, err)
	}
	if err := verifyChildHandleFinalPath(expectedDirFinal, baseName, childFinal, h); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%q resolved outside verified parent directory: %w", path, err)
	}
	curDirFinal, err := finalPathByHandle(dirH)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("re-verify final path for parent dir %s: %w", rawDir, err)
	}
	if !sameWindowsFinalPath(curDirFinal, expectedDirFinal) {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("parent directory %s moved or swapped during open", rawDir)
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

// MkdirAllNoFollowExactMode creates path and any missing parent directories segment-by-segment
// without following reparse points/symlinks or collapsing ".." segments lexically. On Windows,
// directory ACLs are inherited from the parent directory and POSIX mode bits are not applied.
func MkdirAllNoFollowExactMode(path string, perm os.FileMode) error {
	return MkdirAllNoFollow(path, perm)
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

// splitWindowsFinalRoot splits a canonical GetFinalPathNameByHandle path (\\?\C:\...,
// \\?\UNC\server\share\..., or \\?\Volume{guid}\...) into its root prefix (without
// trailing backslash) and relative backslash-delimited tail (no leading/trailing slash,
// no empty segments, and no "." or ".." segments).
func splitWindowsFinalRoot(p string) (root, rel string, ok bool) {
	if len(p) < 7 || !strings.HasPrefix(p, `\\?\`) || strings.ContainsRune(p, '/') {
		return "", "", false
	}
	body := p[4:]
	var rem string
	switch {
	case len(body) >= 3 && isASCIIAlpha(body[0]) && body[1] == ':' && body[2] == '\\':
		// Local DOS drive: \\?\C:\ or \\?\C:\dir\sub
		root = p[:6]
		rem = body[3:]
	case len(body) >= 4 && strings.EqualFold(body[:4], `UNC\`):
		// Extended UNC share: \\?\UNC\server\share or \\?\UNC\server\share\dir
		uncRest := body[4:]
		sep1 := strings.IndexByte(uncRest, '\\')
		if sep1 <= 0 {
			return "", "", false
		}
		srv := uncRest[:sep1]
		if srv == "." || srv == ".." {
			return "", "", false
		}
		afterSrv := uncRest[sep1+1:]
		if afterSrv == "" {
			return "", "", false
		}
		sep2 := strings.IndexByte(afterSrv, '\\')
		if sep2 < 0 {
			if afterSrv == "." || afterSrv == ".." {
				return "", "", false
			}
			return p, "", true
		}
		if sep2 == 0 {
			return "", "", false
		}
		shr := afterSrv[:sep2]
		if shr == "." || shr == ".." {
			return "", "", false
		}
		root = p[:8+sep1+1+sep2]
		rem = afterSrv[sep2+1:]
	case len(body) > len("Volume{}\\") && strings.EqualFold(body[:7], "Volume{"):
		// Volume GUID path: \\?\Volume{...}\ or \\?\Volume{...}\dir
		sep := strings.IndexByte(body, '\\')
		if sep < 8 || body[sep-1] != '}' {
			return "", "", false
		}
		root = p[:4+sep]
		rem = body[sep+1:]
	default:
		return "", "", false
	}

	if strings.HasSuffix(rem, `\`) {
		rem = rem[:len(rem)-1]
	}
	if rem == "" {
		return root, "", true
	}
	if strings.HasPrefix(rem, `\`) || strings.Contains(rem, `\\`) {
		return "", "", false
	}
	for seg := range strings.SplitSeq(rem, `\`) {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", false
		}
	}
	return root, rem, true
}

func canonicalWindowsFinalPath(p string) (string, bool) {
	root, rel, ok := splitWindowsFinalRoot(p)
	if !ok {
		return "", false
	}
	if rel == "" {
		return root + `\`, true
	}
	return root + `\` + rel, true
}

func sameWindowsFinalPath(a, b string) bool {
	ca, okA := canonicalWindowsFinalPath(a)
	cb, okB := canonicalWindowsFinalPath(b)
	if !okA || !okB {
		return false
	}
	return strings.EqualFold(ca, cb)
}

func windowsParentFinalPath(curFinal string) (parent string, isRoot bool, err error) {
	root, rel, ok := splitWindowsFinalRoot(curFinal)
	if !ok {
		return "", false, fmt.Errorf("cannot determine physical parent of %q", curFinal)
	}
	if rel == "" {
		return root + `\`, true, nil
	}
	idx := strings.LastIndexByte(rel, '\\')
	if idx < 0 {
		return root + `\`, false, nil
	}
	return root + `\` + rel[:idx], false, nil
}

func isDirectWindowsChild(parentFinal, childFinal string) bool {
	childParent, isRoot, err := windowsParentFinalPath(childFinal)
	if err != nil || isRoot {
		return false
	}
	return sameWindowsFinalPath(childParent, parentFinal)
}

func verifyChildFinalPath(parentFinal, seg, childFinal, childOpened string) error {
	if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `/\`) {
		return fmt.Errorf("invalid child segment %q", seg)
	}
	want := joinWindowsSegment(parentFinal, seg)
	if sameWindowsFinalPath(childFinal, want) {
		return nil
	}
	// Permit NTFS 8.3 short-name components (e.g. C:\Users\RUNNER~1 -> C:\Users\runneradmin
	// in Windows %TEMP%) ONLY when the opened handle path exactly matches want AND the
	// normalized final path remains a strict direct child of parentFinal.
	if childOpened != "" && sameWindowsFinalPath(childOpened, want) && isDirectWindowsChild(parentFinal, childFinal) {
		return nil
	}
	return fmt.Errorf("child %q resolved to %q outside verified parent %q", seg, childFinal, parentFinal)
}

func verifyChildHandleFinalPath(parentFinal, seg, childFinal string, h windows.Handle) error {
	if err := verifyChildFinalPath(parentFinal, seg, childFinal, ""); err == nil {
		return nil
	}
	opened, err := finalPathByHandleOpened(h)
	if err != nil {
		return fmt.Errorf("child %q resolved to %q outside verified parent %q", seg, childFinal, parentFinal)
	}
	return verifyChildFinalPath(parentFinal, seg, childFinal, opened)
}

func verifyParentStepFinalPath(curFinal, nextFinal string, atRoot bool) error {
	if atRoot {
		if !sameWindowsFinalPath(nextFinal, curFinal) {
			return fmt.Errorf("volume root %q resolved unexpectedly to %q on parent traversal", curFinal, nextFinal)
		}
		return nil
	}
	if !isDirectWindowsChild(nextFinal, curFinal) {
		return fmt.Errorf("parent traversal from %q resolved to non-parent %q", curFinal, nextFinal)
	}
	return nil
}

// openDirNoFollow traverses dir component-by-component without lexical filepath.Clean ".."
// collapse, verifying each segment with FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT,
// FILE_ATTRIBUTE_REPARSE_POINT == 0, and canonical GetFinalPathNameByHandle parent-child
// continuity. When create is true, any ".." segment is rejected before touching the
// filesystem, and missing segments are created via CreateDirectory and re-verified with
// FILE_FLAG_OPEN_REPARSE_POINT (handling ERROR_ALREADY_EXISTS races safely).
func openDirNoFollow(dir string, create bool) (windows.Handle, string, error) {
	return openDirNoFollowWithShare(dir, create, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
}

func openDirNoFollowWithShare(dir string, create bool, finalShareMode uint32) (windows.Handle, string, error) {
	root, segments, err := parseWindowsDirPath(dir, !create)
	if err != nil {
		return windows.InvalidHandle, "", err
	}

	const defaultShare uint32 = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	baseShare := defaultShare
	if len(segments) == 0 {
		baseShare = finalShareMode
	}
	curH, err := openVerifiedDirHandleWithShare(root, baseShare)
	if err != nil {
		return windows.InvalidHandle, "", fmt.Errorf("open base dir %q for %q: %w", root, dir, err)
	}
	curFinalRaw, err := finalPathByHandle(curH)
	if err != nil {
		_ = windows.CloseHandle(curH)
		return windows.InvalidHandle, "", fmt.Errorf("resolve base dir %q for %q: %w", root, dir, err)
	}
	curFinal, ok := canonicalWindowsFinalPath(curFinalRaw)
	if !ok {
		_ = windows.CloseHandle(curH)
		return windows.InvalidHandle, "", fmt.Errorf("unexpected canonical base dir %q for %q", curFinalRaw, dir)
	}

	for i, seg := range segments {
		segShare := defaultShare
		if i == len(segments)-1 {
			segShare = finalShareMode
		}
		if seg == ".." {
			if create {
				_ = windows.CloseHandle(curH)
				return windows.InvalidHandle, "", fmt.Errorf("refusing parent-directory traversal %q in %q", seg, dir)
			}
			parentPath, atRoot, perr := windowsParentFinalPath(curFinal)
			if perr != nil {
				_ = windows.CloseHandle(curH)
				return windows.InvalidHandle, "", fmt.Errorf("resolve physical parent for %q in %q: %w", seg, dir, perr)
			}
			nextH, oerr := openVerifiedDirHandleWithShare(parentPath, segShare)
			if oerr != nil {
				_ = windows.CloseHandle(curH)
				return windows.InvalidHandle, "", fmt.Errorf("open parent dir segment %q in %q: %w", seg, dir, oerr)
			}
			nextFinalRaw, ferr := finalPathByHandle(nextH)
			if ferr != nil {
				_ = windows.CloseHandle(nextH)
				_ = windows.CloseHandle(curH)
				return windows.InvalidHandle, "", fmt.Errorf("resolve final path for %q in %q: %w", seg, dir, ferr)
			}
			nextFinal, nok := canonicalWindowsFinalPath(nextFinalRaw)
			if !nok {
				_ = windows.CloseHandle(nextH)
				_ = windows.CloseHandle(curH)
				return windows.InvalidHandle, "", fmt.Errorf("unexpected canonical parent path %q in %q", nextFinalRaw, dir)
			}
			if verr := verifyParentStepFinalPath(curFinal, nextFinal, atRoot); verr != nil {
				_ = windows.CloseHandle(nextH)
				_ = windows.CloseHandle(curH)
				return windows.InvalidHandle, "", fmt.Errorf("verify parent dir segment %q in %q: %w", seg, dir, verr)
			}
			curNow, cerr := finalPathByHandle(curH)
			if cerr != nil || !sameWindowsFinalPath(curNow, curFinal) {
				_ = windows.CloseHandle(nextH)
				_ = windows.CloseHandle(curH)
				if cerr != nil {
					return windows.InvalidHandle, "", fmt.Errorf("re-verify current dir before %q in %q: %w", seg, dir, cerr)
				}
				return windows.InvalidHandle, "", fmt.Errorf("directory %q moved or swapped during %q traversal", dir, seg)
			}
			_ = windows.CloseHandle(curH)
			curH = nextH
			curFinal = nextFinal
			continue
		}

		nextPath := joinWindowsSegment(curFinal, seg)
		nextH, oerr := openVerifiedDirHandleWithShare(nextPath, segShare)
		if oerr != nil {
			if create && (errors.Is(oerr, windows.ERROR_FILE_NOT_FOUND) || errors.Is(oerr, windows.ERROR_PATH_NOT_FOUND)) {
				curNow, cerr := finalPathByHandle(curH)
				if cerr != nil || !sameWindowsFinalPath(curNow, curFinal) {
					_ = windows.CloseHandle(curH)
					if cerr != nil {
						return windows.InvalidHandle, "", fmt.Errorf("re-verify parent dir before mkdir %q in %q: %w", seg, dir, cerr)
					}
					return windows.InvalidHandle, "", fmt.Errorf("parent directory for %q moved or swapped before mkdir", dir)
				}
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
				nextH, oerr = openVerifiedDirHandleWithShare(nextPath, segShare)
				if oerr != nil {
					_ = windows.CloseHandle(curH)
					return windows.InvalidHandle, "", fmt.Errorf("open dir segment %q in %q: %w", seg, dir, oerr)
				}
			} else {
				_ = windows.CloseHandle(curH)
				return windows.InvalidHandle, "", fmt.Errorf("open dir segment %q in %q: %w", seg, dir, oerr)
			}
		}
		nextFinalRaw, ferr := finalPathByHandle(nextH)
		if ferr != nil {
			_ = windows.CloseHandle(nextH)
			_ = windows.CloseHandle(curH)
			return windows.InvalidHandle, "", fmt.Errorf("resolve final path for %q in %q: %w", seg, dir, ferr)
		}
		nextFinal, nok := canonicalWindowsFinalPath(nextFinalRaw)
		if !nok {
			_ = windows.CloseHandle(nextH)
			_ = windows.CloseHandle(curH)
			return windows.InvalidHandle, "", fmt.Errorf("unexpected canonical path %q for %q in %q", nextFinalRaw, seg, dir)
		}
		if verr := verifyChildHandleFinalPath(curFinal, seg, nextFinal, nextH); verr != nil {
			_ = windows.CloseHandle(nextH)
			_ = windows.CloseHandle(curH)
			return windows.InvalidHandle, "", fmt.Errorf("verify dir segment %q in %q: %w", seg, dir, verr)
		}
		curNow, cerr := finalPathByHandle(curH)
		if cerr != nil || !sameWindowsFinalPath(curNow, curFinal) {
			_ = windows.CloseHandle(nextH)
			_ = windows.CloseHandle(curH)
			if cerr != nil {
				return windows.InvalidHandle, "", fmt.Errorf("re-verify parent dir for %q in %q: %w", seg, dir, cerr)
			}
			return windows.InvalidHandle, "", fmt.Errorf("parent directory moved or swapped while traversing %q in %q", seg, dir)
		}
		_ = windows.CloseHandle(curH)
		curH = nextH
		curFinal = nextFinal
	}
	return curH, curFinal, nil
}

func openVerifiedDirHandle(dirPath string) (windows.Handle, error) {
	return openVerifiedDirHandleWithShare(dirPath, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
}

func openVerifiedDirHandleWithShare(dirPath string, shareMode uint32) (windows.Handle, error) {
	pathPtr, err := windows.UTF16PtrFromString(dirPath)
	if err != nil {
		return windows.InvalidHandle, err
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ,
		shareMode,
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

func finalPathByHandle(h windows.Handle) (string, error) {
	return finalPathByHandleWithFlags(h, winFileNameNormalized|winVolumeNameDOS)
}

func finalPathByHandleOpened(h windows.Handle) (string, error) {
	return finalPathByHandleWithFlags(h, winFileNameOpened|winVolumeNameDOS)
}

func finalPathByHandleWithFlags(h windows.Handle, flags uint32) (string, error) {
	buf := make([]uint16, 260)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), flags)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", errors.New("GetFinalPathNameByHandle returned empty path")
		}
		if n < uint32(len(buf)) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		if n > 32784 {
			return "", fmt.Errorf("final path length %d exceeds Windows maximum", n)
		}
		buf = make([]uint16, n)
	}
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
