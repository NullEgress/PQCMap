//go:build unix

package safefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// NamedFile holds the base filename and bounded contents of one regular directory entry.
type NamedFile struct {
	Name string
	Data []byte
}

// ReadRegularDirFiles traverses dir without following symlinks or lexically collapsing "..",
// enumerates directory entries deterministically sorted by name directly from the pinned
// directory descriptor, filters by case-insensitive exts (if non-empty), rejects any symlink
// or non-regular matching entry (opening via Openat with O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC
// + fstat S_IFREG + clearing O_NONBLOCK), and enforces maxFiles and cumulative maxTotalBytes
// across all matched files (failing closed if exceeded).
func ReadRegularDirFiles(dir string, exts []string, maxFiles int, maxTotalBytes int64) ([]NamedFile, error) {
	if maxFiles <= 0 {
		return nil, fmt.Errorf("maxFiles must be > 0 (got %d)", maxFiles)
	}
	if maxTotalBytes <= 0 {
		return nil, fmt.Errorf("maxTotalBytes must be > 0 (got %d)", maxTotalBytes)
	}
	normExts, err := normalizeUnixExts(exts)
	if err != nil {
		return nil, err
	}

	dirFD, err := openDirNoFollow(dir, false, 0)
	if err != nil {
		return nil, fmt.Errorf("open dir %q: %w", dir, err)
	}
	defer func() { _ = unix.Close(dirFD) }()

	// dirFD is already proven S_IFDIR by openDirNoFollow; clear O_NONBLOCK before wrapping
	// a duplicate descriptor in os.NewFile so Darwin/*BSD avoids kqueue registration.
	if err := unix.SetNonblock(dirFD, false); err != nil {
		return nil, fmt.Errorf("clear nonblock on dir %q: %w", dir, err)
	}
	dupFD, err := ignoringEINTRInt(func() (int, error) {
		return unix.FcntlInt(uintptr(dirFD), unix.F_DUPFD_CLOEXEC, 0)
	})
	if err != nil {
		return nil, fmt.Errorf("dup dir %q: %w", dir, err)
	}
	dirFile := os.NewFile(uintptr(dupFD), dir)
	if dirFile == nil {
		_ = unix.Close(dupFD)
		return nil, fmt.Errorf("wrap directory descriptor for %q", dir)
	}

	maxScanEntries := max(65536, maxFiles*16)
	var matchedNames []string
	scanned := 0
	for {
		batch, rerr := dirFile.Readdirnames(1024)
		for _, name := range batch {
			if name == "." || name == ".." {
				continue
			}
			scanned++
			if scanned > maxScanEntries {
				_ = dirFile.Close()
				return nil, fmt.Errorf("directory %q exceeds maximum entry scan cap (%d)", dir, maxScanEntries)
			}
			if strings.IndexByte(name, 0) >= 0 || strings.ContainsRune(name, '/') {
				_ = dirFile.Close()
				return nil, fmt.Errorf("invalid directory entry name %q in %q", name, dir)
			}
			if !matchesUnixExts(name, normExts) {
				continue
			}
			matchedNames = append(matchedNames, name)
		}
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			_ = dirFile.Close()
			return nil, fmt.Errorf("read dir %q: %w", dir, rerr)
		}
	}
	if cerr := dirFile.Close(); cerr != nil {
		return nil, fmt.Errorf("close dir listing %q: %w", dir, cerr)
	}

	slices.Sort(matchedNames)
	if len(matchedNames) > maxFiles {
		return nil, fmt.Errorf("directory %q matched %d files, exceeding limit %d", dir, len(matchedNames), maxFiles)
	}

	const fileFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	out := make([]NamedFile, 0, len(matchedNames))
	var totalBytes int64
	for _, name := range matchedNames {
		fd, oerr := ignoringEINTRInt(func() (int, error) {
			return unix.Openat(dirFD, name, fileFlags, 0)
		})
		if oerr != nil {
			return nil, fmt.Errorf("open %q in %q: %w", name, dir, oerr)
		}
		var st unix.Stat_t
		if serr := ignoringEINTR(func() error { return unix.Fstat(fd, &st) }); serr != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("fstat %q in %q: %w", name, dir, serr)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("%q in %q must be a regular file", name, dir)
		}
		if nberr := unix.SetNonblock(fd, false); nberr != nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("clear nonblock on %q in %q: %w", name, dir, nberr)
		}
		f := os.NewFile(uintptr(fd), name)
		if f == nil {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("wrap file descriptor for %q in %q", name, dir)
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

func normalizeUnixExts(exts []string) ([]string, error) {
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

func matchesUnixExts(name string, normExts []string) bool {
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
// component without following symlinks or lexically collapsing "..", opening the leaf
// without following symlinks or blocking on FIFOs, and verifying via fstat on the open
// descriptor that the target is a regular file.
func OpenRegularReadOnly(path string) (*os.File, error) {
	rawDir, baseName, err := splitAtomicPath(path)
	if err != nil {
		return nil, err
	}
	dirFD, err := openDirNoFollow(rawDir, false, 0)
	if err != nil {
		return nil, fmt.Errorf("open parent dir %s: %w", rawDir, err)
	}
	const fileFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	fd, err := ignoringEINTRInt(func() (int, error) {
		return unix.Openat(dirFD, baseName, fileFlags, 0)
	})
	_ = unix.Close(dirFD)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", path, err)
	}

	var st unix.Stat_t
	if err := ignoringEINTR(func() error { return unix.Fstat(fd, &st) }); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	// Clear O_NONBLOCK once S_IFREG is proven so os.NewFile does not register regular disk
	// files with kqueue on Darwin/*BSD.
	if err := unix.SetNonblock(fd, false); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("clear nonblock on %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("wrap file descriptor for %q", path)
	}
	return f, nil
}

// MkdirAllNoFollow creates dir and any missing parent directories segment-by-segment
// without following symlinks or collapsing ".." segments lexically. Any ".." component
// is rejected before creating directories.
func MkdirAllNoFollow(dir string, perm os.FileMode) error {
	dirFD, err := openDirNoFollow(dir, true, uint32(perm&0o777))
	if err != nil {
		return err
	}
	return unix.Close(dirFD)
}

// MkdirAllNoFollowExactMode creates path and any missing parent directories segment-by-segment
// without following symlinks or collapsing ".." segments lexically, then applies perm&0o777
// via fchmod strictly to the verified leaf directory descriptor (never ancestor directories)
// so pre-existing looser directories are tightened and process umask cannot alter the target mode.
func MkdirAllNoFollowExactMode(path string, perm os.FileMode) error {
	mode := uint32(perm & 0o777)
	dirFD, err := openDirNoFollow(path, true, mode)
	if err != nil {
		return err
	}
	chmodErr := ignoringEINTR(func() error {
		return unix.Fchmod(dirFD, mode)
	})
	closeErr := unix.Close(dirFD)
	if chmodErr != nil {
		return fmt.Errorf("fchmod dir %q: %w", path, chmodErr)
	}
	return closeErr
}

// SyncDir traverses every component of dir without following symlinks, collapsing ".."
// lexically, or blocking on FIFOs, verifies via fstat that each traversed segment and the
// final target is a directory, and calls fsync. Only filesystem-unsupported errnos
// (EINVAL, EROFS, ENOTSUP, EOPNOTSUPP) are ignored; real I/O, ENOSPC, and close errors
// are propagated.
func SyncDir(dir string) error {
	dirFD, err := openDirNoFollow(dir, false, 0)
	if err != nil {
		return err
	}
	syncErr := ignoringEINTR(func() error { return unix.Fsync(dirFD) })
	closeErr := unix.Close(dirFD)
	if syncErr != nil && !isIgnorableUnixDirSyncErr(syncErr) {
		return syncErr
	}
	return closeErr
}

// openDirNoFollow traverses dir component-by-component from "/" (if absolute) or "." (if
// relative) using Openat with O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC and Fstat
// verification on every segment without lexically collapsing "..". When create is true,
// any ".." component is rejected before touching the filesystem, and missing segments are
// created via Mkdirat and reopened with O_NOFOLLOW (safely handling EEXIST races).
func openDirNoFollow(dir string, create bool, dirPerm uint32) (int, error) {
	if dir == "" {
		return -1, errors.New("directory path must not be empty")
	}
	if strings.IndexByte(dir, 0) >= 0 {
		return -1, fmt.Errorf("directory path %q must not contain NUL byte", dir)
	}

	isAbs := dir[0] == '/'
	rawParts := strings.Split(dir, "/")
	segments := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." && create {
			return -1, fmt.Errorf("refusing parent-directory traversal %q in %q", "..", dir)
		}
		segments = append(segments, seg)
	}

	const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
	start := "."
	if isAbs {
		start = "/"
	}
	curFD, err := ignoringEINTRInt(func() (int, error) {
		return unix.Open(start, dirFlags, 0)
	})
	if err != nil {
		return -1, fmt.Errorf("open base dir %q for %q: %w", start, dir, err)
	}
	if err := verifyDirFD(curFD, start); err != nil {
		_ = unix.Close(curFD)
		return -1, err
	}

	for idx, seg := range segments {
		nextFD, oerr := ignoringEINTRInt(func() (int, error) {
			return unix.Openat(curFD, seg, dirFlags, 0)
		})
		if oerr != nil {
			if isAbs && idx == 0 {
				if ssvFD, ok := openDarwinSSVRootLink(curFD, seg, dirFlags); ok {
					nextFD = ssvFD
					oerr = nil
				}
			}
		}
		if oerr != nil {
			if create && errors.Is(oerr, unix.ENOENT) {
				mkErr := ignoringEINTR(func() error {
					return unix.Mkdirat(curFD, seg, dirPerm)
				})
				if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
					_ = unix.Close(curFD)
					return -1, fmt.Errorf("mkdir %q in %q: %w", seg, dir, mkErr)
				}
				nextFD, oerr = ignoringEINTRInt(func() (int, error) {
					return unix.Openat(curFD, seg, dirFlags, 0)
				})
				if oerr != nil {
					_ = unix.Close(curFD)
					return -1, fmt.Errorf("open dir segment %q in %q: %w", seg, dir, oerr)
				}
			} else {
				_ = unix.Close(curFD)
				return -1, fmt.Errorf("open dir segment %q in %q: %w", seg, dir, oerr)
			}
		}
		if verr := verifyDirFD(nextFD, seg); verr != nil {
			_ = unix.Close(nextFD)
			_ = unix.Close(curFD)
			return -1, verr
		}
		_ = unix.Close(curFD)
		curFD = nextFD
	}
	return curFD, nil
}

func verifyDirFD(fd int, name string) error {
	var st unix.Stat_t
	if err := ignoringEINTR(func() error { return unix.Fstat(fd, &st) }); err != nil {
		return fmt.Errorf("fstat dir %q: %w", name, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return fmt.Errorf("%q must be a directory", name)
	}
	return nil
}

// openDarwinSSVRootLink allows ONLY macOS Signed System Volume depth-1 root-owned OS
// symlinks (/var -> private/var, /tmp -> private/tmp, /etc -> private/etc) when
// traversing from "/", verifying root ownership on the symlink, /private, and
// /private/<seg>. Never applies on Linux or at nested depths.
func openDarwinSSVRootLink(rootFD int, seg string, dirFlags int) (int, bool) {
	if runtime.GOOS != "darwin" {
		return -1, false
	}
	if seg != "var" && seg != "tmp" && seg != "etc" {
		return -1, false
	}
	var linkSt unix.Stat_t
	if err := ignoringEINTR(func() error {
		return unix.Fstatat(rootFD, seg, &linkSt, unix.AT_SYMLINK_NOFOLLOW)
	}); err != nil {
		return -1, false
	}
	if linkSt.Mode&unix.S_IFMT != unix.S_IFLNK || linkSt.Uid != 0 {
		return -1, false
	}
	target, err := os.Readlink("/" + seg)
	if err != nil || (target != "private/"+seg && target != "/private/"+seg) {
		return -1, false
	}
	privFD, err := ignoringEINTRInt(func() (int, error) {
		return unix.Openat(rootFD, "private", dirFlags, 0)
	})
	if err != nil {
		return -1, false
	}
	defer func() { _ = unix.Close(privFD) }()
	var privSt unix.Stat_t
	if err := ignoringEINTR(func() error { return unix.Fstat(privFD, &privSt) }); err != nil {
		return -1, false
	}
	if privSt.Mode&unix.S_IFMT != unix.S_IFDIR || privSt.Uid != 0 {
		return -1, false
	}
	targetFD, err := ignoringEINTRInt(func() (int, error) {
		return unix.Openat(privFD, seg, dirFlags, 0)
	})
	if err != nil {
		return -1, false
	}
	var targetSt unix.Stat_t
	if err := ignoringEINTR(func() error { return unix.Fstat(targetFD, &targetSt) }); err != nil {
		_ = unix.Close(targetFD)
		return -1, false
	}
	if targetSt.Mode&unix.S_IFMT != unix.S_IFDIR || targetSt.Uid != 0 {
		_ = unix.Close(targetFD)
		return -1, false
	}
	return targetFD, true
}

func ignoringEINTR(fn func() error) error {
	for {
		err := fn()
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func ignoringEINTRInt(fn func() (int, error)) (int, error) {
	for {
		v, err := fn()
		if !errors.Is(err, unix.EINTR) {
			return v, err
		}
	}
}

func isIgnorableUnixDirSyncErr(err error) bool {
	return errors.Is(err, unix.EINVAL) ||
		errors.Is(err, unix.EROFS) ||
		errors.Is(err, unix.ENOTSUP) ||
		errors.Is(err, unix.EOPNOTSUPP)
}
