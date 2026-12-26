//go:build unix

package safefile

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

func writeAtomicFile(path, rawDir, baseName string, perm os.FileMode, writeFn func(io.Writer) error) error {
	// Pin, create if missing, and verify every parent directory component BEFORE touching
	// any temp file or target. Leaf validation in splitAtomicPath already ran.
	dirFD, err := openDirNoFollow(rawDir, true, 0o750)
	if err != nil {
		return fmt.Errorf("open parent dir %s: %w", rawDir, err)
	}
	dirClosed := false
	defer func() {
		if !dirClosed {
			_ = unix.Close(dirFD)
		}
	}()

	// Fail closed BEFORE creating any temp file if the leaf target is a symlink or non-regular file.
	var leafSt unix.Stat_t
	err = ignoringEINTR(func() error {
		return unix.Fstatat(dirFD, baseName, &leafSt, unix.AT_SYMLINK_NOFOLLOW)
	})
	if err == nil {
		switch leafSt.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			return fmt.Errorf("refusing to write through symlink %s: %w", path, unix.ELOOP)
		case unix.S_IFDIR:
			return fmt.Errorf("refusing to overwrite directory %s: %w", path, unix.EISDIR)
		case unix.S_IFREG:
			// Regular file overwrite is permitted.
		default:
			return fmt.Errorf("refusing to overwrite non-regular target %s", path)
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("stat target %s: %w", path, err)
	}

	// Create exclusive temp file strictly inside the pinned parent dirFD.
	var (
		tmpFD   int
		tmpName string
	)
	for attempt := range tempNameAttempts {
		name, nerr := randomTempName()
		if nerr != nil {
			return nerr
		}
		fd, oerr := ignoringEINTRInt(func() (int, error) {
			return unix.Openat(
				dirFD,
				name,
				unix.O_CREAT|unix.O_EXCL|unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC,
				uint32(perm&0o777),
			)
		})
		if oerr == nil {
			tmpFD = fd
			tmpName = name
			break
		}
		if errors.Is(oerr, unix.EEXIST) && attempt < tempNameAttempts-1 {
			continue
		}
		return fmt.Errorf("temp file for %s: %w", path, oerr)
	}

	tmpDisplay := rawDir + "/" + tmpName
	if rawDir == "/" {
		tmpDisplay = "/" + tmpName
	}
	tmp := os.NewFile(uintptr(tmpFD), tmpDisplay)
	if tmp == nil {
		_ = unix.Close(tmpFD)
		_ = ignoringEINTR(func() error { return unix.Unlinkat(dirFD, tmpName, 0) })
		return fmt.Errorf("wrap temp file descriptor for %s", path)
	}

	tmpClosed := false
	committed := false
	// Registered after dirFD defer so LIFO order closes tmp and unlinks tmpName while dirFD is open.
	defer func() {
		if !tmpClosed {
			_ = tmp.Close()
		}
		if !committed {
			_ = ignoringEINTR(func() error { return unix.Unlinkat(dirFD, tmpName, 0) })
		}
	}()

	if err := tmp.Chmod(perm.Perm()); err != nil {
		return fmt.Errorf("chmod %s: %w", path, err)
	}
	if err := writeFn(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync %s: %w", path, err)
	}
	tmpClosed = true
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	if err := ignoringEINTR(func() error { return unix.Renameat(dirFD, tmpName, dirFD, baseName) }); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	committed = true

	syncErr := ignoringEINTR(func() error { return unix.Fsync(dirFD) })
	dirClosed = true
	closeErr := unix.Close(dirFD)
	if syncErr != nil && !isIgnorableUnixDirSyncErr(syncErr) {
		return fmt.Errorf("sync dir %s: %w", rawDir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close dir %s: %w", rawDir, closeErr)
	}
	return nil
}
