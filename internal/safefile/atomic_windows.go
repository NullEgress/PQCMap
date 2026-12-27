//go:build windows

package safefile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

func writeAtomicFile(path, rawDir, baseName string, perm os.FileMode, writeFn func(io.Writer) error) error {
	// Validate leaf before creating any missing parent directories.
	if strings.ContainsRune(baseName, ':') {
		return fmt.Errorf("invalid target file name %q in path %q", baseName, path)
	}

	// Traverse, create if missing, and pin the parent directory WITHOUT FILE_SHARE_DELETE
	// so dirH cannot be renamed or swapped while temp creation and MoveFileEx commit occur.
	dirH, verifiedDir, err := openDirNoFollowWithShare(rawDir, true, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		return fmt.Errorf("open parent dir %s: %w", rawDir, err)
	}
	dirClosed := false
	defer func() {
		if !dirClosed {
			_ = windows.CloseHandle(dirH)
		}
	}()

	targetPath := joinWindowsSegment(verifiedDir, baseName)
	targetPtr, err := windows.UTF16PtrFromString(targetPath)
	if err != nil {
		return fmt.Errorf("invalid target path %s: %w", path, err)
	}

	// Reject existing reparse points, directories, or non-disk targets BEFORE creating any temp file.
	leafH, err := windows.CreateFile(
		targetPtr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err == nil {
		ft, ftErr := windows.GetFileType(leafH)
		var leafInfo windows.ByHandleFileInformation
		infoErr := windows.GetFileInformationByHandle(leafH, &leafInfo)
		leafFinal, finalErr := finalPathByHandle(leafH)
		var childVerifyErr error
		if finalErr == nil {
			childVerifyErr = verifyChildHandleFinalPath(verifiedDir, baseName, leafFinal, leafH)
		}
		_ = windows.CloseHandle(leafH)
		if infoErr != nil {
			return fmt.Errorf("inspect target %s: %w", path, infoErr)
		}
		if leafInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("refusing to write through reparse point %s", path)
		}
		if leafInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			return fmt.Errorf("refusing to overwrite directory %s", path)
		}
		if ftErr != nil || ft != windows.FILE_TYPE_DISK {
			return fmt.Errorf("refusing to overwrite non-regular target %s", path)
		}
		if finalErr != nil {
			return fmt.Errorf("resolve target %s: %w", path, finalErr)
		}
		if childVerifyErr != nil {
			return fmt.Errorf("target %s resolved outside verified parent directory: %w", path, childVerifyErr)
		}
	} else if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return fmt.Errorf("inspect target %s: %w", path, err)
	}

	var (
		tmpH    windows.Handle
		tmpName string
		tmpPath string
		tmpPtr  *uint16
	)
	for attempt := range tempNameAttempts {
		name, nerr := randomTempName()
		if nerr != nil {
			return nerr
		}
		candPath := joinWindowsSegment(verifiedDir, name)
		candPtr, perr := windows.UTF16PtrFromString(candPath)
		if perr != nil {
			return fmt.Errorf("temp file path for %s: %w", path, perr)
		}
		h, cerr := windows.CreateFile(
			candPtr,
			windows.GENERIC_WRITE|windows.GENERIC_READ,
			0,
			nil,
			windows.CREATE_NEW,
			windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT,
			0,
		)
		if cerr == nil {
			tmpH = h
			tmpName = name
			tmpPath = candPath
			tmpPtr = candPtr
			break
		}
		if (errors.Is(cerr, windows.ERROR_FILE_EXISTS) || errors.Is(cerr, windows.ERROR_ALREADY_EXISTS)) &&
			attempt < tempNameAttempts-1 {
			continue
		}
		return fmt.Errorf("temp file for %s: %w", path, cerr)
	}

	tmpFinal, ferr := finalPathByHandle(tmpH)
	if ferr != nil {
		_ = windows.CloseHandle(tmpH)
		return fmt.Errorf("resolve temp file for %s: %w", path, ferr)
	}
	if verr := verifyChildHandleFinalPath(verifiedDir, tmpName, tmpFinal, tmpH); verr != nil {
		_ = windows.CloseHandle(tmpH)
		return fmt.Errorf("temp file for %s resolved outside verified parent directory: %w", path, verr)
	}
	curDirFinal, derr := finalPathByHandle(dirH)
	if derr != nil {
		_ = windows.CloseHandle(tmpH)
		return fmt.Errorf("re-verify parent dir %s: %w", rawDir, derr)
	}
	if !sameWindowsFinalPath(curDirFinal, verifiedDir) {
		_ = windows.CloseHandle(tmpH)
		return fmt.Errorf("parent directory %s moved or swapped during temp creation", rawDir)
	}

	tmp := os.NewFile(uintptr(tmpH), tmpPath)
	if tmp == nil {
		_ = windows.CloseHandle(tmpH)
		_ = os.Remove(tmpPath)
		return fmt.Errorf("wrap temp file handle for %s", path)
	}

	tmpClosed := false
	committed := false
	defer func() {
		if !tmpClosed {
			_ = tmp.Close()
		}
		if !committed {
			_ = os.Remove(tmpPath)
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
	curDirFinal, derr = finalPathByHandle(dirH)
	if derr != nil {
		return fmt.Errorf("re-verify parent dir %s before commit: %w", rawDir, derr)
	}
	if !sameWindowsFinalPath(curDirFinal, verifiedDir) {
		return fmt.Errorf("parent directory %s moved or swapped before commit", rawDir)
	}
	if err := windows.MoveFileEx(tmpPtr, targetPtr, windows.MOVEFILE_REPLACE_EXISTING); err != nil {
		return fmt.Errorf("rename %s: %w", path, err)
	}
	committed = true

	dirClosed = true
	if err := flushAndCloseDirHandle(dirH); err != nil {
		return fmt.Errorf("sync dir %s: %w", verifiedDir, err)
	}
	return nil
}
