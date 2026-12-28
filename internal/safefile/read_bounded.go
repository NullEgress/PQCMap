package safefile

import (
	"errors"
	"fmt"
	"io"
	"math"
)

// ErrMaxBytesExceeded indicates that a regular file exceeded the caller-supplied maxBytes cap.
var ErrMaxBytesExceeded = errors.New("file exceeds maximum byte limit")

// ReadRegularFileBounded opens path via OpenRegularReadOnly (rejecting symlinks, directories,
// FIFOs, devices, and unsafe paths without blocking), reads at most maxBytes+1 bytes, closes
// the descriptor while checking both read and close errors, and fails closed wrapping
// ErrMaxBytesExceeded if the file size exceeds maxBytes.
func ReadRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, fmt.Errorf("maxBytes must be > 0 (got %d)", maxBytes)
	}
	if maxBytes == math.MaxInt64 {
		return nil, fmt.Errorf("maxBytes must be < %d (got %d)", int64(math.MaxInt64), maxBytes)
	}

	f, err := OpenRegularReadOnly(path)
	if err != nil {
		return nil, err
	}

	data, readErr := io.ReadAll(io.LimitReader(f, maxBytes+1))
	closeErr := f.Close()
	if readErr != nil {
		clear(data)
		if closeErr != nil {
			return nil, fmt.Errorf("read %q: %w (close: %v)", path, readErr, closeErr)
		}
		return nil, fmt.Errorf("read %q: %w", path, readErr)
	}
	if closeErr != nil {
		clear(data)
		return nil, fmt.Errorf("close %q: %w", path, closeErr)
	}
	if int64(len(data)) > maxBytes {
		clear(data)
		return nil, fmt.Errorf("%w: file %q exceeds %d-byte limit", ErrMaxBytesExceeded, path, maxBytes)
	}
	return data, nil
}
