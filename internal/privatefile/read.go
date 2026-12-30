// Package privatefile reads bounded, owner-only credentials on Unix.
package privatefile

import (
	"bytes"
	"errors"
	"io"
	"os"
	"syscall"
)

const maxSize = 64 << 10

func Read(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open credential file")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, errors.New("cannot stat credential file")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || (info.Mode().Perm() != 0600 && info.Mode().Perm() != 0400) || int(stat.Uid) != os.Geteuid() {
		return nil, errors.New("credential file must be a private regular file owned by the current user (mode 0600 or 0400)")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(data) > maxSize {
		return nil, errors.New("credential file unreadable or exceeds 64 KiB")
	}
	data = bytes.TrimSuffix(bytes.TrimSuffix(data, []byte("\n")), []byte("\r"))
	if len(data) == 0 {
		return nil, errors.New("empty credential file")
	}
	return data, nil
}
