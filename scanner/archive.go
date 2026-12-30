package scanner

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

const archiveVersion = "darkprobe.archive.v1"

type archive struct {
	Schema    string     `json:"schema"`
	Snapshots []Snapshot `json:"snapshots"`
}

// SnapshotID identifies the normalized snapshot, independent of its filename.
func SnapshotID(s Snapshot) (string, error) {
	data, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

// StoredMemory serializes imports by locking the directory, since the archive
// file itself is replaced on commit. Failed comparisons never replace history.
func StoredMemory(dir string, incoming []Snapshot) (MemoryReport, error) {
	var empty MemoryReport
	if len(incoming) > 0 {
		if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
			return empty, err
		}
	}
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return empty, err
	}
	defer d.Close()
	info, err := d.Stat()
	if err != nil {
		return empty, err
	}
	if !privateOwner(info) {
		return empty, fmt.Errorf("store must be a private directory owned by the current user")
	}
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return empty, fmt.Errorf("lock memory store: %w", err)
	}
	path := filepath.Join(dir, "history.json")
	var a archive
	f, err := os.Lstat(path)
	if err == nil {
		if !f.Mode().IsRegular() || !privateOwner(f) {
			return empty, fmt.Errorf("store history must be a private regular file owned by the current user")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return empty, err
		}
		if err := decodeStrict(data, &a); err != nil {
			return empty, fmt.Errorf("read store: %w", err)
		}
		if a.Schema != archiveVersion || len(a.Snapshots) == 0 {
			return empty, fmt.Errorf("invalid or unsupported memory store")
		}
	} else if !os.IsNotExist(err) || len(incoming) == 0 {
		return empty, err
	}
	a.Schema = archiveVersion
	seen := map[string]bool{}
	original := len(a.Snapshots)
	for _, s := range a.Snapshots {
		id, err := SnapshotID(s)
		if err != nil {
			return empty, err
		}
		seen[id] = true
	}
	for _, s := range incoming {
		id, err := SnapshotID(s)
		if err != nil {
			return empty, err
		}
		if !seen[id] {
			a.Snapshots = append(a.Snapshots, s)
		}
		seen[id] = true
	}
	report, err := NetworkMemory(a.Snapshots)
	if err != nil {
		return empty, err
	}
	if len(a.Snapshots) > original {
		if err := WriteJSONFile(path, a); err != nil {
			return empty, err
		}
	}
	return report, nil
}

func privateOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && info.Mode().Perm()&0077 == 0
}
