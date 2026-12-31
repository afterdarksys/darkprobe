// Threats: private, locked, bounded archives prevent accidental disclosure,
// concurrent replacement and unbounded growth. They do not encrypt inventory or
// defend against malicious processes running as the same user.
package scanner

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"syscall"
)

const archiveVersion = "darkprobe.archive.v1"
const DefaultKeepLast = 500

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
	return StoredMemoryWithRetention(dir, incoming, DefaultKeepLast)
}

// StoredMemoryWithRetention keeps the newest keepLast snapshots across scopes.
// Retention is part of each atomic import, including duplicate-only imports.
// Read-only calls do not modify history. Validation precedes pruning so a
// conflicting or invalid import cannot be hidden by retention.
func StoredMemoryWithRetention(dir string, incoming []Snapshot, keepLast int) (MemoryReport, error) {
	var empty MemoryReport
	if keepLast < 1 {
		return empty, fmt.Errorf("--keep-last must be positive")
	}
	dir = filepath.Clean(dir)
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
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return empty, fmt.Errorf("another darkprobe run is using this store: %w", err)
		}
		return empty, fmt.Errorf("lock memory store: %w", err)
	}
	path := filepath.Join(dir, "history.json")
	var a archive
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return empty, err
		}
		if !info.Mode().IsRegular() || !privateOwner(info) {
			return empty, fmt.Errorf("store history must be a private regular file owned by the current user")
		}
		data, err := readSnapshotData(f)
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
	changed := false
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
			changed = true
		}
		seen[id] = true
	}
	sort.SliceStable(a.Snapshots, func(i, j int) bool { return a.Snapshots[i].StartedAt.Before(a.Snapshots[j].StartedAt) })
	if err := validateArchiveHistory(a.Snapshots); err != nil {
		return empty, err
	}
	if len(incoming) > 0 && len(a.Snapshots) > keepLast {
		a.Snapshots = a.Snapshots[len(a.Snapshots)-keepLast:]
		changed = true
	}
	report, err := NetworkMemory(a.Snapshots)
	if err != nil {
		return empty, err
	}
	if changed {
		if err := writeSnapshotJSON(path, a); err != nil {
			return empty, err
		}
	}
	return report, nil
}

// Check adjacent observations within each scope without building discarded
// timelines or reports. NetworkMemory only compares the retained observations.
func validateArchiveHistory(history []Snapshot) error {
	previous := make(map[string]Snapshot)
	for _, s := range history {
		if err := s.Validate(); err != nil {
			return err
		}
		if !s.Complete || (s.Kind != "capture" && s.Capture != nil) {
			return fmt.Errorf("expected complete, consistent snapshots at %s", s.StartedAt)
		}
		scope, err := json.Marshal(s.Scope)
		if err != nil {
			return err
		}
		key := s.Kind + string(scope)
		if p, ok := previous[key]; ok {
			if err := CompatibleSnapshots(p, s); err != nil {
				return err
			}
		}
		previous[key] = s
	}
	return nil
}

func privateOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && info.Mode().Perm()&0077 == 0
}
