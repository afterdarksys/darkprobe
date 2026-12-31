package scanner

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type countingReader struct{ count int }

func (r *countingReader) Read(p []byte) (int, error) {
	clear(p)
	r.count += len(p)
	return len(p), nil
}

func TestSnapshotReaderLimit(t *testing.T) {
	r := &countingReader{}
	if _, err := readSnapshotData(r); err == nil || !strings.Contains(err.Error(), "64 MiB") {
		t.Fatalf("expected size limit error, got %v", err)
	}
	if r.count != MaxSnapshotBytes+1 {
		t.Fatalf("read %d bytes past bounded input", r.count)
	}
	r = &countingReader{}
	data, err := readSnapshotData(io.LimitReader(r, MaxSnapshotBytes))
	if err != nil || len(data) != MaxSnapshotBytes {
		t.Fatalf("exact limit: bytes=%d err=%v", len(data), err)
	}
}

func TestSnapshotAndArchiveRejectOversizedFiles(t *testing.T) {
	for _, kind := range []string{"snapshot", "archive"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "history.json")
			f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0600)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.Truncate(MaxSnapshotBytes + 1); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			if kind == "snapshot" {
				_, err = ReadSnapshot(path)
			} else {
				_, err = StoredMemory(dir, []Snapshot{historySnapshot(t, 0, nil)})
			}
			if err == nil || !strings.Contains(err.Error(), "64 MiB") {
				t.Fatalf("expected size limit error, got %v", err)
			}
			info, err := os.Stat(path)
			if err != nil || info.Size() != MaxSnapshotBytes+1 {
				t.Fatal("oversized input was changed")
			}
		})
	}
}

func TestOversizedWritePreservesFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot.json")
	if err := WriteSnapshot(path, historySnapshot(t, 0, nil)); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := historySnapshot(t, 1, []Host{{IP: "192.0.2.1", Hostname: strings.Repeat("x", MaxSnapshotBytes)}})
	if err := WriteSnapshot(path, s); err == nil || !strings.Contains(err.Error(), "64 MiB") {
		t.Fatalf("expected size limit error, got %v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("oversized write replaced previous file")
	}
}
