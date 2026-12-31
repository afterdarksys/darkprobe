package scanner

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func archiveBytes(t *testing.T, dir string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "history.json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestStoredMemoryDuplicateAndRetention(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	a, b, c := historySnapshot(t, 0, nil), historySnapshot(t, 1, nil), historySnapshot(t, 2, nil)
	if r, err := StoredMemory(dir, []Snapshot{a, a}); err != nil || len(r.Windows) != 1 {
		t.Fatalf("duplicate import: windows=%d err=%v", len(r.Windows), err)
	}
	original := archiveBytes(t, dir)
	if _, err := StoredMemory(dir, []Snapshot{a}); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(original, archiveBytes(t, dir)) {
		t.Fatal("duplicate changed history")
	}
	// Input order must not decide which snapshots survive.
	r, err := StoredMemoryWithRetention(dir, []Snapshot{c, b}, 2)
	if err != nil || len(r.Windows) != 2 || !r.Windows[0].Started.Equal(b.StartedAt) || r.Windows[0].Baseline != nil || r.Windows[1].BaselineID != r.Windows[0].SnapshotID {
		t.Fatalf("retained report=%+v err=%v", r, err)
	}
	var stored archive
	if err := json.Unmarshal(archiveBytes(t, dir), &stored); err != nil {
		t.Fatal(err)
	}
	if len(stored.Snapshots) != 2 || !stored.Snapshots[0].StartedAt.Equal(b.StartedAt) {
		t.Fatalf("stored=%+v", stored)
	}
	// Read-only calls preserve the archive, even with a smaller retention setting.
	original = archiveBytes(t, dir)
	if r, err := StoredMemoryWithRetention(dir, nil, 1); err != nil || len(r.Windows) != 2 {
		t.Fatalf("read-only windows=%d err=%v", len(r.Windows), err)
	}
	if !bytes.Equal(original, archiveBytes(t, dir)) {
		t.Fatal("read-only operation changed history")
	}
	// A duplicate-only import still applies a newly lowered limit.
	if r, err := StoredMemoryWithRetention(dir, []Snapshot{c}, 1); err != nil || len(r.Windows) != 1 {
		t.Fatalf("lowered retention: windows=%d err=%v", len(r.Windows), err)
	}
	for _, name := range []string{dir, filepath.Join(dir, "history.json")} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		want := os.FileMode(0600)
		if info.IsDir() {
			want = 0700
		}
		if info.Mode().Perm() != want {
			t.Fatalf("%s mode=%o", name, info.Mode().Perm())
		}
	}
}

func TestStoredMemoryDefaultRetention(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	var incoming []Snapshot
	for i := 0; i <= DefaultKeepLast; i++ {
		incoming = append(incoming, historySnapshot(t, i, nil))
	}
	r, err := StoredMemory(dir, incoming)
	if err != nil || len(r.Windows) != 500 || !r.Windows[0].Started.Equal(incoming[1].StartedAt) {
		t.Fatalf("default retention: windows=%d err=%v", len(r.Windows), err)
	}
	r, err = StoredMemory(dir, nil)
	if err != nil || len(r.Windows) != 500 {
		t.Fatalf("persisted retention: windows=%d err=%v", len(r.Windows), err)
	}
}

func TestStoredMemoryRejectsUnsafePaths(t *testing.T) {
	for _, kind := range []string{"directory permissions", "history permissions", "directory symlink", "directory symlink slash", "history symlink", "history fifo"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "store")
			s := historySnapshot(t, 0, nil)
			if _, err := StoredMemory(dir, []Snapshot{s}); err != nil {
				t.Fatal(err)
			}
			history := filepath.Join(dir, "history.json")
			var err error
			switch kind {
			case "directory permissions":
				err = os.Chmod(dir, 0755)
			case "history permissions":
				err = os.Chmod(history, 0644)
			case "directory symlink", "directory symlink slash":
				alias := filepath.Join(root, "alias")
				err = os.Symlink(dir, alias)
				dir = alias
				if kind == "directory symlink slash" {
					dir += string(os.PathSeparator)
				}
			case "history symlink", "history fifo":
				target := filepath.Join(root, "original.json")
				if err := os.Rename(history, target); err != nil {
					t.Fatal(err)
				}
				if kind == "history symlink" {
					err = os.Symlink(target, history)
				} else {
					err = syscall.Mkfifo(history, 0600)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := StoredMemory(dir, []Snapshot{s}); err == nil {
				t.Fatal("accepted unsafe store")
			}
		})
	}
}

func TestStoredMemoryPreservesHistoryOnRejectedImport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	a := historySnapshot(t, 0, nil)
	if _, err := StoredMemory(dir, []Snapshot{a}); err != nil {
		t.Fatal(err)
	}
	original := archiveBytes(t, dir)
	conflict := a
	conflict.Hosts = []Host{{IP: "192.0.2.1"}}
	incomplete := historySnapshot(t, 1, nil)
	incomplete.Complete = false
	for _, bad := range []Snapshot{conflict, incomplete} {
		// The bad snapshot would be pruned: it must still be rejected.
		if _, err := StoredMemoryWithRetention(dir, []Snapshot{bad, historySnapshot(t, 3, nil)}, 1); err == nil {
			t.Fatal("accepted invalid import")
		}
		if !bytes.Equal(original, archiveBytes(t, dir)) {
			t.Fatal("rejected import changed history")
		}
	}
	for _, keep := range []int{0, -1} {
		if _, err := StoredMemoryWithRetention(dir, []Snapshot{a}, keep); err == nil {
			t.Fatal("accepted unbounded retention")
		}
	}
}

func TestStoredMemoryLockedByAnotherRun(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "store")
	if _, err := StoredMemory(dir, []Snapshot{historySnapshot(t, 0, nil)}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestStoreLockHelper$")
	cmd.Env = append(os.Environ(), "DARKPROBE_TEST_LOCKED_STORE="+dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("second run: %v\n%s", err, output)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	if _, err := StoredMemory(dir, nil); err != nil {
		t.Fatalf("store remained locked: %v", err)
	}
}

func TestStoreLockHelper(t *testing.T) {
	dir := os.Getenv("DARKPROBE_TEST_LOCKED_STORE")
	if dir == "" {
		t.Skip("subprocess helper")
	}
	if _, err := StoredMemory(dir, nil); err == nil || !strings.Contains(err.Error(), "another darkprobe run is using this store") {
		t.Fatalf("expected clear contention error, got %v", err)
	}
}
