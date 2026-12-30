package privatefile

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestPrivateFile(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "token")
	if err := os.WriteFile(name, []byte("value\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if v, err := Read(name); err != nil || string(v) != "value" {
		t.Fatal("private credential rejected", err)
	}
	if err := os.Symlink(name, name+".link"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(name+".fifo", 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, name + ".link", name + ".fifo"} {
		if _, err := Read(path); err == nil {
			t.Error("accepted unsafe path", path)
		}
	}
	if err := os.Chmod(name, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(name); err == nil {
		t.Error("accepted broad permissions")
	}
	if err := os.Chmod(name, 0600); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{nil, []byte("\n"), make([]byte, maxSize+1)} {
		if err := os.WriteFile(name, b, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Read(name); err == nil {
			t.Error("accepted invalid size", len(b))
		}
	}
}
