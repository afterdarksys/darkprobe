package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
)

func TestExplicitReporting(t *testing.T) {
	oldURL, oldKey, oldFile := endpointFlag, apiKeyFlag, apiKeyFile
	defer func() { endpointFlag, apiKeyFlag, apiKeyFile = oldURL, oldKey, oldFile }()
	t.Setenv("DARKAPI_TOKEN", "inherited")
	endpointFlag, apiKeyFlag, apiKeyFile = "", "", ""
	for _, name := range []string{"discover", "sniff", "verify", "replay"} {
		if c, err := configuredReporter(name); err != nil || c != nil {
			t.Fatalf("unexpected telemetry: %s", name)
		}
	}
	endpointFlag = "https://example.invalid/report"
	if _, err := configuredReporter("verify"); err == nil {
		t.Fatal("allowed offline telemetry")
	}
	if c, err := configuredReporter("sniff"); err != nil || c == nil {
		t.Fatal("expected explicit reporting")
	}
	t.Setenv("DARKAPI_TOKEN", "")
	if _, err := configuredReporter("discover"); err == nil {
		t.Fatal("missing key")
	}
	apiKeyFile = filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(apiKeyFile, []byte("file-key\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if c, err := configuredReporter("discover"); err != nil || c.Token != "file-key" {
		t.Fatal("key file failed")
	}
	apiKeyFlag = "other"
	if _, err := configuredReporter("discover"); err == nil {
		t.Fatal("ambiguous credential")
	}
}

func TestEvidenceProtection(t *testing.T) {
	oldOut, oldSnap, oldJWT := outputFile, snapshotFile, jwtFile
	defer func() { outputFile, snapshotFile, jwtFile = oldOut, oldSnap, oldJWT }()
	dir := t.TempDir()
	input := filepath.Join(dir, "source")
	if err := os.WriteFile(input, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(input, input+".hard"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(input, input+".link"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"diff", "monitor", "timeline", "topology", "verify", "replay"} {
		for _, out := range []string{input, input + ".hard", input + ".link"} {
			outputFile = out
			if validatePaths(name, []string{input}) == nil {
				t.Fatalf("overwrote %s for %s", out, name)
			}
		}
	}
	jwtFile = input
	outputFile = input
	if validatePaths("cert", nil) == nil {
		t.Fatal("overwrote credential")
	}
	if err := os.Symlink(dir, filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	snapshotFile = filepath.Join(dir, "new")
	outputFile = filepath.Join(dir, "alias", "new")
	if validatePaths("replay", []string{input}) == nil {
		t.Fatal("aliased output")
	}
	outputFile = filepath.Join(dir, "other")
	if err := validatePaths("replay", []string{input}); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotQuality(t *testing.T) {
	file := filepath.Join(t.TempDir(), "evidence.json")
	now := time.Now()
	s := scanner.Snapshot{Version: 1, Kind: "capture", Scope: scanner.ScanScope{Vantage: "test", Interface: "fixture"}, StartedAt: now, FinishedAt: now, Complete: true, Capture: &scanner.CaptureReport{Packets: 1}}
	if err := scanner.WriteSnapshot(file, s); err != nil {
		t.Fatal(err)
	}
	if got := checkSnapshot(file); len(got.Issues) > 0 {
		t.Fatal(got)
	}
	s.Complete = false
	s.Capture.DroppedEvents = 2
	s.Capture.DroppedHosts = 1
	s.Capture.PluginErrors = []string{"private diagnostic"}
	if err := scanner.WriteSnapshot(file, s); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	want := []string{"broad_permissions", "incomplete", "dropped_events", "dropped_hosts", "plugin_errors"}
	if got := checkSnapshot(file); !reflect.DeepEqual(got.Issues, want) {
		t.Fatal(got)
	}
}
