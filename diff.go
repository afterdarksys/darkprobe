package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"

	"github.com/spf13/cobra"
	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
)

var diffCmd = &cobra.Command{
	Use:   "diff BASELINE.json CURRENT.json",
	Short: "Compare saved discovery scans for changes in hosts, ports, and metadata",
	Long:  "Compare versioned snapshots with scope/completion checks, or two legacy discovery arrays offline. Missing observations do not prove a host or service is offline. Hosts are matched by IP, not device identity.",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		beforeData, err := scanner.ReadSnapshotData(args[0])
		if err != nil {
			return err
		}
		afterData, err := scanner.ReadSnapshotData(args[1])
		if err != nil {
			return err
		}
		beforeSnapshot := bytes.HasPrefix(bytes.TrimSpace(beforeData), []byte("{"))
		afterSnapshot := bytes.HasPrefix(bytes.TrimSpace(afterData), []byte("{"))
		if beforeSnapshot != afterSnapshot {
			return fmt.Errorf("cannot mix versioned snapshots and legacy arrays")
		}
		var diff scanner.ScanDiff
		if beforeSnapshot {
			before, err := scanner.ParseSnapshot(beforeData)
			if err != nil {
				return err
			}
			after, err := scanner.ParseSnapshot(afterData)
			if err != nil {
				return err
			}
			diff, err = scanner.CompareSnapshots(before, after)
			if err != nil {
				return err
			}
		} else {
			before, err := parseScan(beforeData, args[0])
			if err != nil {
				return err
			}
			after, err := parseScan(afterData, args[1])
			if err != nil {
				return err
			}
			diff, err = scanner.CompareScans(before, after)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.ErrOrStderr(), "Legacy arrays: scan scope and completion cannot be verified.")
		}

		if err := writeOutput(diff); err != nil {
			return err
		}
		if !jsonOutput {
			cmd.Printf("%d added, %d missing, %d changed hosts\n", len(diff.Added), len(diff.Missing), len(diff.Changed))
			for _, h := range diff.Added {
				cmd.Printf("+ %s ports=%v\n", h.IP, h.OpenPorts)
			}
			for _, h := range diff.Missing {
				cmd.Printf("- %s (not observed in current scan)\n", h.IP)
			}
			for _, h := range diff.Changed {
				cmd.Printf("~ %s opened=%v closed=%v\n", h.IP, h.OpenedPorts, h.ClosedPorts)
				if h.Before.Hostname != h.After.Hostname {
					cmd.Printf("  hostname: %q -> %q\n", h.Before.Hostname, h.After.Hostname)
				}
				if h.Before.OS != h.After.OS {
					cmd.Printf("  OS: %q -> %q\n", h.Before.OS, h.After.OS)
				}
				if h.Before.MAC != h.After.MAC {
					cmd.Printf("  MAC: %q -> %q\n", h.Before.MAC, h.After.MAC)
				}
			}
		}
		return nil
	},
}

func init() { rootCmd.AddCommand(diffCmd) }

func readScan(path string) ([]scanner.Host, error) {
	data, err := scanner.ReadSnapshotData(path)
	if err != nil {
		return nil, err
	}
	return parseScan(data, path)
}

func parseScan(data []byte, path string) ([]scanner.Host, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var hosts []scanner.Host
	if err := decoder.Decode(&hosts); err != nil {
		return nil, fmt.Errorf("read scan %s: %w", path, err)
	}
	if hosts == nil {
		return nil, fmt.Errorf("scan %s must be a JSON array; use [] for an empty scan", path)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("scan %s has trailing data", path)
	}
	return hosts, nil
}
