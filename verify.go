package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
)

// Keep inventory, raw diagnostics and plugin output out of audit logs.
type snapshotCheck struct {
	Path   string   `json:"path"`
	Kind   string   `json:"kind,omitempty"`
	Issues []string `json:"issues"`
}

func checkSnapshot(path string) snapshotCheck {
	result := snapshotCheck{Path: path, Issues: []string{}}
	fail := func(code string) { result.Issues = append(result.Issues, code) }
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		fail("not_regular_or_missing")
		return result
	}
	if info.Mode().Perm()&0077 != 0 {
		fail("broad_permissions")
	}
	s, err := scanner.ReadSnapshot(path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			fail("permission_denied")
		} else {
			fail("invalid_or_unreadable")
		}
		return result
	}
	result.Kind = s.Kind
	result.Issues = append(result.Issues, s.QualityIssues()...)
	return result
}

func init() {
	rootCmd.AddCommand(&cobra.Command{
		Use:   "verify SNAPSHOT [SNAPSHOT...]",
		Short: "Check snapshot quality and file permissions offline",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			checks := make([]snapshotCheck, 0, len(args))
			failed := 0
			for _, path := range args {
				if err := cmd.Context().Err(); err != nil {
					return err
				}
				check := checkSnapshot(path)
				checks = append(checks, check)
				if len(check.Issues) > 0 {
					failed++
				}
			}
			if err := emit(map[string]any{"schema": "darkprobe.verify.v1", "files": checks, "failed": failed, "checked": len(checks)}); err != nil {
				return err
			}
			if failed > 0 {
				return fmt.Errorf("%d of %d snapshots failed quality checks", failed, len(checks))
			}
			return nil
		},
	})
}
