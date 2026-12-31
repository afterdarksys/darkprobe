package main

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
)

//go:embed memory.html
var memoryHTML string

func init() {
	var html bool
	var store string
	var keepLast int
	cmd := &cobra.Command{Use: "memory [SNAPSHOT...]", Short: "Review historical changes, identities and evidence quality offline", RunE: func(cmd *cobra.Command, args []string) error {
		if keepLast < 1 || (cmd.Flags().Changed("keep-last") && store == "") {
			return fmt.Errorf("--keep-last requires --store and a positive count")
		}
		if html && (outputFile == "" || jsonOutput) {
			return fmt.Errorf("--html requires --output and cannot be combined with --json")
		}
		history, err := scanner.ReadHistory(args)
		if err != nil {
			return err
		}
		var report scanner.MemoryReport
		if store != "" {
			if outputFile != "" {
				dest, e := destinationPath(outputFile)
				if e != nil {
					return e
				}
				root, e := destinationPath(store)
				if e != nil {
					return e
				}
				if root == dest {
					return fmt.Errorf("store and report must use different paths")
				}
				parent, e := os.Stat(filepath.Dir(outputFile))
				if e != nil {
					return e
				}
				if dir, e := os.Stat(store); e == nil && os.SameFile(parent, dir) {
					return fmt.Errorf("write reports outside the store directory")
				}
				if _, e := os.Stat(filepath.Join(store, "history.json")); e == nil {
					if e := validatePaths("memory", []string{filepath.Join(store, "history.json")}); e != nil {
						return e
					}
				}
			}
			report, err = scanner.StoredMemoryWithRetention(store, history, keepLast)
		} else {
			report, err = scanner.NetworkMemory(history)
		}
		if err != nil {
			return err
		}
		if !html {
			return emit(report)
		}
		page, err := template.New("memory").Funcs(template.FuncMap{"offset": func(id int) int { return id - 1 }}).Parse(memoryHTML)
		if err != nil {
			return err
		}
		var b bytes.Buffer
		if err := page.Execute(&b, report); err != nil {
			return err
		}
		return scanner.WriteReportFile(outputFile, b.Bytes())
	}}
	cmd.Flags().StringVar(&store, "store", "", "Import snapshots into or read from a private history directory")
	cmd.Flags().IntVar(&keepLast, "keep-last", scanner.DefaultKeepLast, "Keep the newest N snapshots across scopes after each import")
	cmd.Flags().BoolVar(&html, "html", false, "Write a standalone interactive HTML report to --output")
	rootCmd.AddCommand(cmd)
}
