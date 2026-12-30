package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/straticus1/ads-darkapi-io/darkprobe/internal/privatefile"
	"github.com/straticus1/ads-darkapi-io/darkprobe/reporter"
)

// Resolve the destination directory even when the output doesn't exist yet.
func destinationPath(path string) (string, error) {
	parent, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", err
	}
	return filepath.Abs(filepath.Join(parent, filepath.Base(path)))
}

func validatePaths(command string, args []string) error {
	inputs := []string{tlsCertFile, clientCertFile, clientKeyFile, jwtFile, apiKeyFile}
	switch command {
	case "memory", "verify", "replay", "diff", "monitor", "timeline", "topology":
		inputs = append(inputs, args...)
	}
	var previous string
	for _, out := range []string{snapshotFile, outputFile} {
		if out == "" {
			continue
		}
		dest, err := destinationPath(out)
		if err != nil {
			return err
		}
		if dest == previous {
			return fmt.Errorf("--snapshot and --output must use different files")
		}
		previous = dest
		info, err := os.Lstat(out)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("output must be a regular file, not a symlink or device")
		}
		for _, input := range inputs {
			if input == "" {
				continue
			}
			src, err := os.Stat(input)
			if err != nil {
				return err
			}
			if os.SameFile(src, info) {
				return fmt.Errorf("output would overwrite an input or credential")
			}
		}
		inputs = append(inputs, out)
	}
	return nil
}

// An inherited credential never implies permission to transmit a report.
func configuredReporter(command string) (*reporter.DarkAPIClient, error) {
	if endpointFlag == "" {
		if apiKeyFlag != "" || apiKeyFile != "" {
			return nil, fmt.Errorf("explicit API credentials require --endpoint")
		}
		return nil, nil
	}
	if command != "discover" && command != "sniff" {
		return nil, fmt.Errorf("--endpoint is not supported by %s", command)
	}
	if apiKeyFlag != "" && apiKeyFile != "" {
		return nil, fmt.Errorf("choose one API credential source")
	}
	token := apiKeyFlag
	if apiKeyFile != "" {
		data, err := privatefile.Read(apiKeyFile)
		if err != nil {
			return nil, err
		}
		token = string(data)
	} else if token == "" {
		token = os.Getenv("DARKAPI_TOKEN")
	}
	client := reporter.NewClient(endpointFlag, token)
	if err := client.Validate(); err != nil {
		return nil, err
	}
	return client, nil
}
