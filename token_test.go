package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestMintDaemonToken(t *testing.T) {
	dir := t.TempDir()
	secretPath := filepath.Join(dir, "secret")
	secret := strings.Repeat("a", 32)
	if err := os.WriteFile(secretPath, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	oldOutput := outputFile
	t.Cleanup(func() { outputFile = oldOutput })
	outputFile = filepath.Join(dir, "token.json")
	cmd := newTokenCommand()
	cmd.SetArgs([]string{"--jwt-secret-file", secretPath, "--jwt-issuer", "lab"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(outputFile)
	if err != nil {
		t.Fatal(err)
	}
	var payload struct{ Token string }
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	if _, err := jwt.Parse(payload.Token, func(*jwt.Token) (any, error) { return []byte(secret), nil }, jwt.WithAudience("darkprobed"), jwt.WithIssuer("lab"), jwt.WithExpirationRequired(), jwt.WithValidMethods([]string{"HS256"})); err != nil {
		t.Fatalf("minted token rejected: %v", err)
	}
	info, err := os.Stat(outputFile)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("token file permissions: %v %v", info, err)
	}
	for _, tc := range []struct {
		name, lifetime, output, secret string
	}{
		{"expired", "-1s", outputFile, secret},
		{"zero lifetime", "0s", outputFile, secret},
		{"excess lifetime", "25h", outputFile, secret},
		{"overwrite secret", "1h", secretPath, secret},
		{"weak secret", "1h", outputFile, "short"},
		{"multiline", "1h", outputFile, secret + "\nother"},
		{"missing output", "1h", "", secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(secretPath, []byte(tc.secret), 0600); err != nil {
				t.Fatal(err)
			}
			outputFile = tc.output
			cmd := newTokenCommand()
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
			cmd.SetArgs([]string{"--jwt-secret-file", secretPath, "--expires-in", tc.lifetime})
			if err := cmd.Execute(); err == nil {
				t.Fatal("accepted invalid token request")
			}
			got, err := os.ReadFile(secretPath)
			if err != nil || string(got) != tc.secret {
				t.Fatal("secret was modified")
			}
		})
	}
}
