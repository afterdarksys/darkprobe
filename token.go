// Threats: audience-bound, expiring tokens prevent cross-service admission;
// private output avoids terminal disclosure. A stolen signing secret can mint tokens.
package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/spf13/cobra"
	"github.com/straticus1/ads-darkapi-io/darkprobe/internal/privatefile"
	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
)

func newTokenCommand() *cobra.Command {
	var secretFile, issuer string
	var lifetime time.Duration
	cmd := &cobra.Command{Use: "token", Short: "Mint a daemon JWT offline into a private --output file", Args: cobra.NoArgs}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		if secretFile == "" || outputFile == "" {
			return fmt.Errorf("token requires --jwt-secret-file and --output")
		}
		if lifetime < time.Second || lifetime > 24*time.Hour {
			return fmt.Errorf("--expires-in must be between 1s and 24h")
		}
		if err := validatePaths("verify", []string{secretFile}); err != nil {
			return err
		}
		secret, err := privatefile.Read(secretFile)
		if err != nil {
			return err
		}
		if len(secret) < 32 || strings.TrimSpace(string(secret)) != string(secret) || strings.ContainsAny(string(secret), "\r\n") {
			return fmt.Errorf("JWT secret must be at least 32 bytes on one line without surrounding whitespace")
		}
		now := time.Now()
		token, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
			Audience: jwt.ClaimStrings{"darkprobed"}, Issuer: issuer,
			IssuedAt: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(lifetime)),
		}).SignedString(secret)
		if err != nil {
			return err
		}
		return scanner.WriteJSONFile(outputFile, struct {
			Token string `json:"token"`
		}{token})
	}
	cmd.Flags().StringVar(&secretFile, "jwt-secret-file", "", "Private file containing the daemon's signing secret")
	cmd.Flags().StringVar(&issuer, "jwt-issuer", "", "Issuer matching the daemon's --jwt-issuer, if configured")
	cmd.Flags().DurationVar(&lifetime, "expires-in", time.Hour, "Token lifetime (1s to 24h)")
	return cmd
}

func init() { rootCmd.AddCommand(newTokenCommand()) }
