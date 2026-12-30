package reporter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/straticus1/ads-darkapi-io/darkprobe/scanner"
)

type DarkAPIClient struct {
	Endpoint string
	Token    string
	Client   *http.Client
}

type Payload struct {
	Scanner      string                `json:"scanner"`
	Timestamp    string                `json:"timestamp"`
	Subnet       string                `json:"subnet"`
	Hosts        []scanner.Host        `json:"hosts,omitempty"`
	PassiveHosts []scanner.PassiveHost `json:"passive_hosts,omitempty"`
}

func NewClient(endpoint, token string) *DarkAPIClient {
	return &DarkAPIClient{
		Endpoint: endpoint,
		Token:    token,
		Client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (c *DarkAPIClient) Report(ctx context.Context, subnet string, hosts []scanner.Host) error {
	p := Payload{
		Scanner:   "darkprobe",
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Subnet:    subnet,
		Hosts:     hosts,
	}

	return c.send(ctx, p)
}

func (c *DarkAPIClient) ReportPassive(ctx context.Context, network string, hosts []scanner.PassiveHost) error {
	p := Payload{
		Scanner:      "darkprobe-passive",
		Timestamp:    time.Now().UTC().Format(time.RFC3339),
		Subnet:       network,
		PassiveHosts: hosts,
	}
	return c.send(ctx, p)
}

// Validate before collecting any data and again at the point of use.
func (c *DarkAPIClient) Validate() error {
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(c.Endpoint, "#") || u.Opaque != "" {
		return errors.New("reporting requires an HTTPS endpoint without credentials, query or fragment")
	}
	if c.Token == "" || strings.IndexFunc(c.Token, func(r rune) bool { return r < 33 || r > 126 }) != -1 {
		return errors.New("reporting requires a nonempty printable API token without spaces")
	}
	if c.Client == nil {
		return errors.New("reporting client is missing")
	}
	return nil
}

func (c *DarkAPIClient) send(ctx context.Context, p Payload) error {
	if err := c.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.Endpoint, bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", "application/json")

	// Redirects must never forward a report or turn a POST into a successful GET.
	client := *c.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return context.DeadlineExceeded
		}
		return errors.New("report delivery failed before an HTTP response")
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("darkapi server returned status %d", resp.StatusCode)
	}

	return nil
}
