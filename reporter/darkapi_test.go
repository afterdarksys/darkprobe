package reporter

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReportingPolicy(t *testing.T) {
	for _, endpoint := range []string{"", "http://host", "https:///empty", "https://user:secret@host", "https://host?key=secret", "https://host#fragment", "https://host:bad"} {
		if err := NewClient(endpoint, "token").Validate(); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("unsafe endpoint or leaked secret")
		}
	}
	for _, token := range []string{"", "a b", "a\nb"} {
		if NewClient("https://host", token).Validate() == nil {
			t.Fatal("accepted invalid credential")
		}
	}
}

func TestRedirectCannotForwardEvidence(t *testing.T) {
	for _, code := range []int{200, 204, 301, 302, 307, 308, 401, 500} {
		c := NewClient("https://origin.invalid/report", "token")
		calls := 0
		c.Client.Transport = transport(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.URL.Host != "origin.invalid" || req.Method != "POST" || req.Header.Get("Authorization") != "Bearer token" {
				t.Fatal("unexpected request")
			}
			return &http.Response{StatusCode: code, Header: http.Header{"Location": []string{"https://other.invalid/"}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		})
		err := c.Report(context.Background(), "fixture", nil)
		if calls != 1 || (err == nil) != (code < 300) {
			t.Fatalf("status %d calls %d error %v", code, calls, err)
		}
	}
}
