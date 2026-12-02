package smokescreen

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The MITM ACL destination comes from the outbound URL and must agree with
// the Host header; anything inconsistent is rejected before any dial.
func TestMitmDestination(t *testing.T) {
	mk := func(rawURL, host string) *http.Request {
		u, err := url.Parse(rawURL)
		require.NoError(t, err)
		return &http.Request{URL: u, Host: host}
	}

	valid := []struct{ name, url, host, want string }{
		{"same host default port", "https://api.example.com/p?q=1", "api.example.com", "api.example.com:443"},
		{"case and explicit default port", "https://API.example.com:443/", "api.example.com", "api.example.com:443"},
		{"non-default port", "https://api.example.com:8443/", "api.example.com:8443", "api.example.com:8443"},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mitmDestination(mk(tc.url, tc.host))
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.String())
		})
	}

	invalid := []struct{ name, url, host string }{
		{"host mismatch", "https://other.example.com/", "api.example.com"},
		{"port mismatch", "https://api.example.com:8443/", "api.example.com"},
		{"http scheme", "http://api.example.com/", "api.example.com"},
		{"missing URL host", "/path", "api.example.com"},
		{"missing Host", "https://api.example.com/", ""},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mitmDestination(mk(tc.url, tc.host))
			assert.Error(t, err)
		})
	}

	_, err := mitmDestination(&http.Request{Host: "api.example.com"})
	assert.Error(t, err)
}
