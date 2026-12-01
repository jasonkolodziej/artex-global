package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestValidateOutboundURL(t *testing.T) {
	ok := []string{"https://api.openai.com/v1", "http://127.0.0.1:11434", "http://10.0.0.5:8080/mcp"}
	for _, u := range ok {
		if _, err := validateOutboundURL(u); err != nil {
			t.Errorf("%q should be accepted: %v", u, err)
		}
	}
	bad := []string{"file:///etc/passwd", "gopher://x:70/", "ftp://h/", "//no-scheme", "https://", "http://user:pw@h/", "not a url"}
	for _, u := range bad {
		if _, err := validateOutboundURL(u); err == nil {
			t.Errorf("%q should be rejected", u)
		}
	}
}

func TestCheckRenderedToolURL(t *testing.T) {
	cases := []struct {
		tmpl, rendered string
		ok             bool
	}{
		{"https://api.example.com/items/{id}", "https://api.example.com/items/7", true},
		{"https://api.example.com/items/{id}", "https://api.example.com@evil.test/items/7", false},
		{"https://api.example.com/{p}", "file:///etc/passwd", false},
		{"{base}/items", "https://anything.test/items", true}, // host parameterised by design
		{"{base}/items", "file:///etc/passwd", false},
	}
	for _, c := range cases {
		err := checkRenderedToolURL(c.tmpl, c.rendered)
		if (err == nil) != c.ok {
			t.Errorf("tmpl=%q rendered=%q: err=%v, want ok=%v", c.tmpl, c.rendered, err, c.ok)
		}
	}
}

func TestSameHostRedirectsOnly(t *testing.T) {
	mk := func(s string) *http.Request { u, _ := url.Parse(s); return &http.Request{URL: u} }
	via := []*http.Request{mk("https://api.example.com/v1/models")}
	if err := sameHostRedirectsOnly(mk("https://api.example.com/v1/models/"), via); err != nil {
		t.Errorf("same-host redirect should be followed: %v", err)
	}
	if err := sameHostRedirectsOnly(mk("https://evil.test/collect"), via); err == nil {
		t.Error("cross-host redirect must be refused")
	}
	if err := sameHostRedirectsOnly(mk("http://api.example.com/v1/models"), via); err == nil {
		t.Error("scheme downgrade must be refused")
	}
}

func TestSanitizeLogValue(t *testing.T) {
	got := sanitizeLogValue("1.2.3.4\r\n[auth] forged line")
	if strings.ContainsAny(got, "\r\n") {
		t.Fatalf("control characters survived: %q", got)
	}
}

// An explicitly configured proxy that fails validation must be an error, never
// a silent fallback to a direct connection.
func TestHTTPProxyTransportInvalidProxyFails(t *testing.T) {
	s := &Server{}
	if tr, err := s.httpProxyTransport(httpExec{}); err != nil || tr != nil {
		t.Fatalf("no proxy: want (nil, nil), got (%v, %v)", tr, err)
	}
	for _, p := range []string{"ftp://proxy:21", "proxy:8080", "http://"} {
		if tr, err := s.httpProxyTransport(httpExec{Proxy: p}); err == nil || tr != nil {
			t.Fatalf("proxy %q: want error, got (%v, %v)", p, tr, err)
		}
	}
	if tr, err := s.httpProxyTransport(httpExec{Proxy: "http://127.0.0.1:8080"}); err != nil || tr == nil {
		t.Fatalf("valid proxy: want transport, got (%v, %v)", tr, err)
	}
}
