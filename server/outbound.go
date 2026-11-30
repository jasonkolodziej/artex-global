package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"unicode"
)

// Outbound URL checks shared by handlers that make the server issue an HTTP
// request to an address taken from user input (LLM model listing, MCP
// datasources, custom http tools).
//
// ARTEX is a pentest workbench: operators legitimately point it at internal and
// loopback services (a local LLM, an in-lab MCP server, a target on 10.x), so
// these checks do not block private address ranges. What they do block is the
// part of the SSRF surface that is never legitimate here: non-http schemes
// (file://, gopher://, ...), URLs without a host, embedded credentials, and
// redirects that silently move a request (and its API key headers) to a
// different host.

var (
	errOutboundURLParse  = errors.New("주소를 해석할 수 없습니다")
	errOutboundURLScheme = errors.New("http 또는 https 주소만 사용할 수 있습니다")
	errOutboundURLHost   = errors.New("주소에 호스트 이름이 없습니다")
	errOutboundURLUser   = errors.New("주소에 사용자 정보(user:pass@)를 넣을 수 없습니다")
)

// validateOutboundURL parses raw and checks it is an absolute http(s) URL with a
// host and no userinfo.
func validateOutboundURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errOutboundURLParse
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, errOutboundURLScheme
	}
	if u.Hostname() == "" {
		return nil, errOutboundURLHost
	}
	if u.User != nil {
		return nil, errOutboundURLUser
	}
	return u, nil
}

// sameHostRedirectsOnly is an http.Client CheckRedirect that follows at most 10
// redirects and only while they stay on the original scheme+host. Go strips
// Authorization on cross-host redirects but forwards custom key headers such as
// x-api-key, so a cross-host hop would leak them.
func sameHostRedirectsOnly(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	orig := via[0].URL
	if !strings.EqualFold(req.URL.Scheme, orig.Scheme) || !strings.EqualFold(req.URL.Host, orig.Host) {
		return fmt.Errorf("refusing redirect to a different host (%s)", req.URL.Host)
	}
	return nil
}

// sanitizeLogValue makes a client-controlled string safe to embed in a log line:
// control characters (CR, LF, ESC, ...) are replaced so a value cannot forge
// additional log entries, and the result is length-capped.
func sanitizeLogValue(s string) string {
	const max = 256
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '_'
		}
		return r
	}, s)
	if len(s) > max {
		s = s[:max] + "…"
	}
	return s
}
