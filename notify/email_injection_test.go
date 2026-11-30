package notify

import (
	"strings"
	"testing"
)

// CWE-93: addresses and the subject are written verbatim into header lines, so
// CR/LF in any of them must never reach the message as a new header.
func TestEmailRejectsHeaderInjection(t *testing.T) {
	bad := []struct {
		name string
		from string
		to   []string
	}{
		{"from CRLF", "a@b.c\r\nBcc: evil@x.y", []string{"d@e.f"}},
		{"to LF", "a@b.c", []string{"d@e.f\nBcc: evil@x.y"}},
		{"to not an address", "a@b.c", []string{"not-an-address"}},
	}
	for _, tc := range bad {
		if _, err := buildEmailMessage(tc.from, tc.to, singleMsg()); err == nil {
			t.Errorf("%s: buildEmailMessage should fail", tc.name)
		}
		cfg := map[string]any{"host": "h", "port": float64(25), "from": tc.from, "to": toAny(tc.to)}
		if err := (emailChannel{}).Validate(cfg); err == nil {
			t.Errorf("%s: Validate should fail", tc.name)
		}
	}
}

func TestEmailSubjectCannotInjectHeaders(t *testing.T) {
	if got := headerSafeText("ascii\r\nBcc: evil@x.y"); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("headerSafeText kept CR/LF: %q", got)
	}
	m := singleMsg()
	m.Items[0].Name = "plain ascii\r\nBcc: evil@x.y"
	msg, err := buildEmailMessage("a@b.c", []string{"d@e.f"}, m)
	if err != nil {
		t.Fatalf("buildEmailMessage: %v", err)
	}
	head, _, _ := strings.Cut(msg, "\r\n\r\n")
	for _, line := range strings.Split(head, "\r\n") {
		if strings.HasPrefix(strings.ToLower(line), "bcc:") {
			t.Fatalf("subject injected a header line: %q\n%s", line, head)
		}
	}
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
