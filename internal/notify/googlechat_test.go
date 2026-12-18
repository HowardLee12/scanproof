package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HowardLee12/scanproof/internal/policy"
)

// chatCard decodes a Google Chat payload and returns it with its only card.
func chatCard(t *testing.T, raw []byte) (map[string]any, map[string]any) {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("payload is not JSON: %v", err)
	}
	cards, ok := p["cardsV2"].([]any)
	if !ok || len(cards) != 1 {
		t.Fatalf("want exactly one cardsV2 entry, got %v", p["cardsV2"])
	}
	entry, ok := cards[0].(map[string]any)
	if !ok || entry["cardId"] != "scanproof" {
		t.Fatalf("each card should carry a cardId: %v", cards[0])
	}
	card, ok := entry["card"].(map[string]any)
	if !ok {
		t.Fatalf("missing card: %v", entry)
	}
	return p, card
}

func mustGoogleChat(t *testing.T, m Message) []byte {
	t.Helper()
	raw, err := GoogleChatPayload(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestGoogleChatPayloadGolden pins the exact body: Google answers HTTP 400
// to any unknown field name, which the other tests would not notice.
// Regenerate with SCANPROOF_UPDATE_GOLDEN=1 after checking a live post.
func TestGoogleChatPayloadGolden(t *testing.T) {
	raw := mustGoogleChat(t, NewMessage(sampleDoc()))
	golden := filepath.Join("testdata", "googlechat.golden.json")
	if os.Getenv("SCANPROOF_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, raw, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) {
		t.Errorf("payload changed:\n got %s\nwant %s", raw, want)
	}
}

func TestGoogleChatPayloadIsACard(t *testing.T) {
	m := NewMessage(sampleDoc())
	raw := mustGoogleChat(t, m)
	p, card := chatCard(t, raw)
	if _, ok := p["text"]; ok {
		t.Error("the card carries the content; a text body would repeat it above the card and parse mentions")
	}
	if p["fallbackText"] != m.Title+" · "+m.Summary {
		t.Errorf("fallbackText = %v; phone notifications need the title and summary", p["fallbackText"])
	}
	header, ok := card["header"].(map[string]any)
	if !ok || header["title"] != m.Title || header["subtitle"] != "Report SR-20261124-7F3A9C" {
		t.Errorf("header = %v", card["header"])
	}
	text := string(raw)
	for _, want := range []string{"#c98a07", "2 policy violations", "CVE-2022-48174", "CRITICAL", "3 (3 fixable)", "org/api"} {
		if !strings.Contains(text, want) {
			t.Errorf("payload should contain %q: %s", want, text)
		}
	}
}

func TestGoogleChatPayloadEscapesScanText(t *testing.T) {
	m := NewMessage(sampleDoc())
	m.Violations = append(m.Violations, `<users/all> <a href="https://evil.example">x</a> & co`)
	text := string(mustGoogleChat(t, m))
	for _, bad := range []string{"busybox<x>", "<users/all>", `<a href="https://evil.example">`} {
		if strings.Contains(text, bad) {
			t.Errorf("scan text must be HTML-escaped so it cannot format, link or mention: found %q", bad)
		}
	}
	for _, want := range []string{"busybox&lt;x&gt;", "&lt;users/all&gt;", "&amp; co"} {
		if !strings.Contains(text, want) {
			t.Errorf("want escaped %q in %s", want, text)
		}
	}
}

func TestGoogleChatPayloadRunLink(t *testing.T) {
	cases := []struct {
		url    string
		button bool
	}{
		{"https://github.com/org/api/actions/runs/1", true},
		{"", false},
		{"javascript:alert(1)", false},
		{"http://ci.example/run/1", false},
		{"https:///no-host", false},
	}
	for _, c := range cases {
		m := NewMessage(sampleDoc())
		m.URL = c.url
		raw := string(mustGoogleChat(t, m))
		if has := strings.Contains(raw, `"openLink"`); has != c.button {
			t.Errorf("url %q: button = %v, want %v", c.url, has, c.button)
		}
		if c.button && !strings.Contains(raw, c.url) {
			t.Errorf("url %q missing from the button", c.url)
		}
	}
}

func TestGoogleChatPayloadKeepsTheRemainderCount(t *testing.T) {
	// A rescan line: image reference, digest and a failure reason.
	line := "123456789012.dkr.ecr.us-east-2.amazonaws.com/team/service@sha256:" +
		strings.Repeat("a", 64) + ": " + strings.Repeat("reason ", 40)
	m := Message{Verdict: policy.VerdictWarn, Title: "ScanProof rescan", Summary: "Rescanned 46 running images", ReportID: "rescan 2026-12-18"}
	for range 12 {
		m.Violations = append(m.Violations, line)
	}
	m.MoreViolations = 7
	raw := string(mustGoogleChat(t, m))
	if got := strings.Count(raw, "• "); got != gchatViolationLines {
		t.Errorf("want %d listed lines, got %d", gchatViolationLines, got)
	}
	if !strings.Contains(raw, "…and 9 more") {
		t.Errorf("the count of unlisted violations must survive a long list: %s", raw)
	}
}

func TestGoogleChatPayloadListsOneViolationPerLine(t *testing.T) {
	m := NewMessage(sampleDoc())
	m.Violations = []string{"a: 1 violations", "b: 2 violations"}
	m.MoreViolations = 7
	raw := string(mustGoogleChat(t, m))
	if !strings.Contains(raw, "• a: 1 violations<br>• b: 2 violations<br>…and 7 more") {
		t.Errorf("violations should be one per line with a remainder count: %s", raw)
	}
}

func TestGoogleChatRescanMessageHasNoEmptySections(t *testing.T) {
	m := Message{Verdict: policy.VerdictWarn, Title: "ScanProof rescan: 1 of 3 need attention", Summary: "Rescanned 3 running images",
		Violations: []string{"python:3.12: 2 violations"}, ReportID: "rescan 2026-12-18"}
	_, card := chatCard(t, mustGoogleChat(t, m))
	sections, ok := card["sections"].([]any)
	if !ok || len(sections) != 2 {
		t.Fatalf("want a verdict and a violations section, got %v", card["sections"])
	}
	for i, s := range sections {
		widgets, ok := s.(map[string]any)["widgets"].([]any)
		if !ok || len(widgets) == 0 {
			t.Errorf("section %d has no widgets: %v", i, s)
		}
	}
}

func TestGoogleChatPayloadBoundsLongText(t *testing.T) {
	m := NewMessage(sampleDoc())
	long := strings.Repeat("<", 20000)
	m.Summary = long
	m.Violations = []string{long, long}
	for range 20 {
		m.Fields = append(m.Fields, Field{Name: "Path", Value: long})
	}
	raw := mustGoogleChat(t, m)
	if len(raw) > gchatMessageMax {
		t.Errorf("payload is %d bytes; Google Chat rejects messages over %d", len(raw), gchatMessageMax)
	}
	if strings.Contains(string(raw), "&l…") || strings.Contains(string(raw), "&lt…") {
		t.Error("truncation must happen before escaping so no entity is cut in half")
	}
}

func TestGoogleChatPayloadRefusesAnOversizedCard(t *testing.T) {
	// Control characters grow sixfold in JSON; this is the backstop case.
	m := NewMessage(sampleDoc())
	m.Summary = strings.Repeat("\x01", gchatSummaryMax)
	m.Fields = nil
	for range gchatFieldsMax {
		m.Fields = append(m.Fields, Field{Name: strings.Repeat("\x01", 250), Value: strings.Repeat("\x01", 250)})
	}
	if _, err := GoogleChatPayload(m); err == nil || !strings.Contains(err.Error(), "message limit") {
		t.Fatalf("an oversized card must be refused before sending, got %v", err)
	}
}

func TestGoogleChatVerdictColours(t *testing.T) {
	for verdict, colour := range map[policy.Verdict]string{
		policy.VerdictPass: "#137a3f",
		policy.VerdictWarn: "#c98a07",
		policy.VerdictFail: "#b42318",
	} {
		m := NewMessage(sampleDoc())
		m.Verdict = verdict
		if raw := string(mustGoogleChat(t, m)); !strings.Contains(raw, colour) {
			t.Errorf("%s should use %s: %s", verdict, colour, raw)
		}
	}
}

func TestTargetsFromEnvIncludesGoogleChat(t *testing.T) {
	env := map[string]string{
		"SCANPROOF_DISCORD_WEBHOOK_URL":     "https://discord.com/api/webhooks/1/abc",
		"SCANPROOF_GOOGLE_CHAT_WEBHOOK_URL": "https://chat.googleapis.com/v1/spaces/AAA/messages?key=k&token=t",
	}
	targets := TargetsFromEnv(func(k string) string { return env[k] })
	if len(targets) != 2 || targets[0].Name != "Discord" || targets[1].Name != "Google Chat" {
		t.Fatalf("targets = %+v", targets)
	}
}

func TestGoogleChatSendErrorIsOneLineWithoutKeyOrToken(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("token") != "secret-token" {
			t.Error("the query string must reach the webhook unchanged")
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("{\n  \"error\": {\n    \"code\": 400,\n    \"message\": \"Invalid JSON payload\"\n  }\n}\n"))
	}))
	defer srv.Close()

	s := Sender{Client: srv.Client(), UserAgent: "scanproof/test"}
	target := Target{Name: "Google Chat", URL: srv.URL + "/v1/spaces/AAA/messages?key=secret-key&token=secret-token", build: GoogleChatPayload}
	err := s.Send(context.Background(), target, NewMessage(sampleDoc()))
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") || !strings.Contains(err.Error(), `"message": "Invalid JSON payload"`) {
		t.Fatalf("expected the HTTP 400 reason, got %v", err)
	}
	if strings.Contains(err.Error(), "\n") {
		t.Errorf("a pretty-printed error body should become one log line: %q", err)
	}
}

func TestGoogleChatUnreachableHostHidesKeyAndToken(t *testing.T) {
	// net/http puts the full URL, query string included, in transport errors.
	s := Sender{Client: &http.Client{}}
	target := Target{Name: "Google Chat", URL: "https://127.0.0.1:1/v1/spaces/A/messages?key=secret-key&token=secret-token", build: GoogleChatPayload}
	err := s.Send(context.Background(), target, NewMessage(sampleDoc()))
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), "secret-key") || strings.Contains(err.Error(), "secret-token") {
		t.Fatalf("the webhook key and token must not appear in errors: %v", err)
	}
}
