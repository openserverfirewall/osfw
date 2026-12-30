package alert

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebhookNotifierCooldownAndValidation(t *testing.T) {
	if _, err := NewWebhookNotifier("file:///etc/passwd", time.Minute, nil); err == nil {
		t.Fatalf("expected non-http(s) webhook scheme rejected")
	}
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	n, err := NewWebhookNotifier(srv.URL, 5*time.Minute, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	sent, err := n.Send(context.Background(), Event{Kind: "ban", Target: "203.0.113.5", Severity: "high", Message: "banned"}, now)
	if err != nil || !sent || hits != 1 {
		t.Fatalf("expected first alert sent, got sent=%v err=%v hits=%d", sent, err, hits)
	}
	// Duplicate within cooldown must be suppressed.
	sent, err = n.Send(context.Background(), Event{Kind: "ban", Target: "203.0.113.5", Severity: "high", Message: "dup"}, now.Add(30*time.Second))
	if err != nil || sent || hits != 1 {
		t.Fatalf("expected duplicate alert suppressed, got sent=%v err=%v hits=%d", sent, err, hits)
	}
	// After cooldown elapses, alert is delivered again.
	sent, err = n.Send(context.Background(), Event{Kind: "ban", Target: "203.0.113.5", Severity: "high", Message: "again"}, now.Add(6*time.Minute))
	if err != nil || !sent || hits != 2 {
		t.Fatalf("expected alert after cooldown sent, got sent=%v err=%v hits=%d", sent, err, hits)
	}
}
