package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Event represents a rate-limited operational security alert emitted to a webhook.
type Event struct {
	Kind      string         `json:"kind"` // e.g. "ban", "advisory", "deadman_rollback"
	Target    string         `json:"target,omitempty"`
	Severity  string         `json:"severity"`
	Message   string         `json:"message"`
	Timestamp time.Time      `json:"timestamp"`
	Meta      map[string]any `json:"meta,omitempty"`
}

// Notifier dispatches JSON webhook alerts with per-(kind,target) cooldown rate-limiting.
type Notifier struct {
	endpoint string
	cooldown time.Duration
	client   *http.Client

	mu       sync.Mutex
	lastSent map[string]time.Time
}

// NewWebhookNotifier validates the webhook URL (http/https only) and configures cooldown rate-limiting.
func NewWebhookNotifier(endpoint string, cooldown time.Duration, client *http.Client) (*Notifier, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("webhook URL must be a valid http:// or https:// URL")
	}
	if cooldown <= 0 {
		cooldown = 60 * time.Second
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	return &Notifier{
		endpoint: u.String(),
		cooldown: cooldown,
		client:   client,
		lastSent: make(map[string]time.Time),
	}, nil
}

// Send delivers ev if its (kind,target) key is outside its cooldown window.
// Returns (sent=false, err=nil) when suppressed by rate-limiting.
func (n *Notifier) Send(ctx context.Context, ev Event, now time.Time) (bool, error) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = now
	}
	key := ev.Kind + "|" + ev.Target
	n.mu.Lock()
	if prev, ok := n.lastSent[key]; ok && now.Sub(prev) < n.cooldown {
		n.mu.Unlock()
		return false, nil
	}
	n.lastSent[key] = now
	// Cap tracked keys to avoid unbounded memory growth under wide scans.
	if len(n.lastSent) > 10000 {
		cutoff := now.Add(-n.cooldown)
		for k, ts := range n.lastSent {
			if ts.Before(cutoff) {
				delete(n.lastSent, k)
			}
		}
	}
	n.mu.Unlock()

	body, err := json.Marshal(ev)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.endpoint, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
	}
	return true, nil
}
