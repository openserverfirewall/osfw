package hub

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHubHeartbeatSummaryAndSuggest(t *testing.T) {
	tok := "hub-secret-token"
	sum := sha256.Sum256([]byte(tok))
	srv := NewServer(Config{TokenSHA256: hex.EncodeToString(sum[:])})
	h := srv.Handler()

	// Reject missing token
	req0 := httptest.NewRequest(http.MethodGet, "/hub/v1/summary", nil)
	w0 := httptest.NewRecorder()
	h.ServeHTTP(w0, req0)
	if w0.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", w0.Code)
	}

	// Post heartbeat
	hbBody := `{"node_id":"web-01","hostname":"web-01.example","os":"ubuntu-24.04","version":"1.2.6","score_percent":92,"grade":"A","active_bans":14,"critical_cves":0}`
	req1 := httptest.NewRequest(http.MethodPost, "/hub/v1/heartbeat", bytes.NewBufferString(hbBody))
	req1.Header.Set("Authorization", "Bearer "+tok)
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, req1)
	if w1.Code != http.StatusOK {
		t.Fatalf("heartbeat failed: %d %s", w1.Code, w1.Body.String())
	}

	// Post advisory ban suggestion
	sgBody := `{"target":"203.0.113.99","reason":"ssh brute","source_node":"web-01"}`
	req2 := httptest.NewRequest(http.MethodPost, "/hub/v1/bans/suggest", bytes.NewBufferString(sgBody))
	req2.Header.Set("Authorization", "Bearer "+tok)
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("suggest failed: %d", w2.Code)
	}

	// Verify summary
	req3 := httptest.NewRequest(http.MethodGet, "/hub/v1/summary", nil)
	req3.Header.Set("Authorization", "Bearer "+tok)
	w3 := httptest.NewRecorder()
	h.ServeHTTP(w3, req3)
	var out map[string]any
	if err := json.Unmarshal(w3.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["total_nodes"].(float64) != 1 || out["online_nodes"].(float64) != 1 || out["total_bans"].(float64) != 14 || out["ban_suggestions"].(float64) != 1 {
		t.Fatalf("unexpected summary: %+v", out)
	}
}
