package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/ring"
)

func server(t *testing.T) (*httptest.Server, time.Time) {
	t.Helper()
	cfg := ring.Config{}
	cfg.Defaults()
	rg := ring.New(cfg)
	now := time.Now()
	// Lines every minute for the last 100 minutes; the ring keeps them all
	// because it expires by arrival, measured against now.
	for i := range 100 {
		at := now.Add(-time.Duration(i) * time.Minute)
		rg.Add(event.Event{Node: "r01n01", App: "x", Time: at, Received: now, Message: fmt.Sprintf("line %d", i)}, now)
	}
	s, err := New(Config{Listen: "127.0.0.1:0"}, rg, func() any { return map[string]int{"ok": 1} })
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return ts, now
}

func get(t *testing.T, url string, out any) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var raw json.RawMessage
	json.NewDecoder(resp.Body).Decode(&raw)
	if out != nil && resp.StatusCode == 200 {
		json.Unmarshal(raw, out)
	}
	return resp, string(raw)
}

func TestWindowParams(t *testing.T) {
	ts, _ := server(t)
	var es []event.Event
	// Default ±10 minutes around now: lines 0..9 minutes ago, and the one
	// exactly 10 minutes ago depending on when the server reads the clock.
	resp, _ := get(t, ts.URL+"/v1/logs?node=r01n01", &es)
	if resp.StatusCode != 200 || len(es) < 10 || len(es) > 11 || resp.Header.Get("Flapmon-Window-Minutes") != "10" {
		t.Errorf("default: %d, %d lines, header %q", resp.StatusCode, len(es), resp.Header.Get("Flapmon-Window-Minutes"))
	}
	// More than the maximum is cut to 120, not reset to 10.
	resp, _ = get(t, ts.URL+"/v1/logs?node=r01n01&minutes=600&limit=5000", &es)
	if resp.StatusCode != 200 || len(es) != 100 || resp.Header.Get("Flapmon-Window-Minutes") != "120" {
		t.Errorf("600 minutes: %d, %d lines, header %q", resp.StatusCode, len(es), resp.Header.Get("Flapmon-Window-Minutes"))
	}
	resp, _ = get(t, ts.URL+"/v1/logs?node=r01n01&minutes=120&limit=3", &es)
	if len(es) != 3 {
		t.Errorf("limit 3: %d lines", len(es))
	}
	// limit=0 is the default (200), as the assistant sends it.
	resp, _ = get(t, ts.URL+"/v1/logs?node=r01n01&minutes=120&limit=0", &es)
	if resp.StatusCode != 200 || len(es) != 100 {
		t.Errorf("limit 0: %d, %d lines", resp.StatusCode, len(es))
	}
	for _, q := range []string{"minutes=ten", "minutes=-5", "at=yesterday", "limit=x"} {
		resp, body := get(t, ts.URL+"/v1/logs?node=r01n01&"+q, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d %s", q, resp.StatusCode, body)
		}
	}
	var counts map[string]int
	resp, _ = get(t, ts.URL+"/v1/peers?text=line&minutes=500", &counts)
	if resp.StatusCode != 200 || counts["r01n01"] != 100 {
		t.Errorf("peers: %d %v", resp.StatusCode, counts)
	}
	if resp, _ := get(t, ts.URL+"/v1/peers?text=line&at=2026-13-45", nil); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("peers bad at: %d", resp.StatusCode)
	}
}
