package assist

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/alertstore"
	"github.com/damen-pt/flapmon/internal/api"
	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/ring"
)

func TestMCPAndAPI(t *testing.T) {
	ctx := context.Background()
	s, err := alertstore.Open(filepath.Join(t.TempDir(), "a.db"), alertstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	s.Create(ctx, event.Finding{Time: now, Kind: event.Anomaly, Detector: "rule:gpu.xid", Fingerprint: "x", Severity: event.High,
		Nodes: []string{"g01"}, Summary: "GPU Xid 79 on g01"}, nil, nil, event.Open)

	rc := ring.Config{}
	rc.Defaults()
	rg := ring.New(rc)
	rg.Add(event.Event{Time: now, Received: now, Node: "g01", App: "kernel", Message: "NVRM: Xid (PCI:0000:3b:00): 79, GPU has fallen off the bus"}, now)
	rg.Add(event.Event{Time: now, Received: now, Node: "g02", App: "kernel", Message: "all fine"}, now)
	srv, err := api.New(api.Config{Listen: "127.0.0.1:0"}, rg, func() any { return map[string]int{"ok": 1} })
	if err != nil {
		t.Fatal(err)
	}
	h := httptest.NewServer(srv.Handler())
	defer h.Close()
	if _, err := api.New(api.Config{Listen: "0.0.0.0:8515"}, rg, nil); err == nil {
		t.Error("non-loopback without a token should be refused")
	}

	tb := &Toolbox{Store: s, API: h.URL}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_alerts","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"node_logs","arguments":{"node":"g01","grep":"xid"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"peer_count","arguments":{"text":"xid"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"nope"}`,
	}, "\n")
	var out bytes.Buffer
	if err := tb.ServeMCP(ctx, strings.NewReader(in), &out, "test"); err != nil {
		t.Fatal(err)
	}
	var replies []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		json.Unmarshal([]byte(line), &m)
		replies = append(replies, m)
	}
	if len(replies) != 6 {
		t.Fatalf("replies %d: %s", len(replies), out.String())
	}
	text := func(i int) string {
		c := replies[i]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)
		return c["text"].(string)
	}
	tools := replies[1]["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 8 {
		t.Errorf("tools %d", len(tools))
	}
	if !strings.Contains(text(2), "GPU Xid 79 on g01") {
		t.Errorf("list_alerts: %s", text(2))
	}
	if !strings.Contains(text(3), "fallen off the bus") || strings.Contains(text(3), "all fine") {
		t.Errorf("node_logs: %s", text(3))
	}
	if !strings.Contains(text(4), `"g01": 1`) || strings.Contains(text(4), "g02") {
		t.Errorf("peer_count: %s", text(4))
	}
	if replies[5]["error"] == nil {
		t.Error("unknown method should be an error")
	}
}
