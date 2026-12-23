package source

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
)

func freeAddr(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func startSource(t *testing.T, cfg string, in *module.Input) {
	t.Helper()
	s, err := module.Sources.New(json.RawMessage(cfg), module.Env{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, in); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	time.Sleep(50 * time.Millisecond)
}

func recv(t *testing.T, in *module.Input, n int) []event.Event {
	t.Helper()
	var out []event.Event
	for len(out) < n {
		select {
		case e := <-in.C:
			out = append(out, e)
		case <-time.After(3 * time.Second):
			t.Fatalf("got %d events, want %d", len(out), n)
		}
	}
	return out
}

func TestHTTPLogstashBatch(t *testing.T) {
	addr := freeAddr(t)
	in := module.NewInput(100)
	startSource(t, fmt.Sprintf(`{"type":"http","listen":%q}`, addr), in)

	batch := `[{"@timestamp":"2026-12-13T08:00:00Z","host":{"name":"r01n01"},"message":"one","process":{"name":"sshd"}},
	           {"@timestamp":"2026-12-13T08:00:01Z","host":{"name":"r01n02"},"message":"two"}]`
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(batch))
	zw.Close()
	req, _ := http.NewRequest("POST", "http://"+addr+"/v1/logstash", &gz)
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	got := recv(t, in, 2)
	if got[0].Node != "r01n01" || got[0].App != "sshd" || got[0].Source != "logstash" || got[1].Message != "two" {
		t.Errorf("events %+v", got)
	}

	// NDJSON on /v1/events.
	resp, _ = http.Post("http://"+addr+"/v1/events", "application/x-ndjson", strings.NewReader("{\"message\":\"a\"}\n{\"message\":\"b\"}\n"))
	resp.Body.Close()
	if got := recv(t, in, 2); got[1].Message != "b" || got[0].Source != "http" {
		t.Errorf("ndjson %+v", got)
	}
}

func TestHTTPBusyReturns429(t *testing.T) {
	addr := freeAddr(t)
	in := module.NewInput(10)
	startSource(t, fmt.Sprintf(`{"type":"http","listen":%q}`, addr), in)
	for range 10 {
		in.Offer(event.Event{})
	}
	resp, err := http.Post("http://"+addr+"/v1/logstash", "application/json", strings.NewReader(`[{"message":"x"}]`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests || resp.Header.Get("Retry-After") == "" {
		t.Errorf("status %d", resp.StatusCode)
	}
}

func TestHTTPToken(t *testing.T) {
	addr := freeAddr(t)
	in := module.NewInput(10)
	startSource(t, fmt.Sprintf(`{"type":"http","listen":%q,"token":"s3cret"}`, addr), in)
	resp, _ := http.Post("http://"+addr+"/v1/events", "application/json", strings.NewReader(`{"message":"x"}`))
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("no token: %d", resp.StatusCode)
	}
}

func TestSyslogTCPFraming(t *testing.T) {
	addr := freeAddr(t)
	in := module.NewInput(100)
	startSource(t, fmt.Sprintf(`{"type":"syslog","listen":"tcp://%s"}`, addr), in)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	msg1 := "<38>Dec 13 08:00:00 r01n01 sshd[1]: newline framed"
	msg2 := "<14>1 2026-12-13T08:00:01Z r01n02 app 2 - - octet\ncounted"
	fmt.Fprintf(c, "%s\n%d %s", msg1, len(msg2), msg2)
	c.Close()
	got := recv(t, in, 2)
	if got[0].Message != "newline framed" || got[1].Message != "octet\ncounted" || got[1].Node != "r01n02" {
		t.Errorf("events %+v", got)
	}
}

func TestSyslogUDP(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := pc.LocalAddr().String()
	pc.Close()
	in := module.NewInput(100)
	startSource(t, fmt.Sprintf(`{"type":"syslog","listen":"udp://%s"}`, addr), in)
	c, _ := net.Dial("udp", addr)
	c.Write([]byte("<13>no header at all"))
	c.Close()
	got := recv(t, in, 1)
	if got[0].Node != "127.0.0.1" || got[0].Message != "no header at all" {
		t.Errorf("event %+v", got[0])
	}
}

func TestFileFollowsRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "messages")
	os.WriteFile(path, []byte("Dec 13 08:00:00 n1 app: old line\n"), 0o644)
	in := module.NewInput(100)
	startSource(t, fmt.Sprintf(`{"type":"file","path":%q,"follow":true}`, path), in)
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("Dec 13 08:00:01 n1 app: appended\n")
	f.Close()
	if got := recv(t, in, 1); got[0].Message != "appended" {
		t.Errorf("got %q", got[0].Message)
	}
	os.Rename(path, path+".1")
	os.WriteFile(path, []byte("Dec 13 08:00:02 n1 app: after rotate\n"), 0o644)
	if got := recv(t, in, 1); got[0].Message != "after rotate" {
		t.Errorf("got %q", got[0].Message)
	}
}
