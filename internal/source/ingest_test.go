package source

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/damen-pt/flapmon/internal/module"
)

func post(t *testing.T, url, ctype string, body io.Reader, hdr ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", url, body)
	req.Header.Set("Content-Type", ctype)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestHTTPOTLP(t *testing.T) {
	addr := freeAddr(t)
	in := module.NewInput(100)
	startSource(t, fmt.Sprintf(`{"type":"http","listen":%q}`, addr), in)
	url := "http://" + addr + "/v1/logs"

	body := `{"resourceLogs":[{"resource":{"attributes":[{"key":"host.name","value":{"stringValue":"r01n01"}}]},
	  "scopeLogs":[{"logRecords":[{"severityNumber":13,"body":{"stringValue":"disk almost full"},
	  "attributes":[{"key":"service.name","value":{"stringValue":"monitor"}}]}]}]}]}`
	code, resp := post(t, url, "application/json", strings.NewReader(body))
	if code != 200 || strings.TrimSpace(resp) != "{}" {
		t.Fatalf("%d %q", code, resp)
	}
	e := recv(t, in, 1)[0]
	if e.Node != "r01n01" || e.App != "monitor" || e.Severity != "warning" || e.Message != "disk almost full" || e.Source != "otlp" {
		t.Errorf("%+v", e)
	}

	// The smallest protobuf request: one record with a string body.
	pb := []byte{0x0a, 0x0a, 0x12, 0x08, 0x12, 0x06, 0x2a, 0x04, 0x0a, 0x02, 'h', 'i'}
	code, _ = post(t, url, "application/x-protobuf", bytes.NewReader(pb))
	if code != 200 {
		t.Fatalf("protobuf: %d", code)
	}
	if e := recv(t, in, 1)[0]; e.Message != "hi" || e.Node != "127.0.0.1" {
		t.Errorf("%+v", e)
	}

	if code, _ := post(t, url, "text/plain", strings.NewReader("x")); code != http.StatusUnsupportedMediaType {
		t.Errorf("text/plain: %d", code)
	}
	if code, _ := post(t, url, "application/x-protobuf", bytes.NewReader(pb[:5])); code != http.StatusBadRequest {
		t.Errorf("truncated: %d", code)
	}
}

func TestHTTPRedfish(t *testing.T) {
	addr := freeAddr(t)
	in := module.NewInput(100)
	startSource(t, fmt.Sprintf(`{"type":"http","listen":%q}`, addr), in)
	body := `{"Context":"","Events":[{"MessageSeverity":"Critical","Message":"Fan 3 failed.","MessageId":"Fan.1.0.FanFailed"}]}`
	code, _ := post(t, "http://"+addr+"/v1/redfish", "application/json", strings.NewReader(body))
	if code != http.StatusNoContent {
		t.Fatalf("status %d", code)
	}
	e := recv(t, in, 1)[0]
	if e.Node != "127.0.0.1" || e.App != "redfish" || e.Severity != "crit" || e.Get("redfish.message_id") != "Fan.1.0.FanFailed" {
		t.Errorf("%+v", e)
	}
	if code, _ := post(t, "http://"+addr+"/v1/redfish", "application/json", strings.NewReader(`{}`)); code != http.StatusBadRequest {
		t.Errorf("empty: %d", code)
	}
}

// systemd-journal-upload streams entries in one chunked POST; they are
// read as they arrive, not after the body ends.
func TestHTTPJournalUpload(t *testing.T) {
	addr := freeAddr(t)
	in := module.NewInput(100)
	startSource(t, fmt.Sprintf(`{"type":"http","listen":%q}`, addr), in)
	pr, pw := io.Pipe()
	done := make(chan string)
	go func() {
		code, body := post(t, "http://"+addr+"/upload", "application/vnd.fdo.journal", pr)
		done <- fmt.Sprintf("%d %s", code, strings.TrimSpace(body))
	}()
	fmt.Fprint(pw, "_HOSTNAME=r01n01\nSYSLOG_IDENTIFIER=sshd\nPRIORITY=6\nMESSAGE=first\n\n")
	if e := recv(t, in, 1)[0]; e.Message != "first" || e.Node != "r01n01" || e.Source != "journal" {
		t.Errorf("%+v", e)
	}
	fmt.Fprint(pw, "_HOSTNAME=r01n01\nMESSAGE=second\n\n")
	pw.Close()
	if e := recv(t, in, 1)[0]; e.Message != "second" {
		t.Errorf("%+v", e)
	}
	select {
	case got := <-done:
		if got != "202 OK." {
			t.Errorf("response %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no response")
	}
	if code, _ := post(t, "http://"+addr+"/upload", "application/json", strings.NewReader("x")); code != http.StatusUnsupportedMediaType {
		t.Errorf("wrong type: %d", code)
	}
}

// With a token, every route needs it; journal-upload can't send one, so it
// needs a client certificate instead.
func TestHTTPTokenOnNewRoutes(t *testing.T) {
	addr := freeAddr(t)
	in := module.NewInput(10)
	startSource(t, fmt.Sprintf(`{"type":"http","listen":%q,"token":"s3cret"}`, addr), in)
	for path, ctype := range map[string]string{"/v1/logs": "application/json", "/v1/redfish": "application/json", "/upload": "application/vnd.fdo.journal"} {
		if code, _ := post(t, "http://"+addr+path, ctype, strings.NewReader("{}")); code != http.StatusUnauthorized {
			t.Errorf("%s without token: %d", path, code)
		}
	}
	code, _ := post(t, "http://"+addr+"/v1/logs", "application/json", strings.NewReader(`{"resourceLogs":[]}`), "Authorization", "Bearer s3cret")
	if code != 200 {
		t.Errorf("with token: %d", code)
	}
}
