// Package source holds Flapmon's inputs. Each registers itself with
// module.Sources under the name used in the pipeline file.
package source

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/parse"
	"github.com/damen-pt/flapmon/internal/units"
)

func init() {
	module.Sources.Register("http", newHTTP)
	module.Sources.Register("syslog", newSyslog)
	module.Sources.Register("file", newFile)
}

// TLSConfig is shared by network sources. With ClientCA set, clients must
// present a certificate signed by it (mutual TLS).
type TLSConfig struct {
	Cert     string `json:"cert"`
	Key      string `json:"key"`
	ClientCA string `json:"client_ca,omitempty"`
}

func (t *TLSConfig) build() (*tls.Config, error) {
	if t == nil {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(t.Cert, t.Key)
	if err != nil {
		return nil, err
	}
	c := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if t.ClientCA != "" {
		pem, err := os.ReadFile(t.ClientCA)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: no certificates", t.ClientCA)
		}
		c.ClientCAs, c.ClientAuth = pool, tls.RequireAndVerifyClientCert
	}
	return c, nil
}

// httpSource accepts logs over HTTP: Logstash's http output (json_batch or
// json), Fluent Bit, Vector, or anything that can POST JSON; OpenTelemetry
// exporters; systemd-journal-upload; and BMCs' Redfish event subscriptions.
//
//	POST /v1/logstash   Logstash http output (array or single object)
//	POST /v1/events     JSON array, single object or NDJSON
//	POST /v1/logs       OTLP/HTTP logs, protobuf or JSON
//	POST /v1/redfish    Redfish events (an EventService subscription's Destination)
//	POST /upload        systemd-journal-upload (journal export format, streamed)
//	GET  /healthz
type httpSource struct {
	Listen  string         `json:"listen"`
	TLS     *TLSConfig     `json:"tls,omitempty"`
	MaxBody units.ByteSize `json:"max_body"`        // default 64MiB
	Token   string         `json:"token,omitempty"` // optional shared bearer token; "$ENV" reads the environment
	// Map names the fields the sender's own processing put things in, for
	// JSON, Logstash and OTLP documents: {"node": "beat.hostname"}.
	Map *parse.Mapping `json:"map,omitempty"`

	log *slog.Logger
}

func newHTTP(raw json.RawMessage, env module.Env) (module.Source, error) {
	s := &httpSource{Listen: ":8514", MaxBody: 64 << 20, log: env.Log}
	if err := module.Strict(raw, s); err != nil {
		return nil, err
	}
	s.Token = os.ExpandEnv(s.Token)
	if s.log == nil {
		s.log = slog.Default()
	}
	return s, nil
}

func (s *httpSource) Name() string { return "http " + s.Listen }

func (s *httpSource) Run(ctx context.Context, in *module.Input) error {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/logstash", func(w http.ResponseWriter, r *http.Request) { s.ingest(w, r, in, "logstash") })
	mux.HandleFunc("POST /v1/events", func(w http.ResponseWriter, r *http.Request) { s.ingest(w, r, in, "http") })
	mux.HandleFunc("POST /v1/logs", func(w http.ResponseWriter, r *http.Request) { s.otlp(w, r, in) })
	mux.HandleFunc("POST /v1/redfish", func(w http.ResponseWriter, r *http.Request) { s.redfish(w, r, in) })
	mux.HandleFunc("POST /upload", func(w http.ResponseWriter, r *http.Request) { s.journal(w, r, in) })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"queued":%d,"capacity":%d,"received":%d,"dropped":%d}`+"\n",
			len(in.C), cap(in.C), in.Received(), in.Dropped())
	})
	tlsCfg, err := s.TLS.build()
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr: s.Listen, Handler: mux, TLSConfig: tlsCfg,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute, IdleTimeout: 5 * time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	ln, err := net.Listen("tcp", s.Listen)
	if err != nil {
		return err
	}
	s.log.Info("http source listening", "addr", ln.Addr().String(), "tls", tlsCfg != nil)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	if tlsCfg != nil {
		err = srv.ServeTLS(ln, "", "")
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// authorized checks the bearer token, when one is set. certOK lets a client
// that presented a verified certificate in without the token, for senders
// that can't add headers (systemd-journal-upload).
func (s *httpSource) authorized(w http.ResponseWriter, r *http.Request, certOK bool) bool {
	if s.Token == "" {
		return true
	}
	if certOK && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		return true
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if ok && subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) == 1 {
		return true
	}
	http.Error(w, "unauthorized", http.StatusUnauthorized)
	return false
}

// accept refuses before reading when the queue is nearly full, so the
// sender keeps the batch in its own queue and retries, instead of us
// dropping it.
func (s *httpSource) accept(w http.ResponseWriter, r *http.Request, in *module.Input) bool {
	if !s.authorized(w, r, false) {
		return false
	}
	if in.Busy() {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "busy", http.StatusTooManyRequests)
		return false
	}
	return true
}

// body returns the request body, size-limited and un-gzipped.
func (s *httpSource) body(w http.ResponseWriter, r *http.Request) (io.Reader, func(), bool) {
	body := io.Reader(http.MaxBytesReader(w, r.Body, int64(s.MaxBody)))
	switch enc := strings.ToLower(r.Header.Get("Content-Encoding")); enc {
	case "", "identity":
		return body, func() {}, true
	case "gzip":
		gz, err := gzip.NewReader(body)
		if err != nil {
			http.Error(w, "bad gzip: "+err.Error(), http.StatusBadRequest)
			return nil, nil, false
		}
		return gz, func() { gz.Close() }, true
	default:
		http.Error(w, "unsupported Content-Encoding "+enc+" (gzip or none)", http.StatusUnsupportedMediaType)
		return nil, nil, false
	}
}

func remoteHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *httpSource) ingest(w http.ResponseWriter, r *http.Request, in *module.Input, source string) {
	if !s.accept(w, r, in) {
		return
	}
	body, done, ok := s.body(w, r)
	if !ok {
		return
	}
	defer done()
	remote := remoteHost(r)
	now := time.Now()
	n, err := decodeDocs(body, func(m map[string]any) error {
		return in.Send(r.Context(), parse.FromMapWith(m, source, remote, now, s.Map))
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("accepted %d, then: %v", n, err), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"accepted":%d}`+"\n", n)
}

// otlp accepts an OTLP/HTTP logs export: protobuf (the default of most
// exporters) or JSON. 429 with Retry-After is retryable in OTLP, so
// exporters keep the batch when we are busy.
func (s *httpSource) otlp(w http.ResponseWriter, r *http.Request, in *module.Input) {
	if !s.accept(w, r, in) {
		return
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	proto := strings.HasPrefix(ct, "application/x-protobuf") || strings.HasPrefix(ct, "application/protobuf")
	if !proto && !strings.HasPrefix(ct, "application/json") {
		http.Error(w, "Content-Type must be application/x-protobuf or application/json", http.StatusUnsupportedMediaType)
		return
	}
	body, done, ok := s.body(w, r)
	if !ok {
		return
	}
	defer done()
	b, err := io.ReadAll(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	remote := remoteHost(r)
	now := time.Now()
	n, err := parse.OTLPLogs(b, proto, func(m map[string]any) error {
		return in.Send(r.Context(), parse.FromMapWith(m, "otlp", remote, now, s.Map))
	})
	if err != nil {
		http.Error(w, fmt.Sprintf("accepted %d, then: %v", n, err), http.StatusBadRequest)
		return
	}
	// An empty ExportLogsServiceResponse means full success.
	if proto {
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.WriteHeader(http.StatusOK)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	io.WriteString(w, "{}\n")
}

// redfish accepts events a BMC posts to an EventService subscription.
func (s *httpSource) redfish(w http.ResponseWriter, r *http.Request, in *module.Input) {
	if !s.accept(w, r, in) {
		return
	}
	body, done, ok := s.body(w, r)
	if !ok {
		return
	}
	defer done()
	b, err := io.ReadAll(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	events, err := parse.Redfish(b, remoteHost(r), time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	for _, e := range events {
		if err := in.Send(r.Context(), e); err != nil {
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// journal accepts systemd-journal-upload, which streams the journal export
// format in one long chunked POST per batch (from the start of the journal
// on its first run). It's read as it arrives and pushed back on by blocking
// when the queue is full, rather than refused: journal-upload gives up on
// an error and resumes from its saved cursor only when restarted. It can't
// send a bearer token, so with a token set it must present a client
// certificate instead (tls.client_ca).
func (s *httpSource) journal(w http.ResponseWriter, r *http.Request, in *module.Input) {
	if !s.authorized(w, r, true) {
		return
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/vnd.fdo.journal") {
		http.Error(w, "Content-Type must be application/vnd.fdo.journal", http.StatusUnsupportedMediaType)
		return
	}
	var body io.Reader = r.Body
	switch enc := strings.ToLower(r.Header.Get("Content-Encoding")); enc {
	case "", "identity":
	case "gzip":
		gz, err := gzip.NewReader(r.Body)
		if err != nil {
			http.Error(w, "bad gzip: "+err.Error(), http.StatusBadRequest)
			return
		}
		defer gz.Close()
		body = gz
	default:
		http.Error(w, "unsupported Content-Encoding "+enc+" (gzip or none)", http.StatusUnsupportedMediaType)
		return
	}
	// The server's read timeout covers a whole request; a long upload keeps
	// moving it forward instead.
	rc := http.NewResponseController(w)
	extend := func() { rc.SetReadDeadline(time.Now().Add(2 * time.Minute)) }
	extend()
	last := time.Now()
	remote := remoteHost(r)
	n, err := parse.ReadJournal(body, func(m map[string]any) error {
		now := time.Now()
		if now.Sub(last) > 10*time.Second {
			extend()
			last = now
		}
		return in.Send(r.Context(), parse.FromJournal(m, remote, now))
	})
	if err != nil {
		s.log.Warn("journal upload", "remote", remote, "entries", n, "err", err)
		http.Error(w, fmt.Sprintf("accepted %d, then: %v", n, err), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusAccepted)
	io.WriteString(w, "OK.\n")
}

// decodeDocs reads a JSON array, a single object or NDJSON.
func decodeDocs(r io.Reader, each func(map[string]any) error) (int, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	first, err := peekNonSpace(br)
	if err == io.EOF {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	dec := json.NewDecoder(br)
	dec.UseNumber()
	n := 0
	if first == '[' {
		if _, err := dec.Token(); err != nil {
			return 0, err
		}
		for dec.More() {
			var m map[string]any
			if err := dec.Decode(&m); err != nil {
				return n, err
			}
			if err := each(m); err != nil {
				return n, err
			}
			n++
		}
		_, err := dec.Token()
		return n, err
	}
	for {
		var m map[string]any
		if err := dec.Decode(&m); err == io.EOF {
			return n, nil
		} else if err != nil {
			return n, err
		}
		if err := each(m); err != nil {
			return n, err
		}
		n++
	}
}

func peekNonSpace(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b != ' ' && b != '\n' && b != '\r' && b != '\t' {
			return b, br.UnreadByte()
		}
	}
}
