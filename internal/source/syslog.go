package source

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/parse"
)

// syslogSource receives syslog over UDP or TCP (optionally TLS), as sent by
// rsyslog omfwd, syslog-ng, network gear and BMCs. TCP accepts both
// newline-delimited and octet-counted (RFC 6587) framing.
type syslogSource struct {
	Listen string     `json:"listen"` // udp://:514, tcp://:6514
	TLS    *TLSConfig `json:"tls,omitempty"`

	log *slog.Logger
}

func newSyslog(raw json.RawMessage, env module.Env) (module.Source, error) {
	s := &syslogSource{Listen: "udp://:514", log: env.Log}
	if err := module.Strict(raw, s); err != nil {
		return nil, err
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if !strings.HasPrefix(s.Listen, "udp://") && !strings.HasPrefix(s.Listen, "tcp://") {
		return nil, fmt.Errorf("listen must be udp://host:port or tcp://host:port")
	}
	if s.TLS != nil && strings.HasPrefix(s.Listen, "udp://") {
		return nil, fmt.Errorf("tls needs tcp://")
	}
	return s, nil
}

func (s *syslogSource) Name() string { return "syslog " + s.Listen }

func (s *syslogSource) Run(ctx context.Context, in *module.Input) error {
	proto, addr, _ := strings.Cut(s.Listen, "://")
	if proto == "udp" {
		return s.runUDP(ctx, addr, in)
	}
	return s.runTCP(ctx, addr, in)
}

func (s *syslogSource) runUDP(ctx context.Context, addr string, in *module.Input) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	s.log.Info("syslog source listening", "addr", "udp://"+pc.LocalAddr().String())
	go func() { <-ctx.Done(); pc.Close() }()
	if c, ok := pc.(*net.UDPConn); ok {
		c.SetReadBuffer(8 << 20)
	}
	buf := make([]byte, 64<<10)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		e, _ := parse.Syslog(string(buf[:n]), time.Now())
		if e.Node == "" {
			e.Node = hostOf(from)
		}
		in.Offer(e) // UDP can't push back; drops are counted
	}
}

func hostOf(a net.Addr) string {
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}

func (s *syslogSource) runTCP(ctx context.Context, addr string, in *module.Input) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	tlsCfg, err := s.TLS.build()
	if err != nil {
		ln.Close()
		return err
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	s.log.Info("syslog source listening", "addr", "tcp://"+ln.Addr().String(), "tls", tlsCfg != nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	conns := map[net.Conn]bool{}
	go func() {
		<-ctx.Done()
		ln.Close()
		mu.Lock()
		for c := range conns {
			c.Close()
		}
		mu.Unlock()
	}()
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		mu.Lock()
		conns[c] = true
		mu.Unlock()
		wg.Go(func() {
			defer func() {
				c.Close()
				mu.Lock()
				delete(conns, c)
				mu.Unlock()
			}()
			if err := readFramed(ctx, c, hostOf(c.RemoteAddr()), in); err != nil && ctx.Err() == nil {
				s.log.Debug("syslog connection closed", "remote", c.RemoteAddr().String(), "err", err)
			}
		})
	}
}

// readFramed reads syslog messages from a stream, octet-counted when a
// message starts with a digit ("123 <34>1 ..."), newline-delimited otherwise.
func readFramed(ctx context.Context, r io.Reader, remote string, in *module.Input) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		b, err := br.Peek(1)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		var msg string
		if b[0] >= '0' && b[0] <= '9' {
			lenStr, err := br.ReadString(' ')
			if err != nil {
				return err
			}
			n, err := strconv.Atoi(strings.TrimSpace(lenStr))
			if err != nil || n <= 0 || n > 1<<20 {
				return fmt.Errorf("bad octet count %q", lenStr)
			}
			buf := make([]byte, n)
			if _, err := io.ReadFull(br, buf); err != nil {
				return err
			}
			msg = string(buf)
		} else {
			line, err := br.ReadString('\n')
			if err != nil && line == "" {
				if err == io.EOF {
					return nil
				}
				return err
			}
			msg = line
		}
		msg = strings.TrimRight(msg, "\r\n")
		if msg == "" {
			continue
		}
		e, _ := parse.Syslog(msg, time.Now())
		if e.Node == "" {
			e.Node = remote
		}
		if err := in.Send(ctx, e); err != nil {
			return err
		}
	}
}
