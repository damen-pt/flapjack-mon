package enrich

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// resolver looks up PTR names in the background so the pipeline never
// waits on DNS. Answers are cached for an hour, failures for ten minutes.
type resolver struct {
	mu       sync.Mutex
	cache    map[netip.Addr]ptr
	inflight map[netip.Addr]bool
	sem      chan struct{}
	lookupFn func(ctx context.Context, addr string) ([]string, error)
}

type ptr struct {
	name    string
	expires time.Time
}

const (
	rdnsTTL      = time.Hour
	rdnsFailTTL  = 10 * time.Minute
	rdnsTimeout  = 2 * time.Second
	rdnsInflight = 64     // addresses being looked up at once
	rdnsCache    = 100000 // addresses remembered before starting over
)

func newResolver() *resolver {
	return &resolver{
		cache: map[netip.Addr]ptr{}, inflight: map[netip.Addr]bool{},
		sem: make(chan struct{}, 4), lookupFn: net.DefaultResolver.LookupAddr,
	}
}

// lookup returns the cached name for ip, starting a lookup when there is
// none or it expired. A stale name is kept until the new answer arrives.
func (r *resolver) lookup(ip netip.Addr, now time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.cache[ip]
	if ok && now.Before(p.expires) {
		return p.name
	}
	if !r.inflight[ip] && len(r.inflight) < rdnsInflight {
		r.inflight[ip] = true
		go r.resolve(ip)
	}
	return p.name
}

func (r *resolver) resolve(ip netip.Addr) {
	r.sem <- struct{}{}
	ctx, cancel := context.WithTimeout(context.Background(), rdnsTimeout)
	names, err := r.lookupFn(ctx, ip.String())
	cancel()
	<-r.sem
	p := ptr{expires: time.Now().Add(rdnsFailTTL)}
	if err == nil && len(names) > 0 {
		p = ptr{name: strings.TrimSuffix(names[0], "."), expires: time.Now().Add(rdnsTTL)}
	}
	r.mu.Lock()
	if len(r.cache) >= rdnsCache {
		clear(r.cache)
	}
	r.cache[ip] = p
	delete(r.inflight, ip)
	r.mu.Unlock()
}
