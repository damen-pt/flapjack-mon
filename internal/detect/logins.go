package detect

import (
	"encoding/json"
	"fmt"
	"github.com/damen-pt/flapmon/internal/match"
	"net/netip"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/units"
)

// logins learns each user's normal SSH logins (the networks they come from
// and the hours they work) and flags departures once it has learnt enough:
// a login from a network the user never used, or at an hour they never
// work. On a cluster, a stolen key used from somewhere new is the common
// case this catches.
type logins struct {
	Learn     units.Duration `json:"learn,omitempty"`      // per user, before alerting (default 7d)
	MinLogins int            `json:"min_logins,omitempty"` // and at least this many logins (default 20)
	Prefix4   int            `json:"prefix4,omitempty"`    // IPv4 network size (default 24)
	Prefix6   int            `json:"prefix6,omitempty"`    // IPv6 network size (default 64)
	RareHour  float64        `json:"rare_hour,omitempty"`  // an hour with less than this share of logins is unusual (default 0.01; 0 off)
	Timezone  string         `json:"timezone,omitempty"`   // for hours (default local)

	loc   *time.Location
	mu    sync.Mutex
	users map[string]*userLogins
}

type userLogins struct {
	First time.Time            `json:"first"`
	N     int                  `json:"n"`
	Hours [24]int              `json:"hours"`
	Nets  map[string]time.Time `json:"nets"`
}

var sshAccepted = match.MustCompile(`Accepted (\S+) for (\S+) from ([0-9a-fA-F.:]+)`)

func init() { module.Detectors.Register("logins", newLogins) }

func newLogins(raw json.RawMessage, _ module.Env) (module.Detector, error) {
	d := &logins{Learn: units.Duration(7 * 24 * time.Hour), MinLogins: 20, Prefix4: 24, Prefix6: 64, RareHour: 0.01}
	if err := module.Strict(raw, d); err != nil {
		return nil, err
	}
	d.loc = time.Local
	if d.Timezone != "" {
		loc, err := time.LoadLocation(d.Timezone)
		if err != nil {
			return nil, err
		}
		d.loc = loc
	}
	d.users = map[string]*userLogins{}
	return d, nil
}

func (d *logins) Name() string { return "logins" }

func (d *logins) Observe(e *event.Event, emit func(event.Finding)) {
	if e.App != "sshd" && e.App != "sshd-session" {
		return
	}
	m := sshAccepted.FindStringSubmatch(e.Message)
	if m == nil {
		return
	}
	user, ip := m[2], m[3]
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return
	}
	bits := d.Prefix4
	if addr.Is6() && !addr.Is4In6() {
		bits = d.Prefix6
	}
	pfx, err := addr.Prefix(bits)
	if err != nil {
		return
	}
	net := pfx.String()
	hour := e.Time.In(d.loc).Hour()

	d.mu.Lock()
	u := d.users[user]
	if u == nil {
		u = &userLogins{First: e.Time, Nets: map[string]time.Time{}}
		d.users[user] = u
	}
	learnt := e.Time.Sub(u.First) >= d.Learn.D() && u.N >= d.MinLogins
	_, knownNet := u.Nets[net]
	rare := d.RareHour > 0 && float64(u.Hours[hour]) < d.RareHour*float64(u.N)
	n, nets, atHour := u.N, len(u.Nets), u.Hours[hour]
	u.N++
	u.Hours[hour]++
	u.Nets[net] = e.Time
	if len(u.Nets) > 500 {
		for k, t := range u.Nets {
			if e.Time.Sub(t) > 90*24*time.Hour {
				delete(u.Nets, k)
			}
		}
	}
	d.mu.Unlock()
	if !learnt {
		return
	}
	finding := func(what, fp string, sev event.Level, summary string) {
		emit(event.Finding{
			Time: e.Time, Kind: event.Security, Detector: "logins." + what, Fingerprint: "logins|" + what + "|" + fp,
			Severity: sev, Score: 1, Count: 1, Nodes: []string{e.Node}, Summary: summary,
			Labels: e.Labels, Evidence: []event.Event{*e},
		})
	}
	if !knownNet {
		finding("new_network", user+"|"+net, event.Medium,
			fmt.Sprintf("%s logged in to %s from a network they have never used (%s); %d logins from %d networks before", user, e.Node, net, n, nets))
	}
	if rare {
		finding("unusual_hour", user+"|"+fmt.Sprint(hour), event.Low,
			fmt.Sprintf("%s logged in to %s at %02d:00, an hour they almost never log in (%d of %d logins)", user, e.Node, hour, atHour, n))
	}
}

func (d *logins) Save() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return json.Marshal(d.users)
}

func (d *logins) Load(b []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return json.Unmarshal(b, &d.users)
}
