// Package enrich normalises node names and attaches labels (rack, class,
// switch) to events, from a labels file, a node-name pattern and the
// InfiniBand topology. Senders known only by an IP address (BMCs, switches,
// PDUs, forwarders without a host field) are named from the labels file's
// addresses, hosts files or reverse DNS. Later the Flapjack API becomes
// another label source.
package enrich

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
)

type Config struct {
	// LabelsFile is JSON: {"nodes": {"r12n07": {"class": "gpu"}},
	// "patterns": [{"match": "r12n*", "labels": {"rack": "r12"}}],
	// "addresses": {"10.1.12.7": "r12n07"}}. Addresses name senders known
	// only by IP: a BMC's address can name the node it manages.
	LabelsFile string `json:"labels_file,omitempty"`
	// HostsFiles are /etc/hosts-style files ("address name …") that name
	// senders known only by IP, after the labels file's addresses.
	HostsFiles []string `json:"hosts_files,omitempty"`
	// ReverseDNS names senders known only by IP from their PTR record, last.
	// Lookups run in the background and are cached; the first events from a
	// new address keep the address.
	ReverseDNS bool `json:"reverse_dns,omitempty"`
	// IBTopology is `ibnetdiscover` output. Each node (the first word of its
	// HCA's description) gets labels.switch, the leaf switch its first HCA
	// is cabled to, and labels.switches when it has several. The file is
	// re-read when it changes, so a timer can refresh it.
	IBTopology string `json:"ib_topology,omitempty"`
	// NodePattern's named groups become labels, e.g.
	// "^(?P<rack>r\\d+)n\\d+$" labels r12n07 with rack=r12.
	NodePattern string `json:"node_pattern,omitempty"`
	// KeepDomain keeps FQDNs; by default "r12n07.cluster.local" is "r12n07".
	KeepDomain bool `json:"keep_domain,omitempty"`
	// DefaultClass is the class of nodes with none (default "default").
	DefaultClass string `json:"default_class,omitempty"`
}

type labelsFile struct {
	Nodes     map[string]map[string]string `json:"nodes"`
	Addresses map[string]string            `json:"addresses"`
	Patterns  []struct {
		Match  string            `json:"match"`
		Labels map[string]string `json:"labels"`
	} `json:"patterns"`
}

type Enricher struct {
	cfg    Config
	labels labelsFile
	re     *regexp.Regexp
	cache  map[string]map[string]string

	addrs map[netip.Addr]string // labels file addresses, then hosts files
	rdns  *resolver

	topo        map[string]map[string]string // node → switch labels
	topoStamp   fileStamp
	topoChecked time.Time
	now         func() time.Time
}

func New(cfg Config) (*Enricher, error) {
	if cfg.DefaultClass == "" {
		cfg.DefaultClass = "default"
	}
	en := &Enricher{cfg: cfg, cache: map[string]map[string]string{}, addrs: map[netip.Addr]string{}, now: time.Now}
	if cfg.LabelsFile != "" {
		b, err := os.ReadFile(cfg.LabelsFile)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &en.labels); err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.LabelsFile, err)
		}
		for _, p := range en.labels.Patterns {
			if _, err := path.Match(p.Match, ""); err != nil {
				return nil, fmt.Errorf("%s: pattern %q: %w", cfg.LabelsFile, p.Match, err)
			}
		}
	}
	for a, name := range en.labels.Addresses {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return nil, fmt.Errorf("%s: addresses: %w", cfg.LabelsFile, err)
		}
		en.addrs[ip.Unmap()] = en.NodeName(name)
	}
	for _, f := range cfg.HostsFiles {
		hosts, err := readHosts(f)
		if err != nil {
			return nil, err
		}
		for ip, name := range hosts {
			if _, set := en.addrs[ip]; !set {
				en.addrs[ip] = en.NodeName(name)
			}
		}
	}
	if cfg.ReverseDNS {
		en.rdns = newResolver()
	}
	if cfg.NodePattern != "" {
		re, err := regexp.Compile(cfg.NodePattern)
		if err != nil {
			return nil, fmt.Errorf("node_pattern: %w", err)
		}
		en.re = re
	}
	if cfg.IBTopology != "" {
		if err := en.loadTopology(); err != nil {
			return nil, err
		}
	}
	return en, nil
}

// NodeName normalises a host name: lower case, no domain (unless kept), and
// no brackets or ports from an address.
func (en *Enricher) NodeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	if isIP(s) {
		return s
	}
	if !en.cfg.KeepDomain {
		if i := strings.IndexByte(s, '.'); i > 0 {
			s = s[:i]
		}
	}
	return s
}

func isIP(s string) bool {
	if strings.Contains(s, ":") {
		return true
	}
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || strings.Trim(p, "0123456789") != "" {
			return false
		}
	}
	return true
}

// Apply normalises the node, names it when it's only an address, and merges
// labels into the event. Labels the event already carries win. A node
// named from its address keeps the address in fields.node_ip.
func (en *Enricher) Apply(e *event.Event) {
	e.Node = en.NodeName(e.Node)
	if isIP(e.Node) {
		if name := en.nameOf(e.Node); name != "" {
			e.SetField("node_ip", e.Node)
			e.Node = name
		}
	}
	if en.cfg.IBTopology != "" {
		en.checkTopology()
	}
	labels, ok := en.cache[e.Node]
	if !ok {
		labels = en.lookup(e.Node)
		if len(en.cache) > 100000 {
			clear(en.cache)
		}
		en.cache[e.Node] = labels
	}
	if e.Labels == nil {
		e.Labels = make(map[string]string, len(labels))
	}
	for k, v := range labels {
		if _, set := e.Labels[k]; !set {
			e.Labels[k] = v
		}
	}
}

func (en *Enricher) lookup(node string) map[string]string {
	out := map[string]string{}
	if en.re != nil {
		if m := en.re.FindStringSubmatch(node); m != nil {
			for i, name := range en.re.SubexpNames() {
				if name != "" && m[i] != "" {
					out[name] = m[i]
				}
			}
		}
	}
	for k, v := range en.topo[node] {
		out[k] = v
	}
	for _, p := range en.labels.Patterns {
		if ok, _ := path.Match(p.Match, node); ok {
			for k, v := range p.Labels {
				out[k] = v
			}
		}
	}
	for k, v := range en.labels.Nodes[node] {
		out[k] = v
	}
	if out["class"] == "" {
		out["class"] = en.cfg.DefaultClass
	}
	return out
}

// nameOf names an address from the labels file, the hosts files, then
// reverse DNS. "" when nothing knows it (yet).
func (en *Enricher) nameOf(addr string) string {
	ip, err := netip.ParseAddr(strings.Trim(addr, "[]"))
	if err != nil {
		return ""
	}
	ip = ip.Unmap()
	if name, ok := en.addrs[ip]; ok {
		return name
	}
	if en.rdns != nil {
		if name := en.rdns.lookup(ip, en.now()); name != "" {
			return en.NodeName(name)
		}
	}
	return ""
}

// readHosts reads an /etc/hosts-style file: address, then names; the first
// name wins.
func readHosts(file string) (map[netip.Addr]string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	out := map[netip.Addr]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if _, set := out[ip]; !set {
			out[ip] = f[1]
		}
	}
	return out, nil
}

type fileStamp struct {
	mod  time.Time
	size int64
}

// checkTopology re-reads the topology file at most every 30 seconds when
// it changed. A bad file keeps the last good topology.
func (en *Enricher) checkTopology() {
	now := en.now()
	if now.Sub(en.topoChecked) < 30*time.Second {
		return
	}
	en.topoChecked = now
	fi, err := os.Stat(en.cfg.IBTopology)
	if err != nil || (fileStamp{fi.ModTime(), fi.Size()}) == en.topoStamp {
		return
	}
	if err := en.loadTopology(); err == nil {
		clear(en.cache)
	}
}

func (en *Enricher) loadTopology() error {
	f, err := os.Open(en.cfg.IBTopology)
	if err != nil {
		return fmt.Errorf("ib_topology: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("ib_topology: %w", err)
	}
	links, err := ParseIBNetDiscover(f)
	if err != nil {
		return fmt.Errorf("ib_topology %s: %w", en.cfg.IBTopology, err)
	}
	topo := map[string]map[string]string{}
	for node, switches := range links {
		node = en.NodeName(node)
		l := map[string]string{"switch": switches[0]}
		if len(switches) > 1 {
			l["switches"] = strings.Join(switches, ",")
		}
		topo[node] = l
	}
	en.topo = topo
	en.topoStamp = fileStamp{fi.ModTime(), fi.Size()}
	return nil
}
