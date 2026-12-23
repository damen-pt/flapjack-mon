package enrich

import (
	"bufio"
	"io"
	"regexp"
	"slices"
	"strings"
)

// `ibnetdiscover` prints one block per device. A switch block lists its
// ports and what each is cabled to, with the peer's description:
//
//	Switch	36 "S-0002c903004e4d10"		# "MF0;leaf01:MQM8790/U1" enhanced port 0 lid 3 lmc 0
//	[1]	"H-0002c903000a1b2c"[1](2c903000a1b2d) 		# "r12n07 HCA-1" lid 5 4xHDR
//	[36]	"S-0002c903004e5000"[1]		# "MF0;spine01:MQM8790/U1" lid 2 4xHDR
//
// An HCA's description is the host name and the adapter ("r12n07 HCA-1",
// "r12n07 mlx5_0"), set by the driver or rdma-ndd.
var (
	ibSwitch = regexp.MustCompile(`^Switch\s+\d+\s+"S-([0-9a-fA-F]+)"[^#]*#\s*"([^"]*)"`)
	ibPort   = regexp.MustCompile(`^\[(\d+)\][^"]*"H-[0-9a-fA-F]+"\[\d+\][^#]*#\s*"([^"]*)"`)
)

// ParseIBNetDiscover reads `ibnetdiscover` output and returns, for each host
// (the first word of an HCA description), the switches its HCAs are cabled
// to, ordered by the HCA's description (HCA-1 or mlx5_0 first).
func ParseIBNetDiscover(r io.Reader) (map[string][]string, error) {
	type link struct{ hca, sw string }
	descs := map[string]string{} // switch guid → description
	var links []link
	cur := ""
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "Switch"):
			cur = ""
			if m := ibSwitch.FindStringSubmatch(line); m != nil {
				cur = strings.ToLower(m[1])
				descs[cur] = m[2]
			}
		case strings.HasPrefix(line, "Ca"), strings.HasPrefix(line, "Rt"):
			cur = ""
		case cur != "" && strings.HasPrefix(line, "["):
			if m := ibPort.FindStringSubmatch(line); m != nil && strings.TrimSpace(m[2]) != "" {
				links = append(links, link{hca: m[2], sw: cur})
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	// Switch names: the host name in "MF0;leaf01:MQM8790/U1" style
	// descriptions, else the description; a name several switches share
	// (an unnamed "Mellanox Technologies" default) falls back to the GUID.
	names := map[string]string{}
	count := map[string]int{}
	for guid, d := range descs {
		n := switchName(d)
		names[guid] = n
		count[n]++
	}
	for guid, n := range names {
		if n == "" || count[n] > 1 {
			names[guid] = "S-" + guid
		}
	}
	slices.SortFunc(links, func(a, b link) int { return strings.Compare(a.hca, b.hca) })
	out := map[string][]string{}
	for _, l := range links {
		host, _, _ := strings.Cut(strings.TrimSpace(l.hca), " ")
		sw := names[l.sw]
		if !slices.Contains(out[host], sw) {
			out[host] = append(out[host], sw)
		}
	}
	return out, nil
}

func switchName(desc string) string {
	d := strings.TrimSpace(desc)
	if _, rest, ok := strings.Cut(d, ";"); ok {
		d = rest
		if name, _, ok := strings.Cut(d, ":"); ok {
			d = name
		}
	}
	return strings.TrimSpace(d)
}
