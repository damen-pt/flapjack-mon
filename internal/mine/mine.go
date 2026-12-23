// Package mine groups log messages into templates with the Drain algorithm
// (He et al., ICWS 2017): variable tokens are masked, messages are routed
// down a fixed-depth tree by length and leading tokens, and joined to the
// most similar template in the leaf, generalising differing tokens to <*>.
//
// Millions of lines collapse to a few thousand templates, so detectors can
// count template ids instead of reading text.
package mine

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"slices"
	"strings"
	"sync"
	"unicode"
)

const wildcard = "<*>"

// Config tunes the miner. Zero values pick Drain's usual defaults.
type Config struct {
	Depth       int     `json:"depth,omitempty"`        // tree depth incl. root and length layers (default 4)
	Similarity  float64 `json:"similarity,omitempty"`   // token match ratio to join a template (default 0.4)
	MaxChildren int     `json:"max_children,omitempty"` // per tree node (default 100)
	MaxClusters int     `json:"max_clusters,omitempty"` // total; least-used are evicted past it (default 50000)
}

func (c *Config) defaults() {
	if c.Depth < 3 {
		c.Depth = 4
	}
	if c.Similarity <= 0 {
		c.Similarity = 0.4
	}
	if c.MaxChildren <= 0 {
		c.MaxChildren = 100
	}
	if c.MaxClusters <= 0 {
		c.MaxClusters = 50000
	}
}

// Cluster is one template.
type Cluster struct {
	ID     string   `json:"id"`
	App    string   `json:"app"`
	Tokens []string `json:"tokens"`
	Count  int64    `json:"count"`
}

func (c *Cluster) Template() string { return strings.Join(c.Tokens, " ") }

type node struct {
	children map[string]*node
	clusters []*Cluster
}

// Miner is safe for concurrent use.
type Miner struct {
	cfg  Config
	mu   sync.Mutex
	root map[string]*node // by app + "\x00" + token count
	byID map[string]*Cluster
}

func New(cfg Config) *Miner {
	cfg.defaults()
	return &Miner{cfg: cfg, root: map[string]*node{}, byID: map[string]*Cluster{}}
}

// Add mines one message and returns its template and stable id.
func (m *Miner) Add(app, message string) (template, id string) {
	tokens := Tokenize(message)
	if len(tokens) == 0 {
		return "", ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.match(app, tokens, true)
	c.Count++
	return c.Template(), c.ID
}

// Get returns a copy of a cluster by id.
func (m *Miner) Get(id string) (Cluster, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.byID[id]
	if !ok {
		return Cluster{}, false
	}
	cp := *c
	cp.Tokens = slices.Clone(c.Tokens)
	return cp, true
}

// Len is the number of templates.
func (m *Miner) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.byID)
}

func (m *Miner) match(app string, tokens []string, create bool) *Cluster {
	rootKey := fmt.Sprintf("%s\x00%d", app, len(tokens))
	n := m.root[rootKey]
	if n == nil {
		n = &node{children: map[string]*node{}}
		m.root[rootKey] = n
	}
	// Descend by leading tokens; tokens with digits go to the wildcard
	// branch, as do tokens past the fan-out limit.
	for depth := 0; depth < m.cfg.Depth-2 && depth < len(tokens); depth++ {
		key := tokens[depth]
		if hasDigit(key) {
			key = wildcard
		}
		child := n.children[key]
		if child == nil {
			if len(n.children) >= m.cfg.MaxChildren {
				key = wildcard
				child = n.children[key]
			}
			if child == nil {
				child = &node{children: map[string]*node{}}
				n.children[key] = child
			}
		}
		n = child
	}

	var best *Cluster
	bestSim, bestParams := -1.0, -1
	for _, c := range n.clusters {
		sim, params := similarity(c.Tokens, tokens)
		if sim > bestSim || (sim == bestSim && params > bestParams) {
			best, bestSim, bestParams = c, sim, params
		}
	}
	if best != nil && bestSim >= m.cfg.Similarity {
		for i, t := range tokens {
			if best.Tokens[i] != t {
				best.Tokens[i] = generalise(best.Tokens[i], t)
			}
		}
		return best
	}
	c := &Cluster{App: app, Tokens: slices.Clone(tokens)}
	c.ID = clusterID(app, tokens)
	for m.byID[c.ID] != nil { // vanishingly rare hash collision
		c.ID = clusterID(app+"'", append(tokens, c.ID))
	}
	n.clusters = append(n.clusters, c)
	m.byID[c.ID] = c
	if len(m.byID) > m.cfg.MaxClusters {
		m.evict()
	}
	return c
}

// evict drops the least-used tenth of templates.
func (m *Miner) evict() {
	all := make([]*Cluster, 0, len(m.byID))
	for _, c := range m.byID {
		all = append(all, c)
	}
	slices.SortFunc(all, func(a, b *Cluster) int { return int(a.Count - b.Count) })
	drop := map[*Cluster]bool{}
	for _, c := range all[:len(all)/10+1] {
		drop[c] = true
		delete(m.byID, c.ID)
	}
	var walk func(n *node)
	walk = func(n *node) {
		n.clusters = slices.DeleteFunc(n.clusters, func(c *Cluster) bool { return drop[c] })
		for _, ch := range n.children {
			walk(ch)
		}
	}
	for _, n := range m.root {
		walk(n)
	}
}

// similarity is the share of positions where the template and message agree,
// not counting the template's wildcards; params counts those wildcards. A
// "key=<*>" wildcard stands for any value of that key only.
func similarity(tmpl, tokens []string) (float64, int) {
	same, params := 0, 0
	for i, t := range tmpl {
		if t == wildcard {
			params++
			continue
		}
		if k, ok := strings.CutSuffix(t, "="+wildcard); ok && isKey(k) {
			if strings.HasPrefix(tokens[i], k+"=") {
				params++
			}
			continue
		}
		if t == tokens[i] {
			same++
		}
	}
	return float64(same) / float64(len(tmpl)), params
}

// generalise is what a template token becomes when a message differs there:
// "key=<*>" when both are values of the same key (logfmt and the like),
// so the template still says which field varies, else "<*>".
func generalise(tmpl, tok string) string {
	if k, _, ok := strings.Cut(tmpl, "="); ok && k != "" && isKey(k) && strings.HasPrefix(tok, k+"=") {
		return k + "=" + wildcard
	}
	return wildcard
}

func clusterID(app string, tokens []string) string {
	h := fnv.New64a()
	h.Write([]byte(app))
	h.Write([]byte{0})
	h.Write([]byte(strings.Join(tokens, " ")))
	return fmt.Sprintf("%012x", h.Sum64()&0xffffffffffff)
}

func hasDigit(s string) bool {
	return strings.ContainsFunc(s, unicode.IsDigit)
}

// Snapshot serialises the templates so they survive a restart.
func (m *Miner) Snapshot() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	list := make([]*Cluster, 0, len(m.byID))
	for _, c := range m.byID {
		list = append(list, c)
	}
	slices.SortFunc(list, func(a, b *Cluster) int { return strings.Compare(a.ID, b.ID) })
	return json.Marshal(list)
}

// Restore loads a snapshot, rebuilding the tree. Ids are kept as stored.
func (m *Miner) Restore(b []byte) error {
	var list []*Cluster
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.root, m.byID = map[string]*node{}, map[string]*Cluster{}
	for _, c := range list {
		if len(c.Tokens) == 0 {
			continue
		}
		// Route it like a new message, then put the stored cluster in place.
		rootKey := fmt.Sprintf("%s\x00%d", c.App, len(c.Tokens))
		n := m.root[rootKey]
		if n == nil {
			n = &node{children: map[string]*node{}}
			m.root[rootKey] = n
		}
		for depth := 0; depth < m.cfg.Depth-2 && depth < len(c.Tokens); depth++ {
			key := c.Tokens[depth]
			if hasDigit(key) {
				key = wildcard
			}
			child := n.children[key]
			if child == nil {
				child = &node{children: map[string]*node{}}
				n.children[key] = child
			}
			n = child
		}
		n.clusters = append(n.clusters, c)
		m.byID[c.ID] = c
	}
	return nil
}

// hexMin is the shortest letter-and-digit hex run treated as an id; shorter
// ones are usually words ("e1000e") better kept.
const hexMin = 8

// idMin is the shortest run of mixed letters and digits treated as a
// generated id (a ULID is 26).
const idMin = 16

// Mask replaces variable parts of a message with placeholders: <UUID>,
// <MAC>, <PCI>, <TIME> (a time of day or an ISO 8601 date and time),
// <DATE>, <IP>, <HEX>, <ID> (generated ids such as ULIDs) and <NUM>. It
// scans once, trying the most specific shape first at each word start; a
// hand-written scanner is several times faster than regular expressions on
// this, the hottest path.
func Mask(s string) string {
	if !strings.ContainsFunc(s, unicode.IsDigit) {
		return s
	}
	var b strings.Builder
	last, i := 0, 0
	for i < len(s) {
		// Only at word starts; "v2.15.3" and "node.12" are one word.
		if !isWordByte(s[i]) || (i > 0 && isWordByte(s[i-1])) ||
			(i > 1 && s[i-1] == '.' && isWordByte(s[i-2])) {
			i++
			continue
		}
		n, name := maskAt(s, i)
		if n == 0 {
			for i < len(s) && isWordByte(s[i]) {
				i++
			}
			continue
		}
		start := i
		if name == "<NUM>" && i > 0 && (s[i-1] == '-' || s[i-1] == '+') && (i < 2 || !isWordByte(s[i-2])) {
			start = i - 1 // a sign belongs to the number
		}
		if b.Len() == 0 {
			b.Grow(len(s))
		}
		b.WriteString(s[last:start])
		b.WriteString(name)
		i += n
		last = i
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

func isWordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// hexRun counts hex digits at i, up to max.
func hexRun(s string, i, max int) int {
	n := 0
	for i+n < len(s) && n < max && isHex(s[i+n]) {
		n++
	}
	return n
}

func digitRun(s string, i, max int) int {
	n := 0
	for i+n < len(s) && n < max && isDigit(s[i+n]) {
		n++
	}
	return n
}

// end reports whether a match may end at j: a word boundary.
func end(s string, j int) bool { return j >= len(s) || !isWordByte(s[j]) }

// exactHexGroups matches hex groups of the given widths separated by sep
// (any byte in sep), returning the length or 0.
func exactHexGroups(s string, i int, sep string, widths ...int) int {
	j := i
	for k, w := range widths {
		if k > 0 {
			if j >= len(s) || !strings.ContainsRune(sep, rune(s[j])) {
				return 0
			}
			j++
		}
		if hexRun(s, j, w) != w {
			return 0
		}
		j += w
	}
	return j - i
}

// maskAt tries each shape at a word start.
func maskAt(s string, i int) (int, string) {
	// UUID: 8-4-4-4-12.
	if n := exactHexGroups(s, i, "-", 8, 4, 4, 4, 12); n > 0 && end(s, i+n) {
		return n, "<UUID>"
	}
	// MAC: six hex pairs with : or -.
	if n := exactHexGroups(s, i, ":-", 2, 2, 2, 2, 2, 2); n > 0 && end(s, i+n) {
		return n, "<MAC>"
	}
	// PCI: "PCI:dddd:bb:dd", "dddd:bb:dd.f" or "bb:dd.f".
	if len(s)-i > 4 && strings.EqualFold(s[i:i+4], "PCI:") {
		if n := exactHexGroups(s, i+4, ":", 4, 2, 2); n > 0 && end(s, i+4+n) {
			return 4 + n, "<PCI>"
		}
	}
	for _, widths := range [][]int{{4, 2, 2}, {2, 2}} {
		if n := exactHexGroups(s, i, ":", widths...); n > 0 && i+n+1 < len(s) && s[i+n] == '.' &&
			s[i+n+1] >= '0' && s[i+n+1] <= '7' && end(s, i+n+2) {
			return n + 2, "<PCI>"
		}
	}
	if isDigit(s[i]) {
		// ISO 8601: 2026-12-17, 2026-12-17T00:02:59.344Z,
		// 2026-12-17 00:02:59,344+01:00.
		if digitRun(s, i, 5) == 4 && i+10 <= len(s) && s[i+4] == '-' && digitRun(s, i+5, 3) == 2 &&
			s[i+7] == '-' && digitRun(s, i+8, 3) == 2 {
			j := i + 10
			if j+1 < len(s) && (s[j] == 'T' || s[j] == ' ') {
				if n := clock(s, j+1); n > 0 && end(s, j+1+n) {
					return j + 1 + n - i, "<TIME>"
				}
			}
			if end(s, j) {
				return j - i, "<DATE>"
			}
		}
		// Time of day: hh:mm:ss[.fff][zone].
		if n := clock(s, i); n > 0 && end(s, i+n) {
			return n, "<TIME>"
		}
		// IPv4, optionally with a port.
		j, ok := i, true
		for k := range 4 {
			if k > 0 {
				if j >= len(s) || s[j] != '.' {
					ok = false
					break
				}
				j++
			}
			n := digitRun(s, j, 4)
			if n < 1 || n > 3 {
				ok = false
				break
			}
			j += n
		}
		if ok {
			if j+1 < len(s) && s[j] == ':' {
				if n := digitRun(s, j+1, 6); n >= 1 && n <= 5 && end(s, j+1+n) {
					return j + 1 + n - i, "<IP>"
				}
			}
			if end(s, j) {
				return j - i, "<IP>"
			}
		}
	}
	// IPv6-ish: four or more hex groups joined by colons.
	if j, groups := i, 0; true {
		for {
			n := hexRun(s, j, 5)
			if n < 1 || n > 4 {
				break
			}
			j += n
			groups++
			if j+1 < len(s) && s[j] == ':' && isHex(s[j+1]) && groups < 8 {
				j++
				continue
			}
			break
		}
		if groups >= 4 && end(s, j) {
			return j - i, "<IP>"
		}
	}
	// 0x hex.
	if s[i] == '0' && i+2 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') {
		if n := hexRun(s, i+2, len(s)); n > 0 && end(s, i+2+n) {
			return n + 2, "<HEX>"
		}
	}
	// A run of hex with both digits and letters: ids, hashes.
	if n := hexRun(s, i, len(s)); n >= hexMin && end(s, i+n) {
		run := s[i : i+n]
		if strings.ContainsAny(run, "0123456789") && strings.ContainsAny(run, "abcdefABCDEF") {
			return n, "<HEX>"
		}
	}
	// A long run of letters and digits, mixed throughout: generated ids
	// (ULIDs, base32 and base62 tokens). Words with a number at one end
	// ("Edition2024") change between letters and digits too seldom.
	if n := alnumRun(s, i); n >= idMin && end(s, i+n) {
		digits, changes := 0, 0
		for k := i; k < i+n; k++ {
			if isDigit(s[k]) {
				digits++
			}
			if k > i && isDigit(s[k]) != isDigit(s[k-1]) {
				changes++
			}
		}
		if digits >= 3 && n-digits >= 3 && changes >= 4 {
			return n, "<ID>"
		}
	}
	// Number, with dotted parts (versions, decimals).
	if isDigit(s[i]) {
		j := i + digitRun(s, i, len(s))
		for j+1 < len(s) && s[j] == '.' && isDigit(s[j+1]) {
			j += 1 + digitRun(s, j+1, len(s))
		}
		if end(s, j) {
			return j - i, "<NUM>"
		}
	}
	return 0, ""
}

// clock matches hh:mm:ss, an optional fraction (.344 or ,344) and an
// optional zone (Z, +01:00, -0500), returning its length or 0.
func clock(s string, i int) int {
	if !(digitRun(s, i, 3) == 2 && i+8 <= len(s) && s[i+2] == ':' && digitRun(s, i+3, 3) == 2 && s[i+5] == ':' && digitRun(s, i+6, 3) == 2) {
		return 0
	}
	j := i + 8
	if j+1 < len(s) && (s[j] == '.' || s[j] == ',') && isDigit(s[j+1]) {
		j += 1 + digitRun(s, j+1, 9)
	}
	switch {
	case j < len(s) && s[j] == 'Z':
		j++
	case j < len(s) && (s[j] == '+' || s[j] == '-'):
		switch digitRun(s, j+1, 5) {
		case 4: // +0100
			j += 5
		case 2: // +01 or +01:00
			j += 3
			if j+2 < len(s) && s[j] == ':' && digitRun(s, j+1, 3) == 2 {
				j += 3
			}
		}
	}
	return j - i
}

// alnumRun counts letters and digits at i.
func alnumRun(s string, i int) int {
	n := 0
	for i+n < len(s) && (isDigit(s[i+n]) || s[i+n] >= 'a' && s[i+n] <= 'z' || s[i+n] >= 'A' && s[i+n] <= 'Z') {
		n++
	}
	return n
}

// Tokenize masks and splits a message on spaces. A key="quoted value" stays
// one token even with spaces inside (logfmt, Go's slog, klog, joined audit
// events): free text in a value varies in length, and Drain only joins
// messages with the same number of tokens, so splitting it would make a new
// template for every length.
func Tokenize(s string) []string {
	fields := strings.Fields(Mask(s))
	if !strings.Contains(s, `="`) {
		return fields
	}
	out := fields[:0]
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		k := strings.Index(f, `="`)
		if k <= 0 || !isKey(f[:k]) || closesQuote(f[k+2:]) {
			out = append(out, f)
			continue
		}
		// Find the field that closes the quote; without one, leave it split.
		j := i + 1
		for j < len(fields) && !closesQuote(fields[j]) {
			j++
		}
		if j == len(fields) {
			out = append(out, f)
			continue
		}
		out = append(out, strings.Join(fields[i:j+1], " "))
		i = j
	}
	return out
}

func isKey(k string) bool {
	for i := 0; i < len(k); i++ {
		if c := k[i]; !isWordByte(c) && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// closesQuote reports an unescaped '"' in s.
func closesQuote(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return true
		}
	}
	return false
}

// MaskNode replaces the sending node's own name in a message with <NODE>,
// so "r01n05: link up" from r01n05 and "r01n06: link up" from r01n06 are
// one template from the start. Peer comparison depends on that: a node
// naming itself shouldn't look like a message no peer logs. A fully
// qualified name is matched in full and by its first label.
func MaskNode(msg, node string) string {
	if len(node) < 3 || !strings.Contains(msg, node[:3]) {
		return msg
	}
	msg = replaceWord(msg, node)
	if short, _, ok := strings.Cut(node, "."); ok && len(short) >= 3 {
		msg = replaceWord(msg, short)
	}
	return msg
}

func replaceWord(s, w string) string {
	var b strings.Builder
	last, from := 0, 0
	for {
		i := strings.Index(s[from:], w)
		if i < 0 {
			break
		}
		i += from
		j := i + len(w)
		if (i == 0 || !nameByte(s[i-1])) && (j == len(s) || !nameByte(s[j])) {
			b.WriteString(s[last:i])
			b.WriteString("<NODE>")
			last = j
		}
		from = j
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// nameByte reports bytes that continue a host name; a dot doesn't, so the
// short name matches inside its own FQDN.
func nameByte(c byte) bool { return isWordByte(c) || c == '-' }
