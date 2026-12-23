package mine

import (
	"fmt"
	"slices"
	"testing"
)

func TestMask(t *testing.T) {
	for in, want := range map[string]string{
		"Failed password for root from 10.9.3.4 port 52814 ssh2": "Failed password for root from <IP> port <NUM> ssh2",
		"NVRM: Xid (PCI:0000:3b:00): 79, pid=2211":               "NVRM: Xid (<PCI>): <NUM>, pid=<NUM>",
		"mlx5_core 0000:3b:00.0: link down":                      "mlx5_core <PCI>: link down",
		"job 5f2b1c9e-1a2b-4c3d-9e8f-0123456789ab done":          "job <UUID> done",
		"addr 0xdeadbeef mac aa:bb:cc:dd:ee:ff":                  "addr <HEX> mac <MAC>",
		"eth0 is up on r12n07":                                   "eth0 is up on r12n07",
		"commit 9fceb02d0ae598e95dc970b74767f19372d61af8":        "commit <HEX>",
		"slept until 08:41:07.123 then -5 retries, v2.15.3":      "slept until <TIME> then <NUM> retries, v2.15.3",
		"total-vm:98765432kB, UID:1042 x-5 fe80:0:0:0:1:2:3:4":   "total-vm:98765432kB, UID:<NUM> x-<NUM> <IP>",
		"e1000e: eth0 NIC Link is Up 1000 Mbps":                  "e1000e: eth0 NIC Link is Up <NUM> Mbps",
	} {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestMinerGroupsAndGeneralises(t *testing.T) {
	m := New(Config{})
	var ids []string
	for _, u := range []string{"alice", "bob", "carol"} {
		_, id := m.Add("systemd-logind", fmt.Sprintf("New session 12 of user %s.", u))
		ids = append(ids, id)
	}
	if ids[0] != ids[1] || ids[1] != ids[2] {
		t.Fatalf("expected one template, got ids %v", ids)
	}
	c, _ := m.Get(ids[0])
	if got := c.Template(); got != "New session <NUM> of user <*>" {
		t.Errorf("template %q", got)
	}
	// Different apps never merge; different shapes don't either.
	_, other := m.Add("sshd", "New session 12 of user alice.")
	_, other2 := m.Add("systemd-logind", "Removed session 12.")
	if other == ids[0] || other2 == ids[0] || m.Len() != 3 {
		t.Errorf("unexpected merge: %v %v len %d", other, other2, m.Len())
	}
}

func TestMinerSnapshotRestore(t *testing.T) {
	m := New(Config{})
	_, id := m.Add("kernel", "Out of memory: Killed process 123 (python3)")
	b, err := m.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	m2 := New(Config{})
	if err := m2.Restore(b); err != nil {
		t.Fatal(err)
	}
	if _, id2 := m2.Add("kernel", "Out of memory: Killed process 456 (python3)"); id2 != id {
		t.Errorf("id changed across restore: %s → %s", id, id2)
	}
}

func BenchmarkAdd(b *testing.B) {
	m := New(Config{})
	msgs := []string{
		"Failed password for invalid user admin from 10.9.3.4 port 52814 ssh2",
		"New session 1234 of user alice.",
		"launch task StepId=123456.0 request from UID:1001 GID:1001 HOST:10.99.1.7 PORT:40108",
		"(root) CMD (/usr/lib/sa/sa1 1 1)",
	}
	for i := 0; b.Loop(); i++ {
		m.Add("app", msgs[i%len(msgs)])
	}
}

func TestMaskTimestampsAndIDs(t *testing.T) {
	for in, want := range map[string]string{
		"time=2026-12-17T00:02:59.344Z level=INFO":                  "time=<TIME> level=INFO",
		"at 2026-12-17T00:02:59+01:00 and 2026-12-17T00:02:59-0500": "at <TIME> and <TIME>",
		"2026-12-17 00:02:59,344 INFO started":                      "<TIME> INFO started",
		"rotated 2026-12-17 ok":                                     "rotated <DATE> ok",
		"until 08:41:07Z":                                           "until <TIME>",
		"id=a-01ma0mw6hd98t9pmdbz1rws1sn incident=01MA0MW6HD98T9PM": "id=a-<ID> incident=<ID>",
		"token Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MA end":                  "token <ID> end",
		// Words that merely contain digits stay.
		"LogicalVolumeEdition2024 x86_64 nvme0n1p2 mlx5_core ext4": "LogicalVolumeEdition2024 x86_64 nvme0n1p2 mlx5_core ext4",
		"kernel-default-6.12.1-1.1 Qwen3-4B-Instruct-2507-Q4_K_M":  "kernel-default-<NUM>-<NUM> Qwen3-4B-Instruct-<NUM>-Q4_K_M",
		"2026-12-17x": "<NUM>-<NUM>-17x",
	} {
		if got := Mask(in); got != want {
			t.Errorf("Mask(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestTokenizeQuotedValues(t *testing.T) {
	for in, want := range map[string][]string{
		`level=INFO msg="flapmon starting" version=x`:                                {"level=INFO", `msg="flapmon starting"`, "version=x"},
		`summary="New sshd message: a b" n=1`:                                        {`summary="New sshd message: a b"`, "n=<NUM>"},
		`cmd="sh -c \"echo hi\"" ok`:                                                 {`cmd="sh -c \"echo hi\""`, "ok"},
		`key="one" other="two words"`:                                                {`key="one"`, `other="two words"`},
		`broken="no end here`:                                                        {`broken="no`, "end", "here"},
		`Failed password for "alice smith" from 10.0.0.1`:                            {"Failed", "password", "for", `"alice`, `smith"`, "from", "<IP>"},
		`EXECVE exe="/usr/bin/curl" cmd="curl -s http://x/a b" name="/usr/bin/curl"`: {"EXECVE", `exe="/usr/bin/curl"`, `cmd="curl -s http://x/a b"`, `name="/usr/bin/curl"`},
	} {
		if got := Tokenize(in); !slices.Equal(got, want) {
			t.Errorf("Tokenize(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// Flapmon's own alert log lines, as they came back through the journal on
// the test node: before, nearly every line was a new template.
func TestLogfmtLinesShareTemplate(t *testing.T) {
	m := New(Config{})
	lines := []string{
		`time=2026-12-17T00:02:59.344Z level=INFO msg=alert id=a-01ma0mw6hd98t9pmdbz1rws1sn severity=low detector=template.new incident=a-01ma0mw6hd98t9pmdbz1rws1sn summary="New systemd message on halo nodes: Started Daily Cleanup of Snapper Snapshots."`,
		`time=2026-12-17T00:03:01.002Z level=INFO msg=alert id=a-01ma0mtq8d2fhs7xhx5q67mvc8 severity=medium detector=rule:audit.persistence incident=a-01ma0mtmtg35x8y2r0wq1c9fz4 summary="/root/.ssh/authorized_keys changed on gmk by /usr/bin/tee (login uid 1000)"`,
		`time=2026-12-17T00:04:12.910Z level=INFO msg=alert id=a-01ma0ms6dvgfy7mgdjmhsvt3tt severity=high detector=rule:bmc.critical incident=a-01ma0ms6dvgfy7mgdjmhsvt3tt summary="BMC of r12n07: The power supply 1 has failed."`,
	}
	ids := map[string]bool{}
	for _, l := range lines {
		_, id := m.Add("svc", l)
		ids[id] = true
	}
	if len(ids) != 1 {
		t.Fatalf("%d templates, want 1", len(ids))
	}
	for id := range ids {
		c, _ := m.Get(id)
		if want := "time=<TIME> level=INFO msg=alert id=a-<ID> severity=<*> detector=<*> incident=a-<ID> summary=<*>"; c.Template() != want {
			t.Errorf("template\n got %s\nwant %s", c.Template(), want)
		}
	}
}

func TestKeyWildcards(t *testing.T) {
	m := New(Config{})
	_, id := m.Add("kernel", `audit: denied comm="foo" name=a`)
	m.Add("kernel", `audit: denied comm="bar" name=b`)
	c, _ := m.Get(id)
	if got := c.Template(); got != "audit: denied comm=<*> name=<*>" {
		t.Errorf("template %q", got)
	}
	// comm=<*> matches any comm, not another key.
	if _, id2 := m.Add("kernel", `audit: denied comm="baz" name=c`); id2 != id {
		t.Error("same keys should join")
	}
	if sim, _ := similarity([]string{"comm=" + wildcard, "x"}, []string{"exe=a", "x"}); sim != 0.5 {
		t.Errorf("similarity %v", sim)
	}
}

func TestMaskNode(t *testing.T) {
	for _, c := range []struct{ msg, node, want string }{
		{"r01n05: link up on ib0", "r01n05", "<NODE>: link up on ib0"},
		{"fence r01n05.cluster.local by r01n050", "r01n05.cluster.local", "fence <NODE> by r01n050"},
		{"mounted from r01n05.ib on r01n05-ib", "r01n05", "mounted from <NODE>.ib on r01n05-ib"},
		{"nothing here", "r01n05", "nothing here"},
		{"gm", "gm", "gm"},
	} {
		if got := MaskNode(c.msg, c.node); got != c.want {
			t.Errorf("MaskNode(%q, %q) = %q, want %q", c.msg, c.node, got, c.want)
		}
	}
	// Two nodes naming themselves share a template from the first line.
	m := New(Config{})
	_, a := m.Add("kernel", MaskNode("r01n05 entering maintenance mode now", "r01n05"))
	_, b := m.Add("kernel", MaskNode("r02n17 entering maintenance mode now", "r02n17"))
	if a != b {
		t.Errorf("ids differ: %s %s", a, b)
	}
}
