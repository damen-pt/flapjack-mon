package detect

import (
	"encoding/json"
	"github.com/damen-pt/flapmon/internal/match"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/damen-pt/flapmon/internal/event"
	"github.com/damen-pt/flapmon/internal/module"
	"github.com/damen-pt/flapmon/internal/units"
)

// slurmJobs follows Slurm's own logs (slurmctld allocations and
// completions, slurmd launches) to know which job runs on which node. It
// raises nothing itself; the alert manager asks it to label findings with
// the job, user and partition, so "OOM on n07" becomes "OOM on n07 in job
// 4711 of uid 1001", and alerts from one job's nodes group into one
// incident.
type slurmJobs struct {
	MaxAge units.Duration `json:"max_age,omitempty"` // forget jobs not seen ending after this (default 7d)

	mu    sync.Mutex
	jobs  map[string]*slurmJob
	nodes map[string]map[string]bool // node → job ids
}

type slurmJob struct {
	ID, User, UID, Partition string
	Nodes                    []string
	Start, Seen              time.Time
}

var (
	slurmAlloc    = match.MustCompile(`(?:Allocate|_start_job: Started) JobId=(\d+)(?: in (\S+))?(?: on| NodeList=) ?(\S+)`)
	slurmAllocAlt = match.MustCompile(`JobId=(\d+) .*?NodeList=(\S+)`)
	slurmUser     = match.MustCompile(`JobId=(\d+)\b.*?\b(?:UserId|user|User)=([\w.-]+)(?:\((\d+)\))?`)
	slurmLaunch   = match.MustCompile(`Launching batch job (\d+) for UID (\d+)|launch task (?:StepId=)?(\d+)\.\S+ request from UID:? ?(\d+)`)
	slurmDone     = match.MustCompile(`_?job_complete: JobId=(\d+)`)
	slurmStepDone = match.MustCompile(`\[(\d+)\.extern\] done with job`)
)

func init() { module.Detectors.Register("slurm", newSlurmJobs) }

func newSlurmJobs(raw json.RawMessage, _ module.Env) (module.Detector, error) {
	d := &slurmJobs{MaxAge: units.Duration(7 * 24 * time.Hour)}
	if err := module.Strict(raw, d); err != nil {
		return nil, err
	}
	d.jobs, d.nodes = map[string]*slurmJob{}, map[string]map[string]bool{}
	return d, nil
}

func (d *slurmJobs) Name() string { return "slurm" }

func (d *slurmJobs) Observe(e *event.Event, _ func(event.Finding)) {
	if !strings.HasPrefix(e.App, "slurm") {
		return
	}
	m := e.Message
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case slurmDone.MatchString(m):
		d.end(slurmDone.FindStringSubmatch(m)[1], "")
	case slurmStepDone.MatchString(m):
		d.end(slurmStepDone.FindStringSubmatch(m)[1], e.Node)
	case slurmLaunch.MatchString(m):
		g := slurmLaunch.FindStringSubmatch(m)
		id, uid := g[1], g[2]
		if id == "" {
			id, uid = g[3], g[4]
		}
		j := d.job(id, e.Time)
		j.UID = uid
		d.place(j, []string{e.Node})
	case slurmAlloc.MatchString(m):
		g := slurmAlloc.FindStringSubmatch(m)
		j := d.job(g[1], e.Time)
		if g[2] != "" {
			j.Partition = g[2]
		}
		d.place(j, ExpandHostlist(g[3]))
	case slurmAllocAlt.MatchString(m):
		g := slurmAllocAlt.FindStringSubmatch(m)
		d.place(d.job(g[1], e.Time), ExpandHostlist(g[2]))
	}
	if g := slurmUser.FindStringSubmatch(m); g != nil {
		j := d.job(g[1], e.Time)
		j.User = g[2]
		if g[3] != "" {
			j.UID = g[3]
		}
	}
	if len(d.jobs) > 50000 {
		d.expire(e.Time)
	}
}

func (d *slurmJobs) job(id string, t time.Time) *slurmJob {
	j := d.jobs[id]
	if j == nil {
		j = &slurmJob{ID: id, Start: t}
		d.jobs[id] = j
	}
	j.Seen = t
	return j
}

func (d *slurmJobs) place(j *slurmJob, nodes []string) {
	for _, n := range nodes {
		if n == "" || slices.Contains(j.Nodes, n) {
			continue
		}
		j.Nodes = append(j.Nodes, n)
		if d.nodes[n] == nil {
			d.nodes[n] = map[string]bool{}
		}
		d.nodes[n][j.ID] = true
	}
}

// end forgets a job, or only its use of one node.
func (d *slurmJobs) end(id, node string) {
	j := d.jobs[id]
	if j == nil {
		return
	}
	for _, n := range j.Nodes {
		if node == "" || n == node {
			delete(d.nodes[n], id)
		}
	}
	if node == "" {
		delete(d.jobs, id)
		return
	}
	j.Nodes = slices.DeleteFunc(j.Nodes, func(n string) bool { return n == node })
	if len(j.Nodes) == 0 {
		delete(d.jobs, id)
	}
}

func (d *slurmJobs) expire(now time.Time) {
	for id, j := range d.jobs {
		if now.Sub(j.Seen) > d.MaxAge.D() {
			d.end(id, "")
		}
	}
}

func (d *slurmJobs) Tick(now time.Time, _ func(event.Finding)) {
	d.mu.Lock()
	if now.Minute() == 0 && now.Second() < 2 || len(d.jobs) > 10000 {
		d.expire(now)
	}
	d.mu.Unlock()
}

// Annotate labels a finding with the Slurm job running on its nodes: job,
// user, uid and partition when one job covers them, or jobs when several do.
func (d *slurmJobs) Annotate(f *event.Finding) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var ids []string
	for i, n := range f.Nodes {
		if i == 20 {
			break
		}
		for id := range d.nodes[n] {
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	if len(ids) == 0 {
		return
	}
	slices.Sort(ids)
	labels := make(map[string]string, len(f.Labels)+4)
	for k, v := range f.Labels {
		labels[k] = v
	}
	if len(ids) == 1 {
		j := d.jobs[ids[0]]
		labels["job"] = j.ID
		for k, v := range map[string]string{"user": j.User, "uid": j.UID, "partition": j.Partition} {
			if v != "" {
				labels[k] = v
			}
		}
	} else {
		labels["jobs"] = strings.Join(ids[:min(len(ids), 10)], ",")
	}
	f.Labels = labels
}

func (d *slurmJobs) Save() ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return json.Marshal(d.jobs)
}

func (d *slurmJobs) Load(b []byte) error {
	var jobs map[string]*slurmJob
	if err := json.Unmarshal(b, &jobs); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, j := range jobs {
		d.jobs[j.ID] = j
		nodes := j.Nodes
		j.Nodes = nil
		d.place(j, nodes)
	}
	return nil
}

// ExpandHostlist expands Slurm host lists: "n[001-003,007],gpu1" →
// n001 n002 n003 n007 gpu1. Ranges longer than 10000 are cut short.
func ExpandHostlist(s string) []string {
	var out []string
	for _, part := range splitTop(s) {
		i := strings.IndexByte(part, '[')
		j := strings.LastIndexByte(part, ']')
		if i < 0 || j < i {
			out = append(out, part)
			continue
		}
		prefix, suffix := part[:i], part[j+1:]
		for _, r := range strings.Split(part[i+1:j], ",") {
			lo, hi, isRange := strings.Cut(r, "-")
			if !isRange {
				out = append(out, prefix+r+suffix)
				continue
			}
			a, err1 := strconv.Atoi(lo)
			b, err2 := strconv.Atoi(hi)
			if err1 != nil || err2 != nil || b < a {
				continue
			}
			for n := a; n <= b && n-a < 10000; n++ {
				out = append(out, prefix+pad(n, len(lo))+suffix)
			}
		}
	}
	return out
}

// splitTop splits on commas outside brackets.
func splitTop(s string) []string {
	var out []string
	depth, start := 0, 0
	for i, c := range s {
		switch c {
		case '[':
			depth++
		case ']':
			depth--
		case ',':
			if depth == 0 {
				if i > start {
					out = append(out, s[start:i])
				}
				start = i + 1
			}
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

func pad(n, width int) string {
	s := strconv.Itoa(n)
	for len(s) < width {
		s = "0" + s
	}
	return s
}
