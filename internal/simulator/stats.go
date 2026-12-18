package simulator

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"time"
)

// Phase is the part of the run a query started in.
type Phase int

const (
	PhaseBaseline Phase = iota // before the migration started
	PhaseDuring                // while the migration was running
	PhaseAfter                 // after the migration finished
)

func (p Phase) String() string {
	return [...]string{"baseline", "during", "after"}[p]
}

// sample is a single measured query.
type sample struct {
	op      string
	start   time.Time
	latency time.Duration
	err     bool
}

// recorder collects samples from many goroutines.
type recorder struct {
	mu      sync.Mutex
	samples []sample
	errs    map[string]int // distinct error messages -> count
}

func (r *recorder) add(s sample) {
	r.mu.Lock()
	r.samples = append(r.samples, s)
	r.mu.Unlock()
}

func (r *recorder) addErr(op string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.errs == nil {
		r.errs = map[string]int{}
	}
	if len(r.errs) < 20 {
		r.errs[op+": "+err.Error()]++
	} else if _, ok := r.errs[op+": "+err.Error()]; ok {
		r.errs[op+": "+err.Error()]++
	}
}

// errorSummary returns "count× message" lines, most frequent first.
func (r *recorder) errorSummary() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	type kv struct {
		msg string
		n   int
	}
	var all []kv
	for m, n := range r.errs {
		all = append(all, kv{m, n})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].n > all[j].n || (all[i].n == all[j].n && all[i].msg < all[j].msg) })
	var out []string
	for i, e := range all {
		if i == 5 {
			break
		}
		out = append(out, fmt.Sprintf("%d× %s", e.n, e.msg))
	}
	return out
}

func (r *recorder) snapshot() []sample {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sample(nil), r.samples...)
}

// LatencyStats summarises the latency distribution of a set of queries.
// Durations are reported in milliseconds for readability in JSON.
type LatencyStats struct {
	Ops        int     `json:"ops"`
	Errors     int     `json:"errors"`
	Throughput float64 `json:"ops_per_sec"`
	P50        float64 `json:"p50_ms"`
	P95        float64 `json:"p95_ms"`
	P99        float64 `json:"p99_ms"`
	Max        float64 `json:"max_ms"`
}

func ms(d time.Duration) float64 { return math.Round(float64(d.Microseconds())/10) / 100 }

// percentile returns the p-th percentile (0..100) using nearest-rank.
func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	rank := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if rank < 0 {
		rank = 0
	}
	if rank >= len(sorted) {
		rank = len(sorted) - 1
	}
	return sorted[rank]
}

func summarize(samples []sample, window time.Duration) LatencyStats {
	var st LatencyStats
	lat := make([]time.Duration, 0, len(samples))
	for _, s := range samples {
		st.Ops++
		if s.err {
			st.Errors++
		}
		lat = append(lat, s.latency)
	}
	if len(lat) == 0 {
		return st
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	st.P50 = ms(percentile(lat, 50))
	st.P95 = ms(percentile(lat, 95))
	st.P99 = ms(percentile(lat, 99))
	st.Max = ms(lat[len(lat)-1])
	if window > 0 {
		st.Throughput = math.Round(float64(st.Ops)/window.Seconds()*10) / 10
	}
	return st
}
