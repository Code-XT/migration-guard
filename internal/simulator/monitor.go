package simulator

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/migration-guard/migration-guard/internal/analyzer"
)

// LockWait is one observed episode of a session waiting on a lock.
type LockWait struct {
	PID                int32     `json:"pid"`
	Query              string    `json:"query"`
	WaitEvent          string    `json:"wait_event"`
	BlockedBy          []int32   `json:"blocked_by"`
	BlockedByMigration bool      `json:"blocked_by_migration"`
	IsMigration        bool      `json:"is_migration"`
	WaitMs             float64   `json:"wait_ms"`
	FirstSeen          time.Time `json:"first_seen"`
}

// HeldLock is a table lock observed on the migration session.
type HeldLock struct {
	Relation string            `json:"relation"`
	Mode     analyzer.LockMode `json:"mode"`
	Granted  bool              `json:"granted"`
}

// monitor polls pg_stat_activity / pg_locks while the migration runs.
type monitor struct {
	conn         *pgx.Conn
	migrationPID int32
	interval     time.Duration

	mu          sync.Mutex
	waits       map[waitKey]*LockWait
	held        map[string]*HeldLock
	maxBlocked  int
	polls       int
	pollErrs    int
	lastPollErr error
}

type waitKey struct {
	pid   int32
	start time.Time
}

const waitersSQL = `
SELECT a.pid,
       coalesce(a.wait_event_type, '') || ':' || coalesce(a.wait_event, ''),
       coalesce(a.query_start, now()),
       extract(epoch FROM (clock_timestamp() - coalesce(a.query_start, clock_timestamp()))) * 1000,
       left(a.query, 200),
       pg_blocking_pids(a.pid)
FROM pg_stat_activity a
WHERE a.datname = current_database()
  AND a.pid <> pg_backend_pid()
  AND a.wait_event_type = 'Lock'`

const heldSQL = `
SELECT n.nspname || '.' || c.relname, l.mode, l.granted
FROM pg_locks l
JOIN pg_class c ON c.oid = l.relation  -- relations created by an uncommitted rewrite are invisible: skip them
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE l.pid = $1 AND l.locktype = 'relation'
  AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
  AND c.relkind IN ('r', 'p', 'm')`

func newMonitor(conn *pgx.Conn, migrationPID int32, interval time.Duration) *monitor {
	return &monitor{conn: conn, migrationPID: migrationPID, interval: interval,
		waits: map[waitKey]*LockWait{}, held: map[string]*HeldLock{}}
}

// run polls until ctx is cancelled.
func (m *monitor) run(ctx context.Context) {
	t := time.NewTicker(m.interval)
	defer t.Stop()
	for {
		m.poll(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (m *monitor) poll(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	pctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.polls++

	rows, err := m.conn.Query(pctx, waitersSQL)
	if err != nil {
		m.pollErrs++
		m.lastPollErr = err
		return
	}
	blocked := 0
	for rows.Next() {
		var (
			pid       int32
			event     string
			started   time.Time
			waitMs    float64
			query     string
			blockedBy []int32
		)
		if err := rows.Scan(&pid, &event, &started, &waitMs, &query, &blockedBy); err != nil {
			continue
		}
		blocked++
		k := waitKey{pid, started}
		w, ok := m.waits[k]
		if !ok {
			w = &LockWait{PID: pid, Query: query, WaitEvent: event, FirstSeen: time.Now(), IsMigration: pid == m.migrationPID}
			m.waits[k] = w
		}
		w.BlockedBy = blockedBy
		for _, b := range blockedBy {
			if b == m.migrationPID {
				w.BlockedByMigration = true
			}
		}
		if waitMs > w.WaitMs {
			w.WaitMs = waitMs
		}
	}
	rows.Close()
	if blocked > m.maxBlocked {
		m.maxBlocked = blocked
	}

	rows, err = m.conn.Query(pctx, heldSQL, m.migrationPID)
	if err != nil {
		m.pollErrs++
		m.lastPollErr = err
		return
	}
	for rows.Next() {
		var rel, mode string
		var granted bool
		if err := rows.Scan(&rel, &mode, &granted); err != nil {
			continue
		}
		lm, _ := analyzer.ParseLockMode(mode)
		key := rel + "|" + mode
		h, ok := m.held[key]
		if !ok {
			h = &HeldLock{Relation: rel, Mode: lm}
			m.held[key] = h
		}
		h.Granted = h.Granted || granted
	}
	rows.Close()
}

// results returns lock waits sorted by duration (longest first) and the
// strongest lock per relation the migration held.
func (m *monitor) results() (waits []LockWait, held []HeldLock, maxBlocked int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, w := range m.waits {
		w.WaitMs = float64(int(w.WaitMs*100)) / 100
		waits = append(waits, *w)
	}
	sort.Slice(waits, func(i, j int) bool { return waits[i].WaitMs > waits[j].WaitMs })
	strongest := map[string]HeldLock{}
	for _, h := range m.held {
		if cur, ok := strongest[h.Relation]; !ok || h.Mode > cur.Mode {
			strongest[h.Relation] = *h
		}
	}
	for _, h := range strongest {
		held = append(held, h)
	}
	sort.Slice(held, func(i, j int) bool {
		if held[i].Mode != held[j].Mode {
			return held[i].Mode > held[j].Mode
		}
		return held[i].Relation < held[j].Relation
	})
	return waits, held, m.maxBlocked
}
