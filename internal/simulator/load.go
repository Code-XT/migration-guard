package simulator

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/migration-guard/migration-guard/internal/analyzer"
)

// tableWorkload holds the prepared queries for one table.
type tableWorkload struct {
	name      string
	selectSQL string
	updateSQL string // empty if the table has no usable key
	insertSQL string // empty if rows cannot be synthesised
	keyed     bool
}

func buildWorkload(t *analyzer.Table, rows int) tableWorkload {
	w := tableWorkload{name: t.Name}
	qt := analyzer.QuoteQualified(t.Name)
	var pk *analyzer.Column
	if len(t.PrimaryKey) == 1 {
		if c := t.Column(t.PrimaryKey[0]); c != nil && isIntType(c.BaseType) {
			pk = c
		}
	}
	if pk != nil {
		qpk := analyzer.QuoteIdent(pk.Name)
		w.keyed = true
		w.selectSQL = fmt.Sprintf("SELECT %s FROM %s WHERE %s = $1", columnList(t), qt, qpk)
		// A self-assignment still creates a new row version and takes the row
		// lock + ROW EXCLUSIVE table lock, exactly like an application UPDATE.
		target := qpk
		for _, c := range t.Columns {
			if c.Name != pk.Name && !c.Identity {
				target = analyzer.QuoteIdent(c.Name)
				break
			}
		}
		w.updateSQL = fmt.Sprintf("UPDATE %s SET %s = %s WHERE %s = $1", qt, target, target, qpk)
	} else {
		w.selectSQL = fmt.Sprintf("SELECT %s FROM %s LIMIT 10", columnList(t), qt)
	}
	if q, err := insertSQL(t, "(SELECT $1::bigint AS g) AS s", rows); err == nil {
		w.insertSQL = q
	}
	return w
}

// columnList names columns explicitly, as ORMs do: "SELECT *" combined with
// prepared statements would fail with "cached plan must not change result
// type" on every unrelated ADD COLUMN, which is an artefact of the workload,
// not of the migration.
func columnList(t *analyzer.Table) string {
	cols := make([]string, len(t.Columns))
	for i, c := range t.Columns {
		cols[i] = analyzer.QuoteIdent(c.Name)
	}
	return strings.Join(cols, ", ")
}

func isIntType(base string) bool {
	switch base {
	case "int2", "int4", "int8", "serial2", "serial4", "serial8":
		return true
	}
	return false
}

// loadGenerator runs concurrent application-like traffic.
type loadGenerator struct {
	pool         *pgxpool.Pool
	tables       []tableWorkload
	rows         int
	workers      int
	queryTimeout time.Duration
	rec          *recorder
	nextID       atomic.Int64
}

// run starts workers and blocks until ctx is cancelled.
func (l *loadGenerator) run(ctx context.Context) {
	l.nextID.Store(int64(l.rows) + 1_000_000)
	var wg sync.WaitGroup
	for i := 0; i < l.workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			l.worker(ctx, i)
		}(i)
	}
	wg.Wait()
}

func (l *loadGenerator) worker(ctx context.Context, i int) {
	rng := rand.New(rand.NewPCG(uint64(i)+1, uint64(time.Now().UnixNano())))
	w := l.tables[i%len(l.tables)]
	for ctx.Err() == nil {
		op, sql, arg := l.pick(rng, w)
		if sql == "" {
			continue
		}
		start := time.Now()
		qctx, cancel := context.WithTimeout(ctx, l.queryTimeout)
		var err error
		if arg == nil {
			_, err = l.pool.Exec(qctx, sql)
		} else {
			_, err = l.pool.Exec(qctx, sql, arg)
		}
		cancel()
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return // shutting down; do not record a bogus sample
		}
		l.rec.add(sample{op: op, start: start, latency: time.Since(start), err: err != nil})
		if err != nil {
			l.rec.addErr(op, err)
			// Back off a little so a failing workload does not spin.
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
}

// pick chooses an operation: 60% SELECT, 25% UPDATE, 15% INSERT.
func (l *loadGenerator) pick(rng *rand.Rand, w tableWorkload) (op, sql string, arg any) {
	id := rng.Int64N(int64(l.rows)) + 1
	r := rng.IntN(100)
	switch {
	case r < 25 && w.updateSQL != "":
		return "UPDATE", w.updateSQL, id
	case r < 40 && w.insertSQL != "":
		return "INSERT", w.insertSQL, l.nextID.Add(1)
	}
	if w.keyed {
		return "SELECT", w.selectSQL, id
	}
	return "SELECT", w.selectSQL, nil
}
