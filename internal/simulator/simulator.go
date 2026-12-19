// Package simulator replays a migration against a seeded shadow PostgreSQL
// database while concurrent application traffic runs, and measures what the
// traffic actually experienced: latency percentiles, lock waits and errors.
package simulator

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Code-XT/migration-guard/internal/analyzer"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	pg "github.com/pganalyze/pg_query_go/v5"
)

// Config configures a simulation.
type Config struct {
	// DSN of an existing server to use instead of Docker. The simulator never
	// touches existing data: it creates and drops its own scratch database,
	// so the role needs CREATEDB.
	DSN string
	// Image is the Docker image to launch when DSN is empty.
	Image string
	// DockerBin is the docker executable (default "docker"; "podman" works).
	DockerBin string
	// KeepContainer leaves the container running for inspection.
	KeepContainer bool

	SchemaSQL     string
	SeedSQL       string // optional custom seed; replaces generated data
	MigrationSQL  string
	MigrationFile string
	PGVersion     int

	Rows    int
	Workers int

	Warmup       time.Duration // baseline traffic before the migration
	Cooldown     time.Duration // traffic after the migration
	PollInterval time.Duration // lock monitor sampling interval
	QueryTimeout time.Duration // per application query
	Timeout      time.Duration // whole migration
	// BlockerTx, if > 0, opens a transaction that reads the target table and
	// stays open this long, started just before the migration. It reproduces
	// the classic "migration waits behind a long query, everything queues
	// behind the migration" outage.
	BlockerTx time.Duration

	// LockRetries is how many times a statement that fails with
	// lock_not_available (lock_timeout, SQLSTATE 55P03) is retried outside a
	// transaction block, as a well-behaved migration runner would.
	LockRetries int
	// NoLockRetry disables retries entirely.
	NoLockRetry bool

	// Thresholds for the verdict.
	WarnWait     time.Duration
	CriticalWait time.Duration

	Logf   func(format string, args ...any)
	Runner CommandRunner // for tests; defaults to os/exec
}

func (c *Config) defaults() {
	if c.Image == "" {
		c.Image = "postgres:16-alpine"
	}
	if c.Rows <= 0 {
		c.Rows = 200_000
	}
	if c.Workers <= 0 {
		c.Workers = 16
	}
	if c.Warmup <= 0 {
		c.Warmup = 3 * time.Second
	}
	if c.Cooldown <= 0 {
		c.Cooldown = 2 * time.Second
	}
	if c.PollInterval <= 0 {
		c.PollInterval = 25 * time.Millisecond
	}
	if c.QueryTimeout <= 0 {
		c.QueryTimeout = 60 * time.Second
	}
	if c.Timeout <= 0 {
		c.Timeout = 10 * time.Minute
	}
	if c.LockRetries <= 0 && !c.NoLockRetry {
		c.LockRetries = 10
	}
	if c.WarnWait <= 0 {
		c.WarnWait = 100 * time.Millisecond
	}
	if c.CriticalWait <= 0 {
		c.CriticalWait = time.Second
	}
	if c.PGVersion == 0 {
		c.PGVersion = analyzer.DefaultPGVersion
	}
	if c.Logf == nil {
		c.Logf = func(string, ...any) {}
	}
}

// StatementTiming is the measured execution of one migration statement.
type StatementTiming struct {
	Index      int               `json:"index"`
	Line       int               `json:"line"`
	SQL        string            `json:"sql"`
	DurationMs float64           `json:"duration_ms"`
	Error      string            `json:"error,omitempty"`
	Static     analyzer.Severity `json:"static_severity"`
	Attempts   int               `json:"attempts"`
}

// Result is the outcome of a simulation.
type Result struct {
	File           string                  `json:"file"`
	Target         string                  `json:"target"`
	ServerVersion  string                  `json:"server_version"`
	Rows           int                     `json:"rows"`
	Workers        int                     `json:"workers"`
	SeedMs         float64                 `json:"seed_ms"`
	MigrationMs    float64                 `json:"migration_ms"`
	MigrationError string                  `json:"migration_error,omitempty"`
	Statements     []StatementTiming       `json:"statements"`
	Baseline       LatencyStats            `json:"baseline"`
	During         LatencyStats            `json:"during"`
	After          LatencyStats            `json:"after"`
	DuringByOp     map[string]LatencyStats `json:"during_by_op"`
	LockWaits      []LockWait              `json:"lock_waits"`
	MaxBlocked     int                     `json:"max_concurrent_blocked"`
	MigrationLocks []HeldLock              `json:"migration_locks"`
	BlockedQueries int                     `json:"blocked_queries"`
	LongestWaitMs  float64                 `json:"longest_wait_ms"`
	Verdict        analyzer.Severity       `json:"verdict"`
	Reasons        []string                `json:"reasons"`
	StaticReport   *analyzer.Report        `json:"static_report,omitempty"`
	MonitorPolls   int                     `json:"monitor_polls"`
	MonitorErrors  int                     `json:"monitor_errors,omitempty"`
	BlockerTxMs    float64                 `json:"blocker_tx_ms,omitempty"`
	ErrorSamples   []string                `json:"error_samples,omitempty"`
}

// Run executes a full simulation.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	cfg.defaults()
	logf := cfg.Logf

	cat, err := analyzer.CatalogFromSQL(cfg.SchemaSQL)
	if err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	if len(cat.Tables()) == 0 {
		return nil, errors.New("schema defines no tables; pass the base schema with --schema")
	}
	static, err := analyzer.Analyze(cfg.MigrationFile, cfg.MigrationSQL, analyzer.Options{Catalog: cat, PGVersion: cfg.PGVersion})
	if err != nil {
		return nil, err
	}
	migStmts, err := analyzer.Parse(cfg.MigrationSQL)
	if err != nil {
		return nil, err
	}

	// 1. Target server.
	adminDSN, target := cfg.DSN, "dsn:"+redact(cfg.DSN)
	if adminDSN == "" {
		c, err := StartContainer(ctx, cfg.Runner, cfg.DockerBin, cfg.Image, logf)
		if err != nil {
			return nil, err
		}
		if cfg.KeepContainer {
			logf("keeping container %s (%s)", c.ID, c.Addr)
		} else {
			defer c.Stop()
		}
		adminDSN, target = c.DSN("postgres"), "docker:"+cfg.Image
	}

	// 2. Scratch database: never touch existing data.
	dbName := "mg_sim_" + randomSuffix()
	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	defer admin.Close(context.Background())
	var serverVersion string
	_ = admin.QueryRow(ctx, "SHOW server_version").Scan(&serverVersion)
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+analyzer.QuoteIdent(dbName)); err != nil {
		return nil, fmt.Errorf("create scratch database: %w", err)
	}
	defer dropDatabase(admin, dbName, logf)
	logf("created scratch database %s on PostgreSQL %s", dbName, serverVersion)

	poolCfg, err := pgxpool.ParseConfig(adminDSN)
	if err != nil {
		return nil, err
	}
	poolCfg.ConnConfig.Database = dbName
	poolCfg.MaxConns = int32(cfg.Workers + 4)
	poolCfg.MinConns = int32(cfg.Workers)
	connCfg := poolCfg.ConnConfig.Copy()

	setup, err := pgx.ConnectConfig(ctx, connCfg)
	if err != nil {
		return nil, err
	}
	defer setup.Close(context.Background())

	// 3. Schema + seed.
	if _, err := setup.Exec(ctx, cfg.SchemaSQL); err != nil {
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	seedStart := time.Now()
	if cfg.SeedSQL != "" {
		logf("seeding with custom seed SQL")
		if _, err := setup.Exec(ctx, cfg.SeedSQL); err != nil {
			return nil, fmt.Errorf("seed: %w", err)
		}
	} else {
		stmts, err := SeedStatements(cat, cfg.Rows)
		if err != nil {
			return nil, err
		}
		for _, q := range stmts {
			logf("seeding: %s", firstWords(q, 3))
			if _, err := setup.Exec(ctx, q); err != nil {
				return nil, fmt.Errorf("seed %q: %w", firstWords(q, 3), err)
			}
		}
	}
	if _, err := setup.Exec(ctx, "VACUUM ANALYZE"); err != nil {
		return nil, fmt.Errorf("analyze: %w", err)
	}
	res := &Result{
		File: cfg.MigrationFile, Target: target, ServerVersion: serverVersion, Rows: cfg.Rows, Workers: cfg.Workers,
		SeedMs: ms(time.Since(seedStart)), StaticReport: static,
	}
	logf("seeded %d rows per table in %s", cfg.Rows, time.Since(seedStart).Round(time.Millisecond))

	// 4. Workload: target the tables the migration touches.
	var workloads []tableWorkload
	for _, name := range touchedTables(static) {
		if t := cat.Table(name); t != nil {
			workloads = append(workloads, buildWorkload(t, cfg.Rows))
		}
	}
	if len(workloads) == 0 {
		for _, t := range cat.Tables() {
			workloads = append(workloads, buildWorkload(t, cfg.Rows))
		}
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, err
	}
	defer pool.Close()

	migConn, err := pgx.ConnectConfig(ctx, connCfg)
	if err != nil {
		return nil, err
	}
	defer migConn.Close(context.Background())
	var migPID int32
	if err := migConn.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&migPID); err != nil {
		return nil, err
	}
	monConn, err := pgx.ConnectConfig(ctx, connCfg)
	if err != nil {
		return nil, err
	}
	defer monConn.Close(context.Background())

	rec := &recorder{}
	gen := &loadGenerator{pool: pool, tables: workloads, rows: cfg.Rows, workers: cfg.Workers, queryTimeout: cfg.QueryTimeout, rec: rec}
	loadCtx, stopLoad := context.WithCancel(ctx)
	var loadWG sync.WaitGroup
	loadWG.Add(1)
	go func() { defer loadWG.Done(); gen.run(loadCtx) }()
	runStart := time.Now()
	logf("running %d workers of baseline traffic for %s", cfg.Workers, cfg.Warmup)
	sleepCtx(ctx, cfg.Warmup)

	// 5. Migration under observation.
	mon := newMonitor(monConn, migPID, cfg.PollInterval)
	monCtx, stopMon := context.WithCancel(ctx)
	var monWG sync.WaitGroup
	monWG.Add(1)
	go func() { defer monWG.Done(); mon.run(monCtx) }()

	var blockerWG sync.WaitGroup
	if cfg.BlockerTx > 0 && len(workloads) > 0 {
		ready := make(chan struct{})
		blockerWG.Add(1)
		go func() {
			defer blockerWG.Done()
			start := time.Now()
			if err := runBlocker(ctx, connCfg, workloads[0].name, cfg.BlockerTx, ready); err != nil {
				logf("blocker transaction: %v", err)
			}
			res.BlockerTxMs = ms(time.Since(start))
		}()
		<-ready
		logf("opened a %s blocker transaction on %s", cfg.BlockerTx, workloads[0].name)
	}

	logf("running migration %s (%d statements)", cfg.MigrationFile, len(migStmts))
	migStart := time.Now()
	migCtx, cancelMig := context.WithTimeout(ctx, cfg.Timeout)
	res.Statements, res.MigrationError = runMigration(migCtx, migConn, migStmts, static, cfg.LockRetries)
	cancelMig()
	migEnd := time.Now()
	res.MigrationMs = ms(migEnd.Sub(migStart))
	// One last poll catches waiters that were still queued at the end.
	mon.poll(monCtx)
	stopMon()
	monWG.Wait()
	logf("migration finished in %s", migEnd.Sub(migStart).Round(time.Millisecond))

	sleepCtx(ctx, cfg.Cooldown)
	stopLoad()
	loadWG.Wait()
	blockerWG.Wait()
	end := time.Now()

	// 6. Results.
	var base, during, after []sample
	byOp := map[string][]sample{}
	for _, s := range rec.snapshot() {
		switch {
		case s.start.Before(migStart):
			// A query that started before the migration but was still running
			// when it began was affected by it too.
			if s.start.Add(s.latency).After(migStart) && s.latency > cfg.WarnWait {
				during = append(during, s)
				byOp[s.op] = append(byOp[s.op], s)
			} else {
				base = append(base, s)
			}
		case !s.start.After(migEnd):
			during = append(during, s)
			byOp[s.op] = append(byOp[s.op], s)
		default:
			after = append(after, s)
		}
	}
	res.Baseline = summarize(base, migStart.Sub(runStart))
	res.During = summarize(during, migEnd.Sub(migStart))
	res.After = summarize(after, end.Sub(migEnd))
	res.DuringByOp = map[string]LatencyStats{}
	for op, ss := range byOp {
		res.DuringByOp[op] = summarize(ss, migEnd.Sub(migStart))
	}
	res.LockWaits, res.MigrationLocks, res.MaxBlocked = mon.results()
	res.MonitorPolls, res.MonitorErrors = mon.polls, mon.pollErrs
	res.ErrorSamples = rec.errorSummary()
	for _, w := range res.LockWaits {
		if w.IsMigration {
			continue
		}
		res.BlockedQueries++
		if w.WaitMs > res.LongestWaitMs {
			res.LongestWaitMs = w.WaitMs
		}
	}
	res.Verdict, res.Reasons = verdict(res, cfg)
	return res, nil
}

func runMigration(ctx context.Context, conn *pgx.Conn, stmts []analyzer.RawStatement, static *analyzer.Report, lockRetries int) ([]StatementTiming, string) {
	var out []StatementTiming
	inTx := false
	for i, s := range stmts {
		st := StatementTiming{Index: i + 1, Line: s.Line, SQL: s.SQL}
		if i < len(static.Statements) {
			st.Static = static.Statements[i].Severity
		}
		if tx := s.Node.GetTransactionStmt(); tx != nil {
			switch tx.Kind {
			case pg.TransactionStmtKind_TRANS_STMT_BEGIN, pg.TransactionStmtKind_TRANS_STMT_START:
				inTx = true
			default:
				inTx = false
			}
		}
		start := time.Now()
		var err error
		for attempt := 1; ; attempt++ {
			st.Attempts = attempt
			_, err = conn.Exec(ctx, s.SQL)
			// Retry lock timeouts in autocommit mode only: inside a
			// transaction block the whole transaction is already aborted.
			if err == nil || inTx || !isLockTimeout(err) || attempt > lockRetries {
				break
			}
			sleepCtx(ctx, time.Duration(attempt)*100*time.Millisecond)
		}
		st.DurationMs = ms(time.Since(start))
		if err != nil {
			st.Error = err.Error()
			out = append(out, st)
			if inTx {
				_, _ = conn.Exec(context.Background(), "ROLLBACK")
			}
			return out, fmt.Sprintf("statement %d (line %d): %v", st.Index, st.Line, err)
		}
		out = append(out, st)
	}
	return out, ""
}

// isLockTimeout reports SQLSTATE 55P03 (lock_not_available).
func isLockTimeout(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "55P03"
}

// runBlocker holds ACCESS SHARE on table inside an open transaction for d.
func runBlocker(ctx context.Context, cfg *pgx.ConnConfig, table string, d time.Duration, ready chan<- struct{}) error {
	signalled := false
	signal := func() {
		if !signalled {
			signalled = true
			close(ready)
		}
	}
	defer signal()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := tx.Exec(ctx, "SELECT 1 FROM "+analyzer.QuoteQualified(table)+" LIMIT 1"); err != nil {
		return err
	}
	signal()
	sleepCtx(ctx, d)
	return tx.Commit(ctx)
}

func verdict(r *Result, cfg Config) (analyzer.Severity, []string) {
	sev := analyzer.SeveritySafe
	var reasons []string
	raise := func(s analyzer.Severity, msg string) {
		if s > sev {
			sev = s
		}
		reasons = append(reasons, msg)
	}
	if r.MigrationError != "" {
		raise(analyzer.SeverityCritical, "migration failed: "+r.MigrationError)
	}
	longestByMig := 0.0
	n := 0
	for _, w := range r.LockWaits {
		if w.BlockedByMigration && !w.IsMigration {
			n++
			if w.WaitMs > longestByMig {
				longestByMig = w.WaitMs
			}
		}
	}
	crit, warn := ms(cfg.CriticalWait), ms(cfg.WarnWait)
	switch {
	case longestByMig >= crit:
		raise(analyzer.SeverityCritical, fmt.Sprintf("%d application queries blocked by the migration, longest wait %.0f ms (threshold %.0f ms)", n, longestByMig, crit))
	case longestByMig >= warn:
		raise(analyzer.SeverityWarning, fmt.Sprintf("%d application queries blocked by the migration, longest wait %.0f ms", n, longestByMig))
	}
	if r.LongestWaitMs >= crit && longestByMig < crit {
		raise(analyzer.SeverityCritical, fmt.Sprintf("application queries queued behind the migration's lock request for up to %.0f ms (lock queue pile-up)", r.LongestWaitMs))
	}
	if r.During.Ops > 0 && r.During.P99 >= crit && r.During.P99 > 5*maxf(r.Baseline.P99, 1) {
		raise(analyzer.SeverityCritical, fmt.Sprintf("p99 latency rose from %.1f ms to %.1f ms during the migration", r.Baseline.P99, r.During.P99))
	} else if r.During.Ops > 0 && r.During.P99 >= warn && r.During.P99 > 5*maxf(r.Baseline.P99, 1) {
		raise(analyzer.SeverityWarning, fmt.Sprintf("p99 latency rose from %.1f ms to %.1f ms during the migration", r.Baseline.P99, r.During.P99))
	}
	if r.During.Errors > 0 || r.After.Errors > 0 {
		raise(analyzer.SeverityWarning, fmt.Sprintf("%d application queries failed during and %d after the migration", r.During.Errors, r.After.Errors))
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "no application query waited on a lock held by the migration")
	}
	return sev, reasons
}

func maxf(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

func touchedTables(r *analyzer.Report) []string {
	var out []string
	seen := map[string]bool{}
	for _, s := range r.Statements {
		if s.NewTable {
			continue
		}
		for _, t := range s.Tables {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	return out
}

func dropDatabase(admin *pgx.Conn, name string, logf func(string, ...any)) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	q := "DROP DATABASE IF EXISTS " + analyzer.QuoteIdent(name)
	if _, err := admin.Exec(ctx, q+" WITH (FORCE)"); err != nil {
		// PostgreSQL < 13 has no FORCE: terminate sessions manually.
		_, _ = admin.Exec(ctx, "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1", name)
		if _, err := admin.Exec(ctx, q); err != nil {
			logf("warning: could not drop scratch database %s: %v", name, err)
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func firstWords(s string, n int) string {
	f := strings.Fields(s)
	if len(f) > n {
		f = f[:n]
	}
	return strings.Join(f, " ")
}

// redact hides the password in a DSN for display.
func redact(dsn string) string {
	if u, err := url.Parse(dsn); err == nil && u.Scheme != "" {
		if u.User != nil {
			if _, has := u.User.Password(); has {
				u.User = url.UserPassword(u.User.Username(), "***")
			}
		}
		if q := u.Query(); q.Has("password") {
			q.Set("password", "***")
			u.RawQuery = q.Encode()
		}
		return strings.ReplaceAll(u.String(), "%2A%2A%2A", "***")
	}
	// key=value form; values may be single-quoted with \' and \\ escapes.
	return kvPassword.ReplaceAllString(dsn, "${1}***")
}

var kvPassword = regexp.MustCompile(`(?i)(\bpassword\s*=\s*)(?:'(?:[^'\\]|\\.)*'?|\S+)`)
