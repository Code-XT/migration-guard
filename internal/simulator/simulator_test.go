package simulator

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Code-XT/migration-guard/internal/analyzer"
)

const schema = `
CREATE TABLE users (id bigserial PRIMARY KEY, email varchar(50) NOT NULL, active boolean NOT NULL, note text);
CREATE TABLE orders (
  id bigserial PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES users(id),
  amount integer NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);`

func TestSeedStatements(t *testing.T) {
	cat, err := analyzer.CatalogFromSQL(`
CREATE TABLE orders (id bigserial PRIMARY KEY, user_id bigint NOT NULL REFERENCES users(id), amount integer NOT NULL);
CREATE TABLE users (id bigint PRIMARY KEY, email varchar(10) NOT NULL, flags jsonb, ip inet);`)
	if err != nil {
		t.Fatal(err)
	}
	stmts, err := SeedStatements(cat, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(stmts) != 2 {
		t.Fatalf("got %d statements", len(stmts))
	}
	if !strings.HasPrefix(stmts[0], "INSERT INTO users") {
		t.Errorf("parent table must be seeded first: %s", stmts[0])
	}
	for _, want := range []string{"generate_series(1, 1000)", "left(", ", 10)", "json_build_object", "::inet"} {
		if !strings.Contains(stmts[0], want) {
			t.Errorf("users seed missing %q: %s", want, stmts[0])
		}
	}
	if strings.Contains(stmts[1], "(id,") || !strings.Contains(stmts[1], "% 1000) + 1") {
		t.Errorf("orders seed should omit serial id and map FK into parent range: %s", stmts[1])
	}
	// Every generated statement must at least parse.
	for _, s := range stmts {
		if _, err := analyzer.Parse(s); err != nil {
			t.Errorf("seed SQL does not parse: %v\n%s", err, s)
		}
	}
}

func TestSeedUnknownNotNullType(t *testing.T) {
	cat, _ := analyzer.CatalogFromSQL(`CREATE TABLE t (id int PRIMARY KEY, g geometry NOT NULL);`)
	if _, err := SeedStatements(cat, 10); err == nil || !strings.Contains(err.Error(), "--seed") {
		t.Fatalf("expected helpful error, got %v", err)
	}
}

func TestBuildWorkload(t *testing.T) {
	cat, _ := analyzer.CatalogFromSQL(schema)
	w := buildWorkload(cat.Table("orders"), 100)
	if w.selectSQL != "SELECT id, user_id, amount, created_at FROM orders WHERE id = $1" {
		t.Errorf("select = %s", w.selectSQL)
	}
	if w.updateSQL != "UPDATE orders SET user_id = user_id WHERE id = $1" {
		t.Errorf("update = %s", w.updateSQL)
	}
	if !strings.Contains(w.insertSQL, "$1::bigint") {
		t.Errorf("insert = %s", w.insertSQL)
	}
}

func TestPercentiles(t *testing.T) {
	var ss []sample
	for i := 1; i <= 100; i++ {
		ss = append(ss, sample{latency: time.Duration(i) * time.Millisecond, err: i%50 == 0})
	}
	st := summarize(ss, 10*time.Second)
	if st.P50 != 50 || st.P95 != 95 || st.P99 != 99 || st.Max != 100 {
		t.Errorf("percentiles = %+v", st)
	}
	if st.Errors != 2 || st.Throughput != 10 {
		t.Errorf("errors/throughput = %+v", st)
	}
	if z := summarize(nil, time.Second); z.Ops != 0 || z.P99 != 0 {
		t.Errorf("empty = %+v", z)
	}
}

func TestVerdict(t *testing.T) {
	cfg := Config{}
	cfg.defaults()
	r := &Result{Baseline: LatencyStats{P99: 2}, During: LatencyStats{Ops: 10, P99: 3}}
	if v, _ := verdict(r, cfg); v != analyzer.SeveritySafe {
		t.Errorf("quiet run should be safe, got %s", v)
	}
	r.LockWaits = []LockWait{{WaitMs: 2500, BlockedByMigration: true}}
	if v, reasons := verdict(r, cfg); v != analyzer.SeverityCritical || !strings.Contains(reasons[0], "2500") {
		t.Errorf("long wait should be critical, got %s %v", v, reasons)
	}
	r.LockWaits = []LockWait{{WaitMs: 300, BlockedByMigration: true}}
	if v, _ := verdict(r, cfg); v != analyzer.SeverityWarning {
		t.Errorf("short wait should warn, got %s", v)
	}
	r.LockWaits = nil
	r.MigrationError = "boom"
	if v, _ := verdict(r, cfg); v != analyzer.SeverityCritical {
		t.Errorf("migration error should be critical")
	}
}

func TestRedact(t *testing.T) {
	if got := redact("postgres://u:secret@h:5432/db"); strings.Contains(got, "secret") || !strings.Contains(got, "u:***@h") {
		t.Errorf("redact url = %s", got)
	}
	for _, dsn := range []string{
		"host=h password=secret user=u",
		"host=h password='a secret b' user=u",
		`host=h password = 'it\'s secret' user=u`,
		"host=h PASSWORD=secret",
		"postgres://u@h/db?sslmode=disable&password=secret",
	} {
		if got := redact(dsn); strings.Contains(got, "secret") || !strings.Contains(got, "***") {
			t.Errorf("redact(%q) = %s", dsn, got)
		}
	}
	if got := redact("host=h password='x y' user=u"); got != "host=h password=*** user=u" {
		t.Errorf("quoted value: %s", got)
	}
}

func TestStartContainerFakeDocker(t *testing.T) {
	var calls []string
	fake := func(ctx context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		switch args[0] {
		case "version":
			return "27.0.0", nil
		case "run":
			return "abc123\n", nil
		case "port":
			return "0.0.0.0:1\n", nil // nothing listens on port 1
		case "rm":
			return "", nil
		}
		return "", errors.New("unexpected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := StartContainer(ctx, fake, "docker", "postgres:16-alpine", func(string, ...any) {})
	if err == nil {
		t.Fatal("expected readiness failure")
	}
	joined := strings.Join(calls, "\n")
	for _, want := range []string{"run -d --rm", "postgres:16-alpine", "-p 127.0.0.1::5432", "port abc123 5432/tcp", "rm -f -v abc123"} {
		if !strings.Contains(joined, want) {
			t.Errorf("docker calls missing %q:\n%s", want, joined)
		}
	}
}

func TestDockerUnavailable(t *testing.T) {
	fake := func(ctx context.Context, name string, args ...string) (string, error) {
		return "", errors.New("command not found")
	}
	_, err := StartContainer(context.Background(), fake, "docker", "postgres:16-alpine", func(string, ...any) {})
	if err == nil || !strings.Contains(err.Error(), "--dsn") {
		t.Fatalf("expected helpful docker error, got %v", err)
	}
}

// TestIntegration runs real simulations. It needs a PostgreSQL server whose
// role can CREATE DATABASE: set MG_TEST_DSN, or MG_TEST_DOCKER=1 to launch
// postgres:16-alpine with Docker.
func TestIntegration(t *testing.T) {
	dsn := os.Getenv("MG_TEST_DSN")
	if dsn == "" && os.Getenv("MG_TEST_DOCKER") == "" {
		t.Skip("set MG_TEST_DSN or MG_TEST_DOCKER=1 to run simulator integration tests")
	}
	if testing.Short() {
		t.Skip("short mode")
	}
	base := Config{
		DSN: dsn, SchemaSQL: schema, Rows: 50_000, Workers: 8,
		Warmup: 700 * time.Millisecond, Cooldown: 300 * time.Millisecond, Logf: t.Logf,
	}

	t.Run("safe migration", func(t *testing.T) {
		cfg := base
		cfg.MigrationFile = "safe.sql"
		cfg.MigrationSQL = "SET lock_timeout = '2s';\nALTER TABLE orders ADD COLUMN note text;\nCREATE INDEX CONCURRENTLY orders_amount_idx ON orders (amount);"
		res, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.MigrationError != "" {
			t.Fatalf("migration failed: %s", res.MigrationError)
		}
		if res.Baseline.Ops == 0 || res.During.Ops+res.After.Ops == 0 {
			t.Errorf("no traffic recorded: %+v", res)
		}
		if res.Verdict == analyzer.SeverityCritical {
			t.Errorf("safe migration judged critical: %v", res.Reasons)
		}
		if len(res.Statements) != 3 {
			t.Errorf("statements = %d", len(res.Statements))
		}
	})

	t.Run("blocking migration with blocker tx", func(t *testing.T) {
		cfg := base
		cfg.MigrationFile = "blocking.sql"
		// The blocker holds ACCESS SHARE for 1.5s; the ALTER queues behind it
		// for ACCESS EXCLUSIVE, and all traffic queues behind the ALTER.
		cfg.BlockerTx = 1500 * time.Millisecond
		cfg.MigrationSQL = "ALTER TABLE orders ALTER COLUMN amount TYPE bigint;"
		res, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.MigrationError != "" {
			t.Fatalf("migration failed: %s", res.MigrationError)
		}
		if res.Verdict != analyzer.SeverityCritical {
			t.Errorf("expected critical verdict, got %s: %v", res.Verdict, res.Reasons)
		}
		if res.BlockedQueries == 0 || res.MaxBlocked == 0 {
			t.Errorf("expected blocked queries, got %d (max concurrent %d)", res.BlockedQueries, res.MaxBlocked)
		}
		found := false
		for _, h := range res.MigrationLocks {
			if strings.HasSuffix(h.Relation, "orders") && h.Mode == analyzer.LockAccessExclusive {
				found = true
			}
		}
		if !found {
			t.Errorf("monitor did not observe ACCESS EXCLUSIVE on orders: %+v", res.MigrationLocks)
		}
		if res.MigrationMs < 1000 {
			t.Errorf("migration should have waited behind the blocker, took %.0f ms", res.MigrationMs)
		}
	})

	t.Run("failing migration", func(t *testing.T) {
		cfg := base
		cfg.Rows = 2000
		cfg.MigrationFile = "fail.sql"
		cfg.MigrationSQL = "BEGIN;\nALTER TABLE users ADD COLUMN age int NOT NULL;\nCOMMIT;"
		res, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatal(err)
		}
		if res.MigrationError == "" || res.Verdict != analyzer.SeverityCritical {
			t.Fatalf("expected migration failure, got %+v", res.Reasons)
		}
		if !strings.Contains(res.MigrationError, "line 2") {
			t.Errorf("error should point at line 2: %s", res.MigrationError)
		}
	})
}

func TestLockRetryDefaults(t *testing.T) {
	c := Config{}
	c.defaults()
	if c.LockRetries != 10 {
		t.Errorf("default retries = %d", c.LockRetries)
	}
	c = Config{NoLockRetry: true}
	c.defaults()
	if c.LockRetries != 0 {
		t.Errorf("NoLockRetry should keep 0 retries, got %d", c.LockRetries)
	}
}

func TestDockerRunFailureRemovesContainer(t *testing.T) {
	var calls []string
	fake := func(ctx context.Context, name string, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "version":
			return "27.0.0", nil
		case "run":
			return "", errors.New("port is already allocated")
		}
		return "", nil
	}
	if _, err := StartContainer(context.Background(), fake, "docker", "postgres:16-alpine", func(string, ...any) {}); err == nil {
		t.Fatal("expected error")
	}
	last := calls[len(calls)-1]
	if !strings.HasPrefix(last, "rm -f -v migration-guard-") {
		t.Fatalf("container not cleaned up by name: %v", calls)
	}
}

func TestSeedQuotesColumnNamesInLiterals(t *testing.T) {
	cat, err := analyzer.CatalogFromSQL(`CREATE TABLE t (id bigint PRIMARY KEY, "o'brien" text NOT NULL);`)
	if err != nil {
		t.Fatal(err)
	}
	stmts, err := SeedStatements(cat, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := analyzer.Parse(strings.Join(stmts, ";\n")); err != nil {
		t.Fatalf("seed SQL does not parse: %v\n%s", err, strings.Join(stmts, "\n"))
	}
}
