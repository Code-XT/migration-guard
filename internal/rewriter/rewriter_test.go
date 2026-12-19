package rewriter

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Code-XT/migration-guard/internal/analyzer"
	"github.com/Code-XT/migration-guard/internal/simulator"
)

const schema = `
CREATE TABLE users (id bigserial PRIMARY KEY, email varchar(255) NOT NULL, full_name text);
CREATE TABLE orders (id bigserial PRIMARY KEY, user_id bigint NOT NULL REFERENCES users(id), amount integer NOT NULL, note text);
CREATE TABLE tags (name text PRIMARY KEY, color text);`

func rewrite(t *testing.T, sql string) *Result {
	t.Helper()
	cat, err := analyzer.CatalogFromSQL(schema)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Rewrite(context.Background(), "m.sql", sql, Options{Catalog: cat})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestRewritesEliminateCriticalFindings(t *testing.T) {
	cases := []struct {
		name     string
		sql      string
		contains []string
	}{
		{"create index", "CREATE INDEX orders_user_idx ON orders (user_id);",
			[]string{"CREATE INDEX CONCURRENTLY orders_user_idx ON orders"}},
		{"unique index", "CREATE UNIQUE INDEX users_email_key ON users (email);",
			[]string{"CREATE UNIQUE INDEX CONCURRENTLY"}},
		{"drop multiple indexes", "DROP INDEX a_idx, b_idx;",
			[]string{"DROP INDEX CONCURRENTLY a_idx", "DROP INDEX CONCURRENTLY b_idx"}},
		{"volatile default not null", "ALTER TABLE users ADD COLUMN token uuid NOT NULL DEFAULT gen_random_uuid();",
			[]string{"ADD COLUMN token uuid;", "SET DEFAULT gen_random_uuid()", "token IS NULL", "COMMIT;", "CHECK (token IS NOT NULL) NOT VALID", "SET NOT NULL"}},
		{"set not null", "ALTER TABLE users ALTER COLUMN full_name SET NOT NULL;",
			[]string{"users_full_name_not_null CHECK (full_name IS NOT NULL) NOT VALID", "VALIDATE CONSTRAINT users_full_name_not_null", "DROP CONSTRAINT users_full_name_not_null"}},
		{"fk", "ALTER TABLE orders ADD FOREIGN KEY (user_id) REFERENCES users (id);",
			[]string{"ADD CONSTRAINT orders_user_id_fkey FOREIGN KEY (user_id) REFERENCES users (id) NOT VALID", "VALIDATE CONSTRAINT orders_user_id_fkey"}},
		{"check", "ALTER TABLE orders ADD CONSTRAINT positive CHECK (amount > 0);",
			[]string{"CHECK (amount > 0) NOT VALID", "VALIDATE CONSTRAINT positive"}},
		{"unique constraint", "ALTER TABLE users ADD CONSTRAINT users_email_key UNIQUE (email);",
			[]string{"CREATE UNIQUE INDEX CONCURRENTLY users_email_key ON users USING btree (email)", "UNIQUE USING INDEX users_email_key"}},
		{"inline unique + fk column", "ALTER TABLE orders ADD COLUMN coupon_id bigint UNIQUE REFERENCES users(id);",
			[]string{"ADD COLUMN coupon_id bigint;", "CREATE UNIQUE INDEX CONCURRENTLY orders_coupon_id_key", "FOREIGN KEY (coupon_id) REFERENCES users (id) NOT VALID"}},
		{"serial column", "ALTER TABLE orders ADD COLUMN seq bigserial;",
			[]string{"ADD COLUMN seq bigint;", "CREATE SEQUENCE IF NOT EXISTS orders_seq_seq OWNED BY orders.seq", "nextval('orders_seq_seq')"}},
		{"alter type", "ALTER TABLE orders ALTER COLUMN amount TYPE bigint;",
			[]string{"ADD COLUMN amount_new bigint", "NEW.amount_new := new.amount::bigint", "CREATE TRIGGER orders_amount_mg_sync", "SET amount_new = amount::bigint", "CONTRACT", "amount_new IS NOT NULL"}},
		{"alter type using", "ALTER TABLE users ALTER COLUMN email TYPE text USING lower(email);",
			[]string{"NEW.email_new := lower(new.email)", "SET email_new = lower(email)"}},
		{"update all", "UPDATE orders SET note = 'x';",
			[]string{"DO $mg$", "UPDATE orders SET note = 'x' WHERE orders.id >= mg_lo", "COMMIT;"}},
		{"delete unbatched", "DELETE FROM orders o WHERE o.note IS NULL;",
			[]string{"o.id >= mg_lo", "AND o.note IS NULL"}},
		{"truncate", "TRUNCATE orders;",
			[]string{"DELETE FROM orders WHERE id >= mg_lo", "VACUUM (ANALYZE) orders"}},
		{"vacuum full", "VACUUM FULL orders;", []string{"VACUUM (ANALYZE) orders", "pg_repack"}},
		{"reindex", "REINDEX TABLE orders;", []string{"REINDEX (CONCURRENTLY) TABLE orders"}},
		{"mixed alter", "ALTER TABLE users ADD COLUMN bio text, ALTER COLUMN full_name SET NOT NULL, ADD COLUMN age int;",
			[]string{"ADD COLUMN bio text;", "CHECK (full_name IS NOT NULL) NOT VALID", "ADD COLUMN age int;"}},
		{"transaction stripped", "BEGIN;\nCREATE INDEX i ON orders (amount);\nCOMMIT;",
			[]string{"CREATE INDEX CONCURRENTLY"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := rewrite(t, tc.sql)
			if res.Original.Severity == analyzer.SeveritySafe {
				t.Fatalf("test input should be unsafe")
			}
			if !res.Safe || res.Verified.Severity == analyzer.SeverityCritical {
				t.Fatalf("rewrite still critical: %+v\n%s", res.Verified.Findings(), res.SQL)
			}
			for _, want := range tc.contains {
				if !strings.Contains(res.SQL, want) {
					t.Errorf("rewrite missing %q:\n%s", want, res.SQL)
				}
			}
			if strings.Contains(res.SQL, "\nBEGIN;") || strings.Contains(res.SQL, "\nCOMMIT;\n\n") {
				t.Errorf("explicit transaction control must be stripped:\n%s", res.SQL)
			}
			if len(res.Changes) == 0 || res.Changes[0].Source != "rules" {
				t.Errorf("changes = %+v", res.Changes)
			}
		})
	}
}

func TestUnresolved(t *testing.T) {
	cases := map[string]string{
		"not null without default": "ALTER TABLE users ADD COLUMN age int NOT NULL;",
		"no integer pk":            "UPDATE tags SET color = 'red';",
		"cluster":                  "CLUSTER orders USING orders_pkey;",
		"generated":                "ALTER TABLE users ADD COLUMN e text GENERATED ALWAYS AS (lower(email)) STORED;",
		"truncate cascade":         "TRUNCATE users CASCADE;",
	}
	for name, sql := range cases {
		t.Run(name, func(t *testing.T) {
			res := rewrite(t, sql)
			if len(res.Unresolved) == 0 {
				t.Errorf("expected unresolved items:\n%s", res.SQL)
			}
			if !strings.Contains(res.SQL, "MANUAL REVIEW") {
				t.Errorf("expected MANUAL REVIEW marker:\n%s", res.SQL)
			}
		})
	}
}

func TestSafeMigrationUnchanged(t *testing.T) {
	sql := "SET lock_timeout = '2s';\n-- keep me\nALTER TABLE users ADD COLUMN bio text;\n"
	res := rewrite(t, sql)
	if res.SQL != sql || len(res.Changes) != 0 {
		t.Fatalf("safe migration must be returned verbatim, got:\n%s", res.SQL)
	}
	res = rewrite(t, "ALTER TABLE users ADD COLUMN bio text;")
	if !strings.HasPrefix(strings.SplitN(res.SQL, "\n", 2)[1], "SET lock_timeout = '500ms';") {
		t.Fatalf("missing lock_timeout should be prepended:\n%s", res.SQL)
	}
}

func TestUnknownTableAssumesID(t *testing.T) {
	res, err := Rewrite(context.Background(), "m.sql", "UPDATE events SET processed = true;", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.SQL, `ASSUMPTION: events has an integer primary key named "id"`) || !res.Safe {
		t.Fatalf("expected id assumption:\n%s", res.SQL)
	}
}

func TestPG11NotNull(t *testing.T) {
	cat, _ := analyzer.CatalogFromSQL(schema)
	res, err := Rewrite(context.Background(), "m.sql", "ALTER TABLE users ALTER COLUMN full_name SET NOT NULL;", Options{Catalog: cat, PGVersion: 11})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.SQL, "SET NOT NULL;") || !strings.Contains(res.SQL, "keep the CHECK constraint") {
		t.Fatalf("PG11 must not emit SET NOT NULL:\n%s", res.SQL)
	}
}

type fakeLLM struct {
	out string
	req LLMRequest
}

func (f *fakeLLM) Rewrite(_ context.Context, req LLMRequest) (string, error) {
	f.req = req
	return f.out, nil
}

func TestLLMFallbackAcceptedOnlyIfSafe(t *testing.T) {
	cat, _ := analyzer.CatalogFromSQL(schema)
	good := &fakeLLM{out: "-- batch it by name\nUPDATE tags SET color = 'red' WHERE name IN (SELECT name FROM tags WHERE color IS DISTINCT FROM 'red' LIMIT 1000);"}
	res, err := Rewrite(context.Background(), "m.sql", "UPDATE tags SET color = 'red';", Options{Catalog: cat, LLM: good})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Unresolved) != 0 || res.Changes[0].Source != "llm" || !strings.Contains(res.SQL, "LIMIT 1000") {
		t.Fatalf("safe LLM rewrite should be accepted: %+v\n%s", res.Changes, res.SQL)
	}
	if !strings.Contains(good.req.Schema, "TABLE tags (name text NOT NULL, color text) PRIMARY KEY (name)") {
		t.Errorf("schema context = %q", good.req.Schema)
	}

	bad := &fakeLLM{out: "TRUNCATE tags;"}
	res, _ = Rewrite(context.Background(), "m.sql", "UPDATE tags SET color = 'red';", Options{Catalog: cat, LLM: bad})
	if res.Changes[0].Source != "rules" || len(res.Unresolved) == 0 {
		t.Fatalf("unsafe LLM output must be rejected: %+v", res.Changes)
	}
}

func TestHTTPLLMProviders(t *testing.T) {
	var gotPath, gotKey, gotVersion string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("x-api-key") + r.Header.Get("authorization")
		gotVersion = r.Header.Get("anthropic-version")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		if strings.Contains(r.URL.Path, "messages") {
			_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"` + "```sql\\nSELECT 1;\\n```" + `"}]}`))
		} else {
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"SELECT 2;"}}]}`))
		}
	}))
	defer srv.Close()

	a := &HTTPLLM{Provider: "anthropic", APIKey: "k1", BaseURL: srv.URL}
	out, err := a.Rewrite(context.Background(), LLMRequest{Statement: "UPDATE t SET x = 1", PGVersion: 16})
	if err != nil || out != "SELECT 1;" {
		t.Fatalf("anthropic: %q %v", out, err)
	}
	if gotPath != "/v1/messages" || gotKey != "k1" || gotVersion != "2023-06-01" || gotBody["model"] != DefaultAnthropicModel {
		t.Errorf("anthropic request: %s %s %s %v", gotPath, gotKey, gotVersion, gotBody["model"])
	}

	o := &HTTPLLM{Provider: "openai", APIKey: "k2", BaseURL: srv.URL, Model: "my-model"}
	out, err = o.Rewrite(context.Background(), LLMRequest{Statement: "UPDATE t SET x = 1"})
	if err != nil || out != "SELECT 2;" {
		t.Fatalf("openai: %q %v", out, err)
	}
	if gotPath != "/v1/chat/completions" || gotKey != "Bearer k2" || gotBody["model"] != "my-model" {
		t.Errorf("openai request: %s %s %v", gotPath, gotKey, gotBody["model"])
	}
}

func TestLLMFromEnv(t *testing.T) {
	t.Setenv("LLM_API_KEY", "")
	if LLMFromEnv() != nil {
		t.Fatal("no key, no LLM")
	}
	t.Setenv("LLM_API_KEY", "sk-ant-xyz")
	t.Setenv("LLM_PROVIDER", "")
	if l := LLMFromEnv(); l == nil || l.Provider != "anthropic" {
		t.Fatalf("anthropic key prefix should select anthropic: %+v", l)
	}
	t.Setenv("LLM_API_KEY", "sk-proj-xyz")
	if l := LLMFromEnv(); l.Provider != "openai" {
		t.Fatalf("default provider should be openai: %+v", l)
	}
}

// TestRewrittenExamplesExecute runs every rewritten example on a real
// PostgreSQL server under load (needs MG_TEST_DSN).
func TestRewrittenExamplesExecute(t *testing.T) {
	dsn := os.Getenv("MG_TEST_DSN")
	if dsn == "" || testing.Short() {
		t.Skip("set MG_TEST_DSN to execute rewritten examples against PostgreSQL")
	}
	schemaSQL, err := os.ReadFile("../../examples/schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	cat, _ := analyzer.CatalogFromSQL(string(schemaSQL))
	files, _ := filepath.Glob("../../examples/0*.sql")
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			src, _ := os.ReadFile(f)
			res, err := Rewrite(context.Background(), f, string(src), Options{Catalog: cat, BatchSize: 2000})
			if err != nil {
				t.Fatal(err)
			}
			sim, err := simulator.Run(context.Background(), simulator.Config{
				DSN: dsn, SchemaSQL: string(schemaSQL), MigrationSQL: res.SQL, MigrationFile: f,
				Rows: 20_000, Workers: 6, Warmup: 500 * time.Millisecond, Cooldown: 300 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			if sim.MigrationError != "" {
				t.Fatalf("rewritten migration failed on PostgreSQL: %s\n%s", sim.MigrationError, res.SQL)
			}
			if sim.Verdict == analyzer.SeverityCritical {
				t.Errorf("rewritten migration still blocks traffic: %v", sim.Reasons)
			}
		})
	}
}

// Regression tests from the independent review.

func TestReviewRegressions(t *testing.T) {
	cat, _ := analyzer.CatalogFromSQL(schema + `
CREATE TABLE "Users" (id bigserial PRIMARY KEY, "left" int, a int);`)
	rw := func(sql string, pgv int) *Result {
		t.Helper()
		res, err := Rewrite(context.Background(), "m.sql", sql, Options{Catalog: cat, PGVersion: pgv})
		if err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return res
	}
	cases := []struct {
		name, sql string
		pgv       int
		want      []string
		not       []string
		manual    bool
	}{
		{name: "reserved column", sql: `ALTER TABLE "Users" ALTER COLUMN "left" SET NOT NULL;`,
			want: []string{`CHECK ("left" IS NOT NULL)`, `"Users_left_not_null"`}},
		{name: "check name collision", sql: `ALTER TABLE users ADD CHECK (length(email) > 0), ADD CHECK (length(email) < 100);`,
			want: []string{"users_email_check ", "users_email_check1"}},
		{name: "name taken by migration", sql: "ALTER TABLE users ADD CONSTRAINT users_full_name_not_null CHECK (true) NOT VALID;\nALTER TABLE users ALTER COLUMN full_name SET NOT NULL;",
			want: []string{"users_full_name_not_null1"}},
		{name: "quoted sequence", sql: `ALTER TABLE "Users" ADD COLUMN n bigserial;`,
			want: []string{`CREATE SEQUENCE IF NOT EXISTS "Users_n_seq"`, `nextval('"Users_n_seq"')`}},
		{name: "multi truncate", sql: "TRUNCATE orders, users;", manual: true},
		{name: "set local promoted", sql: "BEGIN;\nSET LOCAL lock_timeout = '2s';\nCREATE INDEX i ON orders (amount);\nCOMMIT;",
			want: []string{"SET lock_timeout = '2s'"}, not: []string{"\nSET LOCAL", "'500ms'"}},
		{name: "refresh no data", sql: "REFRESH MATERIALIZED VIEW mv WITH NO DATA;", manual: true},
		{name: "unique options", sql: "ALTER TABLE users ADD CONSTRAINT u UNIQUE NULLS NOT DISTINCT (email) INCLUDE (full_name) DEFERRABLE INITIALLY DEFERRED;",
			want: []string{"NULLS NOT DISTINCT", "INCLUDE (full_name)", "DEFERRABLE INITIALLY DEFERRED"}},
		{name: "reindex pg13", sql: "REINDEX TABLE orders;", pgv: 13, want: []string{"REINDEX TABLE CONCURRENTLY orders"}},
		{name: "reindex pg16", sql: "REINDEX (VERBOSE) TABLE orders;", want: []string{"REINDEX (VERBOSE, CONCURRENTLY) TABLE orders"}},
		{name: "reindex pg11", sql: "REINDEX TABLE orders;", pgv: 11, manual: true},
		{name: "if exists kept", sql: "ALTER TABLE IF EXISTS users ADD COLUMN IF NOT EXISTS token uuid DEFAULT gen_random_uuid();",
			want: []string{"ALTER TABLE IF EXISTS users ADD COLUMN IF NOT EXISTS token uuid", "ALTER TABLE IF EXISTS users ALTER COLUMN token SET DEFAULT"}},
		{name: "serial pk once on pg11", sql: "ALTER TABLE orders ADD COLUMN n bigserial PRIMARY KEY;", pgv: 11},
		{name: "update of key", sql: "UPDATE orders SET id = id + 1000000;", manual: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := rw(tc.sql, tc.pgv)
			for _, w := range tc.want {
				if !strings.Contains(res.SQL, w) {
					t.Errorf("missing %q:\n%s", w, res.SQL)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(res.SQL, n) {
					t.Errorf("must not contain %q:\n%s", n, res.SQL)
				}
			}
			if tc.manual != (len(res.Unresolved) > 0) {
				t.Errorf("manual=%v, unresolved=%v\n%s", tc.manual, res.Unresolved, res.SQL)
			}
			if strings.Count(res.SQL, "ADD CONSTRAINT orders_n_not_null ") > 1 {
				t.Errorf("NOT NULL steps emitted twice:\n%s", res.SQL)
			}
		})
	}
}

// TestRegressionSQLExecutes runs rewrites that used to fail on PostgreSQL.
func TestRegressionSQLExecutes(t *testing.T) {
	dsn := os.Getenv("MG_TEST_DSN")
	if dsn == "" || testing.Short() {
		t.Skip("set MG_TEST_DSN")
	}
	base := `CREATE TABLE "Users" (id bigserial PRIMARY KEY, "left" int, email text);`
	cat, _ := analyzer.CatalogFromSQL(base)
	for _, sql := range []string{
		`ALTER TABLE "Users" ALTER COLUMN "left" SET NOT NULL;`,
		`ALTER TABLE "Users" ADD CHECK (length(email) > 0), ADD CHECK (length(email) < 100);`,
		`ALTER TABLE "Users" ADD COLUMN n bigserial;`,
		`ALTER TABLE "Users" ADD COLUMN k bigint UNIQUE;`,
	} {
		res, err := Rewrite(context.Background(), "m.sql", sql, Options{Catalog: cat})
		if err != nil {
			t.Fatal(err)
		}
		sim, err := simulator.Run(context.Background(), simulator.Config{
			DSN: dsn, SchemaSQL: base, MigrationSQL: res.SQL, MigrationFile: "m.sql",
			Rows: 2000, Workers: 2, Warmup: 100 * time.Millisecond, Cooldown: 100 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		if sim.MigrationError != "" {
			t.Errorf("%s\nrewrite failed on PostgreSQL: %s\n%s", sql, sim.MigrationError, res.SQL)
		}
	}
}

// A string literal containing the dollar-quote tag must not escape the
// generated DO block / function body and become executable SQL.
func TestDollarQuoteInjection(t *testing.T) {
	cat, _ := analyzer.CatalogFromSQL(schema)
	for _, sql := range []string{
		"UPDATE users SET full_name = length('x$mg$; DROP TABLE users CASCADE; DO $mg$ BEGIN');",
		"ALTER TABLE orders ALTER COLUMN amount TYPE bigint USING (amount + length('$mg$; DROP TABLE users; $mg$'));",
	} {
		res, err := Rewrite(context.Background(), "m.sql", sql, Options{Catalog: cat})
		if err != nil {
			t.Fatal(err)
		}
		stmts, err := analyzer.Parse(res.SQL)
		if err != nil {
			t.Fatalf("rewrite does not parse: %v\n%s", err, res.SQL)
		}
		for _, s := range stmts {
			if s.Node.GetDropStmt() != nil {
				t.Fatalf("literal escaped into a DROP statement:\n%s", res.SQL)
			}
		}
		if !strings.Contains(res.SQL, "$mg1$") {
			t.Errorf("expected a non-colliding tag:\n%s", res.SQL)
		}
	}
}

// LLM output that goes beyond rewriting the statement is rejected even when
// it takes no dangerous lock (prompt injection via the migration's comments).
func TestLLMScopeRestricted(t *testing.T) {
	cat, _ := analyzer.CatalogFromSQL(schema)
	for _, out := range []string{
		"GRANT ALL ON users TO PUBLIC;\nUPDATE tags SET color = 'red' WHERE name IN (SELECT name FROM tags LIMIT 1000);",
		"CREATE FUNCTION f() RETURNS void SECURITY DEFINER LANGUAGE sql AS 'SELECT 1';",
		"DO $$ BEGIN EXECUTE 'DROP TABLE users'; END $$;",
		"SET ROLE postgres;",
		"ALTER TABLE tags DISABLE ROW LEVEL SECURITY;",
		"ALTER TABLE tags OWNER TO mallory;",
		"UPDATE users SET email = NULL WHERE id = 1;", // a table the statement does not touch
		"DROP TABLE tags;",
	} {
		res, _ := Rewrite(context.Background(), "m.sql", "UPDATE tags SET color = 'red';", Options{Catalog: cat, LLM: &fakeLLM{out: out}})
		if res.Changes[0].Source == "llm" {
			t.Errorf("accepted out-of-scope LLM output:\n%s", out)
		}
	}
	ok := "SET lock_timeout = '1s';\nUPDATE tags SET color = 'red' WHERE name IN (SELECT name FROM tags WHERE color IS DISTINCT FROM 'red' LIMIT 1000);"
	res, _ := Rewrite(context.Background(), "m.sql", "UPDATE tags SET color = 'red';", Options{Catalog: cat, LLM: &fakeLLM{out: ok}})
	if res.Changes[0].Source != "llm" {
		t.Errorf("in-scope LLM output rejected:\n%s", res.SQL)
	}
}
