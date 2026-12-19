package analyzer

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const testSchema = `
CREATE TABLE users (
  id bigserial PRIMARY KEY,
  email varchar(255) NOT NULL,
  name text,
  balance numeric(10,2) NOT NULL DEFAULT 0,
  created_at timestamp NOT NULL DEFAULT now()
);
CREATE TABLE orders (
  id bigserial PRIMARY KEY,
  user_id bigint NOT NULL REFERENCES users(id),
  total numeric(12,2) NOT NULL,
  status varchar(20) NOT NULL DEFAULT 'new'
);`

func analyze(t *testing.T, sql string) *Report {
	t.Helper()
	cat, err := CatalogFromSQL(testSchema)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Analyze("test.sql", sql, Options{Catalog: cat, SkipLockTimeoutRule: true})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestRules(t *testing.T) {
	cases := []struct {
		name     string
		sql      string
		severity Severity
		rule     string // expected rule ("" = none)
		lock     LockMode
	}{
		{"create index", "CREATE INDEX idx_users_email ON users (email);", SeverityCritical, "create-index-non-concurrent", LockShare},
		{"create unique index", "CREATE UNIQUE INDEX idx ON users (email);", SeverityCritical, "create-index-non-concurrent", LockShare},
		{"create index concurrently", "CREATE INDEX CONCURRENTLY idx ON users (email);", SeveritySafe, "", LockShareUpdateExclusive},
		{"concurrently in tx", "BEGIN; CREATE INDEX CONCURRENTLY idx ON users (email); COMMIT;", SeverityCritical, "concurrently-in-transaction", LockShareUpdateExclusive},
		{"drop index", "DROP INDEX idx_users_email;", SeverityWarning, "drop-index-non-concurrent", LockAccessExclusive},
		{"drop index concurrently", "DROP INDEX CONCURRENTLY idx_users_email;", SeveritySafe, "", LockShareUpdateExclusive},
		{"add nullable column", "ALTER TABLE users ADD COLUMN bio text;", SeveritySafe, "", LockAccessExclusive},
		{"add column constant default", "ALTER TABLE users ADD COLUMN active boolean NOT NULL DEFAULT true;", SeveritySafe, "", LockAccessExclusive},
		{"add column now() default", "ALTER TABLE users ADD COLUMN seen_at timestamptz DEFAULT now();", SeveritySafe, "", LockAccessExclusive},
		{"add column volatile default", "ALTER TABLE users ADD COLUMN token uuid DEFAULT gen_random_uuid();", SeverityCritical, "add-column-volatile-default", LockAccessExclusive},
		{"add column clock_timestamp", "ALTER TABLE users ADD COLUMN t timestamptz NOT NULL DEFAULT clock_timestamp();", SeverityCritical, "add-column-volatile-default", LockAccessExclusive},
		{"add column unknown fn default", "ALTER TABLE users ADD COLUMN t text DEFAULT my_func();", SeverityWarning, "add-column-volatile-default", LockAccessExclusive},
		{"add column not null no default", "ALTER TABLE users ADD COLUMN age int NOT NULL;", SeverityCritical, "add-column-not-null-no-default", LockAccessExclusive},
		{"add serial column", "ALTER TABLE users ADD COLUMN seq bigserial;", SeverityCritical, "add-column-rewrite", LockAccessExclusive},
		{"add identity column", "ALTER TABLE users ADD COLUMN seq bigint GENERATED ALWAYS AS IDENTITY;", SeverityCritical, "add-column-rewrite", LockAccessExclusive},
		{"add stored generated", "ALTER TABLE users ADD COLUMN lower_email text GENERATED ALWAYS AS (lower(email)) STORED;", SeverityCritical, "add-column-rewrite", LockAccessExclusive},
		{"add unique column", "ALTER TABLE users ADD COLUMN handle text UNIQUE;", SeverityCritical, "add-column-unique", LockAccessExclusive},
		{"add fk column", "ALTER TABLE orders ADD COLUMN referrer_id bigint REFERENCES users(id);", SeverityWarning, "add-column-foreign-key", LockAccessExclusive},
		{"set not null", "ALTER TABLE users ALTER COLUMN name SET NOT NULL;", SeverityCritical, "set-not-null", LockAccessExclusive},
		{"fk without not valid", "ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (user_id) REFERENCES users(id);", SeverityCritical, "foreign-key-not-valid", LockShareRowExclusive},
		{"fk not valid", "ALTER TABLE orders ADD CONSTRAINT fk FOREIGN KEY (user_id) REFERENCES users(id) NOT VALID;", SeveritySafe, "", LockShareRowExclusive},
		{"validate constraint", "ALTER TABLE orders VALIDATE CONSTRAINT fk;", SeveritySafe, "", LockShareUpdateExclusive},
		{"check without not valid", "ALTER TABLE orders ADD CONSTRAINT positive CHECK (total > 0);", SeverityCritical, "check-constraint-not-valid", LockAccessExclusive},
		{"check not valid", "ALTER TABLE orders ADD CONSTRAINT positive CHECK (total > 0) NOT VALID;", SeveritySafe, "", LockAccessExclusive},
		{"add unique constraint", "ALTER TABLE users ADD CONSTRAINT u UNIQUE (email);", SeverityCritical, "add-unique-constraint", LockAccessExclusive},
		{"unique using index", "ALTER TABLE users ADD CONSTRAINT u UNIQUE USING INDEX idx;", SeveritySafe, "", LockAccessExclusive},
		{"type change int->bigint", "ALTER TABLE orders ALTER COLUMN total TYPE bigint;", SeverityCritical, "alter-column-type", LockAccessExclusive},
		{"type widen varchar", "ALTER TABLE users ALTER COLUMN email TYPE varchar(512);", SeveritySafe, "", LockAccessExclusive},
		{"type shrink varchar", "ALTER TABLE users ALTER COLUMN email TYPE varchar(100);", SeverityCritical, "alter-column-type", LockAccessExclusive},
		{"type varchar->text", "ALTER TABLE users ALTER COLUMN email TYPE text;", SeveritySafe, "", LockAccessExclusive},
		{"type numeric widen", "ALTER TABLE users ALTER COLUMN balance TYPE numeric(14,2);", SeveritySafe, "", LockAccessExclusive},
		{"type numeric scale change", "ALTER TABLE users ALTER COLUMN balance TYPE numeric(14,4);", SeverityCritical, "alter-column-type", LockAccessExclusive},
		{"type with using", "ALTER TABLE users ALTER COLUMN email TYPE text USING email::text;", SeverityCritical, "alter-column-type", LockAccessExclusive},
		{"type unknown table to text", "ALTER TABLE unknown ALTER COLUMN c TYPE text;", SeverityWarning, "alter-column-type", LockAccessExclusive},
		{"timestamp->timestamptz", "ALTER TABLE users ALTER COLUMN created_at TYPE timestamptz;", SeverityWarning, "alter-column-type", LockAccessExclusive},
		{"truncate", "TRUNCATE orders;", SeverityCritical, "truncate", LockAccessExclusive},
		{"vacuum full", "VACUUM FULL users;", SeverityCritical, "vacuum-full", LockAccessExclusive},
		{"vacuum full option", "VACUUM (FULL, ANALYZE) users;", SeverityCritical, "vacuum-full", LockAccessExclusive},
		{"vacuum", "VACUUM ANALYZE users;", SeveritySafe, "", LockShareUpdateExclusive},
		{"cluster", "CLUSTER users USING users_pkey;", SeverityCritical, "cluster", LockAccessExclusive},
		{"reindex", "REINDEX TABLE users;", SeverityCritical, "reindex-non-concurrent", LockAccessExclusive},
		{"reindex concurrently", "REINDEX TABLE CONCURRENTLY users;", SeveritySafe, "", LockShareUpdateExclusive},
		{"update no where", "UPDATE users SET name = 'x';", SeverityCritical, "update-without-where", LockRowExclusive},
		{"delete no where", "DELETE FROM orders;", SeverityCritical, "delete-without-where", LockRowExclusive},
		{"update unbounded where", "UPDATE users SET name = 'x' WHERE name IS NULL;", SeverityWarning, "unbatched-update", LockRowExclusive},
		{"update pk point", "UPDATE users SET name = 'x' WHERE id = 42;", SeveritySafe, "", LockRowExclusive},
		{"update pk range", "UPDATE users SET name = 'x' WHERE id BETWEEN 1 AND 1000;", SeveritySafe, "", LockRowExclusive},
		{"update bounded range", "UPDATE users SET name = 'x' WHERE id >= 1 AND id < 1000;", SeveritySafe, "", LockRowExclusive},
		{"delete limited subselect", "DELETE FROM orders WHERE id IN (SELECT id FROM orders WHERE status = 'x' LIMIT 1000);", SeveritySafe, "", LockRowExclusive},
		{"drop column", "ALTER TABLE users DROP COLUMN name;", SeverityWarning, "drop-column", LockAccessExclusive},
		{"drop table", "DROP TABLE orders;", SeverityWarning, "drop-table", LockAccessExclusive},
		{"rename column", "ALTER TABLE users RENAME COLUMN name TO full_name;", SeverityWarning, "rename-column", LockAccessExclusive},
		{"set tablespace", "ALTER TABLE users SET TABLESPACE fast;", SeverityCritical, "set-tablespace", LockAccessExclusive},
		{"refresh matview", "REFRESH MATERIALIZED VIEW stats;", SeverityWarning, "refresh-matview-non-concurrent", LockAccessExclusive},
		{"lock table", "LOCK TABLE users IN ACCESS EXCLUSIVE MODE;", SeverityWarning, "explicit-lock", LockAccessExclusive},
		{"create table", "CREATE TABLE things (id bigint PRIMARY KEY);", SeveritySafe, "", LockNone},
		{"opaque do", "DO $$ BEGIN UPDATE users SET name = 'x'; END $$;", SeverityWarning, "opaque-do-block", LockNone},
		{"batched do", "DO $$ BEGIN LOOP UPDATE users SET name='x' WHERE id < 10; COMMIT; END LOOP; END $$;", SeveritySafe, "", LockNone},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := analyze(t, tc.sql)
			if rep.Severity != tc.severity {
				t.Errorf("severity = %s, want %s; findings: %+v", rep.Severity, tc.severity, rep.Findings())
			}
			if tc.rule != "" && !rep.HasRule(tc.rule) {
				t.Errorf("missing rule %q; findings: %+v", tc.rule, rep.Findings())
			}
			var maxLock LockMode
			for _, s := range rep.Statements {
				if s.LockMode > maxLock {
					maxLock = s.LockMode
				}
			}
			if maxLock != tc.lock {
				t.Errorf("lock = %s, want %s", maxLock, tc.lock)
			}
		})
	}
}

func TestPGVersionDefaultRewrite(t *testing.T) {
	rep, err := Analyze("x.sql", "ALTER TABLE users ADD COLUMN active boolean DEFAULT true;", Options{PGVersion: 10, SkipLockTimeoutRule: true})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.HasRule("add-column-default") || rep.Severity != SeverityCritical {
		t.Fatalf("expected add-column-default critical on PG10, got %+v", rep.Findings())
	}
}

func TestNewTableIsSafe(t *testing.T) {
	sql := `
CREATE TABLE audit (id bigserial PRIMARY KEY, user_id bigint, payload jsonb);
CREATE INDEX audit_user_idx ON audit (user_id);
ALTER TABLE audit ADD COLUMN token uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE audit ADD CONSTRAINT audit_user_fk FOREIGN KEY (user_id) REFERENCES users(id);
UPDATE audit SET payload = '{}';`
	rep := analyze(t, sql)
	if rep.Severity != SeveritySafe {
		t.Fatalf("operations on a brand-new table should be safe, got %s: %+v", rep.Severity, rep.Findings())
	}
	if !rep.Statements[1].NewTable {
		t.Errorf("statement 2 should be marked as targeting a new table")
	}
}

func TestLockTimeoutRule(t *testing.T) {
	rep, err := Analyze("x.sql", "ALTER TABLE users ADD COLUMN bio text;\nALTER TABLE users ADD COLUMN bio2 text;", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.HasRule("missing-lock-timeout") {
		t.Fatalf("expected missing-lock-timeout")
	}
	n := 0
	for _, f := range rep.Findings() {
		if f.Rule == "missing-lock-timeout" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("missing-lock-timeout should be reported once, got %d", n)
	}

	rep, err = Analyze("x.sql", "SET lock_timeout = '3s';\nALTER TABLE users ADD COLUMN bio text;", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.HasRule("missing-lock-timeout") {
		t.Fatalf("lock_timeout is set; should not warn")
	}
	rep, _ = Analyze("x.sql", "SET lock_timeout = 0;\nALTER TABLE users ADD COLUMN bio text;", Options{})
	if !rep.HasRule("missing-lock-timeout") {
		t.Fatalf("lock_timeout = 0 disables the timeout; should warn")
	}
}

func TestLongRunningInLockedTransaction(t *testing.T) {
	sql := `BEGIN;
ALTER TABLE users ADD COLUMN bio text;
UPDATE orders SET status = 'x';
COMMIT;
UPDATE orders SET status = 'y';`
	rep := analyze(t, sql)
	if !rep.HasRule("long-running-in-locked-transaction") {
		t.Fatalf("expected long-running-in-locked-transaction: %+v", rep.Findings())
	}
	last := rep.Statements[len(rep.Statements)-1]
	for _, f := range last.Findings {
		if f.Rule == "long-running-in-locked-transaction" {
			t.Fatalf("statement after COMMIT must not inherit transaction locks")
		}
	}
}

func TestIgnoreComment(t *testing.T) {
	sql := `-- migration-guard:ignore create-index-non-concurrent
CREATE INDEX idx ON users (email);
TRUNCATE orders;`
	rep := analyze(t, sql)
	if rep.Statements[0].Severity != SeveritySafe || len(rep.Statements[0].Ignored) != 1 {
		t.Fatalf("ignore comment not honoured: %+v", rep.Statements[0])
	}
	if rep.Statements[1].Severity != SeverityCritical {
		t.Fatalf("ignore must only apply to the next statement")
	}
}

func TestLineNumbersAndSQL(t *testing.T) {
	sql := "-- header\n\nSET lock_timeout = '5s';\n\n/* block\n comment */\nCREATE INDEX idx ON users (email);\n"
	rep := analyze(t, sql)
	if len(rep.Statements) != 2 {
		t.Fatalf("got %d statements", len(rep.Statements))
	}
	if rep.Statements[0].Line != 3 || rep.Statements[1].Line != 7 {
		t.Errorf("lines = %d,%d want 3,7", rep.Statements[0].Line, rep.Statements[1].Line)
	}
	if rep.Statements[1].SQL != "CREATE INDEX idx ON users (email)" {
		t.Errorf("sql = %q", rep.Statements[1].SQL)
	}
}

func TestParseError(t *testing.T) {
	_, err := Analyze("bad.sql", "ALTER TABLE users ADD COLUMNN x int;", Options{})
	if err == nil || !strings.Contains(err.Error(), "bad.sql") {
		t.Fatalf("expected parse error mentioning file, got %v", err)
	}
}

func TestJSONShape(t *testing.T) {
	rep := analyze(t, "CREATE INDEX idx ON users (email);")
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if back["severity"] != "CRITICAL" {
		t.Errorf("severity json = %v", back["severity"])
	}
	stmt := back["statements"].([]any)[0].(map[string]any)
	if stmt["lock_mode"] != "SHARE" {
		t.Errorf("lock_mode json = %v", stmt["lock_mode"])
	}
	blocks := stmt["blocks"].([]any)
	if len(blocks) == 0 || blocks[0] != "INSERT/UPDATE/DELETE" {
		t.Errorf("blocks = %v", blocks)
	}
	var r2 Report
	if err := json.Unmarshal(b, &r2); err != nil {
		t.Fatalf("report must round-trip: %v", err)
	}
	if r2.Severity != SeverityCritical || r2.Statements[0].LockMode != LockShare {
		t.Errorf("round-trip mismatch: %+v", r2)
	}
}

func TestLockConflicts(t *testing.T) {
	if !LockAccessExclusive.ConflictsWith(LockAccessShare) {
		t.Error("ACCESS EXCLUSIVE must conflict with ACCESS SHARE")
	}
	if LockShare.ConflictsWith(LockAccessShare) {
		t.Error("SHARE must not block SELECT")
	}
	if !LockShare.ConflictsWith(LockRowExclusive) {
		t.Error("SHARE must block writes")
	}
	if LockShareUpdateExclusive.ConflictsWith(LockRowExclusive) {
		t.Error("SHARE UPDATE EXCLUSIVE must not block writes")
	}
	// The matrix must be symmetric.
	for a := LockAccessShare; a <= LockAccessExclusive; a++ {
		for b := LockAccessShare; b <= LockAccessExclusive; b++ {
			if a.ConflictsWith(b) != b.ConflictsWith(a) {
				t.Errorf("asymmetric conflict %s vs %s", a, b)
			}
		}
	}
	if got := BlockedOperations(LockAccessExclusive); got[0] != "SELECT" {
		t.Errorf("ACCESS EXCLUSIVE should block SELECT, got %v", got)
	}
	if m, ok := ParseLockMode("AccessExclusiveLock"); !ok || m != LockAccessExclusive {
		t.Errorf("ParseLockMode(AccessExclusiveLock) = %v %v", m, ok)
	}
	if m, ok := ParseLockMode("ShareUpdateExclusiveLock"); !ok || m != LockShareUpdateExclusive {
		t.Errorf("ParseLockMode(ShareUpdateExclusiveLock) = %v %v", m, ok)
	}
}

func TestCatalog(t *testing.T) {
	cat, err := CatalogFromSQL(testSchema + "\nALTER TABLE users ADD COLUMN bio text; ALTER TABLE users ALTER COLUMN email TYPE text;")
	if err != nil {
		t.Fatal(err)
	}
	u := cat.Table("public.users")
	if u == nil {
		t.Fatal("users not found")
	}
	if len(u.PrimaryKey) != 1 || u.PrimaryKey[0] != "id" {
		t.Errorf("pk = %v", u.PrimaryKey)
	}
	if !u.Column("id").Identity {
		t.Error("bigserial should be identity")
	}
	if u.Column("bio") == nil {
		t.Error("added column missing")
	}
	if u.Column("email").BaseType != "text" {
		t.Errorf("email type = %s", u.Column("email").BaseType)
	}
	o := cat.Table("orders")
	if len(o.ForeignKeys) != 1 || o.ForeignKeys[0].RefTable != "users" {
		t.Errorf("fks = %+v", o.ForeignKeys)
	}
}

func TestDeparseExpr(t *testing.T) {
	stmts, err := Parse("ALTER TABLE t ADD COLUMN c int DEFAULT (1 + 2) * 3;")
	if err != nil {
		t.Fatal(err)
	}
	cd := stmts[0].Node.GetAlterTableStmt().Cmds[0].GetAlterTableCmd().Def.GetColumnDef()
	var def string
	for _, cn := range cd.Constraints {
		if con := cn.GetConstraint(); con != nil && con.RawExpr != nil {
			def, err = DeparseExpr(con.RawExpr)
		}
	}
	if err != nil || def != "(1 + 2) * 3" {
		t.Fatalf("DeparseExpr = %q, %v", def, err)
	}
	if QuoteIdent("user") != `"user"` || QuoteIdent("Users") != `"Users"` || QuoteIdent("users") != "users" {
		t.Error("QuoteIdent")
	}
}

func TestSetNotNullWithValidatedCheck(t *testing.T) {
	sql := `ALTER TABLE users ADD CONSTRAINT users_name_not_null CHECK (name IS NOT NULL) NOT VALID;
ALTER TABLE users VALIDATE CONSTRAINT users_name_not_null;
ALTER TABLE users ALTER COLUMN name SET NOT NULL;
ALTER TABLE users DROP CONSTRAINT users_name_not_null;`
	rep := analyze(t, sql)
	if rep.Severity != SeveritySafe {
		t.Fatalf("validated NOT NULL proof should make SET NOT NULL safe: %+v", rep.Findings())
	}
	// Without VALIDATE the proof does not count.
	rep = analyze(t, "ALTER TABLE users ADD CONSTRAINT c CHECK (name IS NOT NULL) NOT VALID;\nALTER TABLE users ALTER COLUMN name SET NOT NULL;")
	if !rep.HasRule("set-not-null") {
		t.Fatalf("unvalidated CHECK must not suppress set-not-null")
	}
	// PG11 cannot use the proof.
	cat, _ := CatalogFromSQL(testSchema)
	rep, _ = Analyze("x.sql", sql, Options{Catalog: cat, PGVersion: 11, SkipLockTimeoutRule: true})
	if !rep.HasRule("set-not-null") {
		t.Fatalf("PG11 must still flag set-not-null")
	}
}

// Regression tests from the independent review.

func TestQuotedTableNamesAreDistinct(t *testing.T) {
	rep := analyze(t, `CREATE TABLE "Users" (id int);
CREATE INDEX i ON users (email);
TRUNCATE users;`)
	if rep.Severity != SeverityCritical || !rep.HasRule("create-index-non-concurrent") || !rep.HasRule("truncate") {
		t.Fatalf(`creating "Users" must not make users new: %+v`, rep.Findings())
	}
}

func TestCreateTableIfNotExistsOnExistingTable(t *testing.T) {
	rep := analyze(t, `CREATE TABLE IF NOT EXISTS users (id bigint);
ALTER TABLE users ALTER COLUMN name SET NOT NULL;`)
	if !rep.HasRule("set-not-null") {
		t.Fatalf("IF NOT EXISTS on an existing table must not mark it new: %+v", rep.Findings())
	}
	rep = analyze(t, `CREATE TABLE IF NOT EXISTS brand_new (id bigint, c text);
ALTER TABLE brand_new ALTER COLUMN c SET NOT NULL;`)
	if rep.Severity != SeveritySafe {
		t.Fatalf("IF NOT EXISTS on an unknown table is new: %+v", rep.Findings())
	}
}

func TestNotNullProofIsPerTableAndDroppable(t *testing.T) {
	rep := analyze(t, `ALTER TABLE users ADD CONSTRAINT nn CHECK (email IS NOT NULL) NOT VALID;
ALTER TABLE orders ADD CONSTRAINT nn CHECK (email IS NOT NULL) NOT VALID;
ALTER TABLE orders VALIDATE CONSTRAINT nn;
ALTER TABLE users ALTER COLUMN email SET NOT NULL;`)
	if !rep.HasRule("set-not-null") {
		t.Fatalf("validating orders.nn must not prove users.email")
	}
	rep = analyze(t, `ALTER TABLE users ADD CONSTRAINT nn CHECK (name IS NOT NULL);
ALTER TABLE users DROP CONSTRAINT nn;
ALTER TABLE users ALTER COLUMN name SET NOT NULL;`)
	if !rep.HasRule("set-not-null") {
		t.Fatalf("a dropped proof must not count")
	}
}

func TestArrayTypeChanges(t *testing.T) {
	cat, _ := CatalogFromSQL("CREATE TABLE t (id int PRIMARY KEY, tags text[], name text);")
	for sql, want := range map[string]Severity{
		"ALTER TABLE t ALTER COLUMN tags TYPE text;":   SeverityCritical,
		"ALTER TABLE t ALTER COLUMN name TYPE text[];": SeverityCritical,
		"ALTER TABLE t ALTER COLUMN tags TYPE text[];": SeveritySafe,
		"ALTER TABLE x ALTER COLUMN c TYPE text[];":    SeverityCritical,
	} {
		rep, _ := Analyze("x.sql", sql, Options{Catalog: cat, SkipLockTimeoutRule: true})
		if rep.Severity != want {
			t.Errorf("%s: %s, want %s", sql, rep.Severity, want)
		}
	}
}

func TestIgnoreDoesNotSilenceLockTimeoutForFile(t *testing.T) {
	rep, _ := Analyze("x.sql", `-- migration-guard:ignore
ALTER TABLE users ADD COLUMN a text;
ALTER TABLE users ADD COLUMN b text;`, Options{})
	if !rep.HasRule("missing-lock-timeout") || rep.Statements[1].Findings[0].Rule != "missing-lock-timeout" {
		t.Fatalf("lock-timeout warning should move to the next statement: %+v", rep.Findings())
	}
}

func TestLockTimeoutScoping(t *testing.T) {
	cases := map[string]bool{ // sql -> expect warning
		"BEGIN; SET LOCAL lock_timeout = '1s'; ALTER TABLE users ADD COLUMN a text; COMMIT;":         false,
		"BEGIN; SET LOCAL lock_timeout = '1s'; COMMIT; ALTER TABLE users ADD COLUMN a text;":         true,
		"SET LOCAL lock_timeout = '1s'; ALTER TABLE users ADD COLUMN a text;":                        true,
		"SET lock_timeout = '1s'; RESET lock_timeout; ALTER TABLE users ADD COLUMN a text;":          true,
		"SET lock_timeout = '1s'; SET lock_timeout TO DEFAULT; ALTER TABLE users ADD COLUMN a text;": true,
		"SET lock_timeout = '1s'; RESET ALL; ALTER TABLE users ADD COLUMN a text;":                   true,
		"BEGIN; CREATE INDEX CONCURRENTLY i ON users (email); COMMIT;":                               true,
		"BEGIN; COMMIT AND CHAIN; CREATE INDEX CONCURRENTLY i ON users (email); COMMIT;":             false,
	}
	for sql, want := range cases {
		rep, err := Analyze("x.sql", sql, Options{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(sql, "CONCURRENTLY") {
			// AND CHAIN keeps the transaction open, so CONCURRENTLY must still be flagged.
			if !rep.HasRule("concurrently-in-transaction") {
				t.Errorf("%s: CONCURRENTLY inside a (chained) transaction not flagged", sql)
			}
			continue
		}
		if got := rep.HasRule("missing-lock-timeout"); got != want {
			t.Errorf("%s: warning=%v, want %v", sql, got, want)
		}
	}
}

func TestClassifyWhereStrict(t *testing.T) {
	for sql, want := range map[string]string{
		"UPDATE users SET name='x' WHERE id > 0 AND email < 'z';":      "unbatched-update",
		"UPDATE users SET name='x' WHERE id = 1 OR name = 'y';":        "unbatched-update",
		"UPDATE users SET name='x' WHERE id > 0 AND id < 1000;":        "",
		"UPDATE users SET name='x' WHERE id = 7 AND name IS NULL;":     "",
		"UPDATE users SET name='x' WHERE (id = 1 OR id = 2) AND true;": "unbatched-update",
	} {
		rep := analyze(t, sql)
		if want == "" && rep.Severity != SeveritySafe || want != "" && !rep.HasRule(want) {
			t.Errorf("%s: %+v", sql, rep.Findings())
		}
	}
}

func TestQuoteIdentKeywords(t *testing.T) {
	for in, want := range map[string]string{
		"left": `"left"`, "user": `"user"`, "binary": `"binary"`, "verbose": `"verbose"`, "collation": `"collation"`,
		"concurrently": `"concurrently"`, "name": "name", "status": "status", "id": "id", "Users": `"Users"`, `a"b`: `"a""b"`,
	} {
		if got := QuoteIdent(in); got != want {
			t.Errorf("QuoteIdent(%q) = %s, want %s", in, got, want)
		}
	}
}

// Inputs that segfault libpg_query (stack overflow in C) must be rejected
// before they reach it: a crash would take down the webhook server.
func TestParserCrashGuard(t *testing.T) {
	for name, sql := range map[string]string{
		"plus":    "SELECT 1" + strings.Repeat("+1", 60000),
		"is":      "SELECT true" + strings.Repeat(" IS TRUE", 60000),
		"cast":    "SELECT 1" + strings.Repeat("::int", 60000),
		"grouped": "SELECT (1)" + strings.Repeat("+(1)", 60000),
	} {
		if _, err := Analyze("x.sql", sql, Options{}); !errors.Is(err, ErrTooComplex) {
			t.Errorf("%s: got %v, want ErrTooComplex", name, err)
		}
		if _, err := CatalogFromSQL(sql); err == nil {
			t.Errorf("%s: CatalogFromSQL accepted it", name)
		}
	}
	// Large but flat inputs are still fine.
	big := "INSERT INTO users (id) VALUES (1)" + strings.Repeat(", (1)", 100000) + ";\n" +
		"UPDATE users SET name = CASE id" + strings.Repeat(" WHEN 1 THEN 'a'", 2000) + " END WHERE id = 1;"
	if _, err := Analyze("x.sql", big, Options{}); err != nil {
		t.Fatalf("flat input rejected: %v", err)
	}
}
