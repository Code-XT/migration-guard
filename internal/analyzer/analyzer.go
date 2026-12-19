// Package analyzer statically analyses PostgreSQL migrations for operations
// that take dangerous locks or rewrite tables, using the real Postgres parser
// (libpg_query via pg_query_go).
package analyzer

import (
	"fmt"
	"sort"
	"strings"

	pg "github.com/pganalyze/pg_query_go/v5"
)

// DefaultPGVersion is the major version rules are evaluated against when the
// caller does not specify one.
const DefaultPGVersion = 16

// Options configure an analysis run.
type Options struct {
	// PGVersion is the target PostgreSQL major version (default 16).
	PGVersion int
	// Catalog is the schema of the database before the migration runs. It is
	// optional; when present it enables type-aware rules (safe type widening).
	Catalog *Catalog
	// SkipLockTimeoutRule disables the missing-lock-timeout warning.
	SkipLockTimeoutRule bool
}

// state is mutable context carried across the statements of one file.
type state struct {
	opts           Options
	catalog        *Catalog
	newTables      map[string]bool
	inTx           bool
	lockTimeout    bool
	lockTimeoutHit bool
	txHeavyLocks   []string // tables ACCESS EXCLUSIVE-locked in the current tx
	// NOT NULL proofs: CHECK (col IS NOT NULL) constraints seen in this file.
	pendingNotNull   map[string]string // "table|constraint" -> "table.col" (NOT VALID)
	validatedNotNull map[string]string // "table.col" -> name of the validated proof constraint
	txLockTimeout    bool              // SET LOCAL lock_timeout inside the current transaction
}

// Analyze parses and analyses a migration.
func Analyze(file, sql string, opts Options) (*Report, error) {
	if opts.PGVersion == 0 {
		opts.PGVersion = DefaultPGVersion
	}
	stmts, err := Parse(sql)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	st := &state{opts: opts, catalog: opts.Catalog.Clone(), newTables: map[string]bool{},
		pendingNotNull: map[string]string{}, validatedNotNull: map[string]string{}}
	rep := &Report{File: file, PGVersion: opts.PGVersion}
	for i, raw := range stmts {
		sr := st.analyzeStatement(raw)
		sr.Index = i + 1
		rep.Statements = append(rep.Statements, sr)
	}
	for _, s := range rep.Statements {
		rep.Summary.Statements++
		switch s.Severity {
		case SeverityCritical:
			rep.Summary.Critical++
		case SeverityWarning:
			rep.Summary.Warning++
		default:
			rep.Summary.Safe++
		}
		if s.Severity > rep.Severity {
			rep.Severity = s.Severity
		}
	}
	return rep, nil
}

// stmtCtx accumulates the result for a single statement.
type stmtCtx struct {
	st       *state
	rep      *StatementReport
	lock     LockMode
	impact   Impact
	newTable bool
}

func (c *stmtCtx) touch(table string, lock LockMode) {
	table = normTable(table)
	if table == "" {
		return
	}
	found := false
	for _, t := range c.rep.Tables {
		if t == table {
			found = true
		}
	}
	if !found {
		c.rep.Tables = append(c.rep.Tables, table)
	}
	if lock > c.lock {
		c.lock = lock
	}
}

func (c *stmtCtx) isNew(table string) bool { return c.st.newTables[normTable(table)] }

// add records a finding. Findings against tables created earlier in the same
// migration are downgraded to SAFE: nobody can be reading or writing them yet.
func (c *stmtCtx) add(f Finding) {
	if f.Table != "" {
		f.Table = normTable(f.Table)
	}
	if f.Blocks == nil {
		f.Blocks = BlockedOperations(f.LockMode)
	}
	if f.Table != "" && c.isNew(f.Table) && f.Impact != ImpactError && f.Severity > SeveritySafe {
		return
	}
	c.rep.Findings = append(c.rep.Findings, f)
	if f.LockMode > c.lock {
		c.lock = f.LockMode
	}
}

func (st *state) analyzeStatement(raw RawStatement) StatementReport {
	rep := StatementReport{Line: raw.Line, SQL: raw.SQL, InTx: st.inTx}
	c := &stmtCtx{st: st, rep: &rep}
	n := raw.Node

	switch {
	case n.GetTransactionStmt() != nil:
		rep.Kind = "TRANSACTION"
		ts := n.GetTransactionStmt()
		switch ts.Kind {
		case pg.TransactionStmtKind_TRANS_STMT_BEGIN, pg.TransactionStmtKind_TRANS_STMT_START:
			st.inTx = true
		case pg.TransactionStmtKind_TRANS_STMT_COMMIT, pg.TransactionStmtKind_TRANS_STMT_ROLLBACK,
			pg.TransactionStmtKind_TRANS_STMT_PREPARE:
			// COMMIT/ROLLBACK AND CHAIN immediately start a new transaction.
			st.inTx = ts.Chain && ts.Kind != pg.TransactionStmtKind_TRANS_STMT_PREPARE
			st.txHeavyLocks = nil
			st.txLockTimeout = false
		}
	case n.GetVariableSetStmt() != nil:
		rep.Kind = "SET"
		vs := n.GetVariableSetStmt()
		if strings.EqualFold(vs.Name, "lock_timeout") || vs.Kind == pg.VariableSetKind_VAR_RESET_ALL {
			set := vs.Kind == pg.VariableSetKind_VAR_SET_VALUE && !isZeroSetting(vs.Args)
			switch {
			case vs.IsLocal:
				// SET LOCAL only lasts until the end of the transaction (and
				// is a no-op outside one).
				st.txLockTimeout = set && st.inTx
			default: // SET, SET TO DEFAULT, RESET, RESET ALL
				st.lockTimeout = set
				st.txLockTimeout = false
			}
		}
	case n.GetCreateStmt() != nil:
		rep.Kind = "CREATE TABLE"
		cs := n.GetCreateStmt()
		name := RangeVarName(cs.Relation)
		c.touch(name, LockNone)
		// CREATE TABLE IF NOT EXISTS on a table the schema already has is a
		// no-op: the existing (populated) table is NOT new.
		if !(cs.IfNotExists && st.catalog.Table(name) != nil) {
			st.newTables[normTable(name)] = true
			c.newTable = true
		}
		for _, elt := range n.GetCreateStmt().TableElts {
			if con := elt.GetConstraint(); con != nil && con.Contype == pg.ConstrType_CONSTR_FOREIGN {
				// FK creation locks the referenced table (SHARE ROW EXCLUSIVE),
				// but an empty new table validates instantly: SAFE.
				c.touch(RangeVarName(con.Pktable), LockShareRowExclusive)
			}
		}
	case n.GetCreateTableAsStmt() != nil:
		rep.Kind = "CREATE TABLE AS"
		if into := n.GetCreateTableAsStmt().Into; into != nil {
			name := RangeVarName(into.Rel)
			c.touch(name, LockNone)
			st.newTables[normTable(name)] = true
		}
	case n.GetIndexStmt() != nil:
		rep.Kind = "CREATE INDEX"
		st.ruleCreateIndex(c, n.GetIndexStmt())
	case n.GetDropStmt() != nil:
		st.ruleDrop(c, n.GetDropStmt())
	case n.GetAlterTableStmt() != nil:
		rep.Kind = "ALTER TABLE"
		st.ruleAlterTable(c, n.GetAlterTableStmt())
	case n.GetRenameStmt() != nil:
		st.ruleRename(c, n.GetRenameStmt())
	case n.GetTruncateStmt() != nil:
		rep.Kind = "TRUNCATE"
		for _, r := range n.GetTruncateStmt().Relations {
			name := RangeVarName(r.GetRangeVar())
			c.touch(name, LockAccessExclusive)
			c.add(Finding{
				Rule: "truncate", Severity: SeverityCritical, Table: name, LockMode: LockAccessExclusive, Impact: ImpactMetadata,
				Message:    "TRUNCATE takes an ACCESS EXCLUSIVE lock (blocks all reads and writes) and irreversibly removes all rows.",
				Suggestion: "Delete rows in small batches (DELETE ... WHERE id IN (SELECT id ... LIMIT n)) or swap in a new table.",
			})
		}
	case n.GetVacuumStmt() != nil:
		st.ruleVacuum(c, n.GetVacuumStmt())
	case n.GetClusterStmt() != nil:
		rep.Kind = "CLUSTER"
		name := RangeVarName(n.GetClusterStmt().Relation)
		c.touch(name, LockAccessExclusive)
		c.add(Finding{
			Rule: "cluster", Severity: SeverityCritical, Table: name, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
			Message:    "CLUSTER rewrites the whole table under an ACCESS EXCLUSIVE lock.",
			Suggestion: "Use pg_repack (--order-by) to reorganise the table online.",
		})
	case n.GetReindexStmt() != nil:
		st.ruleReindex(c, n.GetReindexStmt())
	case n.GetRefreshMatViewStmt() != nil:
		rep.Kind = "REFRESH MATERIALIZED VIEW"
		rm := n.GetRefreshMatViewStmt()
		name := RangeVarName(rm.Relation)
		if rm.Concurrent {
			c.touch(name, LockExclusive)
			st.requireNoTx(c, "REFRESH MATERIALIZED VIEW CONCURRENTLY", name, false)
		} else {
			c.touch(name, LockAccessExclusive)
			c.add(Finding{
				Rule: "refresh-matview-non-concurrent", Severity: SeverityWarning, Table: name, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
				Message:    "REFRESH MATERIALIZED VIEW without CONCURRENTLY blocks all reads of the view while it is rebuilt.",
				Suggestion: "Add a unique index on the view and use REFRESH MATERIALIZED VIEW CONCURRENTLY.",
			})
		}
	case n.GetUpdateStmt() != nil:
		rep.Kind = "UPDATE"
		u := n.GetUpdateStmt()
		st.ruleDML(c, "UPDATE", RangeVarName(u.Relation), u.WhereClause, len(u.FromClause) > 0)
	case n.GetDeleteStmt() != nil:
		rep.Kind = "DELETE"
		d := n.GetDeleteStmt()
		st.ruleDML(c, "DELETE", RangeVarName(d.Relation), d.WhereClause, len(d.UsingClause) > 0)
	case n.GetInsertStmt() != nil:
		rep.Kind = "INSERT"
		c.touch(RangeVarName(n.GetInsertStmt().Relation), LockRowExclusive)
	case n.GetSelectStmt() != nil:
		rep.Kind = "SELECT"
	case n.GetLockStmt() != nil:
		st.ruleLock(c, n.GetLockStmt())
	case n.GetCreateTrigStmt() != nil:
		rep.Kind = "CREATE TRIGGER"
		name := RangeVarName(n.GetCreateTrigStmt().Relation)
		c.touch(name, LockShareRowExclusive)
		c.add(Finding{
			Rule: "create-trigger", Severity: SeverityWarning, Table: name, LockMode: LockShareRowExclusive, Impact: ImpactMetadata,
			Message:    "CREATE TRIGGER takes a SHARE ROW EXCLUSIVE lock, briefly blocking writes; it queues behind long transactions.",
			Suggestion: "Run with a short lock_timeout and retry.",
		})
	case n.GetDoStmt() != nil:
		rep.Kind = "DO"
		st.ruleDo(c, n.GetDoStmt())
	default:
		rep.Kind = kindFromNode(n)
	}

	// Cross-statement rules.
	if c.lock >= LockShare && !st.lockTimeout && !st.txLockTimeout && !st.lockTimeoutHit && !st.opts.SkipLockTimeoutRule && hasExistingTable(c) {
		c.add(Finding{
			Rule: "missing-lock-timeout", Severity: SeverityWarning, LockMode: c.lock, Impact: ImpactMetadata,
			Message: "Takes " + c.lock.Article() + " " + c.lock.String() + " lock without a lock_timeout. If it waits behind a long-running query, " +
				"every query queued behind it is blocked too (lock queue pile-up).",
			Suggestion: "Start the migration with a short SET lock_timeout (e.g. '500ms'): it caps how long traffic can queue behind the lock request. Retry on timeout.",
		})
	}
	if st.inTx && n.GetTransactionStmt() == nil {
		if len(st.txHeavyLocks) > 0 && isLongRunning(c) {
			c.add(Finding{
				Rule: "long-running-in-locked-transaction", Severity: SeverityWarning, LockMode: LockAccessExclusive, Impact: ImpactMetadata,
				Message: fmt.Sprintf("Runs while this transaction still holds ACCESS EXCLUSIVE on %s: those tables stay unavailable until COMMIT.",
					strings.Join(st.txHeavyLocks, ", ")),
				Suggestion: "Split the migration so slow statements run in their own transaction.",
			})
		}
		if c.lock == LockAccessExclusive {
			for _, t := range rep.Tables {
				if !st.newTables[t] && !contains(st.txHeavyLocks, t) {
					st.txHeavyLocks = append(st.txHeavyLocks, t)
				}
			}
		}
	}

	// Inline suppressions.
	ignored := ignoredRules(raw.Leading)
	if len(ignored) > 0 {
		kept := rep.Findings[:0]
		for _, f := range rep.Findings {
			if contains(ignored, "*") || contains(ignored, f.Rule) {
				rep.Ignored = append(rep.Ignored, f.Rule)
				continue
			}
			kept = append(kept, f)
		}
		rep.Findings = kept
	}
	// Reported once per file, but only if it survived suppressions: an
	// ignore comment on one statement must not silence the whole file.
	for _, f := range rep.Findings {
		if f.Rule == "missing-lock-timeout" {
			st.lockTimeoutHit = true
		}
	}

	for _, t := range rep.Tables {
		if st.newTables[t] {
			rep.NewTable = true
		}
	}
	rep.LockMode = c.lock
	rep.Blocks = BlockedOperations(c.lock)
	// Statement impact: that of the most severe substantive finding, else
	// whatever the rule recorded (online / bounded), else metadata-only.
	rep.Impact = c.impact
	worst := Severity(-1)
	for _, f := range rep.Findings {
		if f.Rule == "missing-lock-timeout" || f.Rule == "long-running-in-locked-transaction" {
			continue
		}
		if f.Severity > worst {
			worst, rep.Impact = f.Severity, f.Impact
		}
	}
	if rep.Impact == "" && c.lock > LockNone {
		rep.Impact = ImpactMetadata
	}
	for _, f := range rep.Findings {
		if f.Severity > rep.Severity {
			rep.Severity = f.Severity
		}
	}
	st.catalog.Apply(n)
	sort.SliceStable(rep.Findings, func(i, j int) bool { return rep.Findings[i].Severity > rep.Findings[j].Severity })
	return rep
}

func hasExistingTable(c *stmtCtx) bool {
	for _, t := range c.rep.Tables {
		if !c.st.newTables[t] {
			return true
		}
	}
	// DROP INDEX only knows the index name; treat as existing.
	return len(c.rep.Tables) == 0 && c.lock > LockNone
}

func isLongRunning(c *stmtCtx) bool {
	for _, f := range c.rep.Findings {
		switch f.Impact {
		case ImpactRewrite, ImpactTableScan, ImpactIndexBuild, ImpactRowLocks:
			return true
		}
	}
	return false
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

func isZeroSetting(args []*pg.Node) bool {
	for _, a := range args {
		if ac := a.GetAConst(); ac != nil {
			if iv := ac.GetIval(); iv != nil {
				return iv.Ival == 0
			}
			if sv := ac.GetSval(); sv != nil {
				v := strings.TrimSpace(sv.Sval)
				return v == "0" || v == "0ms" || v == "0s"
			}
		}
	}
	return false
}

func kindFromNode(n *pg.Node) string {
	m := n.ProtoReflect()
	od := m.Descriptor().Oneofs().ByName("node")
	if od == nil {
		return "UNKNOWN"
	}
	fd := m.WhichOneof(od)
	if fd == nil {
		return "UNKNOWN"
	}
	name := strings.TrimSuffix(string(fd.Name()), "_stmt")
	return strings.ToUpper(strings.ReplaceAll(name, "_", " "))
}

// requireNoTx flags statements that cannot run inside a transaction block.
func (st *state) requireNoTx(c *stmtCtx, what, table string, _ bool) {
	if !st.inTx {
		return
	}
	c.rep.Findings = append(c.rep.Findings, Finding{
		Rule: "concurrently-in-transaction", Severity: SeverityCritical, Table: normTable(table), Impact: ImpactError,
		Message:    what + " cannot run inside a transaction block; the migration will fail.",
		Suggestion: "Run this statement outside BEGIN/COMMIT (disable your migration tool's transaction wrapper for this file).",
	})
}
