package analyzer

import (
	"fmt"
	"strings"

	pg "github.com/pganalyze/pg_query_go/v5"
	"google.golang.org/protobuf/proto"
)

func (st *state) ruleCreateIndex(c *stmtCtx, idx *pg.IndexStmt) {
	table := RangeVarName(idx.Relation)
	if idx.Concurrent {
		c.touch(table, LockShareUpdateExclusive)
		c.impact = ImpactOnline
		st.requireNoTx(c, "CREATE INDEX CONCURRENTLY", table, true)
		return
	}
	c.touch(table, LockShare)
	kind := "CREATE INDEX"
	if idx.Unique {
		kind = "CREATE UNIQUE INDEX"
	}
	c.add(Finding{
		Rule: "create-index-non-concurrent", Severity: SeverityCritical, Table: table, LockMode: LockShare, Impact: ImpactIndexBuild,
		Message:    kind + " without CONCURRENTLY holds a SHARE lock for the entire index build, blocking every INSERT, UPDATE and DELETE.",
		Suggestion: "Use " + kind + " CONCURRENTLY (outside a transaction block).",
	})
}

func (st *state) ruleDrop(c *stmtCtx, ds *pg.DropStmt) {
	names := dropObjectNames(ds)
	switch ds.RemoveType {
	case pg.ObjectType_OBJECT_INDEX:
		c.rep.Kind = "DROP INDEX"
		if ds.Concurrent {
			if c.lock < LockShareUpdateExclusive {
				c.lock = LockShareUpdateExclusive
			}
			st.requireNoTx(c, "DROP INDEX CONCURRENTLY", "", true)
			return
		}
		for _, n := range names {
			c.add(Finding{
				Rule: "drop-index-non-concurrent", Severity: SeverityWarning, Table: "", LockMode: LockAccessExclusive, Impact: ImpactMetadata,
				Message: fmt.Sprintf("DROP INDEX %s takes an ACCESS EXCLUSIVE lock on its table; it is fast once granted, "+
					"but while waiting for long-running queries it blocks all reads and writes queued behind it.", n),
				Suggestion: "Use DROP INDEX CONCURRENTLY (outside a transaction block).",
			})
		}
	case pg.ObjectType_OBJECT_TABLE:
		c.rep.Kind = "DROP TABLE"
		for _, n := range names {
			c.touch(n, LockAccessExclusive)
			c.add(Finding{
				Rule: "drop-table", Severity: SeverityWarning, Table: n, LockMode: LockAccessExclusive, Impact: ImpactMetadata,
				Message:    "DROP TABLE is irreversible and breaks any application version that still references " + n + ".",
				Suggestion: "Deploy code that no longer uses the table first (contract phase), then drop it in a later migration.",
			})
		}
	default:
		c.rep.Kind = "DROP " + strings.TrimPrefix(ds.RemoveType.String(), "OBJECT_")
	}
}

func dropObjectNames(ds *pg.DropStmt) []string {
	var out []string
	for _, obj := range ds.Objects {
		if l := obj.GetList(); l != nil {
			out = append(out, strings.Join(stringList(l.Items), "."))
		} else if s := obj.GetString_(); s != nil {
			out = append(out, s.Sval)
		}
	}
	return out
}

func (st *state) ruleRename(c *stmtCtx, rs *pg.RenameStmt) {
	table := RangeVarName(rs.Relation)
	switch rs.RenameType {
	case pg.ObjectType_OBJECT_COLUMN:
		c.rep.Kind = "RENAME COLUMN"
		c.touch(table, LockAccessExclusive)
		c.add(Finding{
			Rule: "rename-column", Severity: SeverityWarning, Table: table, LockMode: LockAccessExclusive, Impact: ImpactMetadata,
			Message:    fmt.Sprintf("Renaming %s.%s breaks every running application instance that still uses the old name.", table, rs.Subname),
			Suggestion: "Expand/contract: add the new column, dual-write, backfill, switch reads, then drop the old column.",
		})
	case pg.ObjectType_OBJECT_TABLE:
		c.rep.Kind = "RENAME TABLE"
		c.touch(table, LockAccessExclusive)
		c.add(Finding{
			Rule: "rename-table", Severity: SeverityWarning, Table: table, LockMode: LockAccessExclusive, Impact: ImpactMetadata,
			Message:    "Renaming " + table + " breaks every running application instance that still uses the old name.",
			Suggestion: "Rename, then create a view with the old name for backwards compatibility until all clients are migrated.",
		})
	default:
		c.rep.Kind = "RENAME"
		if table != "" {
			c.touch(table, LockAccessExclusive)
		}
	}
}

func (st *state) ruleVacuum(c *stmtCtx, vs *pg.VacuumStmt) {
	full := false
	for _, o := range vs.Options {
		if de := o.GetDefElem(); de != nil && strings.EqualFold(de.Defname, "full") {
			full = !isFalseArg(de.Arg)
		}
	}
	tables := []string{}
	for _, r := range vs.Rels {
		if vr := r.GetVacuumRelation(); vr != nil {
			tables = append(tables, RangeVarName(vr.Relation))
		}
	}
	if !vs.IsVacuumcmd {
		c.rep.Kind = "ANALYZE"
		for _, t := range tables {
			c.touch(t, LockShareUpdateExclusive)
		}
		return
	}
	c.rep.Kind = "VACUUM"
	st.requireNoTx(c, "VACUUM", "", true)
	if !full {
		for _, t := range tables {
			c.touch(t, LockShareUpdateExclusive)
		}
		return
	}
	c.rep.Kind = "VACUUM FULL"
	if len(tables) == 0 {
		tables = []string{"(all tables)"}
	}
	for _, t := range tables {
		c.touch(t, LockAccessExclusive)
		c.add(Finding{
			Rule: "vacuum-full", Severity: SeverityCritical, Table: t, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
			Message:    "VACUUM FULL rewrites the entire table under an ACCESS EXCLUSIVE lock, blocking all reads and writes.",
			Suggestion: "Use plain VACUUM, or pg_repack / pg_squeeze to reclaim space online.",
		})
	}
}

func isFalseArg(n *pg.Node) bool {
	if n == nil {
		return false
	}
	if ac := n.GetAConst(); ac != nil {
		if b := ac.GetBoolval(); b != nil {
			return !b.Boolval
		}
		if iv := ac.GetIval(); iv != nil {
			return iv.Ival == 0
		}
		if sv := ac.GetSval(); sv != nil {
			return strings.EqualFold(sv.Sval, "false") || strings.EqualFold(sv.Sval, "off")
		}
	}
	if s := n.GetString_(); s != nil {
		return strings.EqualFold(s.Sval, "false") || strings.EqualFold(s.Sval, "off")
	}
	return false
}

func (st *state) ruleReindex(c *stmtCtx, rs *pg.ReindexStmt) {
	c.rep.Kind = "REINDEX"
	concurrent := false
	for _, p := range rs.Params {
		if de := p.GetDefElem(); de != nil && strings.EqualFold(de.Defname, "concurrently") {
			concurrent = !isFalseArg(de.Arg)
		}
	}
	target := RangeVarName(rs.Relation)
	if target == "" {
		target = rs.Name
	}
	if concurrent {
		c.touch(target, LockShareUpdateExclusive)
		c.impact = ImpactOnline
		st.requireNoTx(c, "REINDEX CONCURRENTLY", target, true)
		return
	}
	c.touch(target, LockAccessExclusive)
	c.add(Finding{
		Rule: "reindex-non-concurrent", Severity: SeverityCritical, Table: target, LockMode: LockAccessExclusive, Impact: ImpactIndexBuild,
		Message:    "REINDEX without CONCURRENTLY blocks writes to the table and locks out queries that use the index for the whole rebuild.",
		Suggestion: "Use REINDEX ... CONCURRENTLY (PostgreSQL 12+).",
	})
}

func (st *state) ruleLock(c *stmtCtx, ls *pg.LockStmt) {
	c.rep.Kind = "LOCK"
	mode := LockMode(ls.Mode)
	if mode < LockAccessShare || mode > LockAccessExclusive {
		mode = LockAccessExclusive
	}
	for _, r := range ls.Relations {
		name := RangeVarName(r.GetRangeVar())
		c.touch(name, mode)
		if mode >= LockShare {
			c.add(Finding{
				Rule: "explicit-lock", Severity: SeverityWarning, Table: name, LockMode: mode, Impact: ImpactMetadata,
				Message:    "Explicit LOCK TABLE IN " + mode.String() + " MODE blocks: " + strings.Join(BlockedOperations(mode), ", ") + " until the transaction ends.",
				Suggestion: "Keep the transaction as short as possible and set lock_timeout.",
			})
		}
	}
}

func (st *state) ruleDo(c *stmtCtx, ds *pg.DoStmt) {
	body := ""
	for _, a := range ds.Args {
		if de := a.GetDefElem(); de != nil && de.Defname == "as" {
			if s := de.Arg.GetString_(); s != nil {
				body = s.Sval
			}
		}
	}
	up := strings.ToUpper(body)
	if strings.Contains(up, "LOOP") && strings.Contains(up, "COMMIT") {
		// A loop that commits between iterations is the canonical batched
		// backfill; locks are released at every COMMIT.
		return
	}
	c.add(Finding{
		Rule: "opaque-do-block", Severity: SeverityWarning, Impact: ImpactMetadata,
		Message:    "DO blocks cannot be analysed statically; everything inside runs in a single transaction unless it COMMITs.",
		Suggestion: "Review the block manually; batch large changes in a loop that COMMITs between batches.",
	})
}

// ruleDML handles UPDATE/DELETE batching heuristics.
func (st *state) ruleDML(c *stmtCtx, verb, table string, where *pg.Node, hasJoin bool) {
	c.touch(table, LockRowExclusive)
	if where == nil {
		c.add(Finding{
			Rule: strings.ToLower(verb) + "-without-where", Severity: SeverityCritical, Table: table, LockMode: LockRowExclusive, Impact: ImpactRowLocks,
			Message: verb + " without WHERE touches every row in one transaction: it row-locks the whole table " +
				"(blocking concurrent UPDATE/DELETE/SELECT FOR UPDATE), generates WAL spikes, replication lag and bloat.",
			Suggestion: "Batch by primary key range and COMMIT between batches.",
		})
		return
	}
	switch classifyWhere(where, st.pkOf(table)) {
	case whereBatched, wherePoint:
		c.impact = ImpactBounded
		return
	}
	msg := verb + " with a non-batched WHERE clause may touch an unbounded number of rows in one transaction."
	if hasJoin {
		msg = verb + " joined against another relation may touch an unbounded number of rows in one transaction."
	}
	c.add(Finding{
		Rule: "unbatched-" + strings.ToLower(verb), Severity: SeverityWarning, Table: table, LockMode: LockRowExclusive, Impact: ImpactRowLocks,
		Message:    msg,
		Suggestion: "Verify the affected row count; if large, batch by primary key range and COMMIT between batches.",
	})
}

func (st *state) pkOf(table string) []string {
	if t := st.catalog.Table(table); t != nil && len(t.PrimaryKey) > 0 {
		return t.PrimaryKey
	}
	return []string{"id"}
}

type whereClass int

const (
	whereUnbounded whereClass = iota
	wherePoint
	whereBatched
)

// classifyWhere recognises bounded predicates among the top-level AND
// conjuncts: a primary-key point lookup (= / IN list), a key range (BETWEEN, or
// lower and upper bounds on the same column) or a LIMITed sub-select. Anything
// under OR proves nothing.
func classifyWhere(where *pg.Node, pk []string) whereClass {
	lower, upper := map[string]bool{}, map[string]bool{}
	result := whereUnbounded
	for _, conj := range andConjuncts(where) {
		if conj.GetSubLink() != nil || conj.GetAExpr() != nil {
			limited := false
			Walk(conj, func(m proto.Message) bool {
				if sel, ok := m.(*pg.SelectStmt); ok && sel.LimitCount != nil {
					limited = true
				}
				return !limited
			})
			if limited && conj.GetBoolExpr() == nil {
				return whereBatched
			}
		}
		v := conj.GetAExpr()
		if v == nil {
			continue
		}
		col := columnName(v.Lexpr)
		switch v.Kind {
		case pg.A_Expr_Kind_AEXPR_BETWEEN:
			if col != "" {
				return whereBatched
			}
		case pg.A_Expr_Kind_AEXPR_OP:
			op := strings.Join(stringList(v.Name), "")
			switch op {
			case ">", ">=":
				if col != "" && isConstish(v.Rexpr) {
					lower[col] = true
				}
			case "<", "<=":
				if col != "" && isConstish(v.Rexpr) {
					upper[col] = true
				}
			case "=":
				if isColumn(v.Lexpr, pk) && isConstish(v.Rexpr) || isColumn(v.Rexpr, pk) && isConstish(v.Lexpr) {
					result = wherePoint
				}
			}
		case pg.A_Expr_Kind_AEXPR_IN:
			if isColumn(v.Lexpr, pk) {
				if l := v.Rexpr.GetList(); l != nil && len(l.Items) <= 1000 {
					result = wherePoint
				}
			}
		}
	}
	for c := range lower {
		if upper[c] {
			return whereBatched
		}
	}
	return result
}

// andConjuncts flattens nested AND expressions.
func andConjuncts(n *pg.Node) []*pg.Node {
	if be := n.GetBoolExpr(); be != nil && be.Boolop == pg.BoolExprType_AND_EXPR {
		var out []*pg.Node
		for _, a := range be.Args {
			out = append(out, andConjuncts(a)...)
		}
		return out
	}
	return []*pg.Node{n}
}

func columnName(n *pg.Node) string {
	cr := n.GetColumnRef()
	if cr == nil || len(cr.Fields) == 0 {
		return ""
	}
	if s := cr.Fields[len(cr.Fields)-1].GetString_(); s != nil {
		return s.Sval
	}
	return ""
}

func isColumn(n *pg.Node, names []string) bool {
	cr := n.GetColumnRef()
	if cr == nil || len(cr.Fields) == 0 {
		return false
	}
	last := cr.Fields[len(cr.Fields)-1].GetString_()
	return last != nil && contains(names, last.Sval)
}

func isConstish(n *pg.Node) bool {
	if n == nil {
		return false
	}
	if n.GetAConst() != nil || n.GetParamRef() != nil {
		return true
	}
	if tc := n.GetTypeCast(); tc != nil {
		return isConstish(tc.Arg)
	}
	return false
}
