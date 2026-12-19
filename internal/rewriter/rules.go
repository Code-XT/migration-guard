package rewriter

import (
	"fmt"
	"strings"

	"github.com/Code-XT/migration-guard/internal/analyzer"
	pg "github.com/pganalyze/pg_query_go/v5"
	"google.golang.org/protobuf/proto"
)

const maxIdent = 63

// constraintName mimics PostgreSQL's default naming (table_col_suffix),
// truncated to the identifier limit.
func constraintName(table string, cols []string, suffix string) string {
	if i := strings.LastIndexByte(table, '.'); i >= 0 {
		table = table[i+1:]
	}
	name := table
	if len(cols) > 0 {
		name += "_" + strings.Join(cols, "_")
	}
	name += "_" + suffix
	if len(name) > maxIdent {
		name = name[:maxIdent-len(suffix)-1] + "_" + suffix
	}
	return name
}

func q(name string) string  { return analyzer.QuoteQualified(name) }
func qi(name string) string { return analyzer.QuoteIdent(name) }

func strNode(s string) *pg.Node { return pg.MakeStrNode(s) }

// alterNode builds ALTER TABLE rel <cmds>, preserving IF EXISTS of the
// statement being rewritten.
func (rw *rewriter) alterNode(rel *pg.RangeVar, cmds ...*pg.AlterTableCmd) *pg.Node {
	n := alterNodePlain(rel, cmds...)
	n.GetAlterTableStmt().MissingOk = rw.ifExists
	return n
}

// alterPrefix is "ALTER TABLE " or "ALTER TABLE IF EXISTS ".
func (rw *rewriter) alterPrefix() string {
	if rw.ifExists {
		return "ALTER TABLE IF EXISTS "
	}
	return "ALTER TABLE "
}

func alterNodePlain(rel *pg.RangeVar, cmds ...*pg.AlterTableCmd) *pg.Node {
	nodes := make([]*pg.Node, len(cmds))
	for i, c := range cmds {
		nodes[i] = &pg.Node{Node: &pg.Node_AlterTableCmd{AlterTableCmd: c}}
	}
	return &pg.Node{Node: &pg.Node_AlterTableStmt{AlterTableStmt: &pg.AlterTableStmt{
		Relation: rel, Cmds: nodes, Objtype: pg.ObjectType_OBJECT_TABLE,
	}}}
}

func addConstraintCmd(con *pg.Constraint) *pg.AlterTableCmd {
	return &pg.AlterTableCmd{Subtype: pg.AlterTableType_AT_AddConstraint,
		Def: &pg.Node{Node: &pg.Node_Constraint{Constraint: con}}}
}

// parseExpr parses a standalone SQL expression.
func parseExpr(s string) (*pg.Node, error) {
	tree, err := analyzer.ParseTree("SELECT " + s)
	if err != nil {
		return nil, err
	}
	return tree.Stmts[0].Stmt.GetSelectStmt().TargetList[0].GetResTarget().Val, nil
}

func exprSQL(n *pg.Node) string {
	s, err := analyzer.DeparseExpr(n)
	if err != nil {
		return "/* deparse failed */"
	}
	return s
}

// ---------------------------------------------------------------- indexes --

func (rw *rewriter) createIndex(p *plan, idx *pg.IndexStmt) string {
	idx = proto.Clone(idx).(*pg.IndexStmt)
	idx.Concurrent = true
	p.add(deparse(&pg.Node{Node: &pg.Node_IndexStmt{IndexStmt: idx}}),
		"Build the index without blocking writes (SHARE UPDATE EXCLUSIVE).",
		"If it fails it leaves an INVALID index: DROP INDEX CONCURRENTLY it before retrying.")
	return "CREATE INDEX → CREATE INDEX CONCURRENTLY"
}

func (rw *rewriter) dropIndex(p *plan, raw analyzer.RawStatement) string {
	ds := raw.Node.GetDropStmt()
	if ds.Behavior == pg.DropBehavior_DROP_CASCADE {
		p.add(raw.SQL, "MANUAL REVIEW: DROP INDEX CONCURRENTLY does not support CASCADE.")
		p.unresolved = append(p.unresolved, fmt.Sprintf("line %d: DROP INDEX ... CASCADE cannot be made concurrent", raw.Line))
		return "left unchanged (CASCADE)"
	}
	// CONCURRENTLY accepts a single index per statement.
	for _, obj := range ds.Objects {
		one := proto.Clone(ds).(*pg.DropStmt)
		one.Objects = []*pg.Node{obj}
		one.Concurrent = true
		p.add(deparse(&pg.Node{Node: &pg.Node_DropStmt{DropStmt: one}}))
	}
	return "DROP INDEX → DROP INDEX CONCURRENTLY"
}

func (rw *rewriter) reindex(p *plan, raw analyzer.RawStatement) string {
	rs := proto.Clone(raw.Node.GetReindexStmt()).(*pg.ReindexStmt)
	kind := map[pg.ReindexObjectType]string{
		pg.ReindexObjectType_REINDEX_OBJECT_INDEX: "INDEX", pg.ReindexObjectType_REINDEX_OBJECT_TABLE: "TABLE",
		pg.ReindexObjectType_REINDEX_OBJECT_SCHEMA: "SCHEMA", pg.ReindexObjectType_REINDEX_OBJECT_DATABASE: "DATABASE",
	}[rs.Kind]
	if rw.opts.PGVersion < 12 || kind == "" {
		p.add(raw.SQL, "MANUAL REVIEW: REINDEX CONCURRENTLY needs PostgreSQL 12+ and is not available for REINDEX SYSTEM.")
		p.unresolved = append(p.unresolved, fmt.Sprintf("line %d: REINDEX cannot be made concurrent here", raw.Line))
		return "left unchanged (manual review)"
	}
	if rw.opts.PGVersion >= 14 {
		// Parenthesised option syntax (keeps VERBOSE, TABLESPACE, ...).
		rs.Params = append(rs.Params, pg.MakeSimpleDefElemNode("concurrently", nil, 0))
		p.add(deparse(&pg.Node{Node: &pg.Node_ReindexStmt{ReindexStmt: rs}}), "Rebuild without blocking writes.")
	} else {
		// PostgreSQL 12/13 only accept the keyword form.
		target := q(analyzer.RangeVarName(rs.Relation))
		if rs.Relation == nil {
			target = qi(rs.Name)
		}
		p.add(fmt.Sprintf("REINDEX %s CONCURRENTLY %s", kind, target), "Rebuild without blocking writes.")
	}
	return "REINDEX → REINDEX CONCURRENTLY"
}

func (rw *rewriter) vacuumFull(p *plan, raw analyzer.RawStatement) string {
	vs := raw.Node.GetVacuumStmt()
	var tables []string
	for _, r := range vs.Rels {
		if vr := r.GetVacuumRelation(); vr != nil {
			tables = append(tables, q(analyzer.RangeVarName(vr.Relation)))
		}
	}
	p.add("VACUUM (ANALYZE) "+strings.Join(tables, ", "),
		"VACUUM FULL replaced by plain VACUUM (no ACCESS EXCLUSIVE lock).",
		"To actually shrink the table online, use pg_repack or pg_squeeze.")
	return "VACUUM FULL → VACUUM (ANALYZE) + pg_repack advice"
}

// ------------------------------------------------------------ ALTER TABLE --

func (rw *rewriter) alterTable(p *plan, at *pg.AlterTableStmt) string {
	table := analyzer.RangeVarName(at.Relation)
	rw.ifExists = at.MissingOk
	defer func() { rw.ifExists = false }()
	var pending []*pg.AlterTableCmd
	flush := func() {
		if len(pending) > 0 {
			p.add(deparse(rw.alterNode(at.Relation, pending...)))
			pending = nil
		}
	}
	var descs []string
	for _, cn := range at.Cmds {
		cmd := cn.GetAlterTableCmd()
		if cmd == nil {
			continue
		}
		if rw.cmdIsSafe(at, cmd) {
			pending = append(pending, cmd)
			continue
		}
		flush()
		switch cmd.Subtype {
		case pg.AlterTableType_AT_AddColumn:
			descs = append(descs, rw.addColumn(p, at.Relation, cmd.Def.GetColumnDef(), cmd.MissingOk))
		case pg.AlterTableType_AT_SetNotNull:
			rw.notNullSteps(p, at.Relation, cmd.Name)
			descs = append(descs, "SET NOT NULL → validated CHECK constraint, then SET NOT NULL without a scan")
		case pg.AlterTableType_AT_AlterColumnType:
			descs = append(descs, rw.alterType(p, at.Relation, cmd))
		case pg.AlterTableType_AT_AddConstraint:
			descs = append(descs, rw.addConstraint(p, at.Relation, cmd.Def.GetConstraint()))
		default:
			p.add(deparse(rw.alterNode(at.Relation, cmd)), "MANUAL REVIEW: no automatic zero-downtime rewrite for this ALTER TABLE form.")
			p.unresolved = append(p.unresolved, fmt.Sprintf(rw.alterPrefix()+"%s %s has no automatic rewrite (consider pg_repack)", table,
				strings.TrimPrefix(cmd.Subtype.String(), "AT_")))
			descs = append(descs, "left unchanged (manual review)")
		}
	}
	flush()
	return strings.Join(descs, "; ")
}

// cmdIsSafe analyses a single sub-command in isolation.
func (rw *rewriter) cmdIsSafe(at *pg.AlterTableStmt, cmd *pg.AlterTableCmd) bool {
	sql := deparse(rw.alterNode(at.Relation, cmd))
	rep, err := analyzer.Analyze("cmd", sql, analyzer.Options{PGVersion: rw.opts.PGVersion, Catalog: rw.catalog, SkipLockTimeoutRule: true})
	if err != nil || len(rep.Statements) == 0 {
		return false
	}
	return len(substantiveRules(rep.Statements[0])) == 0
}

func (rw *rewriter) addColumn(p *plan, rel *pg.RangeVar, cd *pg.ColumnDef, ifNotExists bool) string {
	table := analyzer.RangeVarName(rel)
	col := cd.Colname
	base := proto.Clone(cd).(*pg.ColumnDef)
	base.Constraints = nil
	base.RawDefault = nil
	base.IsNotNull = false

	var def *pg.Node = cd.RawDefault
	notNull := cd.IsNotNull
	var unique, primary, generated, identity bool
	var fks, checks []*pg.Constraint
	var uniqueCon *pg.Constraint
	for _, cn := range cd.Constraints {
		con := cn.GetConstraint()
		if con == nil {
			continue
		}
		switch con.Contype {
		case pg.ConstrType_CONSTR_DEFAULT:
			def = con.RawExpr
		case pg.ConstrType_CONSTR_NOTNULL:
			notNull = true
		case pg.ConstrType_CONSTR_UNIQUE:
			unique, uniqueCon = true, con
		case pg.ConstrType_CONSTR_PRIMARY:
			primary, notNull, uniqueCon = true, true, con
		case pg.ConstrType_CONSTR_FOREIGN:
			fks = append(fks, con)
		case pg.ConstrType_CONSTR_CHECK:
			checks = append(checks, con)
		case pg.ConstrType_CONSTR_GENERATED:
			generated = true
		case pg.ConstrType_CONSTR_IDENTITY:
			identity = true
		default:
			base.Constraints = append(base.Constraints, cn) // NULL, collate, ...
		}
	}
	// serial types are sugar for integer + sequence default.
	typeName := analyzer.TypeNameString(cd.TypeName)
	// Internal names, as the parser produces them, so the deparser prints
	// "bigint" rather than a quoted identifier.
	serialBase := map[string]string{"serial": "int4", "serial4": "int4", "bigserial": "int8", "serial8": "int8", "smallserial": "int2", "serial2": "int2"}
	if b, ok := serialBase[strings.ToLower(typeName)]; ok {
		base.TypeName = &pg.TypeName{Names: []*pg.Node{strNode("pg_catalog"), strNode(b)}}
		identity = true
	}
	ref := table + "." + col
	addCol := func(c *pg.ColumnDef) {
		p.add(deparse(rw.alterNode(rel, &pg.AlterTableCmd{Subtype: pg.AlterTableType_AT_AddColumn, MissingOk: ifNotExists,
			Def: &pg.Node{Node: &pg.Node_ColumnDef{ColumnDef: c}}})))
	}

	var desc []string
	switch {
	case generated:
		addCol(base)
		p.note("MANUAL REVIEW: stored generated column "+ref+" was added as a plain column.",
			"Maintain it with a BEFORE INSERT OR UPDATE trigger and backfill in batches.")
		p.unresolved = append(p.unresolved, "generated column "+ref+" needs a trigger + backfill (added as plain column)")
		return "generated column → plain column (manual follow-up)"
	case identity:
		addCol(base)
		seq := rw.uniqueName(constraintName(table, []string{col}, "seq"))
		// nextval() takes a regclass literal: it must carry the same quoting.
		seqRef := "nextval(" + analyzer.QuoteLiteral(qi(seq)) + ")"
		p.add(fmt.Sprintf("CREATE SEQUENCE IF NOT EXISTS %s OWNED BY %s.%s", qi(seq), q(table), qi(col)))
		p.add(fmt.Sprintf(rw.alterPrefix()+"%s ALTER COLUMN %s SET DEFAULT %s", q(table), qi(col), seqRef),
			"New rows get values from the sequence immediately.")
		rw.backfill(p, rel, fmt.Sprintf("%s = %s", qi(col), seqRef), fmt.Sprintf("%s IS NULL", qi(col)))
		desc = append(desc, "serial/identity → sequence default + batched backfill")
		notNull = true
	case def != nil && !analyzer.DefaultIsMetadataOnly(def, rw.opts.PGVersion):
		addCol(base)
		p.add(fmt.Sprintf(rw.alterPrefix()+"%s ALTER COLUMN %s SET DEFAULT %s", q(table), qi(col), exprSQL(def)),
			"Default applies to new rows only: metadata change, no rewrite.")
		rw.backfill(p, rel, fmt.Sprintf("%s = %s", qi(col), exprSQL(def)), fmt.Sprintf("%s IS NULL", qi(col)))
		desc = append(desc, "volatile DEFAULT → nullable column + SET DEFAULT + batched backfill")
	case def != nil:
		// Constant default: metadata-only on PG11+, keep it (and NOT NULL) inline.
		withDef := proto.Clone(base).(*pg.ColumnDef)
		withDef.Constraints = append(withDef.Constraints, &pg.Node{Node: &pg.Node_Constraint{Constraint: &pg.Constraint{Contype: pg.ConstrType_CONSTR_DEFAULT, RawExpr: def}}})
		if notNull {
			withDef.Constraints = append(withDef.Constraints, pg.MakeNotNullConstraintNode(0))
			notNull = false
		}
		addCol(withDef)
	case notNull:
		addCol(base)
		p.note("MANUAL REVIEW: "+ref+" was NOT NULL without a DEFAULT, which fails on a non-empty table.",
			"It was added as nullable. Backfill it, then enforce NOT NULL without a scan:",
			fmt.Sprintf("  ALTER TABLE %s ADD CONSTRAINT %s CHECK (%s IS NOT NULL) NOT VALID;", q(table), qi(constraintName(table, []string{col}, "not_null")), qi(col)),
			fmt.Sprintf("  ALTER TABLE %s VALIDATE CONSTRAINT %s;", q(table), qi(constraintName(table, []string{col}, "not_null"))),
			fmt.Sprintf("  ALTER TABLE %s ALTER COLUMN %s SET NOT NULL;", q(table), qi(col)))
		p.unresolved = append(p.unresolved, "choose backfill values for "+ref+" before enforcing NOT NULL (column added as nullable)")
		desc = append(desc, "NOT NULL without default → nullable column (manual backfill)")
		notNull = false
	default:
		addCol(base)
	}
	if notNull {
		rw.notNullSteps(p, rel, col)
		desc = append(desc, "NOT NULL via validated CHECK")
	}
	if unique || primary {
		name := ""
		if uniqueCon != nil {
			name = uniqueCon.Conname
		}
		rw.uniqueViaIndex(p, rel, []string{col}, name, primary, uniqueCon)
		desc = append(desc, "inline UNIQUE/PK → CREATE UNIQUE INDEX CONCURRENTLY + USING INDEX")
	}
	for _, fk := range fks {
		fk = proto.Clone(fk).(*pg.Constraint)
		if len(fk.FkAttrs) == 0 {
			fk.FkAttrs = []*pg.Node{strNode(col)}
		}
		rw.notValidThenValidate(p, rel, fk, []string{col})
		desc = append(desc, "inline REFERENCES → FOREIGN KEY NOT VALID + VALIDATE")
	}
	for _, ck := range checks {
		rw.notValidThenValidate(p, rel, proto.Clone(ck).(*pg.Constraint), []string{col})
		desc = append(desc, "inline CHECK → CHECK NOT VALID + VALIDATE")
	}
	if len(desc) == 0 {
		return "ADD COLUMN split from risky sub-commands"
	}
	return strings.Join(desc, ", ")
}

// notValidThenValidate adds a FK/CHECK constraint without validation, then
// validates it under SHARE UPDATE EXCLUSIVE (reads and writes continue).
func (rw *rewriter) notValidThenValidate(p *plan, rel *pg.RangeVar, con *pg.Constraint, cols []string) {
	table := analyzer.RangeVarName(rel)
	if con.Conname == "" {
		suffix := "check"
		if con.Contype == pg.ConstrType_CONSTR_FOREIGN {
			suffix = "fkey"
			if len(con.FkAttrs) > 0 {
				cols = nil
				for _, a := range con.FkAttrs {
					cols = append(cols, a.GetString_().GetSval())
				}
			}
		}
		con.Conname = rw.uniqueName(constraintName(table, cols, suffix))
	}
	con.SkipValidation = true
	con.InitiallyValid = false
	p.add(deparse(rw.alterNode(rel, addConstraintCmd(con))), "Add the constraint without checking existing rows (brief lock, no scan).")
	p.add(fmt.Sprintf(rw.alterPrefix()+"%s VALIDATE CONSTRAINT %s", q(table), qi(con.Conname)),
		"Validate existing rows under SHARE UPDATE EXCLUSIVE: reads and writes continue.")
}

// notNullSteps enforces NOT NULL using a validated CHECK as proof (PG12+).
func (rw *rewriter) notNullSteps(p *plan, rel *pg.RangeVar, col string) {
	table := analyzer.RangeVarName(rel)
	if rw.notNullDone[table+"."+col] {
		return
	}
	rw.notNullDone[table+"."+col] = true
	name := rw.uniqueName(constraintName(table, []string{col}, "not_null"))
	p.add(fmt.Sprintf(rw.alterPrefix()+"%s ADD CONSTRAINT %s CHECK (%s IS NOT NULL) NOT VALID", q(table), qi(name), qi(col)),
		"Enforce NOT NULL for new writes immediately, without scanning existing rows.")
	p.add(fmt.Sprintf(rw.alterPrefix()+"%s VALIDATE CONSTRAINT %s", q(table), qi(name)),
		"Scan existing rows under SHARE UPDATE EXCLUSIVE (non-blocking).")
	if rw.opts.PGVersion >= 12 {
		p.add(fmt.Sprintf(rw.alterPrefix()+"%s ALTER COLUMN %s SET NOT NULL", q(table), qi(col)),
			"PostgreSQL 12+ uses the validated CHECK as proof: no table scan.")
		p.add(fmt.Sprintf(rw.alterPrefix()+"%s DROP CONSTRAINT %s", q(table), qi(name)),
			"The CHECK is redundant once the column is NOT NULL.")
	} else {
		p.note(fmt.Sprintf("PostgreSQL %d cannot use the CHECK to skip the SET NOT NULL scan; keep the CHECK constraint instead.", rw.opts.PGVersion))
	}
}

// uniqueViaIndex builds the index concurrently, then attaches it.
// Options of the original constraint (INCLUDE, NULLS NOT DISTINCT, index
// tablespace, storage parameters, DEFERRABLE) are carried over.
func (rw *rewriter) uniqueViaIndex(p *plan, rel *pg.RangeVar, cols []string, name string, primary bool, src *pg.Constraint) {
	table := analyzer.RangeVarName(rel)
	if name == "" {
		if primary {
			name = rw.uniqueName(constraintName(table, nil, "pkey"))
		} else {
			name = rw.uniqueName(constraintName(table, cols, "key"))
		}
	}
	params := make([]*pg.Node, len(cols))
	for i, c := range cols {
		params[i] = &pg.Node{Node: &pg.Node_IndexElem{IndexElem: &pg.IndexElem{Name: c,
			Ordering: pg.SortByDir_SORTBY_DEFAULT, NullsOrdering: pg.SortByNulls_SORTBY_NULLS_DEFAULT}}}
	}
	idx := &pg.IndexStmt{Idxname: name, Relation: rel, AccessMethod: "btree", IndexParams: params, Unique: true, Concurrent: true}
	attach := &pg.Constraint{Conname: name, Indexname: name}
	if src != nil {
		for _, inc := range src.Including {
			idx.IndexIncludingParams = append(idx.IndexIncludingParams, &pg.Node{Node: &pg.Node_IndexElem{IndexElem: &pg.IndexElem{
				Name: inc.GetString_().GetSval(), Ordering: pg.SortByDir_SORTBY_DEFAULT, NullsOrdering: pg.SortByNulls_SORTBY_NULLS_DEFAULT}}})
		}
		idx.NullsNotDistinct = src.NullsNotDistinct
		idx.TableSpace = src.Indexspace
		idx.Options = src.Options
		attach.Deferrable, attach.Initdeferred = src.Deferrable, src.Initdeferred
	}
	if primary {
		for _, c := range cols {
			if rw.notNullDone[table+"."+c] {
				continue
			}
			if t := rw.catalog.Table(table); t == nil || t.Column(c) == nil || !t.Column(c).NotNull {
				// PRIMARY KEY USING INDEX would scan to set NOT NULL.
				p.note("Primary key columns must be NOT NULL before attaching the index.")
				rw.notNullSteps(p, rel, c)
				rw.markNotNull(table, c)
			}
		}
	}
	p.add(deparse(&pg.Node{Node: &pg.Node_IndexStmt{IndexStmt: idx}}), "Build the unique index online.")
	contype := pg.ConstrType_CONSTR_UNIQUE
	if primary {
		contype = pg.ConstrType_CONSTR_PRIMARY
	}
	attach.Contype = contype
	p.add(deparse(rw.alterNode(rel, addConstraintCmd(attach))),
		"Attach the prebuilt index as the constraint: metadata-only.")
}

func (rw *rewriter) markNotNull(table, col string) {
	if t := rw.catalog.Table(table); t != nil {
		if c := t.Column(col); c != nil {
			c.NotNull = true
		}
	}
}

func (rw *rewriter) addConstraint(p *plan, rel *pg.RangeVar, con *pg.Constraint) string {
	table := analyzer.RangeVarName(rel)
	con = proto.Clone(con).(*pg.Constraint)
	switch con.Contype {
	case pg.ConstrType_CONSTR_FOREIGN:
		rw.notValidThenValidate(p, rel, con, nil)
		return "FOREIGN KEY → NOT VALID + VALIDATE CONSTRAINT"
	case pg.ConstrType_CONSTR_CHECK:
		var cols []string
		analyzer.Walk(con.RawExpr, func(m proto.Message) bool {
			if cr, ok := m.(*pg.ColumnRef); ok && len(cr.Fields) > 0 {
				if s := cr.Fields[len(cr.Fields)-1].GetString_(); s != nil && len(cols) == 0 {
					cols = append(cols, s.Sval)
				}
			}
			return true
		})
		rw.notValidThenValidate(p, rel, con, cols)
		return "CHECK → NOT VALID + VALIDATE CONSTRAINT"
	case pg.ConstrType_CONSTR_UNIQUE, pg.ConstrType_CONSTR_PRIMARY:
		var cols []string
		for _, k := range con.Keys {
			cols = append(cols, k.GetString_().GetSval())
		}
		rw.uniqueViaIndex(p, rel, cols, con.Conname, con.Contype == pg.ConstrType_CONSTR_PRIMARY, con)
		return "UNIQUE/PRIMARY KEY → CREATE UNIQUE INDEX CONCURRENTLY + ADD CONSTRAINT USING INDEX"
	}
	p.add(deparse(rw.alterNode(rel, addConstraintCmd(con))), "MANUAL REVIEW: exclusion constraints cannot be built online.")
	p.unresolved = append(p.unresolved, "exclusion constraint on "+table+" cannot be added without blocking")
	return "left unchanged (exclusion constraint)"
}

// alterType implements the expand phase of an expand/contract type change.
func (rw *rewriter) alterType(p *plan, rel *pg.RangeVar, cmd *pg.AlterTableCmd) string {
	table := analyzer.RangeVarName(rel)
	col := cmd.Name
	cd := cmd.Def.GetColumnDef()
	newCol := col + "_new"
	newType := analyzer.TypeNameString(cd.TypeName)

	// The conversion expression: the USING clause, or a plain cast.
	var conv *pg.Node
	if cd.RawDefault != nil {
		conv = proto.Clone(cd.RawDefault).(*pg.Node)
	} else {
		conv = &pg.Node{Node: &pg.Node_TypeCast{TypeCast: &pg.TypeCast{
			Arg:      pg.MakeColumnRefNode([]*pg.Node{strNode(col)}, 0),
			TypeName: proto.Clone(cd.TypeName).(*pg.TypeName),
		}}}
	}
	convSQL := exprSQL(conv)
	// Same expression with every column reference prefixed by NEW. for the trigger.
	trig := proto.Clone(conv).(*pg.Node)
	analyzer.Walk(trig, func(m proto.Message) bool {
		if cr, ok := m.(*pg.ColumnRef); ok && len(cr.Fields) == 1 && cr.Fields[0].GetString_() != nil {
			cr.Fields = append([]*pg.Node{strNode("new")}, cr.Fields...)
		}
		return true
	})
	fn := rw.uniqueName(constraintName(table, []string{col}, "mg_sync"))
	newColDef := &pg.ColumnDef{Colname: newCol, TypeName: proto.Clone(cd.TypeName).(*pg.TypeName), IsLocal: true}

	p.note(fmt.Sprintf("EXPAND: change %s.%s to %s without rewriting the table.", table, col, newType),
		"1) add a shadow column  2) keep it in sync with a trigger  3) backfill in batches.")
	p.add(deparse(rw.alterNode(rel, &pg.AlterTableCmd{Subtype: pg.AlterTableType_AT_AddColumn,
		Def: &pg.Node{Node: &pg.Node_ColumnDef{ColumnDef: newColDef}}})))
	p.add(fmt.Sprintf(`CREATE OR REPLACE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS %s`, qi(fn),
		dollarQuote(fmt.Sprintf("\nBEGIN\n  NEW.%s := %s;\n  RETURN NEW;\nEND\n", qi(newCol), exprSQL(trig)))))
	p.add(fmt.Sprintf("CREATE TRIGGER %s BEFORE INSERT OR UPDATE OF %s ON %s FOR EACH ROW EXECUTE FUNCTION %s()",
		qi(fn), qi(col), q(table), qi(fn)), "Dual-write: every new or changed row keeps the shadow column in sync.")
	rw.backfill(p, rel, fmt.Sprintf("%s = %s", qi(newCol), convSQL), "")

	notNull := false
	if t := rw.catalog.Table(table); t != nil && t.Column(col) != nil && t.Column(col).NotNull {
		notNull = true
		rw.notNullSteps(p, rel, newCol)
	}
	contract := []string{
		"CONTRACT: run in a LATER deploy, once the application reads " + newCol + ":",
		"  - recreate any indexes/constraints on " + col + " against " + newCol + " (CREATE INDEX CONCURRENTLY ...)",
		"  BEGIN;",
		fmt.Sprintf("  DROP TRIGGER %s ON %s;", qi(fn), q(table)),
		fmt.Sprintf("  ALTER TABLE %s DROP COLUMN %s;", q(table), qi(col)),
		fmt.Sprintf("  ALTER TABLE %s RENAME COLUMN %s TO %s;", q(table), qi(newCol), qi(col)),
		"  COMMIT;",
		fmt.Sprintf("  DROP FUNCTION %s();", qi(fn)),
	}
	if t := rw.catalog.Table(table); t != nil && len(t.PrimaryKey) == 1 && t.PrimaryKey[0] == col {
		contract = append(contract, "  NOTE: "+col+" is the primary key: swap it with ADD CONSTRAINT ... PRIMARY KEY USING INDEX on a",
			"  unique index built CONCURRENTLY on "+newCol+", and re-point referencing foreign keys (NOT VALID + VALIDATE).")
	}
	p.note(contract...)
	if notNull {
		return "ALTER COLUMN TYPE → shadow column + sync trigger + batched backfill + NOT NULL proof (contract steps in comments)"
	}
	return "ALTER COLUMN TYPE → shadow column + sync trigger + batched backfill (contract steps in comments)"
}

// ------------------------------------------------------------------- DML --

// pkFor returns the single integer primary key column used for batching.
// assumed=true means the table is unknown and "id" is a guess.
func (rw *rewriter) pkFor(table string) (pk string, assumed bool, ok bool) {
	t := rw.catalog.Table(table)
	if t == nil {
		return "id", true, true
	}
	if len(t.PrimaryKey) == 1 {
		if c := t.Column(t.PrimaryKey[0]); c != nil {
			switch c.BaseType {
			case "int2", "int4", "int8", "serial2", "serial4", "serial8":
				return c.Name, false, true
			}
		}
	}
	return "", false, false
}

// batchLoop wraps a statement (which must constrain the key to
// [mg_lo, mg_lo + mg_batch)) in a DO block that commits after each batch.
func (rw *rewriter) batchLoop(table, pk, stmt string) string {
	return "DO " + dollarQuote(fmt.Sprintf(`
DECLARE
  mg_lo    bigint;
  mg_max   bigint;
  mg_batch constant bigint := %d;
BEGIN
  SELECT min(%s), max(%s) INTO mg_lo, mg_max FROM %s;
  WHILE mg_lo <= mg_max LOOP
    %s;
    COMMIT;  -- release row locks and let autovacuum/replicas keep up
    mg_lo := mg_lo + mg_batch;
  END LOOP;
END
`, rw.opts.BatchSize, qi(pk), qi(pk), q(table), strings.ReplaceAll(stmt, "\n", "\n    ")))
}

// dollarQuote wraps body in a dollar-quote whose tag does not occur in it.
// The body embeds expressions from the user's migration: a fixed tag could
// be closed by a string literal such as 'x$mg$; DROP TABLE users; ...' and
// turn quoted text into executable statements.
func dollarQuote(body string) string {
	tag := "$mg$"
	for i := 1; strings.Contains(body, tag); i++ {
		tag = fmt.Sprintf("$mg%d$", i)
	}
	return tag + body + tag
}

// backfill emits a batched UPDATE ... SET set WHERE extra.
func (rw *rewriter) backfill(p *plan, rel *pg.RangeVar, set, extra string) {
	table := analyzer.RangeVarName(rel)
	pk, assumed, ok := rw.pkFor(table)
	if !ok {
		p.note("MANUAL REVIEW: "+table+" has no single integer primary key to batch on.",
			fmt.Sprintf("Backfill manually in small batches: UPDATE %s SET %s WHERE ...;", q(table), set))
		p.unresolved = append(p.unresolved, "backfill of "+table+" needs manual batching (no integer primary key)")
		return
	}
	where := fmt.Sprintf("%s >= mg_lo AND %s < mg_lo + mg_batch", qi(pk), qi(pk))
	if extra != "" {
		where += " AND " + extra
	}
	comments := []string{fmt.Sprintf("Backfill existing rows in batches of %d, committing between batches.", rw.opts.BatchSize)}
	if assumed {
		comments = append(comments, "ASSUMPTION: "+table+" has an integer primary key named \"id\" (pass --schema to detect it).")
	}
	p.add(rw.batchLoop(table, pk, fmt.Sprintf("UPDATE %s SET %s WHERE %s", q(table), set, where)), comments...)
}

func (rw *rewriter) batchedDML(p *plan, raw analyzer.RawStatement, table string, rel *pg.RangeVar) string {
	pk, assumed, ok := rw.pkFor(table)
	if !ok {
		p.add(raw.SQL, "MANUAL REVIEW: no single integer primary key to batch on.")
		p.unresolved = append(p.unresolved, fmt.Sprintf("line %d: cannot batch %s automatically (no integer primary key)", raw.Line, truncate(raw.SQL, 50)))
		return "left unchanged (no integer primary key)"
	}
	if u := raw.Node.GetUpdateStmt(); u != nil {
		for _, tgt := range u.TargetList {
			if rt := tgt.GetResTarget(); rt != nil && rt.Name == pk {
				p.add(raw.SQL, "MANUAL REVIEW: the UPDATE changes the batching key "+pk+"; rows could move between batches.")
				p.unresolved = append(p.unresolved, fmt.Sprintf("line %d: UPDATE modifies primary key %s; batch it manually", raw.Line, pk))
				return "left unchanged (updates the primary key)"
			}
		}
	}
	qual := rel.Relname
	if rel.Alias != nil && rel.Alias.Aliasname != "" {
		qual = rel.Alias.Aliasname
	}
	rangeExpr, err := parseExpr(fmt.Sprintf("%s.%s >= mg_lo AND %s.%s < mg_lo + mg_batch", qi(qual), qi(pk), qi(qual), qi(pk)))
	if err != nil {
		p.add(raw.SQL)
		return "left unchanged"
	}
	n := proto.Clone(raw.Node).(*pg.Node)
	and := func(where *pg.Node) *pg.Node {
		if where == nil {
			return rangeExpr
		}
		return pg.MakeBoolExprNode(pg.BoolExprType_AND_EXPR, []*pg.Node{rangeExpr, where}, 0)
	}
	verb := "UPDATE"
	if u := n.GetUpdateStmt(); u != nil {
		u.WhereClause = and(u.WhereClause)
	} else if d := n.GetDeleteStmt(); d != nil {
		verb = "DELETE"
		d.WhereClause = and(d.WhereClause)
	}
	comments := []string{fmt.Sprintf("%s in primary-key batches of %d, committing between batches (bounded row locks, smooth WAL).", verb, rw.opts.BatchSize)}
	if assumed {
		comments = append(comments, "ASSUMPTION: "+table+" has an integer primary key named \"id\" (pass --schema to detect it).")
	}
	p.add(rw.batchLoop(table, pk, deparse(n)), comments...)
	return verb + " → batched DO loop on primary key ranges"
}

func (rw *rewriter) truncate(p *plan, raw analyzer.RawStatement) string {
	ts := raw.Node.GetTruncateStmt()
	if ts.Behavior == pg.DropBehavior_DROP_CASCADE {
		p.add(raw.SQL, "MANUAL REVIEW: TRUNCATE ... CASCADE also empties referencing tables.")
		p.unresolved = append(p.unresolved, fmt.Sprintf("line %d: TRUNCATE CASCADE needs a manual plan", raw.Line))
		return "left unchanged (CASCADE)"
	}
	if len(ts.Relations) > 1 {
		p.add(raw.SQL, "MANUAL REVIEW: TRUNCATE of several tables cannot be replaced by per-table DELETEs",
			"(foreign keys between them would fail, and DELETE fires triggers / ON DELETE actions).")
		p.unresolved = append(p.unresolved, fmt.Sprintf("line %d: multi-table TRUNCATE needs a manual plan", raw.Line))
		return "left unchanged (multi-table TRUNCATE)"
	}
	for _, r := range ts.Relations {
		rv := r.GetRangeVar()
		table := analyzer.RangeVarName(rv)
		pk, assumed, ok := rw.pkFor(table)
		if !ok {
			p.add("TRUNCATE "+q(table), "MANUAL REVIEW: no integer primary key to batch a DELETE on.")
			p.unresolved = append(p.unresolved, "TRUNCATE "+table+" needs a manual plan (no integer primary key)")
			continue
		}
		comments := []string{"TRUNCATE replaced by a batched DELETE: same end state without an ACCESS EXCLUSIVE lock.",
			"NOTE: unlike TRUNCATE, DELETE fires row triggers and ON DELETE actions of referencing foreign keys."}
		if assumed {
			comments = append(comments, "ASSUMPTION: "+table+" has an integer primary key named \"id\" (pass --schema to detect it).")
		}
		if ts.RestartSeqs {
			comments = append(comments, "NOTE: RESTART IDENTITY is not reproduced; reset sequences separately if required.")
		}
		p.add(rw.batchLoop(table, pk, fmt.Sprintf("DELETE FROM %s WHERE %s >= mg_lo AND %s < mg_lo + mg_batch", q(table), qi(pk), qi(pk))), comments...)
		p.add("VACUUM (ANALYZE) "+q(table), "Make the freed space reusable and refresh statistics.")
	}
	return "TRUNCATE → batched DELETE + VACUUM"
}
