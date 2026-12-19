package analyzer

import (
	"fmt"
	"strings"

	pg "github.com/pganalyze/pg_query_go/v5"
	"google.golang.org/protobuf/proto"
)

func (st *state) ruleAlterTable(c *stmtCtx, at *pg.AlterTableStmt) {
	table := RangeVarName(at.Relation)
	for _, cmdNode := range at.Cmds {
		cmd := cmdNode.GetAlterTableCmd()
		if cmd == nil {
			continue
		}
		lock := alterCmdLock(cmd)
		c.touch(table, lock)
		if cmd.Subtype == pg.AlterTableType_AT_ValidateConstraint {
			c.impact = ImpactOnline
		}
		switch cmd.Subtype {
		case pg.AlterTableType_AT_AddColumn:
			if cd := cmd.Def.GetColumnDef(); cd != nil {
				st.ruleAddColumn(c, table, cd)
			}
		case pg.AlterTableType_AT_ValidateConstraint:
			if key, ok := st.pendingNotNull[normTable(table)+"|"+cmd.Name]; ok {
				st.validatedNotNull[key] = cmd.Name
			}
		case pg.AlterTableType_AT_DropConstraint:
			delete(st.pendingNotNull, normTable(table)+"|"+cmd.Name)
			for key, name := range st.validatedNotNull {
				if name == cmd.Name && strings.HasPrefix(key, normTable(table)+".") {
					delete(st.validatedNotNull, key)
				}
			}
		case pg.AlterTableType_AT_SetNotNull:
			if _, proven := st.validatedNotNull[normTable(table)+"."+cmd.Name]; proven && st.opts.PGVersion >= 12 {
				// PG12+ uses the validated CHECK (col IS NOT NULL) as proof and
				// skips the full-table scan: metadata-only.
				continue
			}
			c.add(Finding{
				Rule: "set-not-null", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactTableScan,
				Message: fmt.Sprintf("SET NOT NULL on %s.%s scans the whole table to verify no NULLs exist while holding an ACCESS EXCLUSIVE lock.",
					table, cmd.Name),
				Suggestion: "Add CHECK (col IS NOT NULL) NOT VALID, VALIDATE CONSTRAINT separately, then SET NOT NULL (PG12+ skips the scan) and drop the CHECK.",
			})
		case pg.AlterTableType_AT_AlterColumnType:
			st.ruleAlterColumnType(c, table, cmd)
		case pg.AlterTableType_AT_AddConstraint:
			if con := cmd.Def.GetConstraint(); con != nil {
				st.ruleAddConstraint(c, table, con)
			}
		case pg.AlterTableType_AT_DropColumn:
			c.add(Finding{
				Rule: "drop-column", Severity: SeverityWarning, Table: table, LockMode: LockAccessExclusive, Impact: ImpactMetadata,
				Message:    fmt.Sprintf("Dropping %s.%s breaks running application versions that still read or write it (e.g. SELECT *, ORM models).", table, cmd.Name),
				Suggestion: "Stop using the column in application code (and ignore it in ORMs) one deploy before dropping it.",
			})
		case pg.AlterTableType_AT_SetTableSpace:
			c.add(Finding{
				Rule: "set-tablespace", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
				Message:    "SET TABLESPACE copies the whole table under an ACCESS EXCLUSIVE lock.",
				Suggestion: "Use pg_repack --tablespace to move the table online.",
			})
		case pg.AlterTableType_AT_SetLogged, pg.AlterTableType_AT_SetUnLogged, pg.AlterTableType_AT_SetAccessMethod:
			c.add(Finding{
				Rule: "table-rewrite", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
				Message:    "This ALTER TABLE form rewrites the whole table under an ACCESS EXCLUSIVE lock.",
				Suggestion: "Create a new table, copy in batches, and swap during a maintenance window.",
			})
		}
	}
}

// alterCmdLock returns the table lock an ALTER TABLE sub-command acquires
// (see the "Notes" section of the ALTER TABLE reference page).
func alterCmdLock(cmd *pg.AlterTableCmd) LockMode {
	switch cmd.Subtype {
	case pg.AlterTableType_AT_ValidateConstraint, pg.AlterTableType_AT_SetStatistics,
		pg.AlterTableType_AT_ClusterOn, pg.AlterTableType_AT_DropCluster,
		pg.AlterTableType_AT_SetOptions, pg.AlterTableType_AT_ResetOptions:
		return LockShareUpdateExclusive
	case pg.AlterTableType_AT_AttachPartition, pg.AlterTableType_AT_DetachPartitionFinalize:
		return LockShareUpdateExclusive
	case pg.AlterTableType_AT_EnableTrig, pg.AlterTableType_AT_DisableTrig, pg.AlterTableType_AT_EnableAlwaysTrig,
		pg.AlterTableType_AT_EnableReplicaTrig, pg.AlterTableType_AT_EnableTrigAll, pg.AlterTableType_AT_DisableTrigAll,
		pg.AlterTableType_AT_EnableTrigUser, pg.AlterTableType_AT_DisableTrigUser:
		return LockShareRowExclusive
	case pg.AlterTableType_AT_AddConstraint:
		if con := cmd.Def.GetConstraint(); con != nil && con.Contype == pg.ConstrType_CONSTR_FOREIGN {
			return LockShareRowExclusive
		}
	}
	return LockAccessExclusive
}

func (st *state) ruleAddColumn(c *stmtCtx, table string, cd *pg.ColumnDef) {
	col := cd.Colname
	var def *pg.Node = cd.RawDefault
	notNull := cd.IsNotNull
	var generatedStored, identity, unique, primary bool
	var fk *pg.Constraint
	var check bool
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
		case pg.ConstrType_CONSTR_GENERATED:
			generatedStored = true
		case pg.ConstrType_CONSTR_IDENTITY:
			identity = true
		case pg.ConstrType_CONSTR_UNIQUE:
			unique = true
		case pg.ConstrType_CONSTR_PRIMARY:
			primary = true
		case pg.ConstrType_CONSTR_FOREIGN:
			fk = con
		case pg.ConstrType_CONSTR_CHECK:
			check = true
		}
	}
	base := baseTypeName(cd.TypeName)
	serial := strings.HasPrefix(base, "serial")
	ref := table + "." + col

	switch {
	case serial || identity:
		c.add(Finding{
			Rule: "add-column-rewrite", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
			Message:    fmt.Sprintf("Adding %s as serial/identity fills every existing row from a sequence: full table rewrite under ACCESS EXCLUSIVE.", ref),
			Suggestion: "Add a nullable bigint column, attach a sequence default for new rows, backfill in batches, then add constraints.",
		})
	case generatedStored:
		c.add(Finding{
			Rule: "add-column-rewrite", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
			Message:    fmt.Sprintf("Adding stored generated column %s computes it for every row: full table rewrite under ACCESS EXCLUSIVE.", ref),
			Suggestion: "Add a plain nullable column, maintain it with a trigger, and backfill in batches.",
		})
	case def != nil:
		vol, fn := exprVolatility(def)
		switch {
		case st.opts.PGVersion < 11:
			c.add(Finding{
				Rule: "add-column-default", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
				Message:    fmt.Sprintf("On PostgreSQL %d, adding %s with a DEFAULT rewrites the whole table under ACCESS EXCLUSIVE.", st.opts.PGVersion, ref),
				Suggestion: "Add the column without a default, SET DEFAULT separately (applies to new rows), then backfill in batches.",
			})
		case vol == volVolatile:
			c.add(Finding{
				Rule: "add-column-volatile-default", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
				Message: fmt.Sprintf("DEFAULT %s() is volatile, so adding %s must compute a value per row: full table rewrite under ACCESS EXCLUSIVE.",
					fn, ref),
				Suggestion: "Add the column without a default, ALTER COLUMN SET DEFAULT (new rows only), then backfill existing rows in batches.",
			})
		case vol == volUnknown:
			c.add(Finding{
				Rule: "add-column-volatile-default", Severity: SeverityWarning, Table: table, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
				Message: fmt.Sprintf("DEFAULT uses function %s() of unknown volatility; if it is VOLATILE, adding %s rewrites the whole table.",
					fn, ref),
				Suggestion: "Confirm the function is STABLE/IMMUTABLE, or add the column without a default and backfill in batches.",
			})
		}
	case notNull:
		c.add(Finding{
			Rule: "add-column-not-null-no-default", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactError,
			Message:    fmt.Sprintf("Adding NOT NULL column %s without a DEFAULT fails on any non-empty table.", ref),
			Suggestion: "Add the column nullable, backfill in batches, then enforce NOT NULL via a NOT VALID CHECK constraint.",
		})
	}
	if unique || primary {
		what := "UNIQUE"
		if primary {
			what = "PRIMARY KEY"
		}
		c.add(Finding{
			Rule: "add-column-unique", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactIndexBuild,
			Message:    fmt.Sprintf("Adding %s with an inline %s builds an index while holding ACCESS EXCLUSIVE.", ref, what),
			Suggestion: "Add the column, CREATE UNIQUE INDEX CONCURRENTLY, then ADD CONSTRAINT ... USING INDEX.",
		})
	}
	if fk != nil {
		refTable := RangeVarName(fk.Pktable)
		c.touch(refTable, LockShareRowExclusive)
		sev := SeverityWarning
		msg := fmt.Sprintf("Adding %s with REFERENCES %s locks %s in SHARE ROW EXCLUSIVE mode (blocks writes) while the constraint is created.", ref, refTable, refTable)
		if def != nil {
			sev = SeverityCritical
			msg = fmt.Sprintf("Adding %s with a DEFAULT and REFERENCES %s validates every row against %s while blocking writes on both tables.", ref, refTable, refTable)
		}
		c.add(Finding{
			Rule: "add-column-foreign-key", Severity: sev, Table: refTable, LockMode: LockShareRowExclusive, Impact: ImpactTableScan,
			Message:    msg,
			Suggestion: "Add the column first, then ADD CONSTRAINT ... FOREIGN KEY ... NOT VALID and VALIDATE CONSTRAINT separately.",
		})
	}
	if check {
		c.add(Finding{
			Rule: "add-column-check", Severity: SeverityWarning, Table: table, LockMode: LockAccessExclusive, Impact: ImpactTableScan,
			Message:    fmt.Sprintf("Adding %s with an inline CHECK verifies every row while holding ACCESS EXCLUSIVE.", ref),
			Suggestion: "Add the column, then ADD CONSTRAINT ... CHECK (...) NOT VALID and VALIDATE CONSTRAINT separately.",
		})
	}
}

func (st *state) ruleAddConstraint(c *stmtCtx, table string, con *pg.Constraint) {
	name := con.Conname
	if name == "" {
		name = "(unnamed)"
	}
	switch con.Contype {
	case pg.ConstrType_CONSTR_FOREIGN:
		refTable := RangeVarName(con.Pktable)
		c.touch(refTable, LockShareRowExclusive)
		if con.SkipValidation {
			return
		}
		c.add(Finding{
			Rule: "foreign-key-not-valid", Severity: SeverityCritical, Table: table, LockMode: LockShareRowExclusive, Impact: ImpactTableScan,
			Message: fmt.Sprintf("Adding foreign key %s without NOT VALID scans %s while blocking writes on both %s and %s (SHARE ROW EXCLUSIVE).",
				name, table, table, refTable),
			Suggestion: "ADD CONSTRAINT ... NOT VALID, then VALIDATE CONSTRAINT in a separate statement (SHARE UPDATE EXCLUSIVE; reads and writes continue).",
		})
	case pg.ConstrType_CONSTR_CHECK:
		if col := notNullCheckColumn(con.RawExpr); col != "" {
			key := normTable(table) + "." + col
			if con.SkipValidation {
				st.pendingNotNull[normTable(table)+"|"+con.Conname] = key
			} else {
				st.validatedNotNull[key] = con.Conname
			}
		}
		if con.SkipValidation {
			return
		}
		c.add(Finding{
			Rule: "check-constraint-not-valid", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactTableScan,
			Message:    fmt.Sprintf("Adding CHECK constraint %s without NOT VALID scans the whole table while holding ACCESS EXCLUSIVE.", name),
			Suggestion: "ADD CONSTRAINT ... NOT VALID, then VALIDATE CONSTRAINT in a separate statement.",
		})
	case pg.ConstrType_CONSTR_UNIQUE, pg.ConstrType_CONSTR_PRIMARY, pg.ConstrType_CONSTR_EXCLUSION:
		if con.Indexname != "" {
			// ADD CONSTRAINT ... USING INDEX: metadata only (PRIMARY KEY may still need a NOT NULL scan).
			if con.Contype == pg.ConstrType_CONSTR_PRIMARY && !st.pkColumnsNotNull(table, con.Keys) {
				c.add(Finding{
					Rule: "primary-key-not-null-scan", Severity: SeverityWarning, Table: table, LockMode: LockAccessExclusive, Impact: ImpactTableScan,
					Message:    "PRIMARY KEY USING INDEX implicitly sets NOT NULL on its columns, which scans the table under ACCESS EXCLUSIVE unless they are already NOT NULL.",
					Suggestion: "Make the key columns NOT NULL first via a validated CHECK (col IS NOT NULL) constraint.",
				})
			}
			return
		}
		kind := map[pg.ConstrType]string{pg.ConstrType_CONSTR_UNIQUE: "UNIQUE", pg.ConstrType_CONSTR_PRIMARY: "PRIMARY KEY", pg.ConstrType_CONSTR_EXCLUSION: "EXCLUDE"}[con.Contype]
		sugg := "CREATE UNIQUE INDEX CONCURRENTLY, then ADD CONSTRAINT ... " + kind + " USING INDEX."
		if con.Contype == pg.ConstrType_CONSTR_EXCLUSION {
			sugg = "Exclusion constraints cannot use an existing index; schedule a maintenance window or enforce in application code."
		}
		c.add(Finding{
			Rule: "add-unique-constraint", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactIndexBuild,
			Message:    fmt.Sprintf("Adding %s constraint %s builds an index while holding ACCESS EXCLUSIVE, blocking all reads and writes.", kind, name),
			Suggestion: sugg,
		})
	}
}

func (st *state) pkColumnsNotNull(table string, keys []*pg.Node) bool {
	t := st.catalog.Table(table)
	if t == nil {
		return false
	}
	for _, k := range stringList(keys) {
		col := t.Column(k)
		if col == nil || !col.NotNull {
			return false
		}
	}
	return true
}

func (st *state) ruleAlterColumnType(c *stmtCtx, table string, cmd *pg.AlterTableCmd) {
	cd := cmd.Def.GetColumnDef()
	if cd == nil || cd.TypeName == nil {
		return
	}
	newType := TypeNameString(cd.TypeName)
	var oldCol *Column
	if t := st.catalog.Table(table); t != nil {
		oldCol = t.Column(cmd.Name)
	}
	sev, why := typeChangeSafety(oldCol, cd.TypeName, cd.RawDefault != nil)
	ref := table + "." + cmd.Name
	switch sev {
	case SeveritySafe:
		return
	case SeverityWarning:
		c.add(Finding{
			Rule: "alter-column-type", Severity: SeverityWarning, Table: table, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
			Message:    fmt.Sprintf("Changing %s to %s: %s", ref, newType, why),
			Suggestion: "Pass --schema so the current type is known, or verify the cast is binary-coercible.",
		})
	default:
		c.add(Finding{
			Rule: "alter-column-type", Severity: SeverityCritical, Table: table, LockMode: LockAccessExclusive, Impact: ImpactRewrite,
			Message:    fmt.Sprintf("Changing %s to %s %s: the table and all its indexes are rewritten under ACCESS EXCLUSIVE.", ref, newType, why),
			Suggestion: "Expand/contract: add a new column, dual-write via trigger, backfill in batches, switch reads, then drop the old column.",
		})
	}
}

// typeChangeSafety decides whether ALTER COLUMN TYPE needs a rewrite.
func typeChangeSafety(old *Column, nt *pg.TypeName, hasUsing bool) (Severity, string) {
	newBase := baseTypeName(nt)
	newMods := typmods(nt)
	newArray := len(nt.ArrayBounds) > 0
	if hasUsing {
		return SeverityCritical, "with a USING expression"
	}
	if old == nil && newArray {
		return SeverityCritical, "(current type unknown; assuming a rewrite)"
	}
	if old != nil && (old.Array || newArray) {
		if old.Array == newArray && old.BaseType == newBase && equalMods(old.Typmods, newMods) {
			return SeveritySafe, ""
		}
		return SeverityCritical, fmt.Sprintf("from %s", old.Type)
	}
	if old == nil {
		if newBase == "text" || (newBase == "varchar" && len(newMods) == 0) {
			return SeverityWarning, "no rewrite only if the current type is varchar/text (current type unknown)."
		}
		return SeverityCritical, "(current type unknown; assuming a rewrite)"
	}
	oldBase := old.BaseType
	switch {
	case oldBase == newBase && equalMods(old.Typmods, newMods):
		return SeveritySafe, ""
	case oldBase == "varchar" && newBase == "varchar":
		if len(newMods) == 0 || (len(old.Typmods) > 0 && newMods[0] >= old.Typmods[0]) {
			return SeveritySafe, ""
		}
		return SeverityCritical, fmt.Sprintf("from %s (shrinking length requires a full scan)", old.Type)
	case (oldBase == "varchar" || oldBase == "text") && (newBase == "text" || (newBase == "varchar" && len(newMods) == 0)):
		return SeveritySafe, ""
	case oldBase == "numeric" && newBase == "numeric":
		if len(newMods) == 0 {
			return SeveritySafe, ""
		}
		if len(old.Typmods) >= 1 && len(newMods) >= 1 {
			oldScale, newScale := int64(0), int64(0)
			if len(old.Typmods) > 1 {
				oldScale = old.Typmods[1]
			}
			if len(newMods) > 1 {
				newScale = newMods[1]
			}
			if newScale == oldScale && newMods[0] >= old.Typmods[0] {
				return SeveritySafe, ""
			}
		}
	case oldBase == "cidr" && newBase == "inet":
		return SeveritySafe, ""
	case oldBase == "timestamp" && newBase == "timestamptz":
		return SeverityWarning, "no rewrite on PG12+ only when the session TimeZone is UTC; otherwise the table is rewritten."
	}
	return SeverityCritical, fmt.Sprintf("from %s", old.Type)
}

func equalMods(a, b []int64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

type volatility int

const (
	volImmutable volatility = iota
	volUnknown
	volVolatile
)

var volatileFuncs = map[string]bool{
	"random": true, "gen_random_uuid": true, "uuid_generate_v1": true, "uuid_generate_v1mc": true,
	"uuid_generate_v4": true, "uuidv4": true, "uuidv7": true, "clock_timestamp": true, "timeofday": true, "nextval": true,
	"txid_current": true, "random_normal": true, "setseed": true, "pg_current_xact_id": true,
}

// stableFuncs are STABLE/IMMUTABLE functions commonly used in defaults: they
// are evaluated once when the column is added, so no rewrite is needed.
var stableFuncs = map[string]bool{
	"now": true, "current_timestamp": true, "transaction_timestamp": true, "statement_timestamp": true,
	"lower": true, "upper": true, "coalesce": true, "concat": true, "length": true, "abs": true,
	"to_jsonb": true, "jsonb_build_object": true, "json_build_object": true, "jsonb_build_array": true,
	"array": true, "make_interval": true, "to_timestamp": true, "date_trunc": true, "md5": true,
	"current_setting": true, "replace": true, "trim": true, "btrim": true, "greatest": true, "least": true,
}

// exprVolatility classifies a DEFAULT expression. It returns the offending
// function name for volatile/unknown results.
func exprVolatility(n *pg.Node) (volatility, string) {
	result, culprit := volImmutable, ""
	Walk(n, func(m proto.Message) bool {
		fc, ok := m.(*pg.FuncCall)
		if !ok {
			return true
		}
		names := stringList(fc.Funcname)
		if len(names) == 0 {
			return true
		}
		fn := strings.ToLower(names[len(names)-1])
		switch {
		case volatileFuncs[fn]:
			result, culprit = volVolatile, fn
			return false
		case stableFuncs[fn]:
		default:
			if result < volUnknown {
				result, culprit = volUnknown, fn
			}
		}
		return true
	})
	return result, culprit
}

// notNullCheckColumn returns col for a "col IS NOT NULL" expression.
func notNullCheckColumn(n *pg.Node) string {
	nt := n.GetNullTest()
	if nt == nil || nt.Nulltesttype != pg.NullTestType_IS_NOT_NULL {
		return ""
	}
	cr := nt.Arg.GetColumnRef()
	if cr == nil || len(cr.Fields) == 0 {
		return ""
	}
	if s := cr.Fields[len(cr.Fields)-1].GetString_(); s != nil {
		return s.Sval
	}
	return ""
}

// DefaultIsMetadataOnly reports whether ADD COLUMN ... DEFAULT expr avoids a
// table rewrite on the given PostgreSQL version (PG11+ and a non-volatile
// expression).
func DefaultIsMetadataOnly(expr *pg.Node, pgVersion int) bool {
	if pgVersion < 11 {
		return false
	}
	v, _ := exprVolatility(expr)
	return v == volImmutable
}
