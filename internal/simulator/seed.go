package simulator

import (
	"fmt"
	"strings"

	"github.com/Code-XT/migration-guard/internal/analyzer"
)

// rowExpr returns a SQL expression producing a synthetic value for col, in
// terms of the integer row number g. ok=false means "omit the column" (let
// the default / sequence / NULL apply).
func rowExpr(t *analyzer.Table, col *analyzer.Column, g string, rows int) (expr string, ok bool, err error) {
	isPK := len(t.PrimaryKey) == 1 && t.PrimaryKey[0] == col.Name
	if col.Identity {
		return "", false, nil
	}
	for _, fk := range t.ForeignKeys {
		if len(fk.Columns) == 1 && fk.Columns[0] == col.Name {
			// Parents are seeded with ids 1..rows.
			return fmt.Sprintf("((%s - 1) %% %d) + 1", g, rows), true, nil
		}
	}
	if col.HasDefault && !isPK {
		return "", false, nil
	}
	size := int64(0)
	if len(col.Typmods) > 0 {
		size = col.Typmods[0]
	}
	switch col.BaseType {
	case "int2":
		if isPK {
			return g, true, nil
		}
		return fmt.Sprintf("((%s %% 32000) + 1)::smallint", g), true, nil
	case "int4", "int8", "oid":
		if isPK {
			return g, true, nil
		}
		return fmt.Sprintf("((%s %% 100000) + 1)", g), true, nil
	case "numeric", "float4", "float8", "money":
		if isPK {
			return g, true, nil
		}
		return fmt.Sprintf("((%s %% 10000) + 1) / 100.0", g), true, nil
	case "text", "varchar", "citext", "name":
		e := fmt.Sprintf("%s || %s || '_' || substr(md5(%s::text), 1, 8)", analyzer.QuoteLiteral(col.Name+"_"), g, g)
		if size > 0 {
			e = fmt.Sprintf("left(%s, %d)", e, size)
		}
		return e, true, nil
	case "bpchar":
		if size == 0 {
			size = 1
		}
		return fmt.Sprintf("left(md5(%s::text), %d)", g, size), true, nil
	case "bool":
		return fmt.Sprintf("(%s %% 2 = 0)", g), true, nil
	case "timestamp", "timestamptz":
		return fmt.Sprintf("now() - make_interval(secs => %s)", g), true, nil
	case "date":
		return fmt.Sprintf("current_date - (%s %% 3650)::int", g), true, nil
	case "time", "timetz":
		return fmt.Sprintf("make_time((%s %% 24)::int, (%s %% 60)::int, 0)", g, g), true, nil
	case "interval":
		return fmt.Sprintf("make_interval(mins => (%s %% 1000)::int)", g), true, nil
	case "uuid":
		return fmt.Sprintf("md5(%s::text)::uuid", g), true, nil
	case "json", "jsonb":
		return fmt.Sprintf("json_build_object('n', %s)::%s", g, col.BaseType), true, nil
	case "bytea":
		return fmt.Sprintf("decode(md5(%s::text), 'hex')", g), true, nil
	case "inet", "cidr":
		return fmt.Sprintf("('10.' || ((%[1]s / 65536) %% 256) || '.' || ((%[1]s / 256) %% 256) || '.' || (%[1]s %% 256))::%[2]s",
			g, col.BaseType), true, nil
	}
	if !col.NotNull {
		return "", false, nil
	}
	return "", false, fmt.Errorf("cannot synthesise data for %s.%s (type %s); pass --seed with custom seed SQL", t.Name, col.Name, col.Type)
}

// insertSQL builds "INSERT INTO t (cols) SELECT exprs FROM <from>" where the
// row number is available as g.
func insertSQL(t *analyzer.Table, from string, rows int) (string, error) {
	var cols, exprs []string
	for _, col := range t.Columns {
		e, ok, err := rowExpr(t, col, "g", rows)
		if err != nil {
			return "", err
		}
		if !ok {
			continue
		}
		cols = append(cols, analyzer.QuoteIdent(col.Name))
		exprs = append(exprs, e)
	}
	if len(cols) == 0 {
		return fmt.Sprintf("INSERT INTO %s DEFAULT VALUES", analyzer.QuoteQualified(t.Name)), nil
	}
	return fmt.Sprintf("INSERT INTO %s (%s) SELECT %s FROM %s",
		analyzer.QuoteQualified(t.Name), strings.Join(cols, ", "), strings.Join(exprs, ", "), from), nil
}

// SeedStatements returns one bulk INSERT ... SELECT FROM generate_series per
// table, ordered so that referenced tables are seeded first.
func SeedStatements(cat *analyzer.Catalog, rows int) ([]string, error) {
	var out []string
	for _, t := range seedOrder(cat) {
		if len(t.Columns) == 0 {
			continue
		}
		from := fmt.Sprintf("generate_series(1, %d) AS s(g)", rows)
		q, err := insertSQL(t, from, rows)
		if err != nil {
			return nil, err
		}
		if strings.HasSuffix(q, "DEFAULT VALUES") {
			continue
		}
		out = append(out, q)
	}
	return out, nil
}

// seedOrder topologically sorts tables by foreign keys (parents first).
func seedOrder(cat *analyzer.Catalog) []*analyzer.Table {
	tables := cat.Tables()
	visited := map[string]int{} // 0 = new, 1 = visiting, 2 = done
	var out []*analyzer.Table
	var visit func(t *analyzer.Table)
	visit = func(t *analyzer.Table) {
		if visited[t.Name] != 0 {
			return // done, or a cycle: break it here
		}
		visited[t.Name] = 1
		for _, fk := range t.ForeignKeys {
			if p := cat.Table(fk.RefTable); p != nil && p.Name != t.Name {
				visit(p)
			}
		}
		visited[t.Name] = 2
		out = append(out, t)
	}
	for _, t := range tables {
		visit(t)
	}
	return out
}
