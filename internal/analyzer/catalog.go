package analyzer

import (
	"sort"
	"strings"

	pg "github.com/pganalyze/pg_query_go/v5"
)

// Column is a column definition known to the catalog.
type Column struct {
	Name       string
	Type       string // rendered, e.g. "varchar(255)"
	BaseType   string // canonical bare name, e.g. "varchar"
	Typmods    []int64
	NotNull    bool
	HasDefault bool
	Identity   bool // serial / identity / generated: value supplied by the database
	Array      bool
}

// ForeignKey is a single-column-or-more foreign key reference.
type ForeignKey struct {
	Columns    []string
	RefTable   string
	RefColumns []string
}

// Table is a table known to the catalog.
type Table struct {
	Name        string
	Columns     []*Column
	PrimaryKey  []string
	ForeignKeys []ForeignKey
}

// Column looks up a column by name.
func (t *Table) Column(name string) *Column {
	for _, c := range t.Columns {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Catalog is a lightweight model of the database schema, built from DDL.
// It lets rules reason about column types (safe type widening), primary keys
// (batched rewrites) and lets the simulator seed data.
type Catalog struct {
	tables map[string]*Table
	order  []string
}

// NewCatalog returns an empty catalog.
func NewCatalog() *Catalog { return &Catalog{tables: map[string]*Table{}} }

// CatalogFromSQL builds a catalog from schema DDL.
func CatalogFromSQL(sql string) (*Catalog, error) {
	stmts, err := Parse(sql)
	if err != nil {
		return nil, err
	}
	c := NewCatalog()
	for _, s := range stmts {
		c.Apply(s.Node)
	}
	return c, nil
}

// normTable normalises a table name. The parser has already folded unquoted
// identifiers to lower case, so case is preserved here: "Users" and users are
// different tables.
func normTable(name string) string {
	return strings.TrimPrefix(name, "public.")
}

// Table returns a table by (optionally schema-qualified) name.
func (c *Catalog) Table(name string) *Table {
	if c == nil {
		return nil
	}
	return c.tables[normTable(name)]
}

// Tables returns tables in creation order.
func (c *Catalog) Tables() []*Table {
	out := make([]*Table, 0, len(c.order))
	for _, n := range c.order {
		if t, ok := c.tables[n]; ok {
			out = append(out, t)
		}
	}
	return out
}

// Clone returns a deep-enough copy so a migration can mutate it.
func (c *Catalog) Clone() *Catalog {
	n := NewCatalog()
	if c == nil {
		return n
	}
	for _, name := range c.order {
		t, ok := c.tables[name]
		if !ok {
			continue
		}
		nt := &Table{Name: t.Name, PrimaryKey: append([]string(nil), t.PrimaryKey...), ForeignKeys: append([]ForeignKey(nil), t.ForeignKeys...)}
		for _, col := range t.Columns {
			cc := *col
			nt.Columns = append(nt.Columns, &cc)
		}
		n.tables[name] = nt
		n.order = append(n.order, name)
	}
	return n
}

func (c *Catalog) addTable(t *Table) {
	key := normTable(t.Name)
	if _, exists := c.tables[key]; !exists {
		c.order = append(c.order, key)
	}
	c.tables[key] = t
}

// Apply updates the catalog with the effect of a DDL statement. Statements
// that do not change the shape of tables are ignored.
func (c *Catalog) Apply(n *pg.Node) {
	switch {
	case n.GetCreateStmt() != nil:
		cs := n.GetCreateStmt()
		t := &Table{Name: normTable(RangeVarName(cs.Relation))}
		for _, elt := range cs.TableElts {
			if cd := elt.GetColumnDef(); cd != nil {
				col := columnFromDef(cd)
				t.Columns = append(t.Columns, col)
				for _, cn := range cd.Constraints {
					con := cn.GetConstraint()
					if con == nil {
						continue
					}
					switch con.Contype {
					case pg.ConstrType_CONSTR_PRIMARY:
						t.PrimaryKey = []string{col.Name}
					case pg.ConstrType_CONSTR_FOREIGN:
						t.ForeignKeys = append(t.ForeignKeys, ForeignKey{
							Columns: []string{col.Name}, RefTable: normTable(RangeVarName(con.Pktable)), RefColumns: stringList(con.PkAttrs),
						})
					}
				}
			}
			if con := elt.GetConstraint(); con != nil {
				switch con.Contype {
				case pg.ConstrType_CONSTR_PRIMARY:
					t.PrimaryKey = stringList(con.Keys)
				case pg.ConstrType_CONSTR_FOREIGN:
					t.ForeignKeys = append(t.ForeignKeys, ForeignKey{
						Columns: stringList(con.FkAttrs), RefTable: normTable(RangeVarName(con.Pktable)), RefColumns: stringList(con.PkAttrs),
					})
				}
			}
		}
		for _, pkc := range t.PrimaryKey {
			if col := t.Column(pkc); col != nil {
				col.NotNull = true
			}
		}
		c.addTable(t)
	case n.GetAlterTableStmt() != nil:
		at := n.GetAlterTableStmt()
		t := c.Table(RangeVarName(at.Relation))
		if t == nil {
			return
		}
		for _, cmdNode := range at.Cmds {
			cmd := cmdNode.GetAlterTableCmd()
			if cmd == nil {
				continue
			}
			switch cmd.Subtype {
			case pg.AlterTableType_AT_AddColumn:
				if cd := cmd.Def.GetColumnDef(); cd != nil && t.Column(cd.Colname) == nil {
					t.Columns = append(t.Columns, columnFromDef(cd))
				}
			case pg.AlterTableType_AT_DropColumn:
				for i, col := range t.Columns {
					if col.Name == cmd.Name {
						t.Columns = append(t.Columns[:i], t.Columns[i+1:]...)
						break
					}
				}
			case pg.AlterTableType_AT_AlterColumnType:
				if col := t.Column(cmd.Name); col != nil {
					if cd := cmd.Def.GetColumnDef(); cd != nil && cd.TypeName != nil {
						col.Type = TypeNameString(cd.TypeName)
						col.BaseType = baseTypeName(cd.TypeName)
						col.Typmods = typmods(cd.TypeName)
						col.Array = len(cd.TypeName.ArrayBounds) > 0
					}
				}
			case pg.AlterTableType_AT_SetNotNull:
				if col := t.Column(cmd.Name); col != nil {
					col.NotNull = true
				}
			case pg.AlterTableType_AT_DropNotNull:
				if col := t.Column(cmd.Name); col != nil {
					col.NotNull = false
				}
			case pg.AlterTableType_AT_ColumnDefault:
				if col := t.Column(cmd.Name); col != nil {
					col.HasDefault = cmd.Def != nil
				}
			}
		}
	case n.GetRenameStmt() != nil:
		rs := n.GetRenameStmt()
		if rs.RenameType == pg.ObjectType_OBJECT_TABLE && rs.Relation != nil {
			if t := c.Table(RangeVarName(rs.Relation)); t != nil {
				delete(c.tables, normTable(t.Name))
				for i, o := range c.order {
					if o == normTable(t.Name) {
						c.order = append(c.order[:i], c.order[i+1:]...)
						break
					}
				}
				t.Name = normTable(rs.Newname)
				c.addTable(t)
			}
		}
		if rs.RenameType == pg.ObjectType_OBJECT_COLUMN && rs.Relation != nil {
			if t := c.Table(RangeVarName(rs.Relation)); t != nil {
				if col := t.Column(rs.Subname); col != nil {
					col.Name = rs.Newname
				}
			}
		}
	case n.GetDropStmt() != nil:
		ds := n.GetDropStmt()
		if ds.RemoveType != pg.ObjectType_OBJECT_TABLE {
			return
		}
		for _, obj := range ds.Objects {
			if l := obj.GetList(); l != nil {
				name := normTable(strings.Join(stringList(l.Items), "."))
				delete(c.tables, name)
			}
		}
	}
}

func columnFromDef(cd *pg.ColumnDef) *Column {
	col := &Column{
		Name:     cd.Colname,
		Type:     TypeNameString(cd.TypeName),
		BaseType: baseTypeName(cd.TypeName),
		Typmods:  typmods(cd.TypeName),
		NotNull:  cd.IsNotNull,
		Array:    len(cd.TypeName.GetArrayBounds()) > 0,
	}
	if strings.HasPrefix(col.BaseType, "serial") {
		col.Identity = true
		col.NotNull = true
	}
	if cd.RawDefault != nil {
		col.HasDefault = true
	}
	for _, cn := range cd.Constraints {
		con := cn.GetConstraint()
		if con == nil {
			continue
		}
		switch con.Contype {
		case pg.ConstrType_CONSTR_NOTNULL, pg.ConstrType_CONSTR_PRIMARY:
			col.NotNull = true
		case pg.ConstrType_CONSTR_DEFAULT:
			col.HasDefault = true
		case pg.ConstrType_CONSTR_IDENTITY, pg.ConstrType_CONSTR_GENERATED:
			col.Identity = true
		}
	}
	return col
}

// SortedTableNames returns table names alphabetically (deterministic output).
func (c *Catalog) SortedTableNames() []string {
	names := make([]string, 0, len(c.tables))
	for n := range c.tables {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// ApplySQL applies every statement of a migration to the catalog, so that a
// sequence of migrations can be analysed in order.
func (c *Catalog) ApplySQL(sql string) error {
	stmts, err := Parse(sql)
	if err != nil {
		return err
	}
	for _, s := range stmts {
		c.Apply(s.Node)
	}
	return nil
}
