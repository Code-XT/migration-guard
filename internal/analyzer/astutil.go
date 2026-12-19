package analyzer

import (
	"errors"
	"fmt"
	"strings"

	pg "github.com/pganalyze/pg_query_go/v5"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Walk visits every protobuf message reachable from root (depth-first,
// pre-order). Returning false from fn stops descent into that message.
// pg_query_go ships no visitor, so we rely on protobuf reflection, which
// keeps the walker correct for every node type the parser can emit.
func Walk(root proto.Message, fn func(proto.Message) bool) {
	if root == nil {
		return
	}
	rv := root.ProtoReflect()
	if !rv.IsValid() {
		return
	}
	if !fn(root) {
		return
	}
	rv.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() != protoreflect.MessageKind && fd.Kind() != protoreflect.GroupKind {
			return true
		}
		switch {
		case fd.IsList():
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				Walk(l.Get(i).Message().Interface(), fn)
			}
		case fd.IsMap():
			// pg_query has no map fields; nothing to do.
		default:
			Walk(v.Message().Interface(), fn)
		}
		return true
	})
}

// RangeVarName renders schema.table for a RangeVar.
func RangeVarName(rv *pg.RangeVar) string {
	if rv == nil {
		return ""
	}
	if rv.Schemaname != "" {
		return rv.Schemaname + "." + rv.Relname
	}
	return rv.Relname
}

// stringList joins a list of String nodes (as used for qualified names).
func stringList(nodes []*pg.Node) []string {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if s := n.GetString_(); s != nil {
			out = append(out, s.Sval)
		}
	}
	return out
}

// TypeNameString renders a TypeName like "varchar(255)" or "numeric(10,2)".
// The pg_catalog schema prefix is stripped.
func TypeNameString(t *pg.TypeName) string {
	if t == nil {
		return ""
	}
	names := stringList(t.Names)
	if len(names) > 1 && names[0] == "pg_catalog" {
		names = names[1:]
	}
	if len(names) == 1 {
		if d, ok := displayTypes[names[0]]; ok {
			names = []string{d}
		}
	}
	s := strings.Join(names, ".")
	if mods := typmods(t); len(mods) > 0 {
		parts := make([]string, len(mods))
		for i, m := range mods {
			parts[i] = fmt.Sprint(m)
		}
		s += "(" + strings.Join(parts, ",") + ")"
	}
	if len(t.ArrayBounds) > 0 {
		s += "[]"
	}
	return s
}

func typmods(t *pg.TypeName) []int64 {
	var out []int64
	for _, m := range t.Typmods {
		if c := m.GetAConst(); c != nil {
			if iv := c.GetIval(); iv != nil {
				out = append(out, int64(iv.Ival))
			}
		}
	}
	return out
}

// baseTypeName returns the canonical bare type name ("varchar", "int8"...).
func baseTypeName(t *pg.TypeName) string {
	names := stringList(t.Names)
	if len(names) == 0 {
		return ""
	}
	return canonicalType(names[len(names)-1])
}

// displayTypes maps internal type names back to their SQL spelling.
var displayTypes = map[string]string{
	"int2": "smallint", "int4": "integer", "int8": "bigint", "bool": "boolean",
	"float4": "real", "float8": "double precision", "bpchar": "char",
}

var typeAliases = map[string]string{
	"character varying":           "varchar",
	"character":                   "bpchar",
	"char":                        "bpchar",
	"int":                         "int4",
	"integer":                     "int4",
	"smallint":                    "int2",
	"bigint":                      "int8",
	"serial":                      "serial4",
	"bigserial":                   "serial8",
	"smallserial":                 "serial2",
	"decimal":                     "numeric",
	"real":                        "float4",
	"double precision":            "float8",
	"boolean":                     "bool",
	"timestamp with time zone":    "timestamptz",
	"timestamp without time zone": "timestamp",
}

func canonicalType(name string) string {
	name = strings.ToLower(name)
	if a, ok := typeAliases[name]; ok {
		return a
	}
	return name
}

// DeparseExpr renders an expression node back to SQL by wrapping it in a
// SELECT target list and deparsing with the real Postgres deparser.
func DeparseExpr(n *pg.Node) (string, error) {
	if n == nil {
		return "", nil
	}
	tree := &pg.ParseResult{Stmts: []*pg.RawStmt{{
		Stmt: &pg.Node{Node: &pg.Node_SelectStmt{SelectStmt: &pg.SelectStmt{
			TargetList: []*pg.Node{pg.MakeResTargetNodeWithVal(n, 0)},
		}}},
	}}}
	out, err := pg.Deparse(tree)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(out, "SELECT "), nil
}

// DeparseNode renders a single statement node back to SQL.
func DeparseNode(n *pg.Node) (string, error) {
	return pg.Deparse(&pg.ParseResult{Stmts: []*pg.RawStmt{{Stmt: n}}})
}

// QuoteIdent quotes an identifier if needed: when it is not a plain
// lower-case identifier, or when PostgreSQL's own scanner classifies it as a
// keyword that cannot be used as a bare column name (reserved, column-name or
// type/function-name keywords such as "left", "user" or "binary").
func QuoteIdent(s string) string {
	if s == "" {
		return `""`
	}
	needs := false
	for i, r := range s {
		if !(r == '_' || (r >= 'a' && r <= 'z') || (i > 0 && (r >= '0' && r <= '9' || r == '$'))) {
			needs = true
			break
		}
	}
	if !needs {
		if res, err := pg.Scan(s); err == nil && len(res.Tokens) == 1 {
			switch res.Tokens[0].KeywordKind {
			case pg.KeywordKind_RESERVED_KEYWORD, pg.KeywordKind_COL_NAME_KEYWORD, pg.KeywordKind_TYPE_FUNC_NAME_KEYWORD:
				needs = true
			}
		}
	}
	if !needs {
		return s
	}
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

// QuoteQualified quotes each part of a dotted name ("public.users").
func QuoteQualified(name string) string {
	parts := strings.Split(name, ".")
	for i, p := range parts {
		parts[i] = QuoteIdent(p)
	}
	return strings.Join(parts, ".")
}

// QuoteLiteral renders a SQL string literal.
func QuoteLiteral(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// skipLeadingTrivia returns the offset of the first byte in s that is not
// whitespace or part of a SQL comment.
func skipLeadingTrivia(s string) int {
	i := 0
	for i < len(s) {
		switch {
		case s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r' || s[i] == '\f':
			i++
		case strings.HasPrefix(s[i:], "--"):
			nl := strings.IndexByte(s[i:], '\n')
			if nl < 0 {
				return len(s)
			}
			i += nl + 1
		case strings.HasPrefix(s[i:], "/*"):
			depth, j := 0, i
			for j < len(s) {
				if strings.HasPrefix(s[j:], "/*") {
					depth++
					j += 2
				} else if strings.HasPrefix(s[j:], "*/") {
					depth--
					j += 2
					if depth == 0 {
						break
					}
				} else {
					j++
				}
			}
			i = j
		default:
			return i
		}
	}
	return i
}

// lineAt returns the 1-based line number of byte offset off in s.
func lineAt(s string, off int) int {
	if off > len(s) {
		off = len(s)
	}
	return strings.Count(s[:off], "\n") + 1
}

// RawStatement is one statement of a SQL file with its source position.
type RawStatement struct {
	Node    *pg.Node
	SQL     string // statement text without leading comments or trailing ';'
	Leading string // comments/whitespace preceding the statement
	Line    int
	Offset  int
}

// MaxChainTokens bounds the number of tokens in one operator chain (a run of
// tokens at the same parenthesis depth between commas). libpg_query builds
// such chains ("1+1+...", "x IS TRUE IS TRUE ...", "::int::int...") into a
// left-deep tree and segfaults (killing the whole process; recover cannot
// catch it) somewhere above ~40k tokens. Its own stack check already rejects
// chains from ~10k tokens, so this limit refuses nothing it could parse.
const MaxChainTokens = 20000

// ErrTooComplex is returned for input that could crash the parser.
var ErrTooComplex = errors.New("statement too deeply nested to analyze safely")

// checkComplexity scans (iteratively, without building a tree) and rejects
// input whose operator chains could overflow libpg_query's C stack.
func checkComplexity(sql string) error {
	res, err := pg.Scan(sql)
	if err != nil {
		return nil // let the parser report the real syntax error
	}
	counts := []int{0}
	for _, t := range res.Tokens {
		top := len(counts) - 1
		switch t.Token {
		case pg.Token_SQL_COMMENT, pg.Token_C_COMMENT:
		case pg.Token_ASCII_40, pg.Token_ASCII_91: // ( [
			counts = append(counts, 0)
		case pg.Token_ASCII_41, pg.Token_ASCII_93: // ) ]
			if top > 0 {
				counts = counts[:top]
			}
			counts[len(counts)-1]++ // the parenthesised group is one operand
		case pg.Token_ASCII_44, pg.Token_ASCII_59: // , ;
			counts[top] = 0
		default:
			counts[top]++
			if counts[top] > MaxChainTokens {
				return fmt.Errorf("%w (more than %d tokens in one expression near byte %d)", ErrTooComplex, MaxChainTokens, t.Start)
			}
		}
	}
	return nil
}

// ParseTree is pg.Parse with the complexity guard. All parsing goes through it.
func ParseTree(sql string) (*pg.ParseResult, error) {
	if err := checkComplexity(sql); err != nil {
		return nil, err
	}
	return pg.Parse(sql)
}

// Parse parses SQL into statements with source positions.
func Parse(sql string) ([]RawStatement, error) {
	tree, err := ParseTree(sql)
	if err != nil {
		return nil, fmt.Errorf("parse error: %w", err)
	}
	out := make([]RawStatement, 0, len(tree.Stmts))
	prevEnd := 0
	for _, rs := range tree.Stmts {
		start := int(rs.StmtLocation)
		end := len(sql)
		if rs.StmtLen > 0 {
			end = start + int(rs.StmtLen)
		}
		if start > len(sql) {
			start = len(sql)
		}
		if end > len(sql) {
			end = len(sql)
		}
		if start < prevEnd {
			start = prevEnd
		}
		// Leading trivia is everything since the previous statement ended
		// (libpg_query positions differ for the first statement).
		lead := sql[prevEnd:start]
		raw := sql[start:end]
		skip := skipLeadingTrivia(raw)
		prevEnd = end
		if prevEnd < len(sql) && sql[prevEnd] == ';' {
			prevEnd++
		}
		text := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(raw[skip:]), ";"))
		out = append(out, RawStatement{
			Node:    rs.Stmt,
			SQL:     text,
			Leading: lead + raw[:skip],
			Line:    lineAt(sql, start+skip),
			Offset:  start + skip,
		})
	}
	return out, nil
}

// ignoredRules extracts rule IDs from "-- migration-guard:ignore rule-a,rule-b"
// comments. A bare "migration-guard:ignore" ignores every rule ("*").
func ignoredRules(leading string) []string {
	var rules []string
	for _, line := range strings.Split(leading, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, "migration-guard:ignore")
		if idx < 0 {
			continue
		}
		rest := strings.TrimSpace(line[idx+len("migration-guard:ignore"):])
		if rest == "" {
			rules = append(rules, "*")
			continue
		}
		for _, r := range strings.FieldsFunc(rest, func(r rune) bool { return r == ',' || r == ' ' }) {
			rules = append(rules, strings.TrimSpace(r))
		}
	}
	return rules
}
