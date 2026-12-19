// Package rewriter turns a dangerous migration into a zero-downtime
// expand/contract plan using deterministic, offline rules, optionally falling
// back to an LLM for statements the rules cannot handle. Every rewrite is
// re-verified with the static analyzer.
package rewriter

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/migration-guard/migration-guard/internal/analyzer"
	pg "github.com/pganalyze/pg_query_go/v5"
	"google.golang.org/protobuf/proto"
)

// Options configure a rewrite.
type Options struct {
	PGVersion   int
	Catalog     *analyzer.Catalog
	BatchSize   int    // rows per backfill batch (default 5000)
	LockTimeout string // lock_timeout to set at the top (default "500ms")
	// LLM, if set, is asked to rewrite statements the rule engine leaves
	// unresolved. Its output is accepted only if the analyzer finds no
	// CRITICAL issue in it.
	LLM LLM
}

// Change describes how one original statement was rewritten.
type Change struct {
	Statement   int      `json:"statement"`
	Line        int      `json:"line"`
	Rules       []string `json:"rules"`
	Description string   `json:"description"`
	Source      string   `json:"source"` // "rules" or "llm"
}

// Result is a rewritten migration plus its verification.
type Result struct {
	File       string           `json:"file"`
	SQL        string           `json:"sql"`
	Changes    []Change         `json:"changes"`
	Unresolved []string         `json:"unresolved,omitempty"`
	Original   *analyzer.Report `json:"original"`
	Verified   *analyzer.Report `json:"verified"`
	// Safe is true when the rewritten migration has no CRITICAL findings.
	Safe bool `json:"safe"`
}

// step is one emitted statement with explanatory comments.
type step struct {
	comments []string
	sql      string // empty for comment-only steps
}

type plan struct {
	steps      []step
	unresolved []string
}

func (p *plan) add(sql string, comments ...string) {
	p.steps = append(p.steps, step{comments: comments, sql: strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(sql), ";"))})
}

func (p *plan) note(comments ...string) { p.steps = append(p.steps, step{comments: comments}) }

// Rewrite produces a zero-downtime version of the migration.
func Rewrite(ctx context.Context, file, sql string, opts Options) (*Result, error) {
	if opts.PGVersion == 0 {
		opts.PGVersion = analyzer.DefaultPGVersion
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 5000
	}
	if opts.LockTimeout == "" {
		opts.LockTimeout = "500ms"
	}
	aopts := analyzer.Options{PGVersion: opts.PGVersion, Catalog: opts.Catalog}
	orig, err := analyzer.Analyze(file, sql, aopts)
	if err != nil {
		return nil, err
	}
	stmts, err := analyzer.Parse(sql)
	if err != nil {
		return nil, err
	}

	rw := &rewriter{opts: opts, catalog: opts.Catalog.Clone(), used: map[string]bool{}, notNullDone: map[string]bool{}}
	rw.reserveNames(stmts)
	res := &Result{File: file, Original: orig}
	body := &plan{}
	hasLockTimeout := false
	for i, raw := range stmts {
		sr := orig.Statements[i]
		if vs := raw.Node.GetVariableSetStmt(); vs != nil {
			if strings.EqualFold(vs.Name, "lock_timeout") {
				hasLockTimeout = vs.Kind == pg.VariableSetKind_VAR_SET_VALUE && !zeroArg(vs.Args)
			}
			if vs.IsLocal {
				// The rewrite runs in autocommit, where SET LOCAL is a no-op:
				// promote it to a session setting.
				body.add(setLocalRE.ReplaceAllString(raw.SQL, "SET "),
					"Promoted from SET LOCAL: this plan runs without a wrapping transaction.")
				continue
			}
		}
		// Explicit transaction control is dropped: each step runs in its own
		// short transaction so no lock is held longer than one statement, and
		// CONCURRENTLY / batched DO blocks require autocommit anyway.
		if raw.Node.GetTransactionStmt() != nil {
			if !rw.droppedTx {
				rw.droppedTx = true
			}
			continue
		}
		rules := substantiveRules(sr)
		if len(rules) == 0 {
			body.add(raw.SQL, commentLines(raw.Leading)...)
			rw.catalog.Apply(raw.Node)
			continue
		}
		sub := &plan{}
		desc := rw.rewriteStatement(sub, raw, sr)
		source := "rules"
		if len(sub.unresolved) > 0 && opts.LLM != nil {
			if llmPlan, ok := rw.tryLLM(ctx, raw, sr, file); ok {
				sub, source = llmPlan, "llm"
				desc = "rewritten by LLM and verified by the analyzer"
			}
		}
		body.steps = append(body.steps, sub.steps...)
		res.Unresolved = append(res.Unresolved, sub.unresolved...)
		res.Changes = append(res.Changes, Change{Statement: sr.Index, Line: sr.Line, Rules: rules, Description: desc, Source: source})
		rw.catalog.Apply(raw.Node)
	}

	if len(res.Changes) == 0 && !orig.HasRule("concurrently-in-transaction") && !orig.HasRule("long-running-in-locked-transaction") {
		// Nothing to rewrite: keep the author's file byte-for-byte, adding
		// only a lock_timeout if it is missing.
		res.SQL = sql
		if !hasLockTimeout && orig.HasRule("missing-lock-timeout") {
			res.SQL = fmt.Sprintf("-- Added by migration-guard: fail fast instead of queueing behind long-running queries.\nSET lock_timeout = '%s';\n\n", opts.LockTimeout) + sql
		}
		return res.verify(file, aopts)
	}

	out := &plan{}
	out.note(
		"Zero-downtime rewrite generated by migration-guard from "+file+".",
		"Run WITHOUT a wrapping transaction (autocommit): CONCURRENTLY and batched",
		"backfills cannot run inside BEGIN/COMMIT, and short per-statement",
		"transactions keep every lock brief. If a step fails (e.g. lock_timeout),",
		"retry that step and continue from there; completed steps are not repeated.",
	)
	if !hasLockTimeout {
		out.add(fmt.Sprintf("SET lock_timeout = '%s'", opts.LockTimeout),
			"Fail fast instead of queueing behind long-running queries (retry on timeout).")
	}
	out.steps = append(out.steps, body.steps...)
	res.SQL = render(out)
	return res.verify(file, aopts)
}

// verify re-runs the analyzer on the rewritten SQL.
func (res *Result) verify(file string, aopts analyzer.Options) (*Result, error) {
	verified, err := analyzer.Analyze(file+" (rewritten)", res.SQL, aopts)
	if err != nil {
		return nil, fmt.Errorf("internal error: rewritten SQL does not parse: %w\n%s", err, res.SQL)
	}
	res.Verified = verified
	res.Safe = verified.Severity < analyzer.SeverityCritical
	return res, nil
}

// commentLines extracts "-- comment" lines from leading trivia so that
// statements passed through unchanged keep their documentation.
func commentLines(leading string) []string {
	var out []string
	for _, line := range strings.Split(leading, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "--") {
			out = append(out, strings.TrimSpace(strings.TrimPrefix(line, "--")))
		}
	}
	return out
}

// substantiveRules returns the rules of a statement that the rewriter should
// act on. Rules fixed globally (lock_timeout, transaction wrapping) are
// excluded; so are statements whose worst finding is a WARNING that has no
// mechanical fix.
func substantiveRules(sr analyzer.StatementReport) []string {
	var out []string
	for _, f := range sr.Findings {
		switch f.Rule {
		case "missing-lock-timeout", "long-running-in-locked-transaction", "concurrently-in-transaction":
			continue
		}
		if f.Severity == analyzer.SeverityWarning && !fixableWarnings[f.Rule] {
			continue
		}
		out = append(out, f.Rule)
	}
	return out
}

// fixableWarnings are WARNING rules with a mechanical safe rewrite.
var fixableWarnings = map[string]bool{
	"drop-index-non-concurrent":      true,
	"unbatched-update":               true,
	"unbatched-delete":               true,
	"add-column-foreign-key":         true,
	"add-column-check":               true,
	"refresh-matview-non-concurrent": true,
	"add-column-volatile-default":    true,
}

type rewriter struct {
	opts        Options
	catalog     *analyzer.Catalog
	droppedTx   bool
	used        map[string]bool // constraint/index/sequence/function names already taken
	notNullDone map[string]bool // "table.col" already given NOT NULL steps
	ifExists    bool            // current ALTER TABLE had IF EXISTS
}

// uniqueName returns name, or name with a numeric suffix if it is taken by an
// object named in the migration or generated earlier (PostgreSQL convention).
func (rw *rewriter) uniqueName(name string) string {
	cand := name
	for i := 1; rw.used[cand]; i++ {
		suffix := fmt.Sprint(i)
		base := name
		if len(base)+len(suffix) > maxIdent {
			base = base[:maxIdent-len(suffix)]
		}
		cand = base + suffix
	}
	rw.used[cand] = true
	return cand
}

// reserveNames records every constraint and index named in the migration.
func (rw *rewriter) reserveNames(stmts []analyzer.RawStatement) {
	for _, s := range stmts {
		analyzer.Walk(s.Node, func(m proto.Message) bool {
			switch v := m.(type) {
			case *pg.Constraint:
				if v.Conname != "" {
					rw.used[v.Conname] = true
				}
				if v.Indexname != "" {
					rw.used[v.Indexname] = true
				}
			case *pg.IndexStmt:
				if v.Idxname != "" {
					rw.used[v.Idxname] = true
				}
			}
			return true
		})
	}
}

// rewriteStatement dispatches on statement type. It returns a one-line
// description of what was done.
func (rw *rewriter) rewriteStatement(p *plan, raw analyzer.RawStatement, sr analyzer.StatementReport) string {
	n := raw.Node
	switch {
	case n.GetIndexStmt() != nil:
		return rw.createIndex(p, n.GetIndexStmt())
	case n.GetDropStmt() != nil && n.GetDropStmt().RemoveType == pg.ObjectType_OBJECT_INDEX:
		return rw.dropIndex(p, raw)
	case n.GetAlterTableStmt() != nil:
		return rw.alterTable(p, n.GetAlterTableStmt())
	case n.GetUpdateStmt() != nil:
		return rw.batchedDML(p, raw, analyzer.RangeVarName(n.GetUpdateStmt().Relation), n.GetUpdateStmt().Relation)
	case n.GetDeleteStmt() != nil:
		return rw.batchedDML(p, raw, analyzer.RangeVarName(n.GetDeleteStmt().Relation), n.GetDeleteStmt().Relation)
	case n.GetTruncateStmt() != nil:
		return rw.truncate(p, raw)
	case n.GetVacuumStmt() != nil:
		return rw.vacuumFull(p, raw)
	case n.GetReindexStmt() != nil:
		return rw.reindex(p, raw)
	case n.GetRefreshMatViewStmt() != nil:
		rm := proto.Clone(n.GetRefreshMatViewStmt()).(*pg.RefreshMatViewStmt)
		if rm.SkipData {
			p.add(raw.SQL, "MANUAL REVIEW: WITH NO DATA cannot be combined with CONCURRENTLY.")
			p.unresolved = append(p.unresolved, fmt.Sprintf("line %d: REFRESH ... WITH NO DATA cannot run concurrently", sr.Line))
			return "left unchanged (WITH NO DATA)"
		}
		rm.Concurrent = true
		p.add(deparse(&pg.Node{Node: &pg.Node_RefreshMatViewStmt{RefreshMatViewStmt: rm}}),
			"CONCURRENTLY keeps the view readable (requires a UNIQUE index on the view).")
		return "REFRESH MATERIALIZED VIEW CONCURRENTLY"
	}
	p.add(raw.SQL, "MANUAL REVIEW: no automatic zero-downtime rewrite for this statement.")
	p.unresolved = append(p.unresolved, fmt.Sprintf("line %d: %s (%s) has no automatic rewrite", sr.Line, truncate(raw.SQL, 60), strings.Join(substantiveRules(sr), ", ")))
	return "left unchanged (manual review)"
}

var setLocalRE = regexp.MustCompile(`(?i)^SET\s+LOCAL\s+`)

func zeroArg(args []*pg.Node) bool {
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

func render(p *plan) string {
	var b strings.Builder
	for i, s := range p.steps {
		if i > 0 {
			b.WriteString("\n")
		}
		for _, c := range s.comments {
			for _, line := range strings.Split(c, "\n") {
				b.WriteString("-- " + line + "\n")
			}
		}
		if s.sql != "" {
			b.WriteString(s.sql + ";\n")
		}
	}
	return b.String()
}

func deparse(n *pg.Node) string {
	s, err := analyzer.DeparseNode(n)
	if err != nil {
		return "/* deparse failed: " + err.Error() + " */"
	}
	return s
}

func truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
