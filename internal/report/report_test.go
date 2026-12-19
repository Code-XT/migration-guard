package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Code-XT/migration-guard/internal/analyzer"
	"github.com/Code-XT/migration-guard/internal/simulator"
)

func sample(t *testing.T) *analyzer.Report {
	t.Helper()
	rep, err := analyzer.Analyze("m.sql", "BEGIN;\nCREATE INDEX i ON t (c);\nALTER TABLE t ADD COLUMN x int;\nCOMMIT;", analyzer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func TestTerminal(t *testing.T) {
	var buf bytes.Buffer
	NewTerminal(&buf, false).Render(&buf, []*analyzer.Report{sample(t)})
	out := buf.String()
	for _, want := range []string{"m.sql", "CRITICAL", "create-index-non-concurrent", "SHARE", "writes", "UNSAFE", "fix:"} {
		if !strings.Contains(out, want) {
			t.Errorf("terminal output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\x1b[") {
		t.Errorf("non-TTY output must not contain ANSI escapes")
	}
	if strings.Contains(out, "| BEGIN") || strings.Contains(out, "│ BEGIN") {
		t.Errorf("non-verbose output should hide lock-free statements:\n%s", out)
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, []*analyzer.Report{sample(t)}); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatalf("single report must be a JSON object: %v", err)
	}
	buf.Reset()
	_ = JSON(&buf, []*analyzer.Report{sample(t), sample(t)})
	var arr []any
	if err := json.Unmarshal(buf.Bytes(), &arr); err != nil || len(arr) != 2 {
		t.Fatalf("multiple reports must be a JSON array: %v", err)
	}
}

func TestMarkdown(t *testing.T) {
	md := Markdown([]*analyzer.Report{sample(t)})
	for _, want := range []string{CommentMarker, "🔴", "`create-index-non-concurrent`", "| Line |", "migration-guard fix"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q:\n%s", want, md)
		}
	}
	if md := Markdown(nil); !strings.Contains(md, "No SQL migrations") {
		t.Errorf("empty markdown: %s", md)
	}
}

func TestTruncate(t *testing.T) {
	if got := Truncate("a   b\n c", 10); got != "a b c" {
		t.Errorf("got %q", got)
	}
	if got := Truncate("abcdefghij", 5); got != "abcd…" {
		t.Errorf("got %q", got)
	}
}

func TestRenderSimulation(t *testing.T) {
	r := &simulator.Result{
		File: "m.sql", Target: "docker:postgres:16-alpine", ServerVersion: "16.4", Rows: 1000, Workers: 4,
		Statements:     []simulator.StatementTiming{{Index: 1, Line: 1, SQL: "ALTER TABLE t ALTER c TYPE bigint", DurationMs: 1234.5, Static: analyzer.SeverityCritical}},
		Baseline:       simulator.LatencyStats{Ops: 100, P50: 0.4, P95: 1.2, P99: 2, Max: 3},
		During:         simulator.LatencyStats{Ops: 10, P50: 900, P95: 1200, P99: 1300, Max: 1300},
		MigrationLocks: []simulator.HeldLock{{Relation: "public.t", Mode: analyzer.LockAccessExclusive, Granted: true}},
		LockWaits:      []simulator.LockWait{{Query: "UPDATE t SET c = c WHERE id = $1", WaitMs: 1200, BlockedByMigration: true}},
		BlockedQueries: 1, MaxBlocked: 1, LongestWaitMs: 1200,
		Verdict: analyzer.SeverityCritical, Reasons: []string{"1 application queries blocked"},
	}
	var buf bytes.Buffer
	NewTerminal(&buf, false).RenderSimulation(&buf, r)
	out := buf.String()
	for _, want := range []string{"m.sql", "1.23 s", "ACCESS EXCLUSIVE on public.t", "blocked by migration", "CRITICAL", "0.40 ms", "1.20 s"} {
		if !strings.Contains(out, want) {
			t.Errorf("simulation output missing %q:\n%s", want, out)
		}
	}
}

func TestMarkdownInjection(t *testing.T) {
	sql := "CREATE INDEX i ON \"@octocat [x](https://evil.example)\" (a);\n" +
		"UPDATE t SET a = 'x` @octocat [click](https://evil.example) `';"
	rep, err := analyzer.Analyze("db/`@octocat`.sql", sql, analyzer.Options{})
	if err != nil {
		t.Fatal(err)
	}
	md := Markdown([]*analyzer.Report{rep})
	// Outside code spans, no live mention or link may remain.
	for _, line := range strings.Split(md, "\n") {
		if strings.Contains(stripCodeSpans(line), "@octocat") || strings.Contains(stripCodeSpans(line), "](https://") {
			t.Errorf("injectable markdown outside code: %q", line)
		}
	}
	for in, want := range map[string]string{
		"plain":  "`plain`",
		"a`b":    "`` a`b ``",
		"``x``":  "``` ``x`` ```",
		"a|b\nc": "`a\\|b c`",
	} {
		if got := Code(in); got != want {
			t.Errorf("Code(%q) = %q, want %q", in, got, want)
		}
	}
}

// stripCodeSpans removes CommonMark inline code spans (matching backtick runs).
func stripCodeSpans(s string) string {
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] != '`' {
			out.WriteByte(s[i])
			i++
			continue
		}
		j := i
		for j < len(s) && s[j] == '`' {
			j++
		}
		fence := s[i:j]
		end := -1
		for k := j; k < len(s); {
			if s[k] == '`' {
				m := k
				for m < len(s) && s[m] == '`' {
					m++
				}
				if m-k == len(fence) {
					end = m
					break
				}
				k = m
				continue
			}
			k++
		}
		if end < 0 {
			out.WriteString(fence)
			i = j
			continue
		}
		i = end
	}
	return out.String()
}
