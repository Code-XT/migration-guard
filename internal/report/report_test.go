package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/migration-guard/migration-guard/internal/analyzer"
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
