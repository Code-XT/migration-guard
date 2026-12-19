package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const examples = "../../examples"

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := Execute(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestAnalyzeExitCodes(t *testing.T) {
	schema := filepath.Join(examples, "schema.sql")
	for file, want := range map[string]int{
		"01_blocking_index.sql":         1,
		"02_add_column_constraints.sql": 1,
		"03_type_change_backfill.sql":   1,
		"04_safe_expand.sql":            0,
	} {
		code, out, errOut := run(t, "analyze", filepath.Join(examples, file), "--schema", schema)
		if code != want {
			t.Errorf("%s: exit %d, want %d\n%s%s", file, code, want, out, errOut)
		}
	}
}

func TestAnalyzeFailOn(t *testing.T) {
	f := filepath.Join(examples, "01_blocking_index.sql")
	if code, _, _ := run(t, "analyze", f, "--fail-on", "never"); code != 0 {
		t.Errorf("--fail-on never: exit %d", code)
	}
	tmp := filepath.Join(t.TempDir(), "w.sql")
	_ = os.WriteFile(tmp, []byte("ALTER TABLE users DROP COLUMN legacy;"), 0o644)
	if code, _, _ := run(t, "analyze", tmp); code != 0 {
		t.Errorf("warning-only file should pass by default: exit %d", code)
	}
	if code, _, _ := run(t, "analyze", tmp, "--fail-on", "warning"); code != 1 {
		t.Errorf("--fail-on warning: exit %d", code)
	}
	if code, _, errOut := run(t, "analyze", tmp, "--fail-on", "bogus"); code != 2 || !strings.Contains(errOut, "unknown severity") {
		t.Errorf("bad --fail-on: exit %d %s", code, errOut)
	}
}

func TestAnalyzeJSONDirectory(t *testing.T) {
	code, out, _ := run(t, "analyze", examples, "--json", "--schema", filepath.Join(examples, "schema.sql"))
	if code != 1 {
		t.Errorf("directory with critical files: exit %d", code)
	}
	var reports []map[string]any
	if err := json.Unmarshal([]byte(out), &reports); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out)
	}
	if len(reports) != 5 {
		t.Errorf("expected 5 reports (4 examples + schema), got %d", len(reports))
	}
	if reports[0]["file"] != filepath.Join(examples, "01_blocking_index.sql") || reports[0]["severity"] != "CRITICAL" {
		t.Errorf("first report = %v %v", reports[0]["file"], reports[0]["severity"])
	}
}

func TestAnalyzeMarkdownAndStdin(t *testing.T) {
	root := NewRootCommand(&bytes.Buffer{}, &bytes.Buffer{})
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetIn(strings.NewReader("TRUNCATE orders;"))
	root.SetArgs([]string{"analyze", "-", "--format", "markdown"})
	err := root.Execute()
	if ee, ok := err.(*ExitError); !ok || ee.Code != 1 {
		t.Fatalf("expected exit 1, got %v", err)
	}
	if !strings.Contains(out.String(), "`truncate`") || !strings.Contains(out.String(), "stdin") {
		t.Errorf("markdown = %s", out.String())
	}
}

func TestAnalyzeErrors(t *testing.T) {
	if code, _, errOut := run(t, "analyze", "does-not-exist.sql"); code != 2 || !strings.Contains(errOut, "no such file") {
		t.Errorf("missing file: %d %s", code, errOut)
	}
	tmp := filepath.Join(t.TempDir(), "bad.sql")
	_ = os.WriteFile(tmp, []byte("CREATE TABLEX t();"), 0o644)
	if code, _, errOut := run(t, "analyze", tmp); code != 2 || !strings.Contains(errOut, "syntax error") {
		t.Errorf("parse error: %d %s", code, errOut)
	}
	if code, _, _ := run(t, "analyze"); code != 2 {
		t.Errorf("no args: %d", code)
	}
	if code, _, _ := run(t, "analyze", t.TempDir()); code != 2 {
		t.Errorf("empty dir: %d", code)
	}
}

func TestFixExamples(t *testing.T) {
	dir := t.TempDir()
	schema := filepath.Join(examples, "schema.sql")
	for _, name := range []string{"01_blocking_index", "02_add_column_constraints", "03_type_change_backfill", "04_safe_expand"} {
		out := filepath.Join(dir, name+".safe.sql")
		code, _, errOut := run(t, "fix", filepath.Join(examples, name+".sql"), "--schema", schema, "-o", out)
		if code != 0 {
			t.Fatalf("fix %s: exit %d\n%s", name, code, errOut)
		}
		if !strings.Contains(errOut, "verified: no CRITICAL findings remain") {
			t.Errorf("fix %s summary:\n%s", name, errOut)
		}
		// The rewritten file must pass analyze.
		if code, o, e := run(t, "analyze", out, "--schema", schema); code != 0 {
			t.Errorf("rewritten %s still fails analyze:\n%s%s", name, o, e)
		}
	}
}

func TestFixStdoutAndJSON(t *testing.T) {
	f := filepath.Join(examples, "01_blocking_index.sql")
	code, out, errOut := run(t, "fix", f, "--lock-timeout", "2s")
	if code != 0 || !strings.Contains(out, "CREATE INDEX CONCURRENTLY") || !strings.Contains(out, "SET lock_timeout = '2s'") {
		t.Fatalf("fix stdout: %d\n%s", code, out)
	}
	if strings.Contains(out, "migration-guard fix:") || !strings.Contains(errOut, "migration-guard fix:") {
		t.Errorf("summary must go to stderr so stdout stays pipeable")
	}
	code, out, _ = run(t, "fix", f, "--json")
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil || code != 0 || res["safe"] != true {
		t.Fatalf("fix --json: %d %v\n%s", code, err, out)
	}
}

func TestFixLLMRequiresKey(t *testing.T) {
	t.Setenv("LLM_API_KEY", "")
	if code, _, errOut := run(t, "fix", filepath.Join(examples, "01_blocking_index.sql"), "--llm"); code != 2 || !strings.Contains(errOut, "LLM_API_KEY") {
		t.Errorf("--llm without key: %d %s", code, errOut)
	}
}

func TestSimulateRequiresSchema(t *testing.T) {
	if code, _, errOut := run(t, "simulate", filepath.Join(examples, "01_blocking_index.sql")); code != 2 || !strings.Contains(errOut, "--schema") {
		t.Errorf("simulate without schema: %d %s", code, errOut)
	}
}

func TestServeRequiresSecret(t *testing.T) {
	t.Setenv("GITHUB_WEBHOOK_SECRET", "")
	if code, _, errOut := run(t, "serve"); code != 2 || !strings.Contains(errOut, "GITHUB_WEBHOOK_SECRET") {
		t.Errorf("serve without secret: %d %s", code, errOut)
	}
}

func TestServeAllowUnsignedNeedsLoopback(t *testing.T) {
	t.Setenv("GITHUB_WEBHOOK_SECRET", "")
	if code, _, errOut := run(t, "serve", "--allow-unsigned", "--port", "0"); code != 2 || !strings.Contains(errOut, "loopback") {
		t.Errorf("--allow-unsigned on all interfaces: %d %s", code, errOut)
	}
	for addr, want := range map[string]bool{"127.0.0.1:1": true, "[::1]:1": true, "localhost:1": true, ":8080": false, "0.0.0.0:1": false, "10.0.0.1:1": false} {
		if isLoopback(addr) != want {
			t.Errorf("isLoopback(%s) != %v", addr, want)
		}
	}
}

func TestVersionAndHelp(t *testing.T) {
	if code, out, _ := run(t, "--version"); code != 0 || !strings.Contains(out, "dev") {
		t.Errorf("version: %d %s", code, out)
	}
	if code, out, _ := run(t, "--help"); code != 0 || !strings.Contains(out, "simulate") || !strings.Contains(out, "serve") {
		t.Errorf("help: %d %s", code, out)
	}
}

// TestSimulateIntegration drives the simulate command end-to-end (needs
// MG_TEST_DSN).
func TestSimulateIntegration(t *testing.T) {
	dsn := os.Getenv("MG_TEST_DSN")
	if dsn == "" || testing.Short() {
		t.Skip("set MG_TEST_DSN to run")
	}
	code, out, errOut := run(t, "simulate", filepath.Join(examples, "01_blocking_index.sql"),
		"--schema", filepath.Join(examples, "schema.sql"), "--dsn", dsn, "--rows", "20000", "--workers", "4",
		"--warmup", "300ms", "--cooldown", "200ms", "--json", "-q")
	if code != 0 && code != 1 {
		t.Fatalf("simulate: exit %d\n%s", code, errOut)
	}
	var res map[string]any
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if res["migration_error"] != nil {
		t.Errorf("migration error: %v", res["migration_error"])
	}
}
