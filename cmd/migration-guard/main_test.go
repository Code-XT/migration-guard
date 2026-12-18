package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestBinaryAgainstExamples compiles the real binary and runs it as a user
// would, checking exit codes and that every fix verifies.
func TestBinaryAgainstExamples(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := filepath.Join(t.TempDir(), "migration-guard")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	examples := filepath.Join("..", "..", "examples")
	schema := filepath.Join(examples, "schema.sql")

	run := func(args ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		cmd := exec.Command(bin, args...)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		cmd.Env = append(os.Environ(), "NO_COLOR=1")
		err := cmd.Run()
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode(), stdout.String(), stderr.String()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0, stdout.String(), stderr.String()
	}

	want := map[string]int{
		"01_blocking_index.sql":         1,
		"02_add_column_constraints.sql": 1,
		"03_type_change_backfill.sql":   1,
		"04_safe_expand.sql":            0,
	}
	for name, code := range want {
		f := filepath.Join(examples, name)
		if got, out, errOut := run("analyze", f, "--schema", schema); got != code {
			t.Errorf("analyze %s: exit %d, want %d\n%s%s", name, got, code, out, errOut)
		}
		fixed := filepath.Join(t.TempDir(), name)
		got, _, errOut := run("fix", f, "--schema", schema, "-o", fixed)
		if got != 0 || !strings.Contains(errOut, "verified: no CRITICAL findings remain") {
			t.Errorf("fix %s: exit %d\n%s", name, got, errOut)
		}
		if got, out, _ := run("analyze", fixed, "--schema", schema); got != 0 {
			t.Errorf("fixed %s does not pass analyze:\n%s", name, out)
		}
	}
	if got, out, _ := run("analyze", examples, "--json"); got != 1 || !strings.HasPrefix(strings.TrimSpace(out), "[") {
		t.Errorf("analyze dir --json: exit %d", got)
	}
}
