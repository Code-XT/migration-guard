// Package cli wires the migration-guard commands together with cobra.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/migration-guard/migration-guard/internal/analyzer"
	"github.com/spf13/cobra"
)

// Version is set at build time with -ldflags "-X .../internal/cli.Version=v1.2.3".
var Version = "dev"

// ExitError carries a process exit code. Code 1 means "the migration is
// unsafe"; code 2 means usage or input errors.
type ExitError struct {
	Code int
	Err  error
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit status %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

// errUnsafe is returned when the verdict meets the failure threshold. It has
// no message: the report already explains why.
var errUnsafe = &ExitError{Code: 1}

type globalOpts struct {
	pgVersion int
	schema    string
}

// NewRootCommand builds the CLI. stdout/stderr are injectable for tests.
func NewRootCommand(stdout, stderr io.Writer) *cobra.Command {
	g := &globalOpts{}
	root := &cobra.Command{
		Use:   "migration-guard",
		Short: "Zero-downtime PostgreSQL migration analysis, lock simulation and safe rewrites",
		Long: `MigrationGuard catches PostgreSQL migrations that would take dangerous locks
before they reach production.

  analyze   static AST analysis of lock modes and table rewrites (exit 1 on CRITICAL)
  simulate  replay the migration on a seeded shadow database under live traffic
  fix       generate a verified zero-downtime expand/contract rewrite
  serve     GitHub pull-request webhook service`,
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       Version,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.PersistentFlags().IntVar(&g.pgVersion, "pg-version", analyzer.DefaultPGVersion, "target PostgreSQL major version")
	root.PersistentFlags().StringVar(&g.schema, "schema", "", "base schema SQL file (enables type-aware rules; required by simulate)")
	root.AddCommand(newAnalyzeCmd(g), newSimulateCmd(g), newFixCmd(g), newServeCmd(g))
	return root
}

// Execute runs the CLI and returns the process exit code.
func Execute(args []string, stdout, stderr io.Writer) int {
	root := NewRootCommand(stdout, stderr)
	root.SetArgs(args)
	err := root.Execute()
	if err == nil {
		return 0
	}
	var ee *ExitError
	if errors.As(err, &ee) {
		if ee.Err != nil {
			fmt.Fprintln(stderr, "error:", ee.Err)
		}
		return ee.Code
	}
	fmt.Fprintln(stderr, "error:", err)
	return 2
}

func (g *globalOpts) catalog() (*analyzer.Catalog, error) {
	if g.schema == "" {
		return nil, nil
	}
	src, err := os.ReadFile(g.schema)
	if err != nil {
		return nil, &ExitError{Code: 2, Err: err}
	}
	cat, err := analyzer.CatalogFromSQL(string(src))
	if err != nil {
		return nil, &ExitError{Code: 2, Err: fmt.Errorf("%s: %w", g.schema, err)}
	}
	return cat, nil
}

// expandInputs turns file and directory arguments into a sorted list of SQL
// files. "-" means stdin.
func expandInputs(args []string) ([]string, error) {
	var out []string
	for _, a := range args {
		if a == "-" {
			out = append(out, a)
			continue
		}
		info, err := os.Stat(a)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			out = append(out, a)
			continue
		}
		var found []string
		err = filepath.WalkDir(a, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.EqualFold(filepath.Ext(p), ".sql") {
				found = append(found, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		sort.Strings(found)
		out = append(out, found...)
	}
	return out, nil
}

func readInput(path string, stdin io.Reader) (string, error) {
	if path == "-" {
		b, err := io.ReadAll(stdin)
		return string(b), err
	}
	b, err := os.ReadFile(path)
	return string(b), err
}
