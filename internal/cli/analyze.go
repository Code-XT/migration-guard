package cli

import (
	"fmt"
	"strings"

	"github.com/migration-guard/migration-guard/internal/analyzer"
	"github.com/migration-guard/migration-guard/internal/report"
	"github.com/spf13/cobra"
)

func parseFailOn(s string) (analyzer.Severity, error) {
	if strings.EqualFold(s, "never") {
		return analyzer.Severity(99), nil
	}
	return analyzer.ParseSeverity(s)
}

func newAnalyzeCmd(g *globalOpts) *cobra.Command {
	var (
		jsonOut bool
		format  string
		failOn  string
		verbose bool
	)
	cmd := &cobra.Command{
		Use:   "analyze <file.sql|dir|->...",
		Short: "Statically analyse migrations for dangerous locks (exit 1 on CRITICAL)",
		Example: `  migration-guard analyze db/migrations/20240101_add_index.sql
  migration-guard analyze db/migrations/ --schema db/schema.sql --json
  cat migration.sql | migration-guard analyze - --format markdown`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			threshold, err := parseFailOn(failOn)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			if jsonOut {
				format = "json"
			}
			files, err := expandInputs(args)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			if len(files) == 0 {
				return &ExitError{Code: 2, Err: fmt.Errorf("no .sql files found in %s", strings.Join(args, ", "))}
			}
			cat, err := g.catalog()
			if err != nil {
				return err
			}
			if cat == nil {
				cat = analyzer.NewCatalog()
			}
			var reports []*analyzer.Report
			for _, f := range files {
				src, err := readInput(f, cmd.InOrStdin())
				if err != nil {
					return &ExitError{Code: 2, Err: err}
				}
				name := f
				if f == "-" {
					name = "stdin"
				}
				rep, err := analyzer.Analyze(name, src, analyzer.Options{PGVersion: g.pgVersion, Catalog: cat})
				if err != nil {
					return &ExitError{Code: 2, Err: err}
				}
				reports = append(reports, rep)
				// Later migrations see the schema as earlier ones left it.
				_ = cat.ApplySQL(src)
			}
			out := cmd.OutOrStdout()
			switch format {
			case "json":
				if err := report.JSON(out, reports); err != nil {
					return err
				}
			case "markdown", "md":
				fmt.Fprint(out, report.Markdown(reports))
			case "table", "":
				report.NewTerminal(out, verbose).Render(out, reports)
			default:
				return &ExitError{Code: 2, Err: fmt.Errorf("unknown --format %q (table, json, markdown)", format)}
			}
			for _, r := range reports {
				if r.Severity >= threshold {
					return errUnsafe
				}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output JSON (shorthand for --format json)")
	cmd.Flags().StringVarP(&format, "format", "f", "table", "output format: table, json, markdown")
	cmd.Flags().StringVar(&failOn, "fail-on", "critical", "exit 1 at this severity: critical, warning, never")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "show every statement, including lock-free ones")
	return cmd
}
