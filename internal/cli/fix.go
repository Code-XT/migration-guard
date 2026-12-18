package cli

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/migration-guard/migration-guard/internal/analyzer"
	"github.com/migration-guard/migration-guard/internal/report"
	"github.com/migration-guard/migration-guard/internal/rewriter"
	"github.com/spf13/cobra"
)

func newFixCmd(g *globalOpts) *cobra.Command {
	var (
		output      string
		jsonOut     bool
		useLLM      bool
		batchSize   int
		lockTimeout string
	)
	cmd := &cobra.Command{
		Use:   "fix <file.sql|->",
		Short: "Generate a verified zero-downtime rewrite (expand/contract)",
		Long: `Rewrites dangerous statements into a zero-downtime plan using deterministic
rules that work fully offline. The result is re-analysed; the command exits 1
if any CRITICAL finding remains.

With --llm, statements the rules cannot handle are sent to an LLM configured by
LLM_API_KEY (+ optional LLM_PROVIDER=anthropic|openai, LLM_MODEL, LLM_BASE_URL).
LLM output is accepted only if the analyzer finds no CRITICAL issue in it.`,
		Example: `  migration-guard fix db/migrations/0042_add_index.sql -o 0042_add_index.safe.sql
  migration-guard fix migration.sql --schema db/schema.sql --batch-size 10000`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			src, err := readInput(args[0], cmd.InOrStdin())
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			cat, err := g.catalog()
			if err != nil {
				return err
			}
			opts := rewriter.Options{PGVersion: g.pgVersion, Catalog: cat, BatchSize: batchSize, LockTimeout: lockTimeout}
			if useLLM {
				l := rewriter.LLMFromEnv()
				if l == nil {
					return &ExitError{Code: 2, Err: fmt.Errorf("--llm requires LLM_API_KEY")}
				}
				opts.LLM = l
			}
			res, err := rewriter.Rewrite(cmd.Context(), args[0], src, opts)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			stdout, stderr := cmd.OutOrStdout(), cmd.ErrOrStderr()
			switch {
			case jsonOut:
				enc := json.NewEncoder(stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(res); err != nil {
					return err
				}
			case output != "":
				if err := os.WriteFile(output, []byte(res.SQL), 0o644); err != nil {
					return &ExitError{Code: 2, Err: err}
				}
			default:
				fmt.Fprint(stdout, res.SQL)
			}
			if !jsonOut {
				summarizeFix(stderr, res, output)
			}
			if !res.Safe {
				return errUnsafe
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the rewritten SQL to this file instead of stdout")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "output the full result (SQL, changes, verification) as JSON")
	cmd.Flags().BoolVar(&useLLM, "llm", false, "use an LLM (LLM_API_KEY) for statements the rules cannot rewrite")
	cmd.Flags().IntVar(&batchSize, "batch-size", 5000, "rows per batch in generated backfills")
	cmd.Flags().StringVar(&lockTimeout, "lock-timeout", "500ms", "lock_timeout to set at the top of the rewrite; it caps how long traffic can queue behind a DDL lock request")
	return cmd
}

func summarizeFix(w interface{ Write([]byte) (int, error) }, res *rewriter.Result, output string) {
	fmt.Fprintf(w, "\nmigration-guard fix: %s → %s %s\n", res.Original.Severity, res.Verified.Severity, report.Emoji(res.Verified.Severity))
	for _, c := range res.Changes {
		fmt.Fprintf(w, "  • line %d [%s] %s\n", c.Line, c.Source, c.Description)
	}
	for _, u := range res.Unresolved {
		fmt.Fprintf(w, "  ! manual review: %s\n", u)
	}
	for _, s := range res.Verified.Statements {
		for _, f := range s.Findings {
			if f.Severity >= analyzer.SeverityWarning {
				fmt.Fprintf(w, "  %s remaining %s (line %d): %s\n", report.Emoji(f.Severity), f.Rule, s.Line, f.Message)
			}
		}
	}
	if output != "" {
		fmt.Fprintf(w, "  wrote %s\n", output)
	}
	if res.Safe {
		fmt.Fprintln(w, "  verified: no CRITICAL findings remain")
	} else {
		fmt.Fprintln(w, "  NOT VERIFIED: CRITICAL findings remain; manual changes required")
	}
}
