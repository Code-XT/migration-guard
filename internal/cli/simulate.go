package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/migration-guard/migration-guard/internal/report"
	"github.com/migration-guard/migration-guard/internal/simulator"
	"github.com/spf13/cobra"
)

func newSimulateCmd(g *globalOpts) *cobra.Command {
	cfg := simulator.Config{}
	var (
		jsonOut  bool
		quiet    bool
		seedFile string
		failOn   string
	)
	cmd := &cobra.Command{
		Use:   "simulate <file.sql> --schema <base.sql>",
		Short: "Replay a migration on a seeded shadow database under concurrent load",
		Long: `Starts an ephemeral PostgreSQL container (or uses --dsn), applies the base
schema, bulk-seeds synthetic rows, runs SELECT/UPDATE/INSERT traffic from
concurrent workers and executes the migration while a monitor samples
pg_locks / pg_stat_activity. Reports p50/p95/p99 latency before, during and
after the migration, lock waits, and the locks the migration actually held.

With --dsn the simulator creates and drops its own scratch database; it never
touches existing data, but the role needs CREATEDB.`,
		Example: `  migration-guard simulate migration.sql --schema db/schema.sql --rows 200000
  migration-guard simulate migration.sql --schema db/schema.sql --blocker-tx 3s
  migration-guard simulate migration.sql --schema db/schema.sql --dsn postgres://postgres:pw@localhost:5432/postgres`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if g.schema == "" {
				return &ExitError{Code: 2, Err: fmt.Errorf("simulate requires --schema <base.sql>")}
			}
			threshold, err := parseFailOn(failOn)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			schema, err := os.ReadFile(g.schema)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			mig, err := readInput(args[0], cmd.InOrStdin())
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			if seedFile != "" {
				b, err := os.ReadFile(seedFile)
				if err != nil {
					return &ExitError{Code: 2, Err: err}
				}
				cfg.SeedSQL = string(b)
			}
			cfg.SchemaSQL, cfg.MigrationSQL, cfg.MigrationFile, cfg.PGVersion = string(schema), mig, args[0], g.pgVersion
			if cfg.LockRetries <= 0 {
				cfg.NoLockRetry = true // --lock-retries 0 disables retries
			}
			stderr := cmd.ErrOrStderr()
			if !quiet {
				cfg.Logf = func(format string, a ...any) {
					fmt.Fprintf(stderr, "  · "+format+"\n", a...)
				}
			}
			res, err := simulator.Run(cmd.Context(), cfg)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			out := cmd.OutOrStdout()
			if jsonOut {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				if err := enc.Encode(res); err != nil {
					return err
				}
			} else {
				fmt.Fprintln(out)
				report.NewTerminal(out, false).RenderSimulation(out, res)
			}
			if res.Verdict >= threshold {
				return errUnsafe
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.IntVar(&cfg.Rows, "rows", 200_000, "synthetic rows per table")
	f.IntVar(&cfg.Workers, "workers", 16, "concurrent traffic workers")
	f.StringVar(&cfg.DSN, "dsn", "", "use an existing PostgreSQL server instead of Docker")
	f.StringVar(&cfg.Image, "image", "postgres:16-alpine", "Docker image for the shadow database")
	f.StringVar(&cfg.DockerBin, "docker", "docker", "container CLI (docker or podman)")
	f.BoolVar(&cfg.KeepContainer, "keep-container", false, "do not remove the container afterwards")
	f.StringVar(&seedFile, "seed", "", "custom seed SQL instead of generated data")
	f.DurationVar(&cfg.Warmup, "warmup", 3*time.Second, "baseline traffic before the migration")
	f.DurationVar(&cfg.Cooldown, "cooldown", 2*time.Second, "traffic after the migration")
	f.DurationVar(&cfg.BlockerTx, "blocker-tx", 0, "hold a read transaction open this long when the migration starts (reproduces lock queues)")
	f.DurationVar(&cfg.Timeout, "timeout", 10*time.Minute, "abort the migration after this long")
	f.DurationVar(&cfg.QueryTimeout, "query-timeout", 60*time.Second, "per-query timeout for traffic")
	f.DurationVar(&cfg.PollInterval, "poll-interval", 25*time.Millisecond, "lock monitor sampling interval")
	f.DurationVar(&cfg.WarnWait, "warn-wait", 100*time.Millisecond, "lock wait that makes the verdict WARNING")
	f.DurationVar(&cfg.CriticalWait, "critical-wait", time.Second, "lock wait that makes the verdict CRITICAL")
	f.IntVar(&cfg.LockRetries, "lock-retries", 10, "retry statements that hit lock_timeout this many times (autocommit only)")
	f.BoolVar(&jsonOut, "json", false, "output JSON")
	f.BoolVarP(&quiet, "quiet", "q", false, "no progress output")
	f.StringVar(&failOn, "fail-on", "critical", "exit 1 at this verdict: critical, warning, never")
	return cmd
}
