package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/migration-guard/migration-guard/internal/server"
	"github.com/spf13/cobra"
)

func newServeCmd(g *globalOpts) *cobra.Command {
	var (
		port          int
		addr          string
		paths         []string
		schemaPath    string
		failOn        string
		apiURL        string
		allowUnsigned bool
	)
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the GitHub pull-request webhook service",
		Long: `Serves:
  POST /webhook   GitHub webhook (pull_request events): analyses changed .sql files,
                  upserts a PR comment and sets a "migration-guard" commit status
  POST /analyze   raw SQL in, JSON report out
  GET  /healthz   liveness

Environment:
  GITHUB_WEBHOOK_SECRET  webhook secret (required unless --allow-unsigned)
  GITHUB_TOKEN           token with pull-requests:write, statuses:write, contents:read`,
		Example: `  GITHUB_WEBHOOK_SECRET=... GITHUB_TOKEN=... migration-guard serve --port 8080 \
      --paths 'db/migrations/*.sql' --schema-path db/schema.sql`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			threshold, err := parseFailOn(failOn)
			if err != nil {
				return &ExitError{Code: 2, Err: err}
			}
			secret := os.Getenv("GITHUB_WEBHOOK_SECRET")
			if secret == "" && !allowUnsigned {
				return &ExitError{Code: 2, Err: errors.New("GITHUB_WEBHOOK_SECRET is not set (use --allow-unsigned only for local testing)")}
			}
			logger := slog.New(slog.NewJSONHandler(cmd.ErrOrStderr(), nil))
			if os.Getenv("GITHUB_TOKEN") == "" {
				logger.Warn("GITHUB_TOKEN is not set: GitHub API calls will be unauthenticated and comments/statuses will fail")
			}
			srv := server.New(server.Config{
				Secret: secret, AllowUnsigned: allowUnsigned,
				GitHub: &server.GitHub{BaseURL: apiURL, Token: os.Getenv("GITHUB_TOKEN")},
				Paths:  paths, SchemaPath: schemaPath, PGVersion: g.pgVersion, FailOn: threshold, Logger: logger,
			})
			listen := addr
			if listen == "" {
				listen = net.JoinHostPort("", strconv.Itoa(port))
			}
			httpSrv := &http.Server{Addr: listen, Handler: srv, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}

			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			errc := make(chan error, 1)
			go func() { errc <- httpSrv.ListenAndServe() }()
			logger.Info("migration-guard webhook server listening", "addr", listen, "version", Version)
			select {
			case err := <-errc:
				if !errors.Is(err, http.ErrServerClosed) {
					return &ExitError{Code: 2, Err: fmt.Errorf("listen: %w", err)}
				}
			case <-ctx.Done():
				logger.Info("shutting down")
				sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				_ = httpSrv.Shutdown(sctx)
				srv.Wait() // finish in-flight deliveries
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.IntVarP(&port, "port", "p", 8080, "listen port")
	f.StringVar(&addr, "addr", "", "listen address (overrides --port), e.g. 127.0.0.1:8080")
	f.StringSliceVar(&paths, "paths", nil, "glob patterns or dir/ prefixes selecting migration files (default: every *.sql)")
	f.StringVar(&schemaPath, "schema-path", "", "repository path of the base schema, read at the PR head commit")
	f.StringVar(&failOn, "fail-on", "critical", "severity that fails the commit status: critical, warning, never")
	f.StringVar(&apiURL, "github-api", "https://api.github.com", "GitHub API base URL (GHES: https://host/api/v3)")
	f.BoolVar(&allowUnsigned, "allow-unsigned", false, "accept deliveries without a valid signature (local testing only)")
	return cmd
}
