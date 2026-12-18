// Command migration-guard analyses, simulates and rewrites PostgreSQL
// migrations for zero-downtime deploys.
package main

import (
	"os"

	"github.com/migration-guard/migration-guard/internal/cli"
)

func main() {
	os.Exit(cli.Execute(os.Args[1:], os.Stdout, os.Stderr))
}
