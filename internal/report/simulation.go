package report

import (
	"fmt"
	"io"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
	"github.com/migration-guard/migration-guard/internal/analyzer"
	"github.com/migration-guard/migration-guard/internal/simulator"
)

// RenderSimulation writes a simulation result as terminal tables.
func (t *Terminal) RenderSimulation(w io.Writer, r *simulator.Result) {
	dim := t.r.NewStyle().Faint(true)
	bold := t.r.NewStyle().Bold(true)
	cell := func(row, col int) lipgloss.Style {
		if row == table.HeaderRow {
			return t.r.NewStyle().Bold(true).Padding(0, 1)
		}
		return t.r.NewStyle().Padding(0, 1)
	}

	fmt.Fprintf(w, "%s %s %s\n", bold.Render("▸ simulate"), bold.Render(r.File),
		dim.Render(fmt.Sprintf("(%s · PostgreSQL %s · %d rows/table · %d workers · seeded in %.0f ms)",
			r.Target, r.ServerVersion, r.Rows, r.Workers, r.SeedMs)))

	fmt.Fprintln(w)
	fmt.Fprintln(w, bold.Render("Migration statements"))
	mt := table.New().Border(lipgloss.RoundedBorder()).BorderStyle(dim).
		Headers("#", "LINE", "STATIC", "DURATION", "RESULT", "STATEMENT")
	var sevs []analyzer.Severity
	for _, s := range r.Statements {
		result := "ok"
		if s.Attempts > 1 {
			result = fmt.Sprintf("ok after %d attempts", s.Attempts)
		}
		if s.Error != "" {
			result = "ERROR: " + Truncate(s.Error, 40)
		}
		sevs = append(sevs, s.Static)
		mt.Row(fmt.Sprint(s.Index), fmt.Sprint(s.Line), s.Static.String(), fmtMs(s.DurationMs), result, Truncate(s.SQL, 50))
	}
	mt.StyleFunc(func(row, col int) lipgloss.Style {
		if col == 2 && row >= 0 && row < len(sevs) {
			return t.sevStyle(sevs[row]).Padding(0, 1)
		}
		return cell(row, col)
	})
	fmt.Fprintln(w, mt.Render())

	fmt.Fprintln(w)
	fmt.Fprintln(w, bold.Render("Application traffic latency"))
	lt := table.New().Border(lipgloss.RoundedBorder()).BorderStyle(dim).
		Headers("PHASE", "OPS", "ERRORS", "OPS/S", "P50", "P95", "P99", "MAX").StyleFunc(cell)
	row := func(name string, s simulator.LatencyStats) {
		lt.Row(name, fmt.Sprint(s.Ops), fmt.Sprint(s.Errors), fmt.Sprintf("%.0f", s.Throughput),
			fmtMs(s.P50), fmtMs(s.P95), fmtMs(s.P99), fmtMs(s.Max))
	}
	row("baseline", r.Baseline)
	row(fmt.Sprintf("during (%.0f ms)", r.MigrationMs), r.During)
	for _, op := range []string{"SELECT", "UPDATE", "INSERT"} {
		if s, ok := r.DuringByOp[op]; ok {
			row("  └ "+op, s)
		}
	}
	row("after", r.After)
	fmt.Fprintln(w, lt.Render())

	fmt.Fprintln(w)
	fmt.Fprintln(w, bold.Render("Locks observed"))
	if len(r.MigrationLocks) == 0 {
		fmt.Fprintln(w, dim.Render("  migration held no relation locks long enough to be sampled"))
	}
	for _, h := range r.MigrationLocks {
		state := ""
		if !h.Granted {
			state = dim.Render(" (sampled while waiting; held too briefly to observe)")
		}
		fmt.Fprintf(w, "  migration held %s on %s%s %s\n", bold.Render(h.Mode.String()), h.Relation, state,
			dim.Render("→ blocks "+analyzer.BlocksSummary(h.Mode)))
	}
	fmt.Fprintf(w, "  %d application queries waited on locks (max %d concurrently), longest wait %s\n",
		r.BlockedQueries, r.MaxBlocked, fmtMs(r.LongestWaitMs))
	shown := 0
	for _, lw := range r.LockWaits {
		if shown == 5 {
			break
		}
		who := "app"
		if lw.IsMigration {
			who = "MIGRATION"
		}
		by := ""
		if lw.BlockedByMigration {
			by = " (blocked by migration)"
		}
		fmt.Fprintf(w, "    %s %-9s %s%s\n", dim.Render(fmt.Sprintf("%9s", fmtMs(lw.WaitMs))), who, Truncate(lw.Query, 70), dim.Render(by))
		shown++
	}

	if len(r.ErrorSamples) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, bold.Render("Application errors"))
		for _, e := range r.ErrorSamples {
			fmt.Fprintf(w, "  %s\n", Truncate(e, 140))
		}
	}

	fmt.Fprintf(w, "\n  %s\n", t.sevStyle(r.Verdict).Render(fmt.Sprintf("%s  simulation verdict: %s", verdict(r.Verdict), r.Verdict)))
	for _, reason := range r.Reasons {
		fmt.Fprintf(w, "     • %s\n", reason)
	}
}

func fmtMs(v float64) string {
	switch {
	case v >= 1000:
		return fmt.Sprintf("%.2f s", v/1000)
	case v >= 10:
		return fmt.Sprintf("%.0f ms", v)
	}
	return fmt.Sprintf("%.2f ms", v)
}
