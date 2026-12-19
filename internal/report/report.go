// Package report renders analysis results as terminal tables, JSON or
// GitHub-flavoured Markdown.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Code-XT/migration-guard/internal/analyzer"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/lipgloss/table"
)

// JSON writes reports as indented JSON. A single report is written as an
// object, several as an array.
func JSON(w io.Writer, reports []*analyzer.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if len(reports) == 1 {
		return enc.Encode(reports[0])
	}
	return enc.Encode(reports)
}

// Terminal renders reports as human-readable tables. Colour is enabled only
// when w is a terminal that supports it (and NO_COLOR is unset).
type Terminal struct {
	r       *lipgloss.Renderer
	verbose bool
}

// NewTerminal creates a terminal renderer for w.
func NewTerminal(w io.Writer, verbose bool) *Terminal {
	return &Terminal{r: lipgloss.NewRenderer(w), verbose: verbose}
}

func (t *Terminal) sevStyle(s analyzer.Severity) lipgloss.Style {
	st := t.r.NewStyle().Bold(true)
	switch s {
	case analyzer.SeverityCritical:
		return st.Foreground(lipgloss.Color("9"))
	case analyzer.SeverityWarning:
		return st.Foreground(lipgloss.Color("11"))
	}
	return st.Foreground(lipgloss.Color("10"))
}

// Truncate shortens s to n runes, collapsing whitespace.
func Truncate(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func lockLabel(m analyzer.LockMode) string {
	if m == analyzer.LockNone {
		return "-"
	}
	return m.String()
}

// Render writes all reports to w.
func (t *Terminal) Render(w io.Writer, reports []*analyzer.Report) {
	dim := t.r.NewStyle().Faint(true)
	bold := t.r.NewStyle().Bold(true)
	for i, rep := range reports {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "%s %s %s\n", bold.Render("▸"), bold.Render(rep.File), dim.Render(fmt.Sprintf("(PostgreSQL %d)", rep.PGVersion)))

		tbl := table.New().
			Border(lipgloss.RoundedBorder()).
			BorderStyle(dim).
			Headers("#", "LINE", "SEVERITY", "LOCK", "BLOCKS", "IMPACT", "STATEMENT")
		var rows []*analyzer.StatementReport
		for j := range rep.Statements {
			s := &rep.Statements[j]
			if !t.verbose && s.Severity == analyzer.SeveritySafe && s.LockMode == analyzer.LockNone {
				continue // hide BEGIN/SET/... noise
			}
			rows = append(rows, s)
			blocks := analyzer.BlocksSummary(s.LockMode)
			impact := string(s.Impact)
			if impact == "" {
				impact = "-"
			}
			if s.NewTable && s.Severity == analyzer.SeveritySafe && s.LockMode > analyzer.LockNone {
				impact = "new table"
			}
			tbl.Row(fmt.Sprint(s.Index), fmt.Sprint(s.Line), s.Severity.String(), lockLabel(s.LockMode), blocks, impact, Truncate(s.SQL, 52))
		}
		tbl.StyleFunc(func(row, col int) lipgloss.Style {
			base := t.r.NewStyle().Padding(0, 1)
			if row == table.HeaderRow {
				return base.Bold(true)
			}
			if col == 2 && row >= 0 && row < len(rows) {
				return t.sevStyle(rows[row].Severity).Padding(0, 1)
			}
			return base
		})
		if len(rows) == 0 {
			fmt.Fprintln(w, dim.Render("  no lock-taking statements (use --verbose to list all)"))
		} else {
			fmt.Fprintln(w, tbl.Render())
		}

		for _, s := range rep.Statements {
			for _, f := range s.Findings {
				fmt.Fprintf(w, "  %s %s %s\n", t.sevStyle(f.Severity).Render(fmt.Sprintf("%-8s", f.Severity)),
					bold.Render(f.Rule), dim.Render(fmt.Sprintf("(statement %d, line %d)", s.Index, s.Line)))
				fmt.Fprintf(w, "           %s\n", f.Message)
				if f.Impact != "" && f.Impact != analyzer.ImpactNone {
					fmt.Fprintf(w, "           %s %s · %s %s\n", dim.Render("impact:"), f.Impact, dim.Render("lock:"), lockLabel(f.LockMode))
				}
				if f.Suggestion != "" {
					fmt.Fprintf(w, "           %s %s\n", t.r.NewStyle().Foreground(lipgloss.Color("14")).Render("fix:"), f.Suggestion)
				}
			}
		}
		sum := rep.Summary
		fmt.Fprintf(w, "  %s  %d statements · %s · %s · %s\n",
			t.sevStyle(rep.Severity).Render(verdict(rep.Severity)), sum.Statements,
			t.sevStyle(analyzer.SeverityCritical).Render(fmt.Sprintf("%d critical", sum.Critical)),
			t.sevStyle(analyzer.SeverityWarning).Render(fmt.Sprintf("%d warning", sum.Warning)),
			t.sevStyle(analyzer.SeveritySafe).Render(fmt.Sprintf("%d safe", sum.Safe)))
	}
}

func verdict(s analyzer.Severity) string {
	switch s {
	case analyzer.SeverityCritical:
		return "✗ UNSAFE"
	case analyzer.SeverityWarning:
		return "! REVIEW"
	}
	return "✓ SAFE"
}

// Emoji returns a status marker for Markdown output.
func Emoji(s analyzer.Severity) string {
	switch s {
	case analyzer.SeverityCritical:
		return "🔴"
	case analyzer.SeverityWarning:
		return "🟡"
	}
	return "🟢"
}

// CommentMarker identifies MigrationGuard's PR comment so it can be updated
// in place instead of posting a new one on every push.
const CommentMarker = "<!-- migration-guard-report -->"

// Markdown renders reports as a GitHub PR comment.
func Markdown(reports []*analyzer.Report) string {
	var b strings.Builder
	worst := analyzer.SeveritySafe
	for _, r := range reports {
		if r.Severity > worst {
			worst = r.Severity
		}
	}
	b.WriteString(CommentMarker + "\n")
	fmt.Fprintf(&b, "## %s MigrationGuard: %s\n\n", Emoji(worst), strings.TrimLeft(verdict(worst), "✗!✓ "))
	if len(reports) == 0 {
		b.WriteString("No SQL migrations changed in this pull request.\n")
		return b.String()
	}
	for _, r := range reports {
		fmt.Fprintf(&b, "### %s %s\n\n", Emoji(r.Severity), Code(r.File))
		fmt.Fprintf(&b, "%d statements · **%d critical** · %d warning · %d safe (PostgreSQL %d)\n\n",
			r.Summary.Statements, r.Summary.Critical, r.Summary.Warning, r.Summary.Safe, r.PGVersion)
		if r.Summary.Critical+r.Summary.Warning == 0 {
			continue
		}
		b.WriteString("| Line | Severity | Rule | Lock | Blocks | Statement |\n|---:|---|---|---|---|---|\n")
		for _, s := range r.Statements {
			for _, f := range s.Findings {
				fmt.Fprintf(&b, "| %d | %s %s | `%s` | %s | %s | %s |\n", s.Line, Emoji(f.Severity), f.Severity, f.Rule,
					lockLabel(f.LockMode), analyzer.BlocksSummary(f.LockMode), Code(Truncate(s.SQL, 70)))
			}
		}
		b.WriteString("\n<details><summary>Details and suggested fixes</summary>\n\n")
		for _, s := range r.Statements {
			for _, f := range s.Findings {
				fmt.Fprintf(&b, "- **Line %d · `%s`** — %s", s.Line, f.Rule, Text(f.Message))
				if f.Suggestion != "" {
					fmt.Fprintf(&b, "<br>💡 %s", Text(f.Suggestion))
				}
				b.WriteString("\n")
			}
		}
		b.WriteString("\n</details>\n\n")
	}
	if worst == analyzer.SeverityCritical {
		b.WriteString("Run `migration-guard fix <file.sql>` locally to generate a zero-downtime rewrite.\n")
	}
	return b.String()
}

// Code renders s as a single-line inline code span that the content cannot
// break out of: the fence is one backtick longer than the longest run of
// backticks inside (CommonMark), and pipes are escaped for GFM tables.
// Mentions and links inside code spans are not rendered by GitHub.
func Code(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "|", "\\|").Replace(s)
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > longest {
				longest = run
			}
		} else {
			run = 0
		}
	}
	fence := strings.Repeat("`", longest+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") || longest > 0 {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}

// mdSpecial are characters escaped in prose: markdown syntax and raw HTML.
var mdSpecial = strings.NewReplacer(
	"\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]",
	"<", "&lt;", ">", "&gt;", "|", "\\|", "#", "\\#", "!", "\\!", "~", "\\~",
	// A zero-width space after @ stops GitHub turning text into a mention.
	"@", "@\u200b",
	"\r\n", " ", "\n", " ", "\r", " ",
)

// Text escapes prose that may contain user-controlled names (tables,
// columns, types) so it renders literally: no links, mentions or HTML.
func Text(s string) string { return mdSpecial.Replace(s) }
