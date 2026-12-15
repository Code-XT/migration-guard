package analyzer

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Severity classifies how dangerous a statement is for a live database.
type Severity int

const (
	SeveritySafe Severity = iota
	SeverityWarning
	SeverityCritical
)

func (s Severity) String() string {
	switch s {
	case SeveritySafe:
		return "SAFE"
	case SeverityWarning:
		return "WARNING"
	case SeverityCritical:
		return "CRITICAL"
	}
	return fmt.Sprintf("Severity(%d)", int(s))
}

// ParseSeverity parses SAFE / WARNING / CRITICAL (case-insensitive).
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "SAFE", "NONE":
		return SeveritySafe, nil
	case "WARNING", "WARN":
		return SeverityWarning, nil
	case "CRITICAL", "CRIT":
		return SeverityCritical, nil
	}
	return 0, fmt.Errorf("unknown severity %q (want safe, warning or critical)", s)
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}
	v, err := ParseSeverity(str)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Impact describes how long a lock is likely to be held.
type Impact string

const (
	ImpactNone       Impact = "none"
	ImpactMetadata   Impact = "metadata-only"   // catalog change, lock held for milliseconds
	ImpactTableScan  Impact = "full-table-scan" // lock held for O(rows) while validating
	ImpactRewrite    Impact = "table-rewrite"   // whole heap + indexes rewritten
	ImpactIndexBuild Impact = "index-build"     // lock held for the whole build
	ImpactRowLocks   Impact = "row-locks"       // locks every touched row; WAL + bloat
	ImpactError      Impact = "will-fail"       // statement will error at runtime
	ImpactOnline     Impact = "online"          // long-running but does not block reads/writes
	ImpactBounded    Impact = "bounded-rows"    // DML limited to a small/batched set of rows
)

// Finding is a single rule violation (or informational result).
type Finding struct {
	Rule       string   `json:"rule"`
	Severity   Severity `json:"severity"`
	Table      string   `json:"table,omitempty"`
	LockMode   LockMode `json:"lock_mode"`
	Blocks     []string `json:"blocks,omitempty"`
	Impact     Impact   `json:"impact"`
	Message    string   `json:"message"`
	Suggestion string   `json:"suggestion,omitempty"`
}

// StatementReport is the analysis of a single SQL statement.
type StatementReport struct {
	Index    int       `json:"index"`
	Line     int       `json:"line"`
	SQL      string    `json:"sql"`
	Kind     string    `json:"kind"`
	Tables   []string  `json:"tables,omitempty"`
	LockMode LockMode  `json:"lock_mode"`
	Blocks   []string  `json:"blocks,omitempty"`
	Impact   Impact    `json:"impact,omitempty"`
	Severity Severity  `json:"severity"`
	Findings []Finding `json:"findings,omitempty"`
	InTx     bool      `json:"in_transaction"`
	NewTable bool      `json:"targets_new_table,omitempty"`
	Ignored  []string  `json:"ignored_rules,omitempty"`
}

// Report is the result of analysing one migration file.
type Report struct {
	File       string            `json:"file"`
	PGVersion  int               `json:"pg_version"`
	Severity   Severity          `json:"severity"`
	Statements []StatementReport `json:"statements"`
	Summary    Summary           `json:"summary"`
}

// Summary counts statements by severity.
type Summary struct {
	Statements int `json:"statements"`
	Critical   int `json:"critical"`
	Warning    int `json:"warning"`
	Safe       int `json:"safe"`
}

// Findings returns all findings across statements in order.
func (r *Report) Findings() []Finding {
	var out []Finding
	for _, s := range r.Statements {
		out = append(out, s.Findings...)
	}
	return out
}

// HasRule reports whether any finding in the report has the given rule ID.
func (r *Report) HasRule(rule string) bool {
	for _, f := range r.Findings() {
		if f.Rule == rule {
			return true
		}
	}
	return false
}
