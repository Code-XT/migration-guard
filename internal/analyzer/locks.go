package analyzer

import (
	"encoding/json"
	"fmt"
	"strings"
)

// LockMode is a PostgreSQL table-level lock mode, ordered from weakest to
// strongest. The numeric order matches the PostgreSQL documentation
// (https://www.postgresql.org/docs/current/explicit-locking.html).
type LockMode int

const (
	LockNone LockMode = iota
	LockAccessShare
	LockRowShare
	LockRowExclusive
	LockShareUpdateExclusive
	LockShare
	LockShareRowExclusive
	LockExclusive
	LockAccessExclusive
)

var lockModeNames = map[LockMode]string{
	LockNone:                 "NONE",
	LockAccessShare:          "ACCESS SHARE",
	LockRowShare:             "ROW SHARE",
	LockRowExclusive:         "ROW EXCLUSIVE",
	LockShareUpdateExclusive: "SHARE UPDATE EXCLUSIVE",
	LockShare:                "SHARE",
	LockShareRowExclusive:    "SHARE ROW EXCLUSIVE",
	LockExclusive:            "EXCLUSIVE",
	LockAccessExclusive:      "ACCESS EXCLUSIVE",
}

func (m LockMode) String() string {
	if s, ok := lockModeNames[m]; ok {
		return s
	}
	return fmt.Sprintf("LockMode(%d)", int(m))
}

// MarshalJSON renders the lock mode by name.
func (m LockMode) MarshalJSON() ([]byte, error) { return json.Marshal(m.String()) }

// UnmarshalJSON parses a lock mode name.
func (m *LockMode) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	parsed, ok := ParseLockMode(s)
	if !ok {
		return fmt.Errorf("unknown lock mode %q", s)
	}
	*m = parsed
	return nil
}

// ParseLockMode parses names like "AccessExclusiveLock" (pg_locks.mode) or
// "ACCESS EXCLUSIVE".
func ParseLockMode(s string) (LockMode, bool) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSuffix(s, "Lock"), " ", ""))
	for m, name := range lockModeNames {
		if strings.ReplaceAll(name, " ", "") == norm {
			return m, true
		}
	}
	return LockNone, false
}

// conflicts is the PostgreSQL table-level lock conflict matrix.
var conflicts = map[LockMode][]LockMode{
	LockAccessShare:          {LockAccessExclusive},
	LockRowShare:             {LockExclusive, LockAccessExclusive},
	LockRowExclusive:         {LockShare, LockShareRowExclusive, LockExclusive, LockAccessExclusive},
	LockShareUpdateExclusive: {LockShareUpdateExclusive, LockShare, LockShareRowExclusive, LockExclusive, LockAccessExclusive},
	LockShare:                {LockRowExclusive, LockShareUpdateExclusive, LockShareRowExclusive, LockExclusive, LockAccessExclusive},
	LockShareRowExclusive:    {LockRowExclusive, LockShareUpdateExclusive, LockShare, LockShareRowExclusive, LockExclusive, LockAccessExclusive},
	LockExclusive:            {LockRowShare, LockRowExclusive, LockShareUpdateExclusive, LockShare, LockShareRowExclusive, LockExclusive, LockAccessExclusive},
	LockAccessExclusive:      {LockAccessShare, LockRowShare, LockRowExclusive, LockShareUpdateExclusive, LockShare, LockShareRowExclusive, LockExclusive, LockAccessExclusive},
}

// ConflictsWith reports whether two lock modes conflict.
func (m LockMode) ConflictsWith(other LockMode) bool {
	for _, c := range conflicts[m] {
		if c == other {
			return true
		}
	}
	return false
}

// workload maps everyday application/maintenance operations to the lock they
// take, so that a migration's lock can be translated into "what it blocks".
var workload = []struct {
	Op   string
	Lock LockMode
}{
	{"SELECT", LockAccessShare},
	{"SELECT FOR UPDATE/SHARE", LockRowShare},
	{"INSERT/UPDATE/DELETE", LockRowExclusive},
	{"VACUUM/ANALYZE", LockShareUpdateExclusive},
	{"CREATE INDEX CONCURRENTLY", LockShareUpdateExclusive},
	{"CREATE INDEX", LockShare},
	{"ALTER TABLE/DDL", LockAccessExclusive},
}

// BlockedOperations lists the common operations that cannot proceed while
// the given lock is held on the same table.
func BlockedOperations(m LockMode) []string {
	if m == LockNone {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, w := range workload {
		if m.ConflictsWith(w.Lock) && !seen[w.Op] {
			seen[w.Op] = true
			out = append(out, w.Op)
		}
	}
	return out
}

// BlocksSummary is a compact, human description of what a lock blocks.
func BlocksSummary(m LockMode) string {
	switch m {
	case LockAccessExclusive:
		return "all reads + writes"
	case LockExclusive:
		return "writes + locking reads"
	case LockShareRowExclusive, LockShare:
		return "writes"
	case LockShareUpdateExclusive:
		return "DDL, VACUUM"
	case LockRowExclusive:
		return "DDL, CREATE INDEX"
	case LockRowShare:
		return "EXCLUSIVE, DDL"
	case LockAccessShare:
		return "ACCESS EXCLUSIVE"
	}
	return "-"
}

// Article returns "a" or "an" for a lock mode name.
func (m LockMode) Article() string {
	if strings.HasPrefix(m.String(), "ACCESS") || strings.HasPrefix(m.String(), "EXCLUSIVE") {
		return "an"
	}
	return "a"
}
