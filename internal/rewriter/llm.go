package rewriter

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Code-XT/migration-guard/internal/analyzer"
	pg "github.com/pganalyze/pg_query_go/v5"
)

// LLM rewrites a single statement given context. Implementations must return
// plain SQL (no Markdown).
type LLM interface {
	Rewrite(ctx context.Context, req LLMRequest) (string, error)
}

// LLMRequest is what the model is told about the statement.
type LLMRequest struct {
	Statement string
	Findings  []analyzer.Finding
	Schema    string // compact description of the relevant tables
	PGVersion int
}

// Default models. Override with LLM_MODEL.
const (
	DefaultAnthropicModel = "claude-opus-5-5"
	DefaultOpenAIModel    = "gpt-4.1"
)

// HTTPLLM talks to the Anthropic Messages API or the OpenAI Chat Completions
// API using only net/http.
type HTTPLLM struct {
	Provider string // "anthropic" or "openai"
	APIKey   string
	Model    string
	BaseURL  string
	Client   *http.Client
}

// LLMFromEnv configures an LLM from LLM_API_KEY, LLM_PROVIDER (anthropic |
// openai; inferred from the key prefix when unset), LLM_MODEL and
// LLM_BASE_URL. It returns nil when no key is configured.
func LLMFromEnv() *HTTPLLM {
	key := os.Getenv("LLM_API_KEY")
	if key == "" {
		return nil
	}
	provider := strings.ToLower(os.Getenv("LLM_PROVIDER"))
	if provider == "" {
		provider = "openai"
		if strings.HasPrefix(key, "sk-ant-") {
			provider = "anthropic"
		}
	}
	l := &HTTPLLM{Provider: provider, APIKey: key, Model: os.Getenv("LLM_MODEL"), BaseURL: os.Getenv("LLM_BASE_URL")}
	return l
}

func (l *HTTPLLM) client() *http.Client {
	if l.Client != nil {
		return l.Client
	}
	return &http.Client{Timeout: 120 * time.Second}
}

const systemPrompt = `You are a PostgreSQL zero-downtime migration expert.
Rewrite the given migration statement so it does not take long-held blocking locks
on a busy production database. Use expand/contract, CONCURRENTLY, NOT VALID +
VALIDATE CONSTRAINT, and batched backfills (DO blocks that COMMIT between batches).
Assume the rewritten migration runs in autocommit mode (no wrapping transaction).
Reply with ONLY the SQL statements, separated by semicolons, with -- comments
explaining each step. No Markdown fences, no prose outside SQL comments.`

func userPrompt(req LLMRequest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Target: PostgreSQL %d\n\n", req.PGVersion)
	if req.Schema != "" {
		fmt.Fprintf(&b, "Relevant schema:\n%s\n\n", req.Schema)
	}
	fmt.Fprintf(&b, "Statement:\n%s;\n\nProblems found by static analysis:\n", req.Statement)
	for _, f := range req.Findings {
		fmt.Fprintf(&b, "- [%s] %s: %s\n", f.Severity, f.Rule, f.Message)
	}
	return b.String()
}

// Rewrite calls the configured provider.
func (l *HTTPLLM) Rewrite(ctx context.Context, req LLMRequest) (string, error) {
	var (
		url     string
		payload any
		headers = map[string]string{"content-type": "application/json"}
	)
	switch l.Provider {
	case "anthropic":
		base := strings.TrimRight(firstNonEmpty(l.BaseURL, "https://api.anthropic.com"), "/")
		url = base + "/v1/messages"
		headers["x-api-key"] = l.APIKey
		headers["anthropic-version"] = "2023-06-01"
		payload = map[string]any{
			"model":      firstNonEmpty(l.Model, DefaultAnthropicModel),
			"max_tokens": 4096,
			"system":     systemPrompt,
			"messages":   []map[string]string{{"role": "user", "content": userPrompt(req)}},
		}
	case "openai":
		base := strings.TrimRight(firstNonEmpty(l.BaseURL, "https://api.openai.com"), "/")
		url = base + "/v1/chat/completions"
		headers["authorization"] = "Bearer " + l.APIKey
		payload = map[string]any{
			"model": firstNonEmpty(l.Model, DefaultOpenAIModel),
			"messages": []map[string]string{
				{"role": "system", "content": systemPrompt},
				{"role": "user", "content": userPrompt(req)},
			},
		}
	default:
		return "", fmt.Errorf("unknown LLM_PROVIDER %q (want anthropic or openai)", l.Provider)
	}
	body, _ := json.Marshal(payload)
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	for k, v := range headers {
		hreq.Header.Set(k, v)
	}
	resp, err := l.client().Do(hreq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("%s API returned %s: %s", l.Provider, resp.Status, truncate(string(raw), 300))
	}
	var text string
	if l.Provider == "anthropic" {
		var r struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return "", err
		}
		for _, c := range r.Content {
			if c.Type == "text" {
				text += c.Text
			}
		}
	} else {
		var r struct {
			Choices []struct {
				Message struct {
					Content string `json:"content"`
				} `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return "", err
		}
		if len(r.Choices) > 0 {
			text = r.Choices[0].Message.Content
		}
	}
	text = stripFences(text)
	if strings.TrimSpace(text) == "" {
		return "", errors.New("empty LLM response")
	}
	return text, nil
}

var fenceRE = regexp.MustCompile("(?s)```(?:sql|postgresql|pgsql)?\\s*\\n(.*?)```")

// stripFences extracts SQL from Markdown code fences if the model added them.
func stripFences(s string) string {
	if m := fenceRE.FindAllStringSubmatch(s, -1); len(m) > 0 {
		var parts []string
		for _, x := range m {
			parts = append(parts, strings.TrimSpace(x[1]))
		}
		return strings.Join(parts, "\n")
	}
	return strings.TrimSpace(s)
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

// tryLLM asks the LLM for a rewrite and accepts it only if the analyzer finds
// no CRITICAL issue in it.
func (rw *rewriter) tryLLM(ctx context.Context, raw analyzer.RawStatement, sr analyzer.StatementReport, file string) (*plan, bool) {
	req := LLMRequest{Statement: raw.SQL, Findings: sr.Findings, PGVersion: rw.opts.PGVersion, Schema: rw.schemaFor(sr.Tables)}
	out, err := rw.opts.LLM.Rewrite(ctx, req)
	if err != nil {
		return nil, false
	}
	stmts, err := analyzer.Parse(out)
	if err != nil || len(stmts) == 0 {
		return nil, false
	}
	rep, err := analyzer.Analyze(file+" (llm)", out, analyzer.Options{PGVersion: rw.opts.PGVersion, Catalog: rw.catalog, SkipLockTimeoutRule: true})
	if err != nil || rep.Severity >= analyzer.SeverityCritical {
		return nil, false
	}
	if err := llmScope(stmts, rep, sr.Tables); err != nil {
		return nil, false
	}
	p := &plan{}
	for i, s := range stmts {
		if s.Node.GetTransactionStmt() != nil {
			continue
		}
		var comments []string
		if i == 0 {
			comments = append(comments, "Generated by LLM: restricted to the original statement's tables and checked",
				"by migration-guard's analyzer (no CRITICAL findings). Review before running.")
		}
		for _, line := range strings.Split(strings.TrimSpace(s.Leading), "\n") {
			line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "--"))
			if line != "" {
				comments = append(comments, line)
			}
		}
		p.add(s.SQL, comments...)
	}
	return p, true
}

// schemaFor renders a compact schema description for the LLM prompt.
func (rw *rewriter) schemaFor(tables []string) string {
	var b strings.Builder
	for _, name := range tables {
		t := rw.catalog.Table(name)
		if t == nil {
			continue
		}
		var cols []string
		for _, c := range t.Columns {
			s := c.Name + " " + c.Type
			if c.NotNull {
				s += " NOT NULL"
			}
			cols = append(cols, s)
		}
		fmt.Fprintf(&b, "TABLE %s (%s)", t.Name, strings.Join(cols, ", "))
		if len(t.PrimaryKey) > 0 {
			fmt.Fprintf(&b, " PRIMARY KEY (%s)", strings.Join(t.PrimaryKey, ", "))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// llmSettings are the only run-time settings an LLM rewrite may change.
var llmSettings = map[string]bool{
	"lock_timeout": true, "statement_timeout": true, "maintenance_work_mem": true,
	"max_parallel_maintenance_workers": true,
}

// llmForbiddenAlter are ALTER TABLE subcommands that change security or
// integrity behaviour rather than the schema shape.
var llmForbiddenAlter = map[pg.AlterTableType]bool{
	pg.AlterTableType_AT_ChangeOwner: true, pg.AlterTableType_AT_DisableRowSecurity: true,
	pg.AlterTableType_AT_NoForceRowSecurity: true, pg.AlterTableType_AT_DisableTrig: true,
	pg.AlterTableType_AT_DisableTrigAll: true, pg.AlterTableType_AT_DisableTrigUser: true,
	pg.AlterTableType_AT_DisableRule: true, pg.AlterTableType_AT_ReplicaIdentity: true,
	pg.AlterTableType_AT_SetLogged: true, pg.AlterTableType_AT_SetUnLogged: true,
}

// llmScope rejects LLM output that does more than rewrite the statement:
// model output is untrusted (the migration it reads can carry a prompt
// injection), and "no CRITICAL lock" says nothing about GRANTs, roles or
// SECURITY DEFINER functions. Only the statement kinds a zero-downtime
// rewrite needs are allowed, on the original statement's tables only. DO
// blocks and functions are refused because their bodies are opaque to the
// analyzer; the deterministic rules already generate those patterns.
func llmScope(stmts []analyzer.RawStatement, rep *analyzer.Report, tables []string) error {
	allowed := map[string]bool{}
	for _, t := range tables {
		allowed[strings.TrimPrefix(t, "public.")] = true
	}
	for i, s := range stmts {
		n := s.Node
		switch {
		case n.GetTransactionStmt() != nil, n.GetIndexStmt() != nil, n.GetUpdateStmt() != nil,
			n.GetDeleteStmt() != nil, n.GetVacuumStmt() != nil, n.GetReindexStmt() != nil:
		case n.GetVariableSetStmt() != nil:
			if !llmSettings[strings.ToLower(n.GetVariableSetStmt().Name)] {
				return fmt.Errorf("statement %d: SET %s is not allowed", i+1, n.GetVariableSetStmt().Name)
			}
		case n.GetAlterTableStmt() != nil:
			at := n.GetAlterTableStmt()
			if at.Objtype != pg.ObjectType_OBJECT_TABLE {
				return fmt.Errorf("statement %d: only ALTER TABLE is allowed", i+1)
			}
			for _, c := range at.Cmds {
				if llmForbiddenAlter[c.GetAlterTableCmd().GetSubtype()] {
					return fmt.Errorf("statement %d: ALTER TABLE %s is not allowed", i+1, c.GetAlterTableCmd().GetSubtype())
				}
			}
		case n.GetDropStmt() != nil:
			if n.GetDropStmt().RemoveType != pg.ObjectType_OBJECT_INDEX {
				return fmt.Errorf("statement %d: only DROP INDEX is allowed", i+1)
			}
			continue // index names are not table names; the index must exist on an allowed table anyway
		default:
			return fmt.Errorf("statement %d: %s is not allowed in an LLM rewrite", i+1, kindOf(n))
		}
		if i < len(rep.Statements) {
			for _, t := range rep.Statements[i].Tables {
				if !allowed[strings.TrimPrefix(t, "public.")] {
					return fmt.Errorf("statement %d touches %s, which the original statement does not", i+1, t)
				}
			}
		}
	}
	return nil
}

func kindOf(n *pg.Node) string {
	if n == nil || n.Node == nil {
		return "statement"
	}
	return strings.TrimPrefix(fmt.Sprintf("%T", n.Node), "*pg_query.Node_")
}
