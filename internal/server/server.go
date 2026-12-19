// Package server implements the GitHub pull-request webhook service: it
// analyses changed .sql files and reports back with a PR comment and a
// commit status.
package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Code-XT/migration-guard/internal/analyzer"
	"github.com/Code-XT/migration-guard/internal/report"
)

// Config configures the webhook server.
type Config struct {
	Secret        string   // GITHUB_WEBHOOK_SECRET; required unless AllowUnsigned
	AllowUnsigned bool     // accept unsigned deliveries (local testing only)
	GitHub        *GitHub  // API client
	Paths         []string // glob patterns (path.Match) selecting migration files; empty = any *.sql
	SchemaPath    string   // optional repo path of the base schema, read at the PR base commit
	PGVersion     int
	FailOn        analyzer.Severity // severity that fails the commit status
	StatusContext string
	Logger        *slog.Logger
	// Sync processes deliveries inline (tests); otherwise they run in the
	// background and the webhook returns 202 immediately, as GitHub expects
	// responses within 10 seconds.
	Sync           bool
	MaxConcurrent  int
	ProcessTimeout time.Duration
	// EnableAnalyzeAPI exposes the unauthenticated POST /analyze endpoint.
	// Off by default: anyone who can reach it can spend the server's CPU.
	EnableAnalyzeAPI bool
	// MaxQueued bounds deliveries waiting for a processing slot; beyond it
	// the webhook answers 503 (default 8 × MaxConcurrent).
	MaxQueued int
}

// MaxAnalyzeBody is the largest SQL body /analyze accepts.
const MaxAnalyzeBody = 1 << 20

// Server is an http.Handler.
type Server struct {
	cfg    Config
	mux    *http.ServeMux
	sem    chan struct{}
	wg     sync.WaitGroup
	queued atomic.Int64
}

// New creates a server.
func New(cfg Config) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if cfg.StatusContext == "" {
		cfg.StatusContext = "migration-guard"
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = 4
	}
	if cfg.MaxQueued <= 0 {
		cfg.MaxQueued = 8 * cfg.MaxConcurrent
	}
	if cfg.ProcessTimeout <= 0 {
		cfg.ProcessTimeout = 2 * time.Minute
	}
	if cfg.PGVersion == 0 {
		cfg.PGVersion = analyzer.DefaultPGVersion
	}
	s := &Server{cfg: cfg, mux: http.NewServeMux(), sem: make(chan struct{}, cfg.MaxConcurrent)}
	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.HandleFunc("/webhook", s.handleWebhook)
	if cfg.EnableAnalyzeAPI {
		s.mux.HandleFunc("/analyze", s.handleAnalyze)
	}
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

// Wait blocks until background deliveries finish (graceful shutdown).
func (s *Server) Wait() { s.wg.Wait() }

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleAnalyze accepts raw SQL and returns the JSON report: a convenient
// HTTP API for other tooling.
func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST SQL to /analyze", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxAnalyzeBody))
	if err != nil {
		http.Error(w, fmt.Sprintf("body too large or unreadable (limit %d bytes)", MaxAnalyzeBody), http.StatusRequestEntityTooLarge)
		return
	}
	// Share the processing slots with webhook deliveries.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-r.Context().Done():
		return
	}
	pgv := s.cfg.PGVersion
	if v, err := strconv.Atoi(r.URL.Query().Get("pg_version")); err == nil && v > 0 {
		pgv = v
	}
	name := r.URL.Query().Get("file")
	if name == "" {
		name = "request.sql"
	}
	rep, err := analyzer.Analyze(name, string(body), analyzer.Options{PGVersion: pgv})
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// pullRequestEvent is the subset of the webhook payload we use.
type pullRequestEvent struct {
	Action      string `json:"action"`
	Number      int    `json:"number"`
	PullRequest struct {
		Base struct {
			SHA  string `json:"sha"`
			Repo struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"base"`
		Head struct {
			SHA  string `json:"sha"`
			Repo struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
	} `json:"pull_request"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
}

var handledActions = map[string]bool{"opened": true, "synchronize": true, "reopened": true, "ready_for_review": true}

func (s *Server) handleWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sig := r.Header.Get("X-Hub-Signature-256")
	if sig == "" && !s.cfg.AllowUnsigned {
		// Reject before reading a (possibly large) body.
		http.Error(w, "missing signature", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 25<<20)) // GitHub caps payloads at 25 MB
	if err != nil {
		http.Error(w, "cannot read body", http.StatusBadRequest)
		return
	}
	if !s.cfg.AllowUnsigned || sig != "" {
		if !VerifySignature(s.cfg.Secret, body, r.Header.Get("X-Hub-Signature-256")) {
			s.cfg.Logger.Warn("rejected webhook with invalid signature", "delivery", r.Header.Get("X-GitHub-Delivery"))
			http.Error(w, "invalid signature", http.StatusUnauthorized)
			return
		}
	}
	event := r.Header.Get("X-GitHub-Event")
	switch event {
	case "ping":
		writeJSON(w, http.StatusOK, map[string]string{"msg": "pong"})
		return
	case "pull_request":
	default:
		writeJSON(w, http.StatusAccepted, map[string]string{"msg": "ignored event " + event})
		return
	}
	var ev pullRequestEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	if !handledActions[ev.Action] {
		writeJSON(w, http.StatusAccepted, map[string]string{"msg": "ignored action " + ev.Action})
		return
	}
	if ev.Repository.FullName == "" || ev.Number == 0 || ev.PullRequest.Head.SHA == "" {
		http.Error(w, "payload missing repository, number or head sha", http.StatusBadRequest)
		return
	}
	log := s.cfg.Logger.With("repo", ev.Repository.FullName, "pr", ev.Number, "sha", ev.PullRequest.Head.SHA,
		"delivery", r.Header.Get("X-GitHub-Delivery"))
	if s.cfg.Sync {
		res, err := s.process(r.Context(), ev, log)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, res)
		return
	}
	if s.queued.Add(1) > int64(s.cfg.MaxQueued) {
		s.queued.Add(-1)
		log.Warn("delivery rejected: queue full")
		http.Error(w, "busy, redeliver later", http.StatusServiceUnavailable)
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer s.queued.Add(-1)
		s.sem <- struct{}{}
		defer func() { <-s.sem }()
		ctx, cancel := context.WithTimeout(context.Background(), s.cfg.ProcessTimeout)
		defer cancel()
		if _, err := s.process(ctx, ev, log); err != nil {
			log.Error("processing failed", "err", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"msg": "queued"})
}

// ProcessResult summarises one processed pull request.
type ProcessResult struct {
	Files    []string `json:"files"`
	Severity string   `json:"severity"`
	State    string   `json:"state"`
	Errors   []string `json:"errors,omitempty"`
}

func (s *Server) matches(name string) bool {
	if !strings.HasSuffix(strings.ToLower(name), ".sql") {
		return false
	}
	if len(s.cfg.Paths) == 0 {
		return true
	}
	for _, p := range s.cfg.Paths {
		if ok, _ := path.Match(p, name); ok {
			return true
		}
		// "db/migrations/" style prefixes are accepted too.
		if strings.HasSuffix(p, "/") && strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func (s *Server) process(ctx context.Context, ev pullRequestEvent, log *slog.Logger) (*ProcessResult, error) {
	gh := s.cfg.GitHub
	if gh == nil {
		return nil, errors.New("no GitHub client configured")
	}
	repo, sha := ev.Repository.FullName, ev.PullRequest.Head.SHA
	headRepo := ev.PullRequest.Head.Repo.FullName
	if headRepo == "" {
		headRepo = repo
	}
	files, err := gh.PullRequestFiles(ctx, repo, ev.Number)
	if err != nil {
		return nil, err
	}
	// The schema describes the database BEFORE this PR's migrations, and must
	// not be editable by the PR under review: read it at the base commit.
	var catalog *analyzer.Catalog
	if s.cfg.SchemaPath != "" && ev.PullRequest.Base.SHA != "" {
		baseRepo := ev.PullRequest.Base.Repo.FullName
		if baseRepo == "" {
			baseRepo = repo
		}
		if src, err := gh.FileContent(ctx, baseRepo, s.cfg.SchemaPath, ev.PullRequest.Base.SHA); err == nil {
			catalog, _ = analyzer.CatalogFromSQL(src)
		} else {
			log.Warn("could not load schema", "path", s.cfg.SchemaPath, "err", err)
		}
	}

	res := &ProcessResult{}
	var reports []*analyzer.Report
	for _, f := range files {
		if f.Status == "removed" || !s.matches(f.Filename) {
			continue
		}
		res.Files = append(res.Files, f.Filename)
		src, err := gh.FileContent(ctx, headRepo, f.Filename, sha)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", f.Filename, err))
			continue
		}
		rep, err := analyzer.Analyze(f.Filename, src, analyzer.Options{PGVersion: s.cfg.PGVersion, Catalog: catalog})
		if err != nil {
			res.Errors = append(res.Errors, err.Error())
			continue
		}
		reports = append(reports, rep)
	}
	if len(res.Files) == 0 {
		log.Info("no migration files changed")
		res.Severity, res.State = analyzer.SeveritySafe.String(), "success"
		return res, gh.SetStatus(ctx, repo, sha, "success", "No SQL migrations changed", s.cfg.StatusContext)
	}

	worst := analyzer.SeveritySafe
	crit, warn := 0, 0
	for _, r := range reports {
		if r.Severity > worst {
			worst = r.Severity
		}
		crit += r.Summary.Critical
		warn += r.Summary.Warning
	}
	state := "success"
	if worst >= s.cfg.FailOn && s.cfg.FailOn > analyzer.SeveritySafe {
		state = "failure"
	}
	if len(res.Errors) > 0 {
		state = "error"
	}
	res.Severity, res.State = worst.String(), state

	body := report.Markdown(reports)
	if len(res.Errors) > 0 {
		body += "\n### ⚠️ Could not analyse\n\n"
		for _, e := range res.Errors {
			body += "- `" + strings.ReplaceAll(e, "`", "'") + "`\n"
		}
	}
	// The status is the gate: set it first so a comment failure cannot
	// leave the PR without a check result.
	desc := fmt.Sprintf("%d critical, %d warning in %d migration file(s)", crit, warn, len(res.Files))
	statusErr := gh.SetStatus(ctx, repo, sha, state, desc, s.cfg.StatusContext)
	commentErr := gh.UpsertComment(ctx, repo, ev.Number, report.CommentMarker, body)
	if err := errors.Join(statusErr, commentErr); err != nil {
		return res, err
	}
	log.Info("analysed pull request", "files", len(res.Files), "severity", worst.String(), "state", state)
	return res, nil
}

// VerifySignature checks GitHub's X-Hub-Signature-256 HMAC header.
func VerifySignature(secret string, body []byte, header string) bool {
	if secret == "" || !strings.HasPrefix(header, "sha256=") {
		return false
	}
	got, err := hex.DecodeString(strings.TrimPrefix(header, "sha256="))
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

// Sign computes the X-Hub-Signature-256 header value (used in tests and by
// tools that replay deliveries).
func Sign(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
