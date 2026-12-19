package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Code-XT/migration-guard/internal/analyzer"
	"github.com/Code-XT/migration-guard/internal/report"
)

// fakeGitHub records calls and serves canned PR data.
type fakeGitHub struct {
	mu        sync.Mutex
	files     []PRFile
	contents  map[string]string // "repo:path@ref" -> content
	comments  []issueComment
	statuses  []map[string]string
	posted    []string
	patched   []string
	authSeen  string
	contentOf []string
}

func (f *fakeGitHub) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.authSeen = r.Header.Get("Authorization")
		p := r.URL.Path
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.Method == http.MethodGet && p == "/user":
			_, _ = w.Write([]byte(`{"login":"mg-bot"}`))
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/pulls/7/files"):
			_ = json.NewEncoder(w).Encode(f.files)
		case r.Method == http.MethodGet && strings.Contains(p, "/contents/"):
			parts := strings.SplitN(strings.TrimPrefix(p, "/repos/"), "/contents/", 2)
			key := parts[0] + ":" + parts[1] + "@" + r.URL.Query().Get("ref")
			f.contentOf = append(f.contentOf, key)
			if r.Header.Get("Accept") != "application/vnd.github.raw" {
				t.Errorf("contents must be fetched raw")
			}
			c, ok := f.contents[key]
			if !ok {
				http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(c))
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/issues/7/comments"):
			_ = json.NewEncoder(w).Encode(f.comments)
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/issues/7/comments"):
			var m map[string]string
			_ = json.Unmarshal(body, &m)
			f.posted = append(f.posted, m["body"])
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id": 99}`))
		case r.Method == http.MethodPatch && strings.Contains(p, "/issues/comments/"):
			var m map[string]string
			_ = json.Unmarshal(body, &m)
			f.patched = append(f.patched, p+" "+m["body"])
			_, _ = w.Write([]byte(`{}`))
		case r.Method == http.MethodPost && strings.Contains(p, "/statuses/"):
			var m map[string]string
			_ = json.Unmarshal(body, &m)
			m["path"] = p
			f.statuses = append(f.statuses, m)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Errorf("unexpected GitHub call %s %s", r.Method, p)
			http.NotFound(w, r)
		}
	})
}

const secret = "s3cret"

func prPayload(action string) []byte {
	return []byte(fmt.Sprintf(`{"action":%q,"number":7,
	  "pull_request":{"head":{"sha":"abc123","repo":{"full_name":"fork/app"}},
	                  "base":{"sha":"base99","repo":{"full_name":"acme/app"}}},
	  "repository":{"full_name":"acme/app"}}`, action))
}

func newTestServer(t *testing.T, gh *fakeGitHub, mutate func(*Config)) (*Server, *httptest.Server) {
	t.Helper()
	api := httptest.NewServer(gh.handler(t))
	t.Cleanup(api.Close)
	cfg := Config{
		Secret: secret, GitHub: &GitHub{BaseURL: api.URL, Token: "tok"}, FailOn: analyzer.SeverityCritical,
		Sync: true, Paths: []string{"db/migrations/*.sql"}, SchemaPath: "db/schema.sql",
	}
	if mutate != nil {
		mutate(&cfg)
	}
	s := New(cfg)
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv
}

func deliver(t *testing.T, url, event string, body []byte, sig string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url+"/webhook", strings.NewReader(string(body)))
	req.Header.Set("X-GitHub-Event", event)
	req.Header.Set("X-GitHub-Delivery", "d-1")
	if sig != "" {
		req.Header.Set("X-Hub-Signature-256", sig)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

func TestWebhookCriticalPR(t *testing.T) {
	gh := &fakeGitHub{
		files: []PRFile{
			{Filename: "db/migrations/001_index.sql", Status: "added"},
			{Filename: "db/migrations/000_old.sql", Status: "removed"},
			{Filename: "README.md", Status: "modified"},
			{Filename: "scripts/adhoc.sql", Status: "added"},
		},
		contents: map[string]string{
			"fork/app:db/migrations/001_index.sql@abc123": "CREATE INDEX orders_user_idx ON orders (user_id);",
			"acme/app:db/schema.sql@base99":               "CREATE TABLE orders (id bigserial PRIMARY KEY, user_id bigint);",
		},
	}
	_, srv := newTestServer(t, gh, nil)
	body := prPayload("opened")
	resp, out := deliver(t, srv.URL, "pull_request", body, Sign(secret, body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, out)
	}
	var res ProcessResult
	_ = json.Unmarshal([]byte(out), &res)
	if len(res.Files) != 1 || res.Files[0] != "db/migrations/001_index.sql" || res.State != "failure" || res.Severity != "CRITICAL" {
		t.Fatalf("result = %+v", res)
	}
	if gh.authSeen != "Bearer tok" {
		t.Errorf("auth header = %q", gh.authSeen)
	}
	if len(gh.posted) != 1 || !strings.Contains(gh.posted[0], report.CommentMarker) || !strings.Contains(gh.posted[0], "create-index-non-concurrent") {
		t.Fatalf("comment = %v", gh.posted)
	}
	if len(gh.statuses) != 1 || gh.statuses[0]["state"] != "failure" || gh.statuses[0]["context"] != "migration-guard" ||
		gh.statuses[0]["path"] != "/repos/acme/app/statuses/abc123" {
		t.Fatalf("statuses = %v", gh.statuses)
	}
	// The schema comes from the base commit; migrations from the head (fork).
	if gh.contentOf[0] != "acme/app:db/schema.sql@base99" || gh.contentOf[1] != "fork/app:db/migrations/001_index.sql@abc123" {
		t.Errorf("content fetches = %v", gh.contentOf)
	}
}

func TestWebhookUpdatesExistingComment(t *testing.T) {
	gh := &fakeGitHub{
		files:    []PRFile{{Filename: "db/migrations/002.sql", Status: "modified"}},
		contents: map[string]string{"fork/app:db/migrations/002.sql@abc123": "SET lock_timeout = '1s';\nALTER TABLE t ADD COLUMN c text;"},
		comments: []issueComment{
			{ID: 1, Body: "LGTM"},
			comment(7, report.CommentMarker+" pasted by a human", "mallory", "User"),
			comment(42, report.CommentMarker+"\nold", "mg-bot", "User"),
		},
	}
	_, srv := newTestServer(t, gh, nil)
	body := prPayload("synchronize")
	resp, out := deliver(t, srv.URL, "pull_request", body, Sign(secret, body))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, out)
	}
	if len(gh.posted) != 0 || len(gh.patched) != 1 || !strings.HasPrefix(gh.patched[0], "/repos/acme/app/issues/comments/42 ") {
		t.Fatalf("expected PATCH of comment 42; posted=%v patched=%v", gh.posted, gh.patched)
	}
	if gh.statuses[0]["state"] != "success" {
		t.Errorf("safe migration should succeed: %v", gh.statuses)
	}
}

func TestWebhookNoMigrations(t *testing.T) {
	gh := &fakeGitHub{files: []PRFile{{Filename: "main.go", Status: "modified"}}}
	_, srv := newTestServer(t, gh, nil)
	body := prPayload("opened")
	resp, _ := deliver(t, srv.URL, "pull_request", body, Sign(secret, body))
	if resp.StatusCode != http.StatusOK || len(gh.posted) != 0 || gh.statuses[0]["state"] != "success" {
		t.Fatalf("no-migration PR: status=%d posted=%v statuses=%v", resp.StatusCode, gh.posted, gh.statuses)
	}
}

func TestWebhookParseErrorReportsError(t *testing.T) {
	gh := &fakeGitHub{
		files:    []PRFile{{Filename: "db/migrations/003.sql", Status: "added"}},
		contents: map[string]string{"fork/app:db/migrations/003.sql@abc123": "ALTER TABLEE x;"},
	}
	_, srv := newTestServer(t, gh, nil)
	body := prPayload("opened")
	deliver(t, srv.URL, "pull_request", body, Sign(secret, body))
	if gh.statuses[0]["state"] != "error" || !strings.Contains(gh.posted[0], "Could not analyse") {
		t.Fatalf("parse errors should surface: %v %v", gh.statuses, gh.posted)
	}
}

func TestWebhookSignatureAndEvents(t *testing.T) {
	gh := &fakeGitHub{}
	_, srv := newTestServer(t, gh, nil)
	body := prPayload("opened")

	if resp, _ := deliver(t, srv.URL, "pull_request", body, ""); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("missing signature: %d", resp.StatusCode)
	}
	if resp, _ := deliver(t, srv.URL, "pull_request", body, Sign("wrong", body)); resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("bad signature: %d", resp.StatusCode)
	}
	ping := []byte(`{"zen":"hi"}`)
	if resp, out := deliver(t, srv.URL, "ping", ping, Sign(secret, ping)); resp.StatusCode != http.StatusOK || !strings.Contains(out, "pong") {
		t.Errorf("ping: %d %s", resp.StatusCode, out)
	}
	push := []byte(`{}`)
	if resp, _ := deliver(t, srv.URL, "push", push, Sign(secret, push)); resp.StatusCode != http.StatusAccepted {
		t.Errorf("push should be ignored with 202: %d", resp.StatusCode)
	}
	closed := prPayload("closed")
	if resp, _ := deliver(t, srv.URL, "pull_request", closed, Sign(secret, closed)); resp.StatusCode != http.StatusAccepted {
		t.Errorf("closed PR should be ignored: %d", resp.StatusCode)
	}
	if len(gh.statuses)+len(gh.posted) != 0 {
		t.Errorf("ignored events must not call GitHub")
	}
}

func TestWebhookAsync(t *testing.T) {
	gh := &fakeGitHub{
		files:    []PRFile{{Filename: "db/migrations/004.sql", Status: "added"}},
		contents: map[string]string{"fork/app:db/migrations/004.sql@abc123": "TRUNCATE orders;"},
	}
	s, srv := newTestServer(t, gh, func(c *Config) { c.Sync = false })
	body := prPayload("opened")
	resp, _ := deliver(t, srv.URL, "pull_request", body, Sign(secret, body))
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("async delivery should return 202, got %d", resp.StatusCode)
	}
	s.Wait()
	gh.mu.Lock()
	defer gh.mu.Unlock()
	if len(gh.statuses) != 1 || gh.statuses[0]["state"] != "failure" {
		t.Fatalf("async processing did not complete: %v", gh.statuses)
	}
}

func TestAnalyzeEndpointAndHealth(t *testing.T) {
	_, srv := newTestServer(t, &fakeGitHub{}, func(c *Config) { c.EnableAnalyzeAPI = true })
	resp, err := http.Post(srv.URL+"/analyze?pg_version=10&file=x.sql", "text/plain",
		strings.NewReader("ALTER TABLE t ADD COLUMN c int DEFAULT 0;"))
	if err != nil {
		t.Fatal(err)
	}
	var rep analyzer.Report
	_ = json.NewDecoder(resp.Body).Decode(&rep)
	resp.Body.Close()
	if rep.File != "x.sql" || rep.PGVersion != 10 || rep.Severity != analyzer.SeverityCritical {
		t.Fatalf("analyze endpoint = %+v", rep)
	}
	resp, _ = http.Post(srv.URL+"/analyze", "text/plain", strings.NewReader("SELEC 1"))
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("parse error status = %d", resp.StatusCode)
	}
	resp, _ = http.Get(srv.URL + "/healthz")
	if resp.StatusCode != http.StatusOK {
		t.Errorf("healthz = %d", resp.StatusCode)
	}
}

func TestVerifySignature(t *testing.T) {
	body := []byte("payload")
	if !VerifySignature("k", body, Sign("k", body)) {
		t.Error("valid signature rejected")
	}
	for _, bad := range []string{"", "sha1=abc", "sha256=zz", Sign("other", body)} {
		if VerifySignature("k", body, bad) {
			t.Errorf("accepted bad signature %q", bad)
		}
	}
	if VerifySignature("", body, Sign("", body)) {
		t.Error("empty secret must never verify")
	}
}

func TestMatches(t *testing.T) {
	s := New(Config{Paths: []string{"db/migrations/*.sql", "sql/"}})
	for name, want := range map[string]bool{
		"db/migrations/001.sql": true, "db/migrations/sub/001.sql": false, "sql/a/b.sql": true,
		"other/x.sql": false, "db/migrations/readme.md": false,
	} {
		if got := s.matches(name); got != want {
			t.Errorf("matches(%q) = %v, want %v", name, got, want)
		}
	}
	if !New(Config{}).matches("anything/at/all.SQL") {
		t.Error("no patterns should match every .sql file")
	}
}

func comment(id int64, body, login, typ string) issueComment {
	c := issueComment{ID: id, Body: body}
	c.User.Login, c.User.Type = login, typ
	return c
}

func TestAnalyzeEndpointHardening(t *testing.T) {
	// Disabled by default.
	_, off := newTestServer(t, &fakeGitHub{}, nil)
	resp, _ := http.Post(off.URL+"/analyze", "text/plain", strings.NewReader("SELECT 1"))
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("/analyze should be off by default, got %d", resp.StatusCode)
	}
	_, srv := newTestServer(t, &fakeGitHub{}, func(c *Config) { c.EnableAnalyzeAPI = true })
	resp, _ = http.Post(srv.URL+"/analyze", "text/plain", strings.NewReader(strings.Repeat("-- x\n", MaxAnalyzeBody/4)))
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %d", resp.StatusCode)
	}
	// Input that would segfault the C parser gets an error, and the server lives on.
	resp, _ = http.Post(srv.URL+"/analyze", "text/plain", strings.NewReader("SELECT 1"+strings.Repeat("+1", 60000)))
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("parser bomb: %d", resp.StatusCode)
	}
	if resp, err := http.Get(srv.URL + "/healthz"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("server died: %v", err)
	}
}

func TestWebhookMissingSignatureRejectedBeforeBody(t *testing.T) {
	_, srv := newTestServer(t, &fakeGitHub{}, nil)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook", strings.NewReader(string(prPayload("opened"))))
	req.Header.Set("X-GitHub-Event", "pull_request")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned delivery: %v %v", resp, err)
	}
}

func TestWebhookQueueBound(t *testing.T) {
	block := make(chan struct{})
	gh := &fakeGitHub{files: []PRFile{{Filename: "db/migrations/001_index.sql", Status: "added"}},
		contents: map[string]string{"fork/app:db/migrations/001_index.sql@abc123": "SELECT 1;"}}
	s, srv := newTestServer(t, gh, func(c *Config) {
		c.Sync, c.MaxConcurrent, c.MaxQueued = false, 1, 2
		inner := c.GitHub.BaseURL
		blocking := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-block
			http.Redirect(w, r, inner+r.URL.String(), http.StatusTemporaryRedirect)
		}))
		t.Cleanup(blocking.Close)
		c.GitHub.BaseURL = blocking.URL
	})
	codes := map[int]int{}
	for i := 0; i < 4; i++ {
		body := prPayload("opened")
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/webhook", strings.NewReader(string(body)))
		req.Header.Set("X-GitHub-Event", "pull_request")
		req.Header.Set("X-Hub-Signature-256", Sign(secret, body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		codes[resp.StatusCode]++
	}
	close(block)
	s.Wait()
	if codes[http.StatusAccepted] != 2 || codes[http.StatusServiceUnavailable] != 2 {
		t.Fatalf("want 2 accepted + 2 rejected, got %v", codes)
	}
}
