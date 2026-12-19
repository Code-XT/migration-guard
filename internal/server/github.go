package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// GitHub is a minimal REST client for the endpoints MigrationGuard needs.
type GitHub struct {
	BaseURL string // https://api.github.com (or a GHES /api/v3 URL)
	Token   string
	Client  *http.Client

	loginOnce sync.Once
	login     string // authenticated user's login ("" if unknown, e.g. App tokens)
}

// PRFile is an entry of GET /pulls/{n}/files.
type PRFile struct {
	Filename string `json:"filename"`
	Status   string `json:"status"`
}

func (g *GitHub) do(ctx context.Context, method, path string, body any, accept string, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	u := strings.TrimRight(g.BaseURL, "/") + path
	req, err := http.NewRequestWithContext(ctx, method, u, rdr)
	if err != nil {
		return err
	}
	if accept == "" {
		accept = "application/vnd.github+json"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "migration-guard")
	if g.Token != "" {
		req.Header.Set("Authorization", "Bearer "+g.Token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	client := g.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := string(data)
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("GitHub %s %s: %s: %s", method, path, resp.Status, msg)
	}
	switch o := out.(type) {
	case nil:
		return nil
	case *[]byte:
		*o = data
		return nil
	default:
		return json.Unmarshal(data, out)
	}
}

// PullRequestFiles lists all files changed by a PR (paginated).
func (g *GitHub) PullRequestFiles(ctx context.Context, repo string, number int) ([]PRFile, error) {
	var all []PRFile
	for page := 1; page <= 30; page++ { // GitHub caps the listing at 3000 files
		var batch []PRFile
		if err := g.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/pulls/%d/files?per_page=100&page=%d", repo, number, page), nil, "", &batch); err != nil {
			return nil, err
		}
		all = append(all, batch...)
		if len(batch) < 100 {
			break
		}
	}
	return all, nil
}

// FileContent fetches a file's raw content at a ref.
func (g *GitHub) FileContent(ctx context.Context, repo, path, ref string) (string, error) {
	var data []byte
	escaped := (&url.URL{Path: path}).EscapedPath()
	err := g.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/contents/%s?ref=%s", repo, escaped, url.QueryEscape(ref)), nil, "application/vnd.github.raw", &data)
	return string(data), err
}

type issueComment struct {
	ID   int64  `json:"id"`
	Body string `json:"body"`
	User struct {
		Login string `json:"login"`
		Type  string `json:"type"`
	} `json:"user"`
}

// self returns the token owner's login. Installation tokens of GitHub Apps
// cannot call /user; then "" is returned and bot authorship is used instead.
func (g *GitHub) self(ctx context.Context) string {
	g.loginOnce.Do(func() {
		var u struct {
			Login string `json:"login"`
		}
		if err := g.do(ctx, http.MethodGet, "/user", nil, "", &u); err == nil {
			g.login = u.Login
		}
	})
	return g.login
}

// ownComment reports whether a marker comment was written by us. Anyone can
// paste the marker into a comment; editing theirs would fail (or worse).
func (g *GitHub) ownComment(ctx context.Context, c issueComment) bool {
	if me := g.self(ctx); me != "" {
		return strings.EqualFold(c.User.Login, me)
	}
	return c.User.Type == "Bot"
}

// UpsertComment updates our PR comment containing marker, or creates one.
func (g *GitHub) UpsertComment(ctx context.Context, repo string, number int, marker, body string) error {
	for page := 1; page <= 20; page++ {
		var comments []issueComment
		if err := g.do(ctx, http.MethodGet, fmt.Sprintf("/repos/%s/issues/%d/comments?per_page=100&page=%d", repo, number, page), nil, "", &comments); err != nil {
			return err
		}
		for _, c := range comments {
			if strings.Contains(c.Body, marker) && g.ownComment(ctx, c) {
				return g.do(ctx, http.MethodPatch, fmt.Sprintf("/repos/%s/issues/comments/%d", repo, c.ID), map[string]string{"body": body}, "", nil)
			}
		}
		if len(comments) < 100 {
			break
		}
	}
	return g.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/issues/%d/comments", repo, number), map[string]string{"body": body}, "", nil)
}

// SetStatus creates a commit status.
func (g *GitHub) SetStatus(ctx context.Context, repo, sha, state, description, statusContext string) error {
	if len(description) > 140 {
		description = description[:137] + "..."
	}
	return g.do(ctx, http.MethodPost, fmt.Sprintf("/repos/%s/statuses/%s", repo, sha),
		map[string]string{"state": state, "description": description, "context": statusContext}, "", nil)
}
