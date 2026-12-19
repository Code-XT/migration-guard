package simulator

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// CommandRunner runs an external command and returns its stdout. It is a
// variable so tests can fake the Docker CLI.
type CommandRunner func(ctx context.Context, name string, args ...string) (string, error)

// ExecRunner runs commands with os/exec.
func ExecRunner(ctx context.Context, name string, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), msg)
	}
	return strings.TrimSpace(stdout.String()), nil
}

// Container is an ephemeral PostgreSQL container.
type Container struct {
	ID     string
	Image  string
	Addr   string // host:port
	run    CommandRunner
	docker string
}

const containerPassword = "migration-guard"

// DSN returns the connection string for database db in the container.
func (c *Container) DSN(db string) string {
	return fmt.Sprintf("postgres://postgres:%s@%s/%s?sslmode=disable", containerPassword, c.Addr, db)
}

// StartContainer launches image (e.g. postgres:16-alpine) bound to a random
// localhost port and waits until it accepts TCP connections. The caller must
// call Stop (typically deferred) to remove it.
func StartContainer(ctx context.Context, run CommandRunner, dockerBin, image string, logf func(string, ...any)) (*Container, error) {
	if run == nil {
		run = ExecRunner
	}
	if dockerBin == "" {
		dockerBin = "docker"
	}
	if _, err := run(ctx, dockerBin, "version", "--format", "{{.Server.Version}}"); err != nil {
		return nil, fmt.Errorf("docker is not available (use --dsn to target an existing PostgreSQL server): %w", err)
	}
	name := "migration-guard-" + randomSuffix()
	logf("starting %s container %s", image, name)
	id, err := run(ctx, dockerBin, "run", "-d", "--rm",
		"--name", name,
		"--label", "migration-guard=simulator",
		"-e", "POSTGRES_PASSWORD="+containerPassword,
		"-p", "127.0.0.1::5432",
		"--shm-size", "256m",
		image,
		// Durability is irrelevant for a throwaway shadow database; trade it
		// for faster seeding.
		"-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off",
		"-c", "max_connections=300",
	)
	if err != nil {
		// The daemon may have created the container before failing (e.g. port
		// binding errors): remove it by its known name so nothing leaks.
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, _ = run(cctx, dockerBin, "rm", "-f", "-v", name)
		return nil, err
	}
	c := &Container{ID: firstLine(id), Image: image, run: run, docker: dockerBin}
	port, err := run(ctx, dockerBin, "port", c.ID, "5432/tcp")
	if err != nil {
		c.Stop()
		return nil, err
	}
	c.Addr = strings.Replace(firstLine(port), "0.0.0.0", "127.0.0.1", 1)
	if err := waitReady(ctx, c.DSN("postgres"), 90*time.Second); err != nil {
		c.Stop()
		return nil, fmt.Errorf("container never became ready: %w", err)
	}
	return c, nil
}

// Stop force-removes the container. It is safe to call more than once.
func (c *Container) Stop() {
	if c == nil || c.ID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _ = c.run(ctx, c.docker, "rm", "-f", "-v", c.ID)
	c.ID = ""
}

func waitReady(ctx context.Context, dsn string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		conn, err := pgx.Connect(cctx, dsn)
		if err == nil {
			err = conn.Ping(cctx)
			conn.Close(context.Background())
			cancel()
			if err == nil {
				return nil
			}
		} else {
			cancel()
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	return lastErr
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}

func randomSuffix() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
