# MigrationGuard

[![CI](https://github.com/Code-XT/migration-guard/actions/workflows/migration-guard.yml/badge.svg?branch=main&event=push)](https://github.com/Code-XT/migration-guard/actions/workflows/migration-guard.yml?query=branch%3Amain+event%3Apush)

**Catch PostgreSQL migrations that would take your production database down — before they merge.**

MigrationGuard is a single Go binary that:

1. **Analyzes** migrations with the real PostgreSQL parser (`libpg_query`), reporting the exact lock each statement takes, what it blocks, and whether it rewrites or scans the table.
2. **Simulates** the migration on a seeded shadow database (`postgres:16-alpine`) while concurrent goroutines run live traffic, measuring p50/p95/p99 latency and the lock waits that traffic actually suffered.
3. **Fixes** dangerous migrations with a deterministic, offline expand/contract rewriter — and re-verifies every rewrite with the analyzer.
4. **Guards pull requests** as a GitHub webhook service or a CI step.

```text
$ migration-guard analyze examples/02_add_column_constraints.sql --schema examples/schema.sql
▸ examples/02_add_column_constraints.sql (PostgreSQL 16)
╭───┬──────┬──────────┬──────────────────┬────────────────────┬─────────────────┬────────────────────────────────────────────╮
│ # │ LINE │ SEVERITY │ LOCK             │ BLOCKS             │ IMPACT          │ STATEMENT                                  │
├───┼──────┼──────────┼──────────────────┼────────────────────┼─────────────────┼────────────────────────────────────────────┤
│ 2 │ 6    │ CRITICAL │ ACCESS EXCLUSIVE │ all reads + writes │ table-rewrite   │ ALTER TABLE users ADD COLUMN api_token uu… │
│ 3 │ 8    │ CRITICAL │ ACCESS EXCLUSIVE │ all reads + writes │ full-table-scan │ ALTER TABLE users ALTER COLUMN full_name … │
│ 4 │ 10   │ CRITICAL │ ACCESS EXCLUSIVE │ all reads + writes │ full-table-scan │ ALTER TABLE orders ADD CONSTRAINT orders_… │
│ 5 │ 12   │ CRITICAL │ ACCESS EXCLUSIVE │ all reads + writes │ full-table-scan │ ALTER TABLE orders ADD CONSTRAINT orders_… │
╰───┴──────┴──────────┴──────────────────┴────────────────────┴─────────────────┴────────────────────────────────────────────╯
  CRITICAL add-column-volatile-default (statement 2, line 6)
           DEFAULT gen_random_uuid() is volatile, so adding users.api_token must compute a value per row:
           full table rewrite under ACCESS EXCLUSIVE.
           fix: Add the column without a default, ALTER COLUMN SET DEFAULT (new rows only), then backfill in batches.
  ...
  ✗ UNSAFE  6 statements · 4 critical · 0 warning · 2 safe
```

## Install

```bash
go install github.com/Code-XT/migration-guard/cmd/migration-guard@latest   # needs a C compiler (cgo)
# or
make build            # → bin/migration-guard
docker build -t migration-guard .
```

Requires Go 1.25+ (the oldest Go that the patched pgx/x/text releases support) and a C toolchain, because `pg_query_go` compiles the actual PostgreSQL parser.

## Commands

| Command | What it does | Exit code |
|---|---|---|
| `analyze <file\|dir\|->...` | Static AST analysis. `--json`, `--format markdown`, `--schema`, `--pg-version`, `--fail-on` | `1` on CRITICAL (configurable), `2` on input errors |
| `simulate <file> --schema <base.sql>` | Shadow-DB replay under load. `--rows 200000`, `--workers`, `--blocker-tx 3s`, `--dsn`, `--json` | `1` if the measured verdict is CRITICAL |
| `fix <file>` | Zero-downtime rewrite to stdout or `-o`. `--batch-size`, `--lock-timeout`, `--llm`, `--json` | `1` if a CRITICAL finding survives the rewrite |
| `serve --port 8080` | GitHub PR webhook (+ optional `POST /analyze` JSON API) | — |

### `analyze`

```bash
migration-guard analyze db/migrations/ --schema db/schema.sql          # every *.sql, in order
migration-guard analyze 0042.sql --json | jq '.statements[].lock_mode'
git diff --name-only main -- '*.sql' | xargs migration-guard analyze --format markdown
```

`--schema` is optional but unlocks type-aware rules (e.g. `varchar(50) → varchar(100)` is metadata-only, `int → bigint` rewrites) and primary-key detection. When a directory is given, migrations are analysed in order and each one sees the schema the previous ones left behind.

Suppress a finding for one statement with a comment right above it:

```sql
-- migration-guard:ignore create-index-non-concurrent   (table has 12 rows)
CREATE INDEX feature_flags_name_idx ON feature_flags (name);
```

### `simulate`

```bash
migration-guard simulate examples/03_type_change_backfill.sql --schema examples/schema.sql --rows 200000 --blocker-tx 2s
```

1. Starts `postgres:16-alpine` with the Docker CLI (bound to a random localhost port, always removed afterwards) — or targets `--dsn`.
2. Creates a **scratch database** (dropped afterwards, so `--dsn` never touches existing data), applies the schema and bulk-seeds 200k rows/table with `generate_series`, in foreign-key order. Use `--seed` for custom data.
3. Runs `--workers` goroutines on a `pgxpool`: 60% `SELECT` by PK, 25% `UPDATE`, 15% `INSERT`.
4. After a warm-up, executes the migration statement by statement while a monitor goroutine polls `pg_stat_activity` + `pg_locks` every 25 ms.
5. `--blocker-tx 2s` opens a read transaction on the target table right before the migration — the classic production outage: the DDL queues for its lock, and **all traffic queues behind the DDL**.

Real output from this repository's example 3 (PostgreSQL 16.9, 200k rows, 16 workers, 2 s blocker):

| | Original migration | `migration-guard fix` output |
|---|---|---|
| Longest app query stall | **2.34 s** (16 queries piled up behind `ALTER TYPE`) | **0.50 s** (capped by `lock_timeout`, retried 4×) |
| App errors | 16 × `cached plan must not change result type` | 0 |
| Verdict | ✗ CRITICAL | ! WARNING (residual risk from the 2 s blocker is reported, not hidden) |

Statements that hit `lock_timeout` (SQLSTATE `55P03`) outside a transaction are retried with back-off (`--lock-retries`), exactly as the rewrite header tells you to do in production.

### `fix`

```bash
migration-guard fix examples/02_add_column_constraints.sql --schema examples/schema.sql -o 02.safe.sql
```

```text
migration-guard fix: CRITICAL → SAFE 🟢
  • line 6 [rules] volatile DEFAULT → nullable column + SET DEFAULT + batched backfill
  • line 8 [rules] SET NOT NULL → validated CHECK constraint, then SET NOT NULL without a scan
  • line 10 [rules] CHECK → NOT VALID + VALIDATE CONSTRAINT
  • line 12 [rules] FOREIGN KEY → NOT VALID + VALIDATE CONSTRAINT
  verified: no CRITICAL findings remain
```

| Dangerous | Rewritten to |
|---|---|
| `CREATE [UNIQUE] INDEX` / `DROP INDEX` / `REINDEX` | `... CONCURRENTLY` (one index per `DROP`) |
| `ADD COLUMN ... DEFAULT <volatile>` / serial / identity | nullable column → `SET DEFAULT` (new rows) → batched backfill → NOT NULL proof |
| `SET NOT NULL` | `CHECK (col IS NOT NULL) NOT VALID` → `VALIDATE` → `SET NOT NULL` (PG12+ skips the scan) → drop CHECK |
| `ADD FOREIGN KEY` / `ADD CHECK` | `NOT VALID` → `VALIDATE CONSTRAINT` (SHARE UPDATE EXCLUSIVE) |
| `ADD UNIQUE` / `PRIMARY KEY` | `CREATE UNIQUE INDEX CONCURRENTLY` → `ADD CONSTRAINT ... USING INDEX` |
| `ALTER COLUMN TYPE` | shadow column + sync trigger + batched backfill; contract phase emitted as comments |
| `UPDATE`/`DELETE` without bounds, `TRUNCATE` | `DO` loop over primary-key ranges with `COMMIT` per batch |
| `VACUUM FULL` | `VACUUM (ANALYZE)` + pg_repack advice |

The rewrite runs in autocommit (explicit `BEGIN/COMMIT` is removed — `CONCURRENTLY` and committing `DO` loops require it, and short transactions keep each lock brief) and starts with `SET lock_timeout = '500ms'`. Anything without a safe mechanical rewrite (e.g. `NOT NULL` without a default, generated columns, `CLUSTER`) is marked `-- MANUAL REVIEW` and listed, never silently "fixed".

**Optional LLM fallback.** With `--llm` and `LLM_API_KEY` (`LLM_PROVIDER=anthropic|openai`, `LLM_MODEL`, `LLM_BASE_URL`), statements the rules leave unresolved are sent to the model. Its answer is treated as untrusted: it is parsed and analysed, and rejected if it has a CRITICAL finding, touches a table the original statement did not, or uses anything beyond index/ALTER TABLE/UPDATE/DELETE/VACUUM/REINDEX/timeout settings (no GRANTs, roles, owners, RLS or trigger toggles, functions or DO blocks). The tool works 100 % offline without it.

### `serve` — GitHub webhook

```bash
GITHUB_WEBHOOK_SECRET=... GITHUB_TOKEN=... \
  migration-guard serve --port 8080 --paths 'db/migrations/*.sql' --schema-path db/schema.sql
```

On `pull_request` (`opened`, `synchronize`, `reopened`, `ready_for_review`) it verifies `X-Hub-Signature-256`, responds `202` immediately, then fetches the changed `.sql` files **at the head commit** (fork-aware) and the optional schema **at the base commit** (so a PR cannot weaken its own check by editing it), analyses them, sets a `migration-guard` commit status that you can make a required check, and upserts a single report comment (identified by a hidden marker and by the bot's own authorship, updated on every push). Token scopes: pull requests (write), commit statuses (write), contents (read).

`GET /healthz` for probes. With `--enable-analyze-api`, `POST /analyze?pg_version=16` with a SQL body (≤ 1 MiB) returns the JSON report; it is unauthenticated, so only enable it behind your own auth or on a private network. `--allow-unsigned` (accept deliveries without a signature) is refused unless `--addr` is a loopback address.

### CI

`.github/workflows/migration-guard.yml` runs the unit + PostgreSQL integration suite against a `postgres:16-alpine` service container, and contains an `analyze-migrations` job you can copy into any repository to gate PRs on changed migrations (with a Markdown job summary).

## Rules

| Rule | Severity | Lock | Why |
|---|---|---|---|
| `create-index-non-concurrent` | CRITICAL | SHARE | blocks writes for the whole build |
| `concurrently-in-transaction` | CRITICAL | — | `CONCURRENTLY` / `VACUUM` inside `BEGIN` fails |
| `add-column-volatile-default` | CRITICAL (WARNING for unknown functions) | ACCESS EXCLUSIVE | per-row default → table rewrite |
| `add-column-default` | CRITICAL on PG < 11 | ACCESS EXCLUSIVE | any default rewrites before PG 11 |
| `add-column-rewrite` | CRITICAL | ACCESS EXCLUSIVE | serial / identity / stored generated columns |
| `add-column-not-null-no-default` | CRITICAL | ACCESS EXCLUSIVE | fails on non-empty tables |
| `add-column-unique` | CRITICAL | ACCESS EXCLUSIVE | inline index build |
| `set-not-null` | CRITICAL | ACCESS EXCLUSIVE | full scan (unless a validated `IS NOT NULL` CHECK exists, PG12+) |
| `foreign-key-not-valid` | CRITICAL | SHARE ROW EXCLUSIVE (both tables) | validation scan blocks writes |
| `check-constraint-not-valid` | CRITICAL | ACCESS EXCLUSIVE | validation scan |
| `add-unique-constraint` | CRITICAL | ACCESS EXCLUSIVE | index build under the strongest lock |
| `alter-column-type` | CRITICAL / WARNING / SAFE | ACCESS EXCLUSIVE | rewrite unless binary-coercible (catalog-aware) |
| `truncate`, `vacuum-full`, `cluster`, `set-tablespace`, `table-rewrite` | CRITICAL | ACCESS EXCLUSIVE | blocks everything / rewrites |
| `reindex-non-concurrent` | CRITICAL | ACCESS EXCLUSIVE | blocks writes + index users |
| `update-without-where`, `delete-without-where` | CRITICAL | ROW EXCLUSIVE + row locks | whole table in one transaction |
| `unbatched-update`, `unbatched-delete` | WARNING | ROW EXCLUSIVE | unbounded row count (PK point lookups, ranges and `LIMIT` sub-selects are recognised as bounded) |
| `drop-index-non-concurrent` | WARNING | ACCESS EXCLUSIVE | fast, but queues all traffic |
| `missing-lock-timeout` | WARNING | — | lock-queue pile-up risk |
| `long-running-in-locked-transaction` | WARNING | — | slow statement while the transaction holds ACCESS EXCLUSIVE |
| `drop-column`, `drop-table`, `rename-column`, `rename-table` | WARNING | ACCESS EXCLUSIVE | breaks running application versions |
| `add-column-foreign-key`, `add-column-check`, `primary-key-not-null-scan`, `refresh-matview-non-concurrent`, `create-trigger`, `explicit-lock`, `opaque-do-block` | WARNING | various | see messages |

Statements against tables **created earlier in the same migration** are always SAFE: nothing can be reading or writing them yet.

## Architecture

```
cmd/migration-guard        main → internal/cli
internal/analyzer          pg_query_go AST → rules → Report (lock matrix, catalog, suppressions)
internal/rewriter          rule-based expand/contract rewriter + optional LLM client; re-verifies via analyzer
internal/simulator         Docker CLI orchestration, seeding, pgxpool load, pg_locks monitor, percentiles
internal/report            lipgloss tables, JSON, GitHub Markdown
internal/server            net/http webhook, HMAC verification, minimal GitHub REST client
examples/                  schema.sql + 4 scenarios (3 unsafe, 1 safe)
```

Design notes:

- **Real parser, generic walker.** `pg_query_go` has no visitor; the analyzer walks nodes through protobuf reflection, so every node type the parser can emit is covered.
- **Lock semantics are data.** The PostgreSQL conflict matrix is encoded once; "what does this block?" is derived from it, and tested for symmetry.
- **The rewriter trusts nothing.** Each `ALTER TABLE` sub-command is analysed in isolation to decide whether it needs rewriting; the final output is analysed again. LLM output goes through the same gate.
- **The simulator measures, it does not guess.** Verdicts come from observed `pg_blocking_pids()` waits and latency, with thresholds (`--warn-wait`, `--critical-wait`).

## Testing

```bash
make test                                   # unit tests (no database needed)
make pg-up test-integration pg-down         # + simulator/rewriter/CLI tests on PostgreSQL 16
MG_TEST_DSN=postgres://... go test ./...    # any server whose role can CREATE DATABASE
make examples                               # run the compiled binary on every example
```

The integration suite executes every **rewritten** example on PostgreSQL under concurrent load, so the generated SQL is proven to run, not just to parse.
