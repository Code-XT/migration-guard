# Open questions & assumptions

Decisions I made while building autonomously. Each is easy to change; the
ones marked **(decide)** are worth a look before this ships.

## Environment / repository

1. **Git identity (decide).** The repository had no git author configured, so I set a
   *repo-local* identity (`user.name = jhra`, `user.email` = your account email) to make
   the milestone commits. Nothing global was changed. Amend with
   `git config user.name "..."` and `git rebase -r --root --exec 'git commit --amend --no-edit --reset-author'` if you want different authorship.
2. **Module path (decide).** `github.com/migration-guard/migration-guard` is a placeholder.
   Rename with `go mod edit -module <path>` plus a search/replace of the import prefix
   (also in the Dockerfile/Makefile `-X` ldflags).
3. **Branch.** Work is committed on `master` (the branch that existed). Your git status
   mentions `main` as the PR base; nothing was pushed.
4. **No Docker / PostgreSQL on this machine.** The Docker orchestration is exercised by
   unit tests with a fake `docker` CLI, but was **not** run against a real Docker daemon.
   All database behaviour (simulator, rewritten SQL, CLI simulate) was verified against a
   real PostgreSQL 16.9 started from embedded binaries in a scratch directory (outside the
   repo), through the `--dsn` path. The Dockerfile was likewise not built here; CI builds
   and tests it on GitHub's runners.

## Go version

5. **Go 1.22 floor kept literally.** The latest `pgx/v5` (v5.7.5+) requires Go 1.23+, so I
   pinned `pgx v5.7.4` (go 1.21) and `golang.org/x/text v0.21.0` to keep `go 1.22` in
   `go.mod`; the full suite passes on a real go1.22.12 toolchain. If you are happy to
   require Go 1.23+, bump pgx to pick up its newer fixes.

## Analyzer semantics

6. **DROP INDEX (non-concurrent) is WARNING, not CRITICAL.** It takes ACCESS EXCLUSIVE but
   only for milliseconds once granted; the real risk is lock queueing, which the
   `missing-lock-timeout` rule covers. CREATE INDEX (held for the whole build) is CRITICAL.
7. **`missing-lock-timeout` fires once per file**, on the first statement that takes SHARE
   or stronger on a pre-existing table. `SET lock_timeout = 0` counts as "not set".
8. **ADD COLUMN with a constant / STABLE default is SAFE on PG11+** (metadata-only), including
   `now()`. Functions not in the built-in volatile/stable lists produce a WARNING
   ("unknown volatility") rather than a guess.
9. **Type changes without `--schema`**: assumed to rewrite (CRITICAL), except changes to
   `text` / unbounded `varchar`, which are WARNING because they are free when the current
   type is varchar/text. `timestamp → timestamptz` is WARNING (free on PG12+ only when the
   session TimeZone is UTC).
10. **Unbatched DML heuristics.** No WHERE → CRITICAL. A WHERE with a PK point lookup,
    `BETWEEN`, both lower and upper bounds, or a `LIMIT` sub-select is treated as bounded
    (SAFE). Any other WHERE → WARNING (row count unknowable statically).
11. **DO blocks** are opaque (WARNING) unless the body contains both `LOOP` and `COMMIT`
    (the batched-backfill shape), which is treated as SAFE. This is a heuristic; PL/pgSQL is
    not parsed.
12. **Directory analysis accumulates schema**: `analyze dir/` processes files in lexical order
    and each file sees the schema left by the previous ones. `examples/` contains
    independent scenarios, so this ordering is incidental there.

## Rewriter

13. **Default `lock_timeout` is 500ms (decide).** Running the fixed example under a 2 s
    blocking transaction showed traffic stalls are capped by `lock_timeout`; a 5 s default
    still produced a 2 s pile-up. 500ms keeps stalls below a typical 1 s user-visible
    threshold, at the cost of more retries on busy tables. Override with `--lock-timeout`.
14. **Explicit `BEGIN/COMMIT` is removed** from rewritten migrations (autocommit). This trades
    atomicity for short locks and is required by `CONCURRENTLY` and committing DO loops.
    Many migration frameworks need a per-file "no transaction" flag for this.
15. **Batching uses integer primary-key ranges** (`min..max` in steps of `--batch-size`).
    Sparse keys mean empty iterations (harmless); tables without a single integer PK are
    marked MANUAL REVIEW. Without `--schema`, the PK is **assumed** to be `id` and the
    output says so explicitly.
16. **TRUNCATE → batched DELETE + VACUUM.** Same end state, but `RESTART IDENTITY` is not
    reproduced (noted in output) and it is much slower on huge tables. `CASCADE` is left for
    manual review.
17. **ALTER COLUMN TYPE** emits the *expand* phase (shadow column, sync trigger, backfill,
    NOT NULL proof if the old column was NOT NULL). The *contract* phase (drop/rename,
    index and PK swaps) is emitted as commented SQL because it must ship in a later deploy.
18. **NOT NULL without DEFAULT** cannot be fixed mechanically (no value to backfill): the
    column is added as nullable and the enforcement steps are emitted as comments.

## LLM integration

19. **Opt-in only (`fix --llm`).** Provider inferred from the key prefix (`sk-ant-` →
    Anthropic, else OpenAI) unless `LLM_PROVIDER` is set. Default models:
    `claude-opus-5-5` (Anthropic) and `gpt-4.1` (OpenAI) — the OpenAI default is a guess;
    set `LLM_MODEL`. The HTTP clients are tested against a local fake server only; no real
    API was called.
20. LLM output is accepted only if it parses and has **no CRITICAL** findings; otherwise the
    rule-based output (with MANUAL REVIEW markers) is kept.

## Simulator

21. **Workload mix** is 60% PK SELECT / 25% UPDATE (self-assignment of one column) / 15%
    INSERT, spread over the tables the migration touches. SELECTs list columns explicitly:
    with `SELECT *`, pgx's prepared statements fail with "cached plan must not change result
    type" after *any* ADD COLUMN, which I judged an artefact rather than a finding. Genuine
    result-type changes (e.g. ALTER TYPE) still surface as application errors.
22. **Lock retries.** Statements failing with lock_timeout (55P03) outside a transaction are
    retried up to 10 times with linear back-off, modelling a well-behaved runner. Disable
    with `--lock-retries 0` to see what a runner without retries would experience.
23. **Verdict thresholds**: WARNING at a 100 ms wait caused by the migration, CRITICAL at
    1 s, or a ≥5× p99 regression crossing those thresholds; any migration error is CRITICAL.
24. **Sampling granularity**: pg_locks is polled every 25 ms, so locks held for less than
    that (e.g. a metadata-only ALTER) may not appear under "Locks observed".
25. **Synthetic data** covers common types; NOT NULL columns of unknown types abort seeding
    with a hint to use `--seed custom.sql`.

## Webhook server

26. Requires `GITHUB_WEBHOOK_SECRET` (refuses to start otherwise unless `--allow-unsigned`).
    Uses a personal/installation token from `GITHUB_TOKEN`; a full GitHub App flow (JWT →
    installation token) is not implemented.
27. Parse errors set the commit status to `error` (not `failure`) and are listed in the
    comment. Draft PRs are analysed too.
28. `--schema-path` is read at the PR's **base** commit (the database before the PR), so a
    PR that also edits the schema file is analysed against the old schema. If your schema
    file is a generated dump that PRs are expected to update, this is the intended trade-off.
29. The report comment is only edited if the token owner wrote it (`GET /user`); with
    GitHub App installation tokens (no `/user`), comments authored by a Bot are used.

## Independent review

An independent correctness review (run after the milestones) found 12 real bugs: wrong
identifier quoting, constraint-name collisions, quoted-sequence `nextval`, multi-table
TRUNCATE, `SET LOCAL` in autocommit, REINDEX syntax before PG14, lost UNIQUE options,
`IF EXISTS` dropped, case-folded table names, `CREATE TABLE IF NOT EXISTS` on existing
tables, NOT NULL proofs keyed by constraint name only, array type changes, and webhook
comment hijacking. All are fixed with regression tests (several execute on PostgreSQL).
Not changed, by design: rewrites are not fully idempotent (e.g. `ADD CONSTRAINT` has no
`IF NOT EXISTS` in PostgreSQL); the header now says to resume from the failing step
rather than claiming idempotence.
