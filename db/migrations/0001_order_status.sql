-- Test migration for the "Analyze changed migrations" CI job.
-- Mixes a blocking statement with safe ones; the check is expected to FAIL.

-- Metadata-only on PostgreSQL 11+, but WARNING: no lock_timeout is set.
ALTER TABLE orders ADD COLUMN status text DEFAULT 'pending';

-- CRITICAL: blocks all writes to orders while the index builds.
CREATE INDEX orders_status_idx ON orders (status);

-- Safe: built without blocking writes.
CREATE INDEX CONCURRENTLY orders_created_at_idx ON orders (created_at);
