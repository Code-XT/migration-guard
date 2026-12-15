-- Scenario 3: widening an int column to bigint rewrites the table and every
-- index; the follow-up backfill updates every row in one transaction.
ALTER TABLE orders ALTER COLUMN amount TYPE bigint;

UPDATE orders SET note = 'migrated';

TRUNCATE TABLE audit_log;
