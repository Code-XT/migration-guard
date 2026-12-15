-- Scenario 1: an innocent-looking index that blocks every write to `orders`
-- for the duration of the build (SHARE lock), then drops an old index with
-- an ACCESS EXCLUSIVE lock.
CREATE INDEX orders_user_id_idx ON orders (user_id);

DROP INDEX IF EXISTS orders_legacy_idx;
