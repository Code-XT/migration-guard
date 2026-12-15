-- Scenario 4: the zero-downtime way. Every statement is lock-safe.
SET lock_timeout = '5s';

-- Metadata-only on PostgreSQL 11+: constant default, nullable column.
ALTER TABLE users ADD COLUMN marketing_opt_in boolean NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN last_login_at timestamptz;

-- Binary-coercible widening: no rewrite.
ALTER TABLE orders ALTER COLUMN note TYPE varchar(500);

-- Constraint added without validation, then validated under SHARE UPDATE EXCLUSIVE.
ALTER TABLE orders ADD CONSTRAINT orders_amount_positive CHECK (amount > 0) NOT VALID;
ALTER TABLE orders VALIDATE CONSTRAINT orders_amount_positive;

-- Brand-new table: nothing can be reading or writing it yet.
CREATE TABLE user_sessions (
    id         bigserial PRIMARY KEY,
    user_id    bigint NOT NULL REFERENCES users (id),
    expires_at timestamptz NOT NULL
);
CREATE INDEX user_sessions_user_id_idx ON user_sessions (user_id);

-- Online index build (must run outside a transaction block).
CREATE INDEX CONCURRENTLY users_email_idx ON users (email);
