-- Scenario 2: adding a column with a volatile default (table rewrite),
-- enforcing NOT NULL (full scan under ACCESS EXCLUSIVE), and adding a
-- validated foreign key + check constraint (scans while blocking writes).
BEGIN;

ALTER TABLE users ADD COLUMN api_token uuid DEFAULT gen_random_uuid();

ALTER TABLE users ALTER COLUMN full_name SET NOT NULL;

ALTER TABLE orders ADD CONSTRAINT orders_amount_positive CHECK (amount > 0);

ALTER TABLE orders ADD CONSTRAINT orders_user_fk FOREIGN KEY (user_id) REFERENCES users (id);

COMMIT;
