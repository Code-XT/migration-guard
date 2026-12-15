-- Base schema used by the examples and by `migration-guard simulate`.
CREATE TABLE users (
    id          bigserial PRIMARY KEY,
    email       varchar(255) NOT NULL,
    full_name   text,
    status      varchar(20)  NOT NULL DEFAULT 'active',
    created_at  timestamptz  NOT NULL DEFAULT now()
);

CREATE TABLE orders (
    id          bigserial PRIMARY KEY,
    user_id     bigint        NOT NULL REFERENCES users (id),
    amount      integer       NOT NULL,
    note        varchar(100),
    created_at  timestamptz   NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id          bigserial PRIMARY KEY,
    user_id     bigint,
    action      text          NOT NULL,
    payload     jsonb,
    created_at  timestamptz   NOT NULL DEFAULT now()
);
