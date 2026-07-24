-- 0001_initial_schema.up.sql

CREATE TABLE users (
    id            UUID PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    id          UUID PRIMARY KEY,
    family_id   UUID NOT NULL,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    ip          TEXT,
    user_agent  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at  TIMESTAMPTZ
);

-- Speeds up GetByTokenHash (already unique-indexed) and the two most
-- common access patterns: rotation-family lookups and per-user active
-- session listing.
CREATE INDEX idx_sessions_family_id ON sessions(family_id);
CREATE INDEX idx_sessions_user_active ON sessions(user_id) WHERE revoked_at IS NULL;

CREATE TABLE audit_events (
    id         UUID PRIMARY KEY,
    type       TEXT NOT NULL,
    -- Nullable: a login_failed event for a nonexistent email has no
    -- user to attribute to. Never invent a user_id in that case.
    user_id    UUID REFERENCES users(id) ON DELETE SET NULL,
    ip         TEXT,
    metadata   JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_events_user_id ON audit_events(user_id, created_at DESC);
