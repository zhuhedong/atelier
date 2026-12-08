-- Atelier Sync & Retention Service (RFC-07) — PostgreSQL 16 Initial Schema

CREATE TABLE IF NOT EXISTS orgs (
    id                      UUID PRIMARY KEY,
    name                    TEXT NOT NULL,
    allow_public_share      BOOLEAN NOT NULL DEFAULT TRUE,
    allow_ai_exclude_share  BOOLEAN NOT NULL DEFAULT FALSE,
    storage_quota_bytes     BIGINT NOT NULL DEFAULT 10737418240,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
    id                      UUID PRIMARY KEY,
    email                   TEXT UNIQUE NOT NULL,
    display_name            TEXT NOT NULL DEFAULT '',
    auth_verifier           BYTEA NOT NULL,
    server_auth_salt        BYTEA NOT NULL,
    client_kdf_salt         BYTEA NOT NULL,
    client_kdf_params_json  JSONB NOT NULL,
    storage_quota_bytes     BIGINT NOT NULL DEFAULT 2147483648,
    status                  TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS org_members (
    org_id      UUID NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    joined_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at  TIMESTAMPTZ,
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS user_key_bundles (
    user_id                 UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    encrypted_root_bundle   BYTEA NOT NULL,
    recovery_bundle         BYTEA NOT NULL,
    sign_pub_key            BYTEA NOT NULL,
    box_pub_key             BYTEA NOT NULL,
    key_version             INT NOT NULL DEFAULT 1,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
    id                  UUID PRIMARY KEY,
    user_id             UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_name         TEXT NOT NULL,
    device_os           TEXT NOT NULL CHECK (device_os IN ('macos', 'windows', 'linux')),
    app_version         TEXT NOT NULL DEFAULT '',
    device_pub_key      BYTEA NOT NULL,
    refresh_token_hash  BYTEA NOT NULL,
    last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at          TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_devices_user_active ON devices (user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS scopes (
    id              UUID PRIMARY KEY,
    org_id          UUID REFERENCES orgs(id) ON DELETE CASCADE,
    owner_user_id   UUID NOT NULL REFERENCES users(id),
    kind            TEXT NOT NULL CHECK (kind IN ('personal', 'team')),
    name_ciphertext BYTEA NOT NULL,
    head_seq        BIGINT NOT NULL DEFAULT 0,
    current_epoch   INT NOT NULL DEFAULT 1,
    used_bytes      BIGINT NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_scopes_org ON scopes (org_id) WHERE org_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS scope_members (
    scope_id    UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role        TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'editor', 'viewer')),
    joined_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at  TIMESTAMPTZ,
    PRIMARY KEY (scope_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_scope_members_user ON scope_members (user_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS scope_key_grants (
    scope_id        UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_epoch       INT NOT NULL,
    ephemeral_pub   BYTEA NOT NULL,
    wrapped_key     BYTEA NOT NULL,
    granted_by      UUID NOT NULL REFERENCES users(id),
    grant_sig       BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, user_id, key_epoch)
);

CREATE TABLE IF NOT EXISTS sync_items (
    scope_id        UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    namespace       TEXT NOT NULL,
    item_id         TEXT NOT NULL,
    rev             BIGINT NOT NULL,
    seq             BIGINT NOT NULL,
    key_epoch       INT NOT NULL,
    envelope        BYTEA,
    blob_chunks     TEXT[] NOT NULL DEFAULT '{}',
    payload_bytes   BIGINT NOT NULL,
    deleted_at      TIMESTAMPTZ,
    updated_by_user UUID NOT NULL REFERENCES users(id),
    updated_by_dev  UUID NOT NULL REFERENCES devices(id),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, namespace, item_id)
);
CREATE INDEX IF NOT EXISTS idx_sync_items_seq ON sync_items (scope_id, seq);
CREATE INDEX IF NOT EXISTS idx_sync_items_trash ON sync_items (scope_id, deleted_at) WHERE deleted_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS item_revisions (
    scope_id        UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    namespace       TEXT NOT NULL,
    item_id         TEXT NOT NULL,
    rev             BIGINT NOT NULL,
    seq             BIGINT NOT NULL,
    key_epoch       INT NOT NULL,
    envelope        BYTEA,
    blob_chunks     TEXT[] NOT NULL DEFAULT '{}',
    payload_bytes   BIGINT NOT NULL,
    deleted         BOOLEAN NOT NULL DEFAULT FALSE,
    pinned          BOOLEAN NOT NULL DEFAULT FALSE,
    updated_by_user UUID NOT NULL REFERENCES users(id),
    updated_by_dev  UUID NOT NULL REFERENCES devices(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, namespace, item_id, rev)
);
CREATE INDEX IF NOT EXISTS idx_item_revisions_gc ON item_revisions (scope_id, created_at) WHERE pinned = FALSE;

CREATE TABLE IF NOT EXISTS blobs (
    scope_id            UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    chunk_id            TEXT NOT NULL,
    storage_key         TEXT NOT NULL UNIQUE,
    cipher_sha256       BYTEA NOT NULL,
    size_bytes          BIGINT NOT NULL,
    ref_count           INT NOT NULL DEFAULT 0 CHECK (ref_count >= 0),
    committed           BOOLEAN NOT NULL DEFAULT FALSE,
    unreferenced_since  TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, chunk_id)
);
CREATE INDEX IF NOT EXISTS idx_blobs_gc ON blobs (unreferenced_since) WHERE ref_count = 0 AND unreferenced_since IS NOT NULL;

CREATE TABLE IF NOT EXISTS audit_segments (
    id              UUID PRIMARY KEY,
    scope_id        UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    segment_type    TEXT NOT NULL CHECK (segment_type IN ('db_sql', 'ssh_session')),
    key_epoch       INT NOT NULL,
    time_from       TIMESTAMPTZ NOT NULL,
    time_to         TIMESTAMPTZ NOT NULL,
    entry_count     INT NOT NULL,
    prev_hash       BYTEA NOT NULL,
    segment_hash    BYTEA NOT NULL,
    device_sig      BYTEA NOT NULL,
    storage_key     TEXT NOT NULL UNIQUE,
    size_bytes      BIGINT NOT NULL,
    retain_until    TIMESTAMPTZ NOT NULL,
    uploaded_by     UUID NOT NULL REFERENCES users(id),
    uploaded_dev    UUID NOT NULL REFERENCES devices(id),
    committed       BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_audit_segments_scope_time ON audit_segments (scope_id, segment_type, time_from DESC);

CREATE TABLE IF NOT EXISTS shares (
    id                      TEXT PRIMARY KEY,
    scope_id                UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    creator_user_id         UUID NOT NULL REFERENCES users(id),
    mode                    TEXT NOT NULL CHECK (mode IN ('public_snapshot', 'public_live', 'internal')),
    encrypted_manifest      BYTEA NOT NULL,
    blob_keys               TEXT[] NOT NULL DEFAULT '{}',
    total_bytes             BIGINT NOT NULL,
    access_code_salt        BYTEA,
    access_code_verifier    BYTEA,
    access_code_params_json JSONB,
    max_views               INT CHECK (max_views IS NULL OR max_views >= 1),
    view_count              INT NOT NULL DEFAULT 0,
    expires_at              TIMESTAMPTZ,
    revoked_at              TIMESTAMPTZ,
    allow_download          BOOLEAN NOT NULL DEFAULT TRUE,
    committed               BOOLEAN NOT NULL DEFAULT FALSE,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_shares_creator ON shares (creator_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_shares_cleanup ON shares (expires_at, revoked_at);

CREATE TABLE IF NOT EXISTS share_grants (
    share_id        TEXT NOT NULL REFERENCES shares(id) ON DELETE CASCADE,
    target_user_id  UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ephemeral_pub   BYTEA NOT NULL,
    wrapped_key     BYTEA NOT NULL,
    grant_sig       BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (share_id, target_user_id)
);

CREATE TABLE IF NOT EXISTS retention_policies (
    scope_id                UUID PRIMARY KEY REFERENCES scopes(id) ON DELETE CASCADE,
    soft_delete_days        INT NOT NULL DEFAULT 30 CHECK (soft_delete_days BETWEEN 7 AND 3650),
    full_revision_days      INT NOT NULL DEFAULT 7,
    daily_revision_days     INT NOT NULL DEFAULT 30,
    weekly_revision_days    INT NOT NULL DEFAULT 365,
    audit_retain_days       INT NOT NULL DEFAULT 180 CHECK (audit_retain_days BETWEEN 30 AND 3650),
    bulk_delete_ratio_pct   INT NOT NULL DEFAULT 30 CHECK (bulk_delete_ratio_pct BETWEEN 5 AND 100),
    bulk_delete_min_items   INT NOT NULL DEFAULT 20
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    scope_id        UUID NOT NULL,
    idem_key        TEXT NOT NULL,
    response_status SMALLINT NOT NULL,
    response_body   JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (scope_id, idem_key)
);

CREATE TABLE IF NOT EXISTS bulk_delete_challenges (
    token           TEXT PRIMARY KEY,
    scope_id        UUID NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    delete_count    INT NOT NULL,
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS security_audit_logs (
    id          BIGSERIAL PRIMARY KEY,
    org_id      UUID,
    scope_id    UUID,
    actor_user  UUID,
    actor_dev   UUID,
    action      TEXT NOT NULL,
    target_id   TEXT,
    client_ip   TEXT,
    meta_json   JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sec_audit_scope_time ON security_audit_logs (scope_id, created_at DESC);
