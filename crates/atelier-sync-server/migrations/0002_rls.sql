-- Atelier Sync & Retention Service (RFC-07) — PostgreSQL Row-Level Security Policies
-- Apply when running under a non-superuser application DB role that sets:
--   SET LOCAL app.current_user_id = '<uuid>';

ALTER TABLE sync_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE item_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE blobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_segments ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS sync_items_scope_member ON sync_items;
CREATE POLICY sync_items_scope_member ON sync_items
    USING (
        current_setting('app.current_user_id', true) IS NULL
        OR EXISTS (
            SELECT 1 FROM scope_members sm
            WHERE sm.scope_id = sync_items.scope_id
              AND sm.user_id = current_setting('app.current_user_id', true)::uuid
              AND sm.revoked_at IS NULL
        )
    );

DROP POLICY IF EXISTS item_revisions_scope_member ON item_revisions;
CREATE POLICY item_revisions_scope_member ON item_revisions
    USING (
        current_setting('app.current_user_id', true) IS NULL
        OR EXISTS (
            SELECT 1 FROM scope_members sm
            WHERE sm.scope_id = item_revisions.scope_id
              AND sm.user_id = current_setting('app.current_user_id', true)::uuid
              AND sm.revoked_at IS NULL
        )
    );

DROP POLICY IF EXISTS blobs_scope_member ON blobs;
CREATE POLICY blobs_scope_member ON blobs
    USING (
        current_setting('app.current_user_id', true) IS NULL
        OR EXISTS (
            SELECT 1 FROM scope_members sm
            WHERE sm.scope_id = blobs.scope_id
              AND sm.user_id = current_setting('app.current_user_id', true)::uuid
              AND sm.revoked_at IS NULL
        )
    );

DROP POLICY IF EXISTS audit_segments_scope_member ON audit_segments;
CREATE POLICY audit_segments_scope_member ON audit_segments
    USING (
        current_setting('app.current_user_id', true) IS NULL
        OR EXISTS (
            SELECT 1 FROM scope_members sm
            WHERE sm.scope_id = audit_segments.scope_id
              AND sm.user_id = current_setting('app.current_user_id', true)::uuid
              AND sm.revoked_at IS NULL
        )
    );
