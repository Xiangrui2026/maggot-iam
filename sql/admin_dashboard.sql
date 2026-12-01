SELECT jsonb_build_object(
    'counts', jsonb_build_object(
        'applications', (SELECT count(*) FROM applications),
        'organizations', (SELECT count(*) FROM organizations WHERE enabled),
        'principals', (SELECT count(*) FROM principals WHERE enabled),
        'bindings', (SELECT count(*) FROM role_bindings WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()))
    ),
    'applications', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT id, name, manifest_version AS version FROM applications ORDER BY name, id LIMIT 100
    ) row), '[]'::jsonb),
    'organizations', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT id, name, enabled FROM organizations ORDER BY name, id LIMIT 100
    ) row), '[]'::jsonb),
    'enrollments', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT org_id, app_id, enabled FROM organization_apps ORDER BY org_id, app_id LIMIT 100
    ) row), '[]'::jsonb),
    'principals', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT principal.id, principal.kind, principal.enabled, principal.display_name AS name,
               (SELECT link.subject FROM identity_links link WHERE link.principal_id = principal.id LIMIT 1) AS subject
        FROM principals principal ORDER BY principal.display_name NULLS LAST, principal.id LIMIT 100
    ) row), '[]'::jsonb),
    'memberships', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT org_id, principal_id, enabled FROM memberships ORDER BY org_id, principal_id LIMIT 100
    ) row), '[]'::jsonb),
    'roles', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT org_id, app_id, key, version, name FROM role_versions
        ORDER BY org_id, app_id, key, version DESC LIMIT 100
    ) row), '[]'::jsonb),
    'scopes', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT org_id, app_id, kind, ref FROM application_scopes WHERE archived_at IS NULL
        ORDER BY org_id, app_id, kind, ref LIMIT 100
    ) row), '[]'::jsonb),
    'bindings', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT id, org_id, app_id, principal_id, role_key, role_version, scope_kind, scope_ref, expires_at, revoked_at
        FROM role_bindings ORDER BY created_at DESC, id LIMIT 100
    ) row), '[]'::jsonb),
    'audit', COALESCE((SELECT jsonb_agg(row ORDER BY id DESC) FROM (
        SELECT id, occurred_at, actor_subject, action, details FROM audit_events ORDER BY id DESC LIMIT 100
    ) row), '[]'::jsonb)
);
