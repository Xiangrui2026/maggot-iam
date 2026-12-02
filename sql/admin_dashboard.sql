SELECT jsonb_build_object(
    'counts', jsonb_build_object(
        'applications', (SELECT count(*) FROM applications),
        'principals', (SELECT count(*) FROM principals WHERE enabled),
        'attributes', (SELECT count(*) FROM attribute_definitions),
        'policies', (SELECT count(*) FROM access_policies WHERE enabled)
    ),
    'applications', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT id, name, manifest_version AS version FROM applications ORDER BY name, id LIMIT 100
    ) row), '[]'::jsonb),
    'permissions', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT app_id, permission_key AS key, array_agg(scope_kind ORDER BY scope_kind) AS target_types
        FROM permission_targets WHERE scope_kind <> 'organization'
        GROUP BY app_id, permission_key ORDER BY app_id, permission_key LIMIT 200
    ) row), '[]'::jsonb),
    'query_clients', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT app_id, client_id, subject, enabled, uses_abac FROM query_clients ORDER BY app_id, client_id LIMIT 100
    ) row), '[]'::jsonb),
    'principals', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT principal.id, principal.kind, principal.enabled, principal.display_name AS name,
               (SELECT link.subject FROM identity_links link WHERE link.principal_id = principal.id ORDER BY link.issuer, link.subject LIMIT 1) AS subject,
               EXISTS (SELECT 1 FROM identity_links link JOIN platform_admins admin USING (issuer, subject)
                       WHERE link.principal_id = principal.id) AS platform_admin
        FROM principals principal ORDER BY principal.display_name NULLS LAST, principal.id LIMIT 100
    ) row), '[]'::jsonb),
    'attributes', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT app_id, source, key, value_type FROM attribute_definitions ORDER BY app_id, source, key LIMIT 200
    ) row), '[]'::jsonb),
    'assignments', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT app_id, principal_id, key, value FROM subject_attributes ORDER BY app_id, principal_id, key LIMIT 200
    ) row), '[]'::jsonb),
    'policies', COALESCE((SELECT jsonb_agg(row) FROM (
        SELECT app_id, key, permission, enabled, conditions FROM access_policies ORDER BY app_id, key LIMIT 200
    ) row), '[]'::jsonb),
    'audit', COALESCE((SELECT jsonb_agg(row ORDER BY id DESC) FROM (
        SELECT id, occurred_at, actor_subject, action, details FROM audit_events ORDER BY id DESC LIMIT 100
    ) row), '[]'::jsonb)
);
