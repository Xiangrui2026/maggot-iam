WITH caller AS MATERIALIZED (SELECT iam_query_application($1, $2, $3, $4) AS app_id)
SELECT caller.app_id,
       COALESCE(caller.app_id = split_part(input.item->>'permission', ':', 1), false),
       EXISTS (
    SELECT 1
    FROM identity_links link
    JOIN principals principal ON principal.id = link.principal_id AND principal.enabled
    JOIN memberships member ON member.principal_id = principal.id AND member.enabled
    JOIN organizations org ON org.id = member.org_id AND org.enabled
    JOIN organization_apps app ON app.org_id = org.id AND app.enabled
    JOIN application_scopes target ON target.org_id = org.id AND target.app_id = app.app_id
    JOIN permission_targets capability
        ON capability.app_id = app.app_id AND capability.scope_kind = target.kind
    JOIN role_bindings binding ON binding.org_id = org.id AND binding.app_id = app.app_id
        AND binding.principal_id = principal.id
    JOIN role_permissions role_perm ON role_perm.org_id = org.id AND role_perm.app_id = app.app_id
        AND role_perm.role_key = binding.role_key AND role_perm.role_version = binding.role_version
        AND role_perm.permission_key = capability.permission_key
    WHERE link.issuer = $5 AND link.subject = $6 AND org.id = $4 AND app.app_id = caller.app_id
      AND target.kind = input.item->'target'->>'type'
      AND target.ref = COALESCE(input.item->'target'->>'id', '') AND target.archived_at IS NULL
      AND capability.permission_key = input.item->>'permission'
      AND binding.revoked_at IS NULL AND (binding.expires_at IS NULL OR binding.expires_at > now())
      AND (binding.scope_kind = 'organization' OR (binding.scope_kind = target.kind AND binding.scope_ref = target.ref))
)
FROM caller CROSS JOIN jsonb_array_elements($7::jsonb) WITH ORDINALITY AS input(item, ordering)
ORDER BY input.ordering;
