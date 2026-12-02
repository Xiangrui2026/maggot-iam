WITH modern AS MATERIALIZED (SELECT iam_abac_client($1, $2, $3) AS app_id),
caller AS MATERIALIZED (
    SELECT COALESCE(modern.app_id, iam_query_application($1, $2, $3, $4)) AS app_id,
           modern.app_id IS NOT NULL AS uses_abac
    FROM modern
),
subject AS MATERIALIZED (
    SELECT principal.id, principal.enabled, principal.kind
    FROM identity_links link JOIN principals principal ON principal.id = link.principal_id
    WHERE link.issuer = $5 AND link.subject = $6
),
platform_admin AS MATERIALIZED (
    SELECT EXISTS (SELECT 1 FROM platform_admins WHERE issuer = $5 AND subject = $6)
           AND NOT EXISTS (SELECT 1 FROM subject WHERE NOT enabled OR kind <> 'user') AS active
)
SELECT caller.app_id,
       COALESCE(caller.app_id = split_part(input.item->>'permission', ':', 1), false),
       CASE WHEN caller.uses_abac THEN (
           (platform_admin.active OR EXISTS (SELECT 1 FROM subject WHERE enabled))
           AND EXISTS (
               SELECT 1 FROM permission_targets target
               WHERE target.app_id = caller.app_id AND target.permission_key = input.item->>'permission'
                 AND target.scope_kind = input.item->'target'->>'type' AND target.scope_kind <> 'organization'
           )
           AND NOT EXISTS (
               SELECT 1 FROM abac_scopes scope WHERE scope.app_id = caller.app_id AND scope.archived
                 AND scope.kind = input.item->'target'->>'type' AND scope.ref = input.item->'target'->>'id'
           )
           AND EXISTS (
               SELECT 1 FROM access_policies policy
               WHERE policy.app_id = caller.app_id AND policy.permission = input.item->>'permission' AND policy.enabled
                 AND NOT EXISTS (
                     SELECT 1 FROM jsonb_array_elements(policy.conditions) AS clause(condition)
                     LEFT JOIN attribute_definitions definition ON definition.app_id = policy.app_id
                       AND definition.source = clause.condition->>'source' AND definition.key = clause.condition->>'key'
                     LEFT JOIN subject_attributes attribute ON attribute.app_id = policy.app_id
                       AND attribute.key = definition.key AND definition.source = 'subject'
                       AND attribute.principal_id = (SELECT id FROM subject)
                     WHERE NOT COALESCE(CASE
                         WHEN clause.condition->>'source' = 'subject' AND platform_admin.active THEN true
                         WHEN definition.source = 'subject' THEN iam_attribute_matches(attribute.value,
                             clause.condition->'value', definition.value_type, clause.condition->>'op')
                         WHEN definition.source = 'resource' THEN iam_attribute_matches(
                             input.item->'resourceAttributes'->definition.key,
                             clause.condition->'value', definition.value_type, clause.condition->>'op')
                         ELSE false
                     END, false)
                 )
           )
       ) ELSE EXISTS (
    SELECT 1
    FROM identity_links link
    JOIN principals principal ON principal.id = link.principal_id AND principal.enabled
    JOIN memberships member ON member.principal_id = principal.id AND member.enabled
    JOIN organizations org ON org.id = member.org_id AND org.enabled
    JOIN organization_apps app ON app.org_id = org.id AND app.enabled
    JOIN application_scopes target ON target.org_id = org.id AND target.app_id = app.app_id
    JOIN permission_targets capability
        ON capability.app_id = app.app_id AND capability.scope_kind = target.kind
    WHERE link.issuer = $5 AND link.subject = $6 AND org.id = $4 AND app.app_id = caller.app_id
      AND target.kind = input.item->'target'->>'type'
      AND target.ref = COALESCE(input.item->'target'->>'id', '') AND target.archived_at IS NULL
      AND capability.permission_key = input.item->>'permission'
      AND EXISTS (
          SELECT 1 FROM role_bindings binding JOIN role_permissions role_perm
            ON role_perm.org_id = binding.org_id AND role_perm.app_id = binding.app_id
           AND role_perm.role_key = binding.role_key AND role_perm.role_version = binding.role_version
           AND role_perm.permission_key = capability.permission_key
          WHERE binding.org_id = org.id AND binding.app_id = app.app_id AND binding.principal_id = principal.id
            AND binding.revoked_at IS NULL AND (binding.expires_at IS NULL OR binding.expires_at > now())
            AND (binding.scope_kind = 'organization' OR (binding.scope_kind = target.kind AND binding.scope_ref = target.ref))
      )
) END
FROM caller CROSS JOIN platform_admin CROSS JOIN jsonb_array_elements($7::jsonb) WITH ORDINALITY AS input(item, ordering)
ORDER BY input.ordering;
