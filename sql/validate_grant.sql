SELECT EXISTS (
    SELECT 1 FROM memberships member
    JOIN principals principal ON principal.id = member.principal_id
    JOIN organizations org ON org.id = member.org_id
    JOIN organization_apps app ON app.org_id = org.id
    JOIN application_scopes scope ON scope.org_id = app.org_id AND scope.app_id = app.app_id
    JOIN role_versions role ON role.org_id = app.org_id AND role.app_id = app.app_id
    WHERE member.org_id = $1 AND app.app_id = $2 AND member.principal_id = $3
      AND role.key = $4 AND role.version = $5 AND scope.kind = $6 AND scope.ref = $7
      AND member.enabled AND principal.enabled AND org.enabled AND app.enabled AND scope.archived_at IS NULL
      AND (NOT $8::boolean OR principal.kind = 'user')
      AND (scope.kind = 'organization' OR NOT EXISTS (
          SELECT 1 FROM role_permissions rp
           WHERE rp.org_id = role.org_id AND rp.app_id = role.app_id AND rp.role_key = role.key
             AND rp.role_version = role.version AND NOT EXISTS (
                 SELECT 1 FROM permission_targets target
                  WHERE target.app_id = rp.app_id AND target.permission_key = rp.permission_key
                    AND target.scope_kind = scope.kind
             )
      ))
);
