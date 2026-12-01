SELECT EXISTS (
    SELECT 1 FROM admin_delegations delegation
    JOIN memberships member USING (org_id, principal_id)
    JOIN organizations org ON org.id = delegation.org_id
    JOIN organization_apps app ON app.org_id = delegation.org_id AND app.app_id = delegation.app_id
    JOIN application_scopes scope ON scope.org_id = delegation.org_id AND scope.app_id = delegation.app_id
        AND scope.kind = delegation.scope_kind AND scope.ref = delegation.scope_ref
    WHERE delegation.org_id = $1 AND delegation.app_id = $2 AND delegation.principal_id = $3
      AND delegation.role_key = $4 AND delegation.role_version = $5
      AND member.enabled AND org.enabled AND app.enabled AND scope.archived_at IS NULL
      AND (delegation.scope_kind = 'organization' OR (delegation.scope_kind = $6 AND delegation.scope_ref = $7))
);
