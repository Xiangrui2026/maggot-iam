ALTER TABLE principals ADD COLUMN created_at timestamptz;
ALTER TABLE principals ALTER COLUMN created_at SET DEFAULT now();

CREATE INDEX principals_directory_order ON principals (created_at DESC NULLS LAST, id);
CREATE INDEX identity_links_principal ON identity_links (principal_id, issuer, subject);

CREATE VIEW admin_principals AS
SELECT principal.id, principal.kind, principal.enabled, principal.display_name AS name, principal.created_at,
       (SELECT link.subject FROM identity_links link WHERE link.principal_id = principal.id ORDER BY link.issuer, link.subject LIMIT 1) AS subject,
       EXISTS (SELECT 1 FROM identity_links link JOIN platform_admins admin USING (issuer, subject)
               WHERE link.principal_id = principal.id) AS platform_admin
FROM principals principal;
