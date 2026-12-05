WITH incoming AS MATERIALIZED (
    SELECT DISTINCT ON (subject) subject, name, enabled, created_at
    FROM jsonb_to_recordset($2) AS user_info(subject text, name text, enabled boolean, created_at timestamptz)
    ORDER BY subject
), existing AS (
    UPDATE principals p SET display_name = incoming.name, created_at = COALESCE(incoming.created_at, p.created_at)
    FROM identity_links link JOIN incoming ON incoming.subject = link.subject AND link.issuer = $1
    WHERE link.principal_id = p.id AND p.kind = 'user'
      AND (p.display_name IS DISTINCT FROM incoming.name OR
           (incoming.created_at IS NOT NULL AND p.created_at IS DISTINCT FROM incoming.created_at))
), missing AS MATERIALIZED (
    SELECT gen_random_uuid() AS id, incoming.* FROM incoming
    WHERE NOT EXISTS (SELECT 1 FROM identity_links WHERE issuer = $1 AND subject = incoming.subject)
), inserted AS (
    INSERT INTO principals (id, kind, display_name, enabled, created_at)
    SELECT id, 'user', name, enabled, COALESCE(created_at, now()) FROM missing
    RETURNING id
)
INSERT INTO identity_links (issuer, subject, principal_id)
SELECT $1, subject, id FROM missing JOIN inserted USING (id);
