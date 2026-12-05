WITH filtered AS MATERIALIZED (
    SELECT p.id, p.created_at FROM principals p
    WHERE $1 = '' OR strpos(lower(COALESCE(p.display_name, '')), lower($1)) > 0
      OR strpos(p.id::text, lower($1)) > 0
      OR EXISTS (SELECT 1 FROM identity_links l
                 WHERE l.principal_id = p.id AND strpos(lower(l.subject), lower($1)) > 0)
), selected AS (
    SELECT id FROM filtered ORDER BY created_at DESC NULLS LAST, id LIMIT 25 OFFSET $2
)
SELECT jsonb_build_object(
    'total', (SELECT count(*) FROM filtered),
    'accounts', COALESCE((SELECT jsonb_agg(p ORDER BY p.created_at DESC NULLS LAST, p.id)
                          FROM selected JOIN admin_principals p USING (id)), '[]'::jsonb)
);
