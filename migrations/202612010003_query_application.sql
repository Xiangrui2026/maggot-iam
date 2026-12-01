CREATE FUNCTION iam_query_application(text, text, text, text) RETURNS text
LANGUAGE SQL STABLE
AS $$
    SELECT client.app_id
    FROM query_clients client
    JOIN query_organizations allowed USING (issuer, client_id, app_id)
    WHERE client.issuer = $1 AND client.client_id = $2 AND client.subject = $3
      AND allowed.org_id = $4 AND client.enabled
      AND NOT EXISTS (
          SELECT 1 FROM identity_links link JOIN principals principal ON principal.id = link.principal_id
          WHERE link.issuer = client.issuer AND link.subject = client.subject
            AND (NOT principal.enabled OR principal.kind <> 'service')
      );
$$;

CREATE INDEX identity_links_principal_lookup ON identity_links (principal_id);
