-- Sensitive output. Restrict to the approved production clients and validate counts before loading.
WITH selected AS (
SELECT c.*,u.id svc FROM client c LEFT JOIN user_entity u ON u.service_account_client_link=c.id
WHERE c.realm_id=(select id from realm where name='maggot-iam') AND c.enabled AND c.client_id IN ('beta-cho-www-check','maggot-drop-web','maggot-web','shiku-web','maggot-iam-directory','reports-authz-check','shiku-authz-check')
)
SELECT jsonb_object_agg(c.client_id,jsonb_build_object(
'secret_hash',rtrim(translate(encode(sha256(convert_to(c.secret,'UTF8')),'base64'),'+/','-_'),'='),
'redirects',array(select r.value from redirect_uris r where r.client_id=c.id order by r.value),
'browser_scopes',array(select s.name from client_scope_client m join client_scope s on s.id=m.scope_id where m.client_id=c.id and s.name in ('profile','acr','email') order by s.name),
'service_sub',c.svc,
'service_scopes',array(select s.name from client_scope_client m join client_scope s on s.id=m.scope_id where m.client_id=c.id and s.name like 'authz.%' order by s.name),
'backchannel',case when c.client_id='maggot-web' then 'https://iam.shitpool.click/oidc/backchannel-logout' end,
'logout',case when c.client_id='maggot-web' then array['https://iam.shitpool.click/'] else array[]::text[] end
)) FROM selected c WHERE NOT c.public_client AND length(c.secret)>=32 AND c.service_accounts_enabled=(c.svc is not null);
