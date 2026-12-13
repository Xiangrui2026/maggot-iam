-- Sensitive input for the isolated importer. Pipe directly into its stdin on the host.
-- Set the psql variable admin to the platform admin subject after verifying there is exactly one.
SELECT jsonb_agg(jsonb_build_object(
'id',u.id,'username',u.username,'firstName',u.first_name,'lastName',u.last_name,
'email',u.email,'emailVerified',u.email_verified,'enabled',u.enabled,'createdTimestamp',u.created_timestamp,'federationLink',u.federation_link,
'attributes',coalesce((select jsonb_agg(jsonb_build_object('name',name,'value',value) order by id) from user_attribute where user_id=u.id),'[]'),
'requiredActions',array(select required_action from user_required_action where user_id=u.id order by required_action) ||
case when u.id=:'admin' then array['CONFIGURE_TOTP'] else array[]::text[] end,
'credentials',(select jsonb_agg(jsonb_build_object('type',c.type,'credentialData',c.credential_data,'secretData',c.secret_data) order by c.id) from credential c where c.user_id=u.id)
) order by u.id)
from user_entity u where realm_id=(select id from realm where name='maggot-iam') and service_account_client_link is null;
