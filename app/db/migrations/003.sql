-- Existing challenges are HTTP-01. Allow one challenge of each type per authorization.
alter table challenges drop constraint challenges_authz_id_key;
alter table challenges add column type text not null default 'http-01'
    check (type in ('http-01', 'dns-01'));
alter table challenges add constraint challenges_authz_type_key unique (authz_id, type);

-- Wildcard authorizations expose the base identifier and retain the wildcard marker.
alter table authorizations add column wildcard boolean not null default false;
update authorizations set domain = substring(domain from 3), wildcard = true
where domain like '*.%';
