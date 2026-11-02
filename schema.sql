-- Table used by secstore. Copy into your migration tool, or run it with
-- Store.Migrate.
create table if not exists secstore_secrets (
	org_id      bigint      not null, -- add: references orgs (id) on delete cascade
	k           text        not null,
	version     integer     not null, -- 1, 2, ... per (org_id, k); bound into the AAD
	format      smallint    not null, -- envelope format version, bound into the AAD
	kek_id      text        not null, -- KEK that wrapped dek_wrapped
	dek_wrapped bytea       not null,
	ciphertext  bytea       not null,
	created_at  timestamptz not null default now(),
	primary key (org_id, k, version)
);

-- Used by RewrapAll to find rows still on a retiring KEK.
create index if not exists secstore_secrets_kek_id_idx on secstore_secrets (kek_id);
