-- Optional persistence layer for the in-memory MVP.
create table if not exists public.assets (
  id text primary key,
  name text not null,
  kind text not null,
  business_function text not null,
  provider text not null default 'on-prem',
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.relationships (
  id bigint generated always as identity primary key,
  source_id text not null references public.assets(id) on delete cascade,
  target_id text not null references public.assets(id) on delete cascade,
  relationship text not null,
  protocol text not null default 'logical',
  attack_probability double precision not null default 0 check (attack_probability between 0 and 1),
  blockable boolean not null default true,
  disruption_cost double precision not null default 1 check (disruption_cost > 0),
  attributes jsonb not null default '{}'::jsonb,
  unique (source_id, target_id, relationship)
);

create index if not exists relationships_source_idx on public.relationships(source_id);
create index if not exists relationships_target_idx on public.relationships(target_id);
create index if not exists assets_kind_idx on public.assets(kind);
