-- Fresh-project schema for scenario-aware graph persistence.
-- Access is intentionally restricted to backend secret/service-role keys.

create table if not exists public.scenarios (
  id text primary key,
  name text not null,
  description text not null default '',
  source text not null default 'local-dataset',
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.assets (
  scenario_id text not null references public.scenarios(id) on delete cascade,
  id text not null,
  name text not null,
  kind text not null,
  business_function text not null,
  provider text not null default 'on-prem',
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (scenario_id, id)
);

create table if not exists public.relationships (
  id bigint generated always as identity primary key,
  scenario_id text not null references public.scenarios(id) on delete cascade,
  source_id text not null,
  target_id text not null,
  relationship text not null,
  protocol text not null default 'logical',
  attack_probability double precision not null default 0 check (attack_probability between 0 and 1),
  blockable boolean not null default true,
  disruption_cost double precision not null default 1 check (disruption_cost > 0),
  attributes jsonb not null default '{}'::jsonb,
  foreign key (scenario_id, source_id) references public.assets(scenario_id, id) on delete cascade,
  foreign key (scenario_id, target_id) references public.assets(scenario_id, id) on delete cascade,
  unique (scenario_id, source_id, target_id, relationship)
);

create index if not exists relationships_scenario_source_idx
  on public.relationships(scenario_id, source_id);
create index if not exists relationships_scenario_target_idx
  on public.relationships(scenario_id, target_id);
create index if not exists assets_scenario_kind_idx
  on public.assets(scenario_id, kind);

alter table public.scenarios enable row level security;
alter table public.assets enable row level security;
alter table public.relationships enable row level security;

revoke all on public.scenarios from anon, authenticated;
revoke all on public.assets from anon, authenticated;
revoke all on public.relationships from anon, authenticated;
grant all on public.scenarios to service_role;
grant all on public.assets to service_role;
grant all on public.relationships to service_role;
grant usage, select on all sequences in schema public to service_role;
