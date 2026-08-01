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

-- Post-containment triage control plane. Raw logs, malware, secrets, and signed
-- evidence URLs must remain in Azure; these tables hold redacted metadata,
-- hashes, belief snapshots, approvals, and audit events only.

create table if not exists public.incidents (
  id text primary key,
  scenario_id text not null references public.scenarios(id) on delete restrict,
  phase text not null check (phase in (
    'contained_pending_evidence', 'assessing', 'awaiting_approval',
    'executing', 'verifying', 'monitoring', 'resolved', 'escalated'
  )),
  compromised_node text not null,
  evidence_preserved boolean not null default false,
  containment_verified boolean not null default false,
  evidence_checkpoint_uri text,
  evidence_checkpoint_sha256 text check (
    evidence_checkpoint_sha256 is null or evidence_checkpoint_sha256 ~ '^[0-9a-f]{64}$'
  ),
  graph_snapshot_at timestamptz not null,
  simulation_only boolean not null default true,
  expected_loss double precision check (expected_loss is null or expected_loss >= 0),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.observations (
  incident_id text not null references public.incidents(id) on delete restrict,
  id text not null,
  observed_at timestamptz not null,
  source text not null,
  event_type text not null,
  entity_ids jsonb not null,
  confidence double precision not null check (confidence between 0 and 1),
  severity integer not null check (severity between 0 and 5),
  evidence_uri text not null,
  payload_sha256 text not null check (payload_sha256 ~ '^[0-9a-f]{64}$'),
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  primary key (incident_id, id)
);

create table if not exists public.knowledge_items (
  incident_id text not null references public.incidents(id) on delete restrict,
  id text not null,
  kind text not null,
  subject text not null,
  exposed_by jsonb not null,
  discoverability double precision not null check (discoverability between 0 and 1),
  sensitivity double precision not null check (sensitivity between 0 and 1),
  learned_probability double precision not null check (learned_probability between 0 and 1),
  validity text not null check (validity in ('valid', 'rotating', 'invalidated', 'unknown')),
  evidence_ids jsonb not null default '[]'::jsonb,
  updated_at timestamptz not null default now(),
  primary key (incident_id, id)
);

create table if not exists public.belief_snapshots (
  incident_id text not null references public.incidents(id) on delete restrict,
  id text not null,
  phase text not null,
  expected_loss double precision not null check (expected_loss >= 0),
  node_compromise_probability jsonb not null,
  beliefs jsonb not null,
  created_at timestamptz not null default now(),
  primary key (incident_id, id)
);

create table if not exists public.action_proposals (
  incident_id text not null references public.incidents(id) on delete restrict,
  id text not null,
  action_type text not null,
  target text not null,
  explanation text not null,
  evidence_ids jsonb not null default '[]'::jsonb,
  expected_risk_reduction double precision not null check (expected_risk_reduction >= 0),
  expected_loss_after double precision not null check (expected_loss_after >= 0),
  information_gain double precision not null check (information_gain >= 0),
  operational_impact double precision not null check (operational_impact >= 0),
  affected_dependencies jsonb not null default '[]'::jsonb,
  preconditions jsonb not null,
  dry_run_summary text not null,
  reversible boolean not null,
  ttl_seconds integer check (ttl_seconds is null or ttl_seconds > 0),
  rollback text not null,
  verification_query text not null,
  required_approval text not null default 'analyst',
  idempotency_key text not null unique,
  status text not null check (status in ('proposed', 'approved', 'executed', 'verified', 'failed')),
  approved_by text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (incident_id, id)
);

create table if not exists public.action_events (
  incident_id text not null references public.incidents(id) on delete restrict,
  event_index integer not null check (event_index >= 0),
  event_type text not null,
  occurred_at timestamptz not null,
  details jsonb not null default '{}'::jsonb,
  primary key (incident_id, event_index)
);

create or replace function public.prevent_action_event_mutation()
returns trigger language plpgsql as $$
begin
  raise exception 'action_events is append-only';
end;
$$;

drop trigger if exists action_events_append_only on public.action_events;
create trigger action_events_append_only
before update or delete on public.action_events
for each row execute function public.prevent_action_event_mutation();

create index if not exists observations_incident_time_idx
  on public.observations(incident_id, observed_at);
create index if not exists proposals_incident_status_idx
  on public.action_proposals(incident_id, status);
create index if not exists belief_snapshots_incident_time_idx
  on public.belief_snapshots(incident_id, created_at desc);

alter table public.incidents enable row level security;
alter table public.observations enable row level security;
alter table public.knowledge_items enable row level security;
alter table public.belief_snapshots enable row level security;
alter table public.action_proposals enable row level security;
alter table public.action_events enable row level security;

revoke all on public.incidents from anon, authenticated;
revoke all on public.observations from anon, authenticated;
revoke all on public.knowledge_items from anon, authenticated;
revoke all on public.belief_snapshots from anon, authenticated;
revoke all on public.action_proposals from anon, authenticated;
revoke all on public.action_events from anon, authenticated;
grant all on public.incidents to service_role;
grant all on public.observations to service_role;
grant all on public.knowledge_items to service_role;
grant all on public.belief_snapshots to service_role;
grant all on public.action_proposals to service_role;
grant insert, select on public.action_events to service_role;

do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'incidents'
  ) then
    alter publication supabase_realtime add table public.incidents;
  end if;
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'action_proposals'
  ) then
    alter publication supabase_realtime add table public.action_proposals;
  end if;
end $$;

create extension if not exists pgmq;
do $$
begin
  if not exists (select 1 from pgmq.list_queues() where queue_name = 'triage_jobs') then
    perform pgmq.create('triage_jobs');
  end if;
end $$;
