-- Fresh-install schema for optional Containment Graph persistence.
-- Hierarchy: workspace -> scenario/topology -> incident -> belief/plan.
-- For an existing project, convert this file into a reviewed migration instead
-- of assuming CREATE TABLE IF NOT EXISTS will alter old keys or columns.

create extension if not exists pgcrypto;

create table if not exists public.workspaces (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  created_by uuid not null default auth.uid() references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.workspace_members (
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'analyst'
    check (role in ('owner', 'analyst', 'approver', 'viewer')),
  created_at timestamptz not null default now(),
  primary key (workspace_id, user_id)
);

create table if not exists public.scenarios (
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  id text not null,
  name text not null,
  description text not null default '',
  source text not null default 'local-dataset',
  metadata jsonb not null default '{}'::jsonb,
  revision bigint not null default 1 check (revision > 0),
  archived_at timestamptz,
  created_by uuid default auth.uid() references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (workspace_id, id)
);

create table if not exists public.assets (
  workspace_id uuid not null,
  scenario_id text not null,
  id text not null,
  name text not null,
  kind text not null,
  business_function text not null,
  provider text not null default 'on-prem',
  -- Optional materialized score. The source scoring factors remain in attributes.
  security_importance double precision check (security_importance between 0 and 100),
  quarantine_cost double precision check (quarantine_cost between 0 and 5),
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (workspace_id, scenario_id, id),
  foreign key (workspace_id, scenario_id)
    references public.scenarios(workspace_id, id) on delete cascade
);

create table if not exists public.relationships (
  workspace_id uuid not null,
  scenario_id text not null,
  edge_key text not null,
  source_id text not null,
  target_id text not null,
  relationship text not null,
  protocol text not null default 'logical',
  -- Conditional traversal success after an attempt. Attacker softmax choice
  -- and effective transition probabilities are dynamic model outputs.
  success_probability double precision not null default 0
    check (success_probability between 0 and 1),
  blockable boolean not null default true,
  disruption_cost double precision not null default 1
    check (disruption_cost > 0),
  probability_provenance text,
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (workspace_id, scenario_id, edge_key),
  foreign key (workspace_id, scenario_id)
    references public.scenarios(workspace_id, id) on delete cascade,
  foreign key (workspace_id, scenario_id, source_id)
    references public.assets(workspace_id, scenario_id, id) on delete cascade,
  foreign key (workspace_id, scenario_id, target_id)
    references public.assets(workspace_id, scenario_id, id) on delete cascade
);

create table if not exists public.incidents (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null,
  scenario_id text not null,
  -- Optional legacy planner anchor. Alert subjects are represented by
  -- initial_alert_entities and do not imply confirmed attacker control.
  detected_node_id text,
  status text not null default 'open'
    check (status in ('open', 'contained', 'closed')),
  phase text not null default 'assessing' check (phase in (
    'contained_pending_evidence', 'assessing', 'awaiting_approval',
    'executing', 'verifying', 'monitoring', 'resolved', 'escalated'
  )),
  initial_alert_entities jsonb not null default '[]'::jsonb
    check (jsonb_typeof(initial_alert_entities) = 'array'),
  candidate_entry_entities jsonb not null default '[]'::jsonb
    check (jsonb_typeof(candidate_entry_entities) = 'array'),
  incident_hypotheses jsonb not null default '[]'::jsonb
    check (jsonb_typeof(incident_hypotheses) = 'array'),
  evidence_preserved boolean not null default false,
  containment_verified boolean not null default false,
  evidence_checkpoint_uri text,
  evidence_checkpoint_sha256 text check (
    evidence_checkpoint_sha256 is null
    or evidence_checkpoint_sha256 ~ '^[0-9a-f]{64}$'
  ),
  graph_snapshot_at timestamptz not null default now(),
  simulation_only boolean not null default true,
  expected_loss double precision check (expected_loss is null or expected_loss >= 0),
  model_parameters jsonb not null default '{}'::jsonb,
  created_by uuid default auth.uid() references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (workspace_id, scenario_id, id),
  foreign key (workspace_id, scenario_id)
    references public.scenarios(workspace_id, id) on delete restrict,
  foreign key (workspace_id, scenario_id, detected_node_id)
    references public.assets(workspace_id, scenario_id, id) on delete restrict
);

create table if not exists public.observations (
  id bigint generated always as identity primary key,
  workspace_id uuid not null,
  scenario_id text not null,
  incident_id uuid not null,
  -- Optional legacy single-node index; entity_ids is the canonical subject set.
  node_id text,
  observed_at timestamptz not null default now(),
  observation_type text not null,
  source text not null default 'unknown',
  event_type text not null default 'event',
  entity_ids jsonb not null default '[]'::jsonb
    check (jsonb_typeof(entity_ids) = 'array'),
  correlation_id text,
  evidence_polarity text not null default 'supporting'
    check (evidence_polarity in ('supporting', 'contradicting')),
  quality double precision not null default 1 check (quality between 0 and 1),
  behavioral boolean not null default true,
  deterministic boolean not null default false,
  explicit_clear boolean not null default false,
  confidence double precision not null default 1
    check (confidence between 0 and 1),
  severity integer not null default 2 check (severity between 0 and 5),
  evidence_uri text,
  payload_sha256 text check (
    payload_sha256 is null or payload_sha256 ~ '^[0-9a-f]{64}$'
  ),
  evidence jsonb not null default '{}'::jsonb,
  foreign key (workspace_id, scenario_id, incident_id)
    references public.incidents(workspace_id, scenario_id, id) on delete cascade,
  foreign key (workspace_id, scenario_id, node_id)
    references public.assets(workspace_id, scenario_id, id) on delete restrict
);

create table if not exists public.belief_snapshots (
  id bigint generated always as identity primary key,
  workspace_id uuid not null,
  scenario_id text not null,
  incident_id uuid not null,
  model_version text not null,
  entry_probability jsonb not null,
  location_probability jsonb not null,
  -- Legacy calibrated output; null when calibration inputs are absent.
  compromise_probability jsonb,
  calibration_status text not null default 'unvalidated'
    check (calibration_status in ('empirical', 'synthetic-calibrated', 'unvalidated')),
  raw_belief_scores jsonb not null default '{}'::jsonb,
  incident_hypotheses jsonb not null default '[]'::jsonb,
  -- Structured full-precision hidden states; never save rounded display rows.
  posterior_states jsonb not null,
  created_at timestamptz not null default now(),
  unique (workspace_id, scenario_id, incident_id, id),
  foreign key (workspace_id, scenario_id, incident_id)
    references public.incidents(workspace_id, scenario_id, id) on delete cascade
);

create table if not exists public.containment_plans (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null,
  scenario_id text not null,
  incident_id uuid not null,
  belief_snapshot_id bigint not null,
  planner_version text not null,
  planner_parameters jsonb not null default '{}'::jsonb,
  expected_loss_before double precision not null,
  expected_loss_after double precision not null,
  operational_impact double precision not null check (operational_impact >= 0),
  objective double precision not null,
  containment_coverage double precision not null
    check (containment_coverage between 0 and 1),
  candidates_evaluated integer not null check (candidates_evaluated >= 0),
  optimality_scope text not null,
  created_by uuid default auth.uid() references auth.users(id),
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  created_at timestamptz not null default now(),
  unique (workspace_id, scenario_id, incident_id, id),
  foreign key (workspace_id, scenario_id, incident_id)
    references public.incidents(workspace_id, scenario_id, id) on delete cascade,
  foreign key (workspace_id, scenario_id, incident_id, belief_snapshot_id)
    references public.belief_snapshots(workspace_id, scenario_id, incident_id, id)
    on delete restrict
);

create table if not exists public.containment_actions (
  id bigint generated always as identity primary key,
  workspace_id uuid not null,
  scenario_id text not null,
  incident_id uuid not null,
  plan_id uuid not null,
  kind text not null check (kind in ('node', 'edge')),
  node_id text,
  relationship_key text,
  operational_impact double precision not null check (operational_impact >= 0),
  description text not null,
  created_at timestamptz not null default now(),
  check (
    (kind = 'node' and node_id is not null and relationship_key is null)
    or (kind = 'edge' and relationship_key is not null and node_id is null)
  ),
  foreign key (workspace_id, scenario_id, incident_id, plan_id)
    references public.containment_plans(workspace_id, scenario_id, incident_id, id)
    on delete cascade,
  foreign key (workspace_id, scenario_id, node_id)
    references public.assets(workspace_id, scenario_id, id) on delete restrict,
  foreign key (workspace_id, scenario_id, relationship_key)
    references public.relationships(workspace_id, scenario_id, edge_key)
    on delete restrict
);

-- Incident-scoped digital subjects prevent an abused account from being
-- conflated with its human owner. Assets may be linked when the entity is also
-- a topology node; sessions, tokens, credentials, and processes need not be.
create table if not exists public.incident_entities (
  workspace_id uuid not null,
  scenario_id text not null,
  incident_id uuid not null,
  id text not null,
  entity_type text not null check (entity_type in (
    'person', 'account', 'credential', 'token', 'session', 'device',
    'process', 'workload', 'resource', 'package', 'build', 'image', 'sensor'
  )),
  display_name text not null,
  asset_node_id text,
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  primary key (workspace_id, scenario_id, incident_id, id),
  foreign key (workspace_id, scenario_id, incident_id)
    references public.incidents(workspace_id, scenario_id, id) on delete cascade,
  foreign key (workspace_id, scenario_id, asset_node_id)
    references public.assets(workspace_id, scenario_id, id) on delete restrict
);

create table if not exists public.sensor_profiles (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  source text not null,
  event_type text not null,
  true_positives integer not null check (true_positives >= 0),
  false_positives integer not null check (false_positives >= 0),
  true_negatives integer not null check (true_negatives >= 0),
  false_negatives integer not null check (false_negatives >= 0),
  calibration_status text not null default 'unvalidated' check (
    calibration_status in ('empirical', 'synthetic-calibrated', 'unvalidated')
  ),
  model_version text not null,
  validation_split text not null default 'independent-incidents',
  created_by uuid default auth.uid() references auth.users(id),
  created_at timestamptz not null default now(),
  unique (workspace_id, source, event_type, model_version)
);

-- Full-precision hybrid beliefs. Unvalidated rows carry a rankable raw score
-- but must leave all probability fields null.
create table if not exists public.entity_beliefs (
  id bigint generated always as identity primary key,
  workspace_id uuid not null,
  scenario_id text not null,
  incident_id uuid not null,
  belief_snapshot_id bigint not null,
  entity_id text not null,
  raw_belief_score double precision not null
    check (raw_belief_score between 0 and 100),
  posterior_mean double precision check (posterior_mean between 0 and 1),
  lower_90 double precision check (lower_90 between 0 and 1),
  upper_90 double precision check (upper_90 between 0 and 1),
  calibration_status text not null check (
    calibration_status in ('empirical', 'synthetic-calibrated', 'unvalidated')
  ),
  control_state text not null check (control_state in (
    'unknown', 'unlikely', 'suspicious', 'likely_compromised',
    'confirmed_compromised', 'cleared'
  )),
  supporting_evidence jsonb not null default '[]'::jsonb,
  contradicting_evidence jsonb not null default '[]'::jsonb,
  model_version text not null,
  created_at timestamptz not null default now(),
  unique (workspace_id, scenario_id, incident_id, belief_snapshot_id, entity_id),
  check (
    (calibration_status = 'unvalidated'
      and posterior_mean is null and lower_90 is null and upper_90 is null)
    or
    (calibration_status <> 'unvalidated'
      and posterior_mean is not null and lower_90 is not null and upper_90 is not null
      and lower_90 <= posterior_mean and posterior_mean <= upper_90)
  ),
  foreign key (workspace_id, scenario_id, incident_id, belief_snapshot_id)
    references public.belief_snapshots(workspace_id, scenario_id, incident_id, id)
    on delete cascade,
  foreign key (workspace_id, scenario_id, incident_id, entity_id)
    references public.incident_entities(workspace_id, scenario_id, incident_id, id)
    on delete restrict
);

create or replace function public.set_updated_at()
returns trigger
language plpgsql
set search_path = public, pg_temp
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

create or replace function public.add_workspace_owner()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
  if new.created_by is not null then
    insert into public.workspace_members(workspace_id, user_id, role)
    values (new.id, new.created_by, 'owner')
    on conflict (workspace_id, user_id) do update set role = 'owner';
  end if;
  return new;
end;
$$;

drop trigger if exists workspaces_add_owner on public.workspaces;
create trigger workspaces_add_owner
after insert on public.workspaces
for each row execute function public.add_workspace_owner();

drop trigger if exists workspaces_set_updated_at on public.workspaces;
create trigger workspaces_set_updated_at before update on public.workspaces
for each row execute function public.set_updated_at();
drop trigger if exists scenarios_set_updated_at on public.scenarios;
create trigger scenarios_set_updated_at before update on public.scenarios
for each row execute function public.set_updated_at();
drop trigger if exists assets_set_updated_at on public.assets;
create trigger assets_set_updated_at before update on public.assets
for each row execute function public.set_updated_at();
drop trigger if exists relationships_set_updated_at on public.relationships;
create trigger relationships_set_updated_at before update on public.relationships
for each row execute function public.set_updated_at();
drop trigger if exists incidents_set_updated_at on public.incidents;
create trigger incidents_set_updated_at before update on public.incidents
for each row execute function public.set_updated_at();

create or replace function public.workspace_role(target_workspace uuid)
returns text
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select coalesce(
    (
      select 'owner'::text
      from public.workspaces
      where id = target_workspace and created_by = auth.uid()
    ),
    (
      select role
      from public.workspace_members
      where workspace_id = target_workspace and user_id = auth.uid()
    )
  );
$$;

create or replace function public.can_read_workspace(target_workspace uuid)
returns boolean language sql stable security definer
set search_path = public, pg_temp
as $$
  select public.workspace_role(target_workspace) is not null;
$$;

create or replace function public.can_analyze_workspace(target_workspace uuid)
returns boolean language sql stable security definer
set search_path = public, pg_temp
as $$
  select coalesce(public.workspace_role(target_workspace) in ('owner', 'analyst'), false);
$$;

create or replace function public.can_manage_workspace(target_workspace uuid)
returns boolean language sql stable security definer
set search_path = public, pg_temp
as $$
  select coalesce(public.workspace_role(target_workspace) = 'owner', false);
$$;

revoke all on function public.workspace_role(uuid) from public;
revoke all on function public.can_read_workspace(uuid) from public;
revoke all on function public.can_analyze_workspace(uuid) from public;
revoke all on function public.can_manage_workspace(uuid) from public;
grant execute on function public.workspace_role(uuid) to authenticated, service_role;
grant execute on function public.can_read_workspace(uuid) to authenticated, service_role;
grant execute on function public.can_analyze_workspace(uuid) to authenticated, service_role;
grant execute on function public.can_manage_workspace(uuid) to authenticated, service_role;

-- One transaction validates and replaces a topology snapshot. Existing
-- incidents pin a scenario: import a new scenario ID instead of changing the
-- graph underneath historical beliefs and plans.
create or replace function public.replace_graph_scenario(
  p_workspace_id uuid,
  p_scenario jsonb,
  p_assets jsonb,
  p_relationships jsonb,
  p_expected_revision bigint default null
)
returns jsonb
language plpgsql
security invoker
set search_path = public, pg_temp
as $$
declare
  scenario_key text := nullif(trim(p_scenario->>'id'), '');
  old_revision bigint;
  next_revision bigint;
begin
  if coalesce(auth.role(), '') <> 'service_role'
     and not public.can_manage_workspace(p_workspace_id) then
    raise exception 'workspace owner permission required';
  end if;
  if scenario_key is null then
    raise exception 'scenario.id is required';
  end if;
  if jsonb_typeof(p_assets) <> 'array' or jsonb_typeof(p_relationships) <> 'array' then
    raise exception 'assets and relationships must be JSON arrays';
  end if;
  if p_scenario ? 'workspace_id'
     and p_scenario->>'workspace_id' <> p_workspace_id::text then
    raise exception 'scenario workspace does not match scoped store';
  end if;
  if (
    select count(*) <> count(distinct asset->>'id')
    from jsonb_array_elements(p_assets) as asset
  ) then
    raise exception 'duplicate or null asset id';
  end if;
  if (
    select count(*) <> count(distinct edge->>'edge_key')
    from jsonb_array_elements(p_relationships) as edge
  ) then
    raise exception 'duplicate or null edge_key';
  end if;
  if exists (
    select 1
    from jsonb_array_elements(p_relationships) as edge
    where not exists (
      select 1 from jsonb_array_elements(p_assets) as asset
      where asset->>'id' = edge->>'source_id'
    ) or not exists (
      select 1 from jsonb_array_elements(p_assets) as asset
      where asset->>'id' = edge->>'target_id'
    )
  ) then
    raise exception 'relationship contains an unknown endpoint';
  end if;

  select revision into old_revision
  from public.scenarios
  where workspace_id = p_workspace_id and id = scenario_key
  for update;

  if old_revision is not null and exists (
    select 1 from public.incidents
    where workspace_id = p_workspace_id and scenario_id = scenario_key
  ) then
    raise exception 'scenario is pinned by an incident; import under a new id';
  end if;
  if p_expected_revision is not null
     and coalesce(old_revision, 0) <> p_expected_revision then
    raise exception 'stale scenario revision: expected %, found %',
      p_expected_revision, coalesce(old_revision, 0);
  end if;
  next_revision := coalesce(old_revision + 1, 1);

  insert into public.scenarios(
    workspace_id, id, name, description, source, metadata, revision
  ) values (
    p_workspace_id,
    scenario_key,
    coalesce(nullif(p_scenario->>'name', ''), scenario_key),
    coalesce(p_scenario->>'description', ''),
    coalesce(nullif(p_scenario->>'source', ''), 'local-dataset'),
    coalesce(p_scenario->'metadata', '{}'::jsonb),
    next_revision
  )
  on conflict (workspace_id, id) do update set
    name = excluded.name,
    description = excluded.description,
    source = excluded.source,
    metadata = excluded.metadata,
    revision = excluded.revision,
    archived_at = null;

  delete from public.relationships
  where workspace_id = p_workspace_id and scenario_id = scenario_key;
  delete from public.assets
  where workspace_id = p_workspace_id and scenario_id = scenario_key;

  insert into public.assets(
    workspace_id, scenario_id, id, name, kind, business_function,
    provider, security_importance, quarantine_cost, attributes
  )
  select
    p_workspace_id,
    scenario_key,
    asset->>'id',
    asset->>'name',
    asset->>'kind',
    asset->>'business_function',
    coalesce(nullif(asset->>'provider', ''), 'on-prem'),
    nullif(asset->>'security_importance', '')::double precision,
    nullif(asset->>'quarantine_cost', '')::double precision,
    coalesce(asset->'attributes', '{}'::jsonb)
  from jsonb_array_elements(p_assets) as asset;

  insert into public.relationships(
    workspace_id, scenario_id, edge_key, source_id, target_id,
    relationship, protocol, success_probability, blockable,
    disruption_cost, probability_provenance, attributes
  )
  select
    p_workspace_id,
    scenario_key,
    edge->>'edge_key',
    edge->>'source_id',
    edge->>'target_id',
    edge->>'relationship',
    coalesce(nullif(edge->>'protocol', ''), 'logical'),
    coalesce((edge->>'success_probability')::double precision, 0),
    coalesce((edge->>'blockable')::boolean, true),
    coalesce((edge->>'disruption_cost')::double precision, 1),
    edge->>'probability_provenance',
    coalesce(edge->'attributes', '{}'::jsonb)
  from jsonb_array_elements(p_relationships) as edge;

  return jsonb_build_object(
    'scenario_id', scenario_key,
    'revision', next_revision,
    'assets', jsonb_array_length(p_assets),
    'relationships', jsonb_array_length(p_relationships)
  );
end;
$$;

revoke all on function public.replace_graph_scenario(uuid, jsonb, jsonb, jsonb, bigint)
from public;
grant execute on function public.replace_graph_scenario(uuid, jsonb, jsonb, jsonb, bigint)
to authenticated, service_role;

alter table public.workspaces enable row level security;
alter table public.workspace_members enable row level security;
alter table public.scenarios enable row level security;
alter table public.assets enable row level security;
alter table public.relationships enable row level security;
alter table public.incidents enable row level security;
alter table public.observations enable row level security;
alter table public.belief_snapshots enable row level security;
alter table public.containment_plans enable row level security;
alter table public.containment_actions enable row level security;
alter table public.incident_entities enable row level security;
alter table public.sensor_profiles enable row level security;
alter table public.entity_beliefs enable row level security;

revoke all on public.incident_entities, public.sensor_profiles,
  public.entity_beliefs from anon, authenticated;
grant all on public.incident_entities, public.sensor_profiles,
  public.entity_beliefs to service_role;

revoke all on public.scenarios from anon, authenticated;
revoke all on public.assets from anon, authenticated;
revoke all on public.relationships from anon, authenticated;
grant all on public.scenarios to service_role;
grant all on public.assets to service_role;
grant all on public.relationships to service_role;
grant usage, select on all sequences in schema public to service_role;

-- Post-containment triage companion tables. The unified containment planner
-- owns incidents/observations/belief_snapshots above; these names are kept
-- separate because triage has a different lifecycle and append-only audit.
-- Only redacted metadata, hashes, and signed/verifiable evidence pointers belong here.
create table if not exists public.triage_cases (
  workspace_id uuid not null,
  id text not null,
  scenario_id text not null,
  phase text not null check (phase in (
    'contained_pending_evidence', 'assessing', 'awaiting_approval',
    'executing', 'verifying', 'monitoring', 'resolved', 'escalated'
  )),
  initial_alert_entities jsonb not null default '[]'::jsonb,
  candidate_entry_entities jsonb not null default '[]'::jsonb,
  entity_control_beliefs jsonb not null default '{}'::jsonb,
  incident_hypotheses jsonb not null default '[]'::jsonb,
  evidence_preserved boolean not null default false,
  containment_verified boolean not null default false,
  evidence_checkpoint_uri text,
  evidence_checkpoint_sha256 text check (
    evidence_checkpoint_sha256 is null or evidence_checkpoint_sha256 ~ '^[0-9a-f]{64}$'
  ),
  graph_snapshot_at timestamptz not null,
  simulation_only boolean not null default true,
  expected_loss double precision check (expected_loss is null or expected_loss >= 0),
  risk_loss_score double precision not null default 0 check (risk_loss_score >= 0),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (workspace_id, id),
  foreign key (workspace_id, scenario_id)
    references public.scenarios(workspace_id, id) on delete restrict,
  check (jsonb_typeof(initial_alert_entities) = 'array'),
  check (jsonb_typeof(candidate_entry_entities) = 'array')
);

create table if not exists public.triage_observations (
  workspace_id uuid not null,
  incident_id text not null,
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
  correlation_id text,
  polarity text not null default 'supporting' check (polarity in ('supporting', 'contradicting')),
  quality double precision not null default 1 check (quality between 0 and 1),
  behavioral boolean not null default true,
  deterministic boolean not null default false,
  explicit_clear boolean not null default false,
  signature_verified boolean not null default false,
  created_at timestamptz not null default now(),
  primary key (workspace_id, incident_id, id),
  foreign key (workspace_id, incident_id)
    references public.triage_cases(workspace_id, id) on delete restrict
);

create table if not exists public.triage_knowledge_items (
  workspace_id uuid not null,
  incident_id text not null,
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
  primary key (workspace_id, incident_id, id),
  foreign key (workspace_id, incident_id)
    references public.triage_cases(workspace_id, id) on delete restrict
);

create table if not exists public.triage_belief_snapshots (
  workspace_id uuid not null,
  incident_id text not null,
  id text not null,
  phase text not null,
  expected_loss double precision check (expected_loss is null or expected_loss >= 0),
  risk_loss_score double precision not null check (risk_loss_score >= 0),
  calibration_status text not null check (
    calibration_status in ('empirical', 'synthetic-calibrated', 'unvalidated')
  ),
  model_version text not null,
  entity_control_beliefs jsonb not null,
  incident_hypotheses jsonb not null default '[]'::jsonb,
  beliefs jsonb not null,
  created_at timestamptz not null default now(),
  primary key (workspace_id, incident_id, id),
  foreign key (workspace_id, incident_id)
    references public.triage_cases(workspace_id, id) on delete restrict
);

create table if not exists public.triage_action_proposals (
  workspace_id uuid not null,
  incident_id text not null,
  id text not null,
  action_type text not null,
  target text not null,
  explanation text not null,
  evidence_ids jsonb not null default '[]'::jsonb,
  expected_risk_reduction double precision check (expected_risk_reduction is null or expected_risk_reduction >= 0),
  expected_loss_after double precision check (expected_loss_after is null or expected_loss_after >= 0),
  risk_reduction_score double precision not null check (risk_reduction_score >= 0),
  risk_score_after double precision not null check (risk_score_after >= 0),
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
  idempotency_key text not null,
  status text not null check (status in ('proposed', 'approved', 'executed', 'verified', 'failed')),
  approved_by text,
  supporting_evidence jsonb not null default '[]'::jsonb,
  contradicting_evidence jsonb not null default '[]'::jsonb,
  uncertainty_width double precision check (uncertainty_width is null or uncertainty_width between 0 and 1),
  lower_control_bound double precision check (lower_control_bound is null or lower_control_bound between 0 and 1),
  calibration_status text not null default 'unvalidated' check (
    calibration_status in ('empirical', 'synthetic-calibrated', 'unvalidated')
  ),
  utility double precision not null default 0,
  disruptive boolean not null default false,
  approval_authenticated boolean not null default false,
  approved_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (workspace_id, incident_id, id),
  unique (workspace_id, idempotency_key),
  foreign key (workspace_id, incident_id)
    references public.triage_cases(workspace_id, id) on delete restrict
);

create table if not exists public.triage_action_events (
  workspace_id uuid not null,
  incident_id text not null,
  event_index integer not null check (event_index >= 0),
  event_type text not null,
  occurred_at timestamptz not null,
  details jsonb not null default '{}'::jsonb,
  primary key (workspace_id, incident_id, event_index),
  foreign key (workspace_id, incident_id)
    references public.triage_cases(workspace_id, id) on delete restrict
);

create or replace function public.prevent_triage_action_event_mutation()
returns trigger language plpgsql as $$
begin
  raise exception 'triage_action_events is append-only';
end;
$$;

drop trigger if exists triage_action_events_append_only on public.triage_action_events;
create trigger triage_action_events_append_only
before update or delete on public.triage_action_events
for each row execute function public.prevent_triage_action_event_mutation();

create index if not exists triage_observations_incident_time_idx
  on public.triage_observations(workspace_id, incident_id, observed_at);
create index if not exists triage_proposals_incident_status_idx
  on public.triage_action_proposals(workspace_id, incident_id, status);
create index if not exists triage_beliefs_incident_time_idx
  on public.triage_belief_snapshots(workspace_id, incident_id, created_at desc);

alter table public.triage_cases enable row level security;
alter table public.triage_observations enable row level security;
alter table public.triage_knowledge_items enable row level security;
alter table public.triage_belief_snapshots enable row level security;
alter table public.triage_action_proposals enable row level security;
alter table public.triage_action_events enable row level security;

revoke all on public.triage_cases, public.triage_observations,
  public.triage_knowledge_items, public.triage_belief_snapshots,
  public.triage_action_proposals, public.triage_action_events
from anon, authenticated;
grant all on public.triage_cases, public.triage_observations,
  public.triage_knowledge_items, public.triage_belief_snapshots,
  public.triage_action_proposals to service_role;
grant insert, select on public.triage_action_events to service_role;

do $$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'triage_cases'
  ) then
    alter publication supabase_realtime add table public.triage_cases;
  end if;
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'triage_action_proposals'
  ) then
    alter publication supabase_realtime add table public.triage_action_proposals;
  end if;
end $$;

create extension if not exists pgmq;
do $$
begin
  if not exists (select 1 from pgmq.list_queues() where queue_name = 'triage_jobs') then
    perform pgmq.create('triage_jobs');
  end if;
end $$;
-- Idempotent policy recreation for fresh installs and schema iteration.
drop policy if exists workspaces_read on public.workspaces;
create policy workspaces_read on public.workspaces for select to authenticated
using (public.can_read_workspace(id));
drop policy if exists workspaces_insert on public.workspaces;
create policy workspaces_insert on public.workspaces for insert to authenticated
with check (created_by = auth.uid());
drop policy if exists workspaces_update on public.workspaces;
create policy workspaces_update on public.workspaces for update to authenticated
using (public.can_manage_workspace(id)) with check (public.can_manage_workspace(id));
drop policy if exists workspaces_delete on public.workspaces;
create policy workspaces_delete on public.workspaces for delete to authenticated
using (public.can_manage_workspace(id));

drop policy if exists workspace_members_read on public.workspace_members;
create policy workspace_members_read on public.workspace_members for select to authenticated
using (public.can_read_workspace(workspace_id));
drop policy if exists workspace_members_insert on public.workspace_members;
create policy workspace_members_insert on public.workspace_members for insert to authenticated
with check (public.can_manage_workspace(workspace_id));
drop policy if exists workspace_members_update on public.workspace_members;
create policy workspace_members_update on public.workspace_members for update to authenticated
using (public.can_manage_workspace(workspace_id))
with check (public.can_manage_workspace(workspace_id));
drop policy if exists workspace_members_delete on public.workspace_members;
create policy workspace_members_delete on public.workspace_members for delete to authenticated
using (public.can_manage_workspace(workspace_id));

-- Topology snapshots are owner-managed and member-readable.
drop policy if exists scenarios_read on public.scenarios;
create policy scenarios_read on public.scenarios for select to authenticated
using (public.can_read_workspace(workspace_id));
drop policy if exists scenarios_insert on public.scenarios;
create policy scenarios_insert on public.scenarios for insert to authenticated
with check (public.can_manage_workspace(workspace_id));
drop policy if exists scenarios_update on public.scenarios;
create policy scenarios_update on public.scenarios for update to authenticated
using (public.can_manage_workspace(workspace_id))
with check (public.can_manage_workspace(workspace_id));
drop policy if exists scenarios_delete on public.scenarios;
create policy scenarios_delete on public.scenarios for delete to authenticated
using (public.can_manage_workspace(workspace_id));

drop policy if exists assets_read on public.assets;
create policy assets_read on public.assets for select to authenticated
using (public.can_read_workspace(workspace_id));
drop policy if exists assets_insert on public.assets;
create policy assets_insert on public.assets for insert to authenticated
with check (public.can_manage_workspace(workspace_id));
drop policy if exists assets_update on public.assets;
create policy assets_update on public.assets for update to authenticated
using (public.can_manage_workspace(workspace_id))
with check (public.can_manage_workspace(workspace_id));
drop policy if exists assets_delete on public.assets;
create policy assets_delete on public.assets for delete to authenticated
using (public.can_manage_workspace(workspace_id));

drop policy if exists relationships_read on public.relationships;
create policy relationships_read on public.relationships for select to authenticated
using (public.can_read_workspace(workspace_id));
drop policy if exists relationships_insert on public.relationships;
create policy relationships_insert on public.relationships for insert to authenticated
with check (public.can_manage_workspace(workspace_id));
drop policy if exists relationships_update on public.relationships;
create policy relationships_update on public.relationships for update to authenticated
using (public.can_manage_workspace(workspace_id))
with check (public.can_manage_workspace(workspace_id));
drop policy if exists relationships_delete on public.relationships;
create policy relationships_delete on public.relationships for delete to authenticated
using (public.can_manage_workspace(workspace_id));

-- Analysts may create/update incidents. Evidence, beliefs, plans, and actions
-- are append-only from the authenticated client.
drop policy if exists incidents_read on public.incidents;
create policy incidents_read on public.incidents for select to authenticated
using (public.can_read_workspace(workspace_id));
drop policy if exists incidents_insert on public.incidents;
create policy incidents_insert on public.incidents for insert to authenticated
with check (public.can_analyze_workspace(workspace_id));
drop policy if exists incidents_update on public.incidents;
create policy incidents_update on public.incidents for update to authenticated
using (public.can_analyze_workspace(workspace_id))
with check (public.can_analyze_workspace(workspace_id));

drop policy if exists observations_read on public.observations;
create policy observations_read on public.observations for select to authenticated
using (public.can_read_workspace(workspace_id));
drop policy if exists observations_insert on public.observations;
create policy observations_insert on public.observations for insert to authenticated
with check (public.can_analyze_workspace(workspace_id));

drop policy if exists belief_snapshots_read on public.belief_snapshots;
create policy belief_snapshots_read on public.belief_snapshots for select to authenticated
using (public.can_read_workspace(workspace_id));
drop policy if exists belief_snapshots_insert on public.belief_snapshots;
create policy belief_snapshots_insert on public.belief_snapshots for insert to authenticated
with check (public.can_analyze_workspace(workspace_id));

drop policy if exists containment_plans_read on public.containment_plans;
create policy containment_plans_read on public.containment_plans for select to authenticated
using (public.can_read_workspace(workspace_id));
drop policy if exists containment_plans_insert on public.containment_plans;
create policy containment_plans_insert on public.containment_plans for insert to authenticated
with check (public.can_analyze_workspace(workspace_id));

drop policy if exists containment_actions_read on public.containment_actions;
create policy containment_actions_read on public.containment_actions for select to authenticated
using (public.can_read_workspace(workspace_id));
drop policy if exists containment_actions_insert on public.containment_actions;
create policy containment_actions_insert on public.containment_actions for insert to authenticated
with check (public.can_analyze_workspace(workspace_id));

revoke all on public.workspaces, public.workspace_members, public.scenarios,
  public.assets, public.relationships, public.incidents, public.observations,
  public.belief_snapshots, public.containment_plans, public.containment_actions
from anon;
grant select, insert, update, delete on public.workspaces, public.workspace_members,
  public.scenarios, public.assets, public.relationships, public.incidents,
  public.observations, public.belief_snapshots, public.containment_plans,
  public.containment_actions to authenticated;
grant usage, select on all sequences in schema public to authenticated;

create index if not exists scenarios_workspace_name_idx
  on public.scenarios(workspace_id, name) where archived_at is null;
create index if not exists assets_kind_idx
  on public.assets(workspace_id, scenario_id, kind);
create index if not exists relationships_source_idx
  on public.relationships(workspace_id, scenario_id, source_id);
create index if not exists relationships_target_idx
  on public.relationships(workspace_id, scenario_id, target_id);
create index if not exists incidents_workspace_status_idx
  on public.incidents(workspace_id, scenario_id, status);
create index if not exists observations_incident_time_idx
  on public.observations(workspace_id, scenario_id, incident_id, observed_at desc);
create index if not exists belief_snapshots_incident_time_idx
  on public.belief_snapshots(workspace_id, scenario_id, incident_id, created_at desc);
create index if not exists containment_plans_incident_time_idx
  on public.containment_plans(workspace_id, scenario_id, incident_id, created_at desc);
