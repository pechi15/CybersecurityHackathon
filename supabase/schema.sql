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
  updated_at timestamptz not null default now(),
  primary key (scenario_id, id)
);

create table if not exists public.workspace_members (
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'analyst'
    check (role in ('owner', 'analyst', 'viewer')),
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
  detected_node_id text not null,
  status text not null default 'open'
    check (status in ('open', 'contained', 'closed')),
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
  node_id text not null,
  observed_at timestamptz not null default now(),
  observation_type text not null,
  confidence double precision not null default 1
    check (confidence between 0 and 1),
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
  compromise_probability jsonb not null,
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
