-- Optional persistence for the unified containment model.
-- RLS is enabled on every table. Review the example membership policies for
-- your identity/tenant model before exposing these tables to a client.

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
  role text not null default 'analyst' check (role in ('owner', 'analyst', 'viewer')),
  created_at timestamptz not null default now(),
  primary key (workspace_id, user_id)
);

create table if not exists public.assets (
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  id text not null,
  name text not null,
  kind text not null,
  business_function text not null,
  provider text not null default 'on-prem',
  security_importance double precision check (security_importance between 0 and 100),
  quarantine_cost double precision check (quarantine_cost between 0 and 5),
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (workspace_id, id)
);

create table if not exists public.relationships (
  id bigint generated always as identity primary key,
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  source_id text not null,
  target_id text not null,
  relationship text not null,
  protocol text not null default 'logical',
  -- Conditional success after an attempt. Attacker choice probability is
  -- dynamic model output and must not overwrite this value.
  success_probability double precision not null default 0
    check (success_probability between 0 and 1),
  blockable boolean not null default true,
  disruption_cost double precision not null default 1 check (disruption_cost > 0),
  probability_provenance text,
  attributes jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  foreign key (workspace_id, source_id)
    references public.assets(workspace_id, id) on delete cascade,
  foreign key (workspace_id, target_id)
    references public.assets(workspace_id, id) on delete cascade,
  unique (workspace_id, source_id, target_id, relationship)
);

create table if not exists public.incidents (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  detected_node_id text not null,
  status text not null default 'open' check (status in ('open', 'contained', 'closed')),
  model_parameters jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  foreign key (workspace_id, detected_node_id)
    references public.assets(workspace_id, id)
);

create table if not exists public.observations (
  id bigint generated always as identity primary key,
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  incident_id uuid not null references public.incidents(id) on delete cascade,
  node_id text not null,
  observed_at timestamptz not null default now(),
  observation_type text not null,
  confidence double precision not null default 1 check (confidence between 0 and 1),
  evidence jsonb not null default '{}'::jsonb,
  foreign key (workspace_id, node_id)
    references public.assets(workspace_id, id)
);

create table if not exists public.belief_snapshots (
  id bigint generated always as identity primary key,
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  incident_id uuid not null references public.incidents(id) on delete cascade,
  model_version text not null,
  entry_probability jsonb not null,
  location_probability jsonb not null,
  compromise_probability jsonb not null,
  posterior_scenarios jsonb not null,
  created_at timestamptz not null default now()
);

create table if not exists public.containment_plans (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  incident_id uuid not null references public.incidents(id) on delete cascade,
  expected_loss_before double precision not null,
  expected_loss_after double precision not null,
  operational_impact double precision not null,
  objective double precision not null,
  containment_coverage double precision not null
    check (containment_coverage between 0 and 1),
  optimality_scope text not null,
  approved_by uuid references auth.users(id),
  approved_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.containment_actions (
  id bigint generated always as identity primary key,
  workspace_id uuid not null references public.workspaces(id) on delete cascade,
  plan_id uuid not null references public.containment_plans(id) on delete cascade,
  kind text not null check (kind in ('node', 'edge')),
  node_id text,
  relationship_id bigint references public.relationships(id),
  operational_impact double precision not null check (operational_impact >= 0),
  description text not null,
  created_at timestamptz not null default now(),
  check (
    (kind = 'node' and node_id is not null and relationship_id is null)
    or (kind = 'edge' and relationship_id is not null and node_id is null)
  ),
  foreign key (workspace_id, node_id)
    references public.assets(workspace_id, id)
);

create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists workspaces_set_updated_at on public.workspaces;
create trigger workspaces_set_updated_at
before update on public.workspaces
for each row execute function public.set_updated_at();

drop trigger if exists assets_set_updated_at on public.assets;
create trigger assets_set_updated_at
before update on public.assets
for each row execute function public.set_updated_at();

drop trigger if exists relationships_set_updated_at on public.relationships;
create trigger relationships_set_updated_at
before update on public.relationships
for each row execute function public.set_updated_at();

drop trigger if exists incidents_set_updated_at on public.incidents;
create trigger incidents_set_updated_at
before update on public.incidents
for each row execute function public.set_updated_at();

create or replace function public.is_workspace_member(target_workspace uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1
    from public.workspace_members
    where workspace_id = target_workspace and user_id = auth.uid()
  ) or exists (
    select 1
    from public.workspaces
    where id = target_workspace and created_by = auth.uid()
  );
$$;

revoke all on function public.is_workspace_member(uuid) from public;
grant execute on function public.is_workspace_member(uuid) to authenticated;

alter table public.workspaces enable row level security;
alter table public.workspace_members enable row level security;
alter table public.assets enable row level security;
alter table public.relationships enable row level security;
alter table public.incidents enable row level security;
alter table public.observations enable row level security;
alter table public.belief_snapshots enable row level security;
alter table public.containment_plans enable row level security;
alter table public.containment_actions enable row level security;

create policy "workspace creators and members can read workspaces"
on public.workspaces for select to authenticated
using (created_by = auth.uid() or public.is_workspace_member(id));

create policy "users can create workspaces"
on public.workspaces for insert to authenticated
with check (created_by = auth.uid());

create policy "workspace members can read memberships"
on public.workspace_members for select to authenticated
using (user_id = auth.uid() or public.is_workspace_member(workspace_id));

create policy "workspace owners can manage memberships"
on public.workspace_members for all to authenticated
using (
  exists (
    select 1 from public.workspaces as workspace
    where workspace.id = workspace_members.workspace_id
      and workspace.created_by = auth.uid()
  )
)
with check (
  exists (
    select 1 from public.workspaces as workspace
    where workspace.id = workspace_members.workspace_id
      and workspace.created_by = auth.uid()
  )
);

-- All incident data is scoped through workspace membership. Production systems
-- may split these policies further by owner/analyst/viewer role.
create policy "members can access assets"
on public.assets for all to authenticated
using (public.is_workspace_member(workspace_id))
with check (public.is_workspace_member(workspace_id));

create policy "members can access relationships"
on public.relationships for all to authenticated
using (public.is_workspace_member(workspace_id))
with check (public.is_workspace_member(workspace_id));

create policy "members can access incidents"
on public.incidents for all to authenticated
using (public.is_workspace_member(workspace_id))
with check (public.is_workspace_member(workspace_id));

create policy "members can access observations"
on public.observations for all to authenticated
using (public.is_workspace_member(workspace_id))
with check (public.is_workspace_member(workspace_id));

create policy "members can access belief snapshots"
on public.belief_snapshots for all to authenticated
using (public.is_workspace_member(workspace_id))
with check (public.is_workspace_member(workspace_id));

create policy "members can access containment plans"
on public.containment_plans for all to authenticated
using (public.is_workspace_member(workspace_id))
with check (public.is_workspace_member(workspace_id));

create policy "members can access containment actions"
on public.containment_actions for all to authenticated
using (public.is_workspace_member(workspace_id))
with check (public.is_workspace_member(workspace_id));

create index if not exists assets_kind_idx
  on public.assets(workspace_id, kind);
create index if not exists relationships_source_idx
  on public.relationships(workspace_id, source_id);
create index if not exists relationships_target_idx
  on public.relationships(workspace_id, target_id);
create index if not exists incidents_workspace_status_idx
  on public.incidents(workspace_id, status);
create index if not exists observations_incident_time_idx
  on public.observations(incident_id, observed_at desc);
create index if not exists belief_snapshots_incident_time_idx
  on public.belief_snapshots(incident_id, created_at desc);
create index if not exists containment_plans_incident_time_idx
  on public.containment_plans(incident_id, created_at desc);
