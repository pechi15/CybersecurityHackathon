-- Bring the pre-merge validation schema in line with calibrated inference.
-- Unvalidated numeric values are retained as raw risk scores, not probabilities.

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
  constraint entity_beliefs_calibration_fields_check check (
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

alter table public.incident_entities enable row level security;
alter table public.sensor_profiles enable row level security;
alter table public.entity_beliefs enable row level security;
revoke all on public.incident_entities, public.sensor_profiles,
  public.entity_beliefs from anon, authenticated;
grant all on public.incident_entities, public.sensor_profiles,
  public.entity_beliefs to service_role;
grant usage, select on all sequences in schema public to service_role;

alter table public.triage_cases
  add column if not exists risk_loss_score double precision;
update public.triage_cases
set risk_loss_score = coalesce(risk_loss_score, expected_loss, 0);
alter table public.triage_cases
  alter column risk_loss_score set default 0,
  alter column risk_loss_score set not null;
alter table public.triage_cases
  drop constraint if exists triage_cases_risk_loss_score_check;
alter table public.triage_cases
  add constraint triage_cases_risk_loss_score_check
  check (risk_loss_score >= 0);

alter table public.triage_belief_snapshots
  add column if not exists risk_loss_score double precision;
update public.triage_belief_snapshots
set risk_loss_score = coalesce(risk_loss_score, expected_loss, 0);
update public.triage_belief_snapshots
set calibration_status = 'unvalidated',
    expected_loss = null
where calibration_status in ('unvalidated', 'uncalibrated');
alter table public.triage_belief_snapshots
  alter column expected_loss drop not null,
  alter column risk_loss_score set not null;
alter table public.triage_belief_snapshots
  drop constraint if exists triage_belief_snapshots_expected_loss_check;
alter table public.triage_belief_snapshots
  drop constraint if exists triage_belief_snapshots_calibration_status_check;
alter table public.triage_belief_snapshots
  drop constraint if exists triage_belief_snapshots_calibration_fields_check;
alter table public.triage_belief_snapshots
  drop constraint if exists triage_belief_snapshots_risk_loss_score_check;
alter table public.triage_belief_snapshots
  add constraint triage_belief_snapshots_expected_loss_check
    check (expected_loss is null or expected_loss >= 0),
  add constraint triage_belief_snapshots_risk_loss_score_check
    check (risk_loss_score >= 0),
  add constraint triage_belief_snapshots_calibration_status_check
    check (calibration_status in ('empirical', 'synthetic-calibrated', 'unvalidated')),
  add constraint triage_belief_snapshots_calibration_fields_check
    check (
      (calibration_status = 'unvalidated' and expected_loss is null)
      or (calibration_status <> 'unvalidated' and expected_loss is not null)
    );

alter table public.triage_action_proposals
  add column if not exists risk_reduction_score double precision,
  add column if not exists risk_score_after double precision;
update public.triage_action_proposals
set risk_reduction_score = coalesce(risk_reduction_score, expected_risk_reduction, 0),
    risk_score_after = coalesce(risk_score_after, expected_loss_after, 0);
update public.triage_action_proposals
set calibration_status = 'unvalidated',
    expected_risk_reduction = null,
    expected_loss_after = null
where calibration_status in ('unvalidated', 'uncalibrated');
alter table public.triage_action_proposals
  alter column expected_risk_reduction drop not null,
  alter column expected_loss_after drop not null,
  alter column risk_reduction_score set not null,
  alter column risk_score_after set not null,
  alter column calibration_status set default 'unvalidated';
alter table public.triage_action_proposals
  drop constraint if exists triage_action_proposals_expected_risk_reduction_check;
alter table public.triage_action_proposals
  drop constraint if exists triage_action_proposals_expected_loss_after_check;
alter table public.triage_action_proposals
  drop constraint if exists triage_action_proposals_risk_reduction_score_check;
alter table public.triage_action_proposals
  drop constraint if exists triage_action_proposals_risk_score_after_check;
alter table public.triage_action_proposals
  drop constraint if exists triage_action_proposals_calibration_status_check;
alter table public.triage_action_proposals
  drop constraint if exists triage_action_proposals_calibration_fields_check;
alter table public.triage_action_proposals
  add constraint triage_action_proposals_expected_risk_reduction_check
    check (expected_risk_reduction is null or expected_risk_reduction >= 0),
  add constraint triage_action_proposals_expected_loss_after_check
    check (expected_loss_after is null or expected_loss_after >= 0),
  add constraint triage_action_proposals_risk_reduction_score_check
    check (risk_reduction_score >= 0),
  add constraint triage_action_proposals_risk_score_after_check
    check (risk_score_after >= 0),
  add constraint triage_action_proposals_calibration_status_check
    check (calibration_status in ('empirical', 'synthetic-calibrated', 'unvalidated')),
  add constraint triage_action_proposals_calibration_fields_check
    check (
      (calibration_status = 'unvalidated'
        and expected_risk_reduction is null and expected_loss_after is null)
      or
      (calibration_status <> 'unvalidated'
        and expected_risk_reduction is not null and expected_loss_after is not null)
    );
