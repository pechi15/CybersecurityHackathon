-- Run after supabase/schema.sql on a disposable Supabase project.
-- The transaction is rolled back, including Auth fixtures and PGMQ messages.

begin;

do $verify_privileges$
begin
  if has_function_privilege(
    'anon',
    'public.approve_triage_proposal(uuid,text,text)',
    'EXECUTE'
  ) then
    raise exception 'anon can execute approve_triage_proposal';
  end if;
  if has_function_privilege(
    'anon',
    'public.claim_triage_jobs(text,integer,integer)',
    'EXECUTE'
  ) or has_function_privilege(
    'authenticated',
    'public.claim_triage_jobs(text,integer,integer)',
    'EXECUTE'
  ) then
    raise exception 'an API user can execute the worker queue RPC';
  end if;
  if not has_function_privilege(
    'service_role',
    'public.claim_triage_jobs(text,integer,integer)',
    'EXECUTE'
  ) then
    raise exception 'service_role cannot execute the worker queue RPC';
  end if;
  if (
    select count(*) from pg_policies
    where schemaname = 'public'
      and tablename in ('triage_job_enqueues', 'triage_job_claims')
  ) <> 2 then
    raise exception 'queue tables do not have explicit fail-closed policies';
  end if;
end
$verify_privileges$;

insert into auth.users(id, email)
values
  ('10000000-0000-0000-0000-000000000001', 'owner@example.invalid'),
  ('10000000-0000-0000-0000-000000000002', 'analyst@example.invalid'),
  ('10000000-0000-0000-0000-000000000003', 'approver@example.invalid'),
  ('10000000-0000-0000-0000-000000000004', 'viewer@example.invalid');

insert into public.workspaces(id, name, created_by)
values (
  '20000000-0000-0000-0000-000000000001',
  'schema-verification',
  '10000000-0000-0000-0000-000000000001'
);
insert into public.workspace_members(workspace_id, user_id, role)
values
  (
    '20000000-0000-0000-0000-000000000001',
    '10000000-0000-0000-0000-000000000002',
    'analyst'
  ),
  (
    '20000000-0000-0000-0000-000000000001',
    '10000000-0000-0000-0000-000000000003',
    'approver'
  ),
  (
    '20000000-0000-0000-0000-000000000001',
    '10000000-0000-0000-0000-000000000004',
    'viewer'
  );
insert into public.scenarios(workspace_id, id, name, created_by)
values (
  '20000000-0000-0000-0000-000000000001',
  'verification-scenario',
  'Verification scenario',
  '10000000-0000-0000-0000-000000000001'
);

set local role authenticated;
select set_config(
  'request.jwt.claim.sub',
  '10000000-0000-0000-0000-000000000002',
  true
);
select set_config('request.jwt.claim.role', 'authenticated', true);

insert into public.triage_cases(
  workspace_id, id, scenario_id, phase, graph_snapshot_at, created_by
) values (
  '20000000-0000-0000-0000-000000000001',
  'verification-incident',
  'verification-scenario',
  'awaiting_approval',
  '2026-01-01T00:00:00Z',
  '10000000-0000-0000-0000-000000000002'
);
insert into public.triage_action_proposals(
  workspace_id, incident_id, id, action_type, target, explanation,
  expected_risk_reduction, expected_loss_after, information_gain,
  operational_impact, preconditions, dry_run_summary, reversible,
  rollback, verification_query, idempotency_key, created_by
) values (
  '20000000-0000-0000-0000-000000000001',
  'verification-incident',
  'analyst-proposal',
  'collect_scoped_telemetry',
  'verification-target',
  'Non-mutating verification proposal',
  0, 1, 1, 0,
  '{}'::jsonb,
  'No mutation',
  true,
  'No rollback required',
  'Verify telemetry receipt',
  'verification:analyst-proposal',
  '10000000-0000-0000-0000-000000000002'
);

do $verify_direct_approval_denied$
begin
  begin
    update public.triage_action_proposals
    set status = 'approved'
    where workspace_id = '20000000-0000-0000-0000-000000000001'
      and incident_id = 'verification-incident'
      and id = 'analyst-proposal';
    raise exception using
      errcode = 'ZX001',
      message = 'analyst directly updated proposal approval state';
  exception
    when insufficient_privilege then null;
  end;
end
$verify_direct_approval_denied$;

reset role;
set local role authenticated;
select set_config(
  'request.jwt.claim.sub',
  '10000000-0000-0000-0000-000000000004',
  true
);
select set_config('request.jwt.claim.role', 'authenticated', true);

do $verify_viewer_denied$
begin
  if (
    select count(*) from public.triage_cases
    where workspace_id = '20000000-0000-0000-0000-000000000001'
  ) <> 1 then
    raise exception 'viewer cannot read its workspace';
  end if;
  begin
    insert into public.triage_cases(
      workspace_id, id, scenario_id, phase, graph_snapshot_at, created_by
    ) values (
      '20000000-0000-0000-0000-000000000001',
      'viewer-write',
      'verification-scenario',
      'contained_pending_evidence',
      '2026-01-01T00:00:00Z',
      '10000000-0000-0000-0000-000000000004'
    );
    raise exception using
      errcode = 'ZX002',
      message = 'viewer inserted a triage case';
  exception
    when insufficient_privilege then null;
  end;
end
$verify_viewer_denied$;

reset role;
set local role authenticated;
select set_config(
  'request.jwt.claim.sub',
  '10000000-0000-0000-0000-000000000003',
  true
);
select set_config('request.jwt.claim.role', 'authenticated', true);
select public.approve_triage_proposal(
  '20000000-0000-0000-0000-000000000001',
  'verification-incident',
  'analyst-proposal'
);

do $verify_approval$
begin
  if not exists (
    select 1 from public.triage_action_proposals
    where workspace_id = '20000000-0000-0000-0000-000000000001'
      and incident_id = 'verification-incident'
      and id = 'analyst-proposal'
      and status = 'approved'
      and approved_by = '10000000-0000-0000-0000-000000000003'
      and approval_authenticated
  ) then
    raise exception 'separate approver did not approve proposal';
  end if;
end
$verify_approval$;

reset role;
set local role authenticated;
select set_config(
  'request.jwt.claim.sub',
  '10000000-0000-0000-0000-000000000001',
  true
);
select set_config('request.jwt.claim.role', 'authenticated', true);
insert into public.triage_action_proposals(
  workspace_id, incident_id, id, action_type, target, explanation,
  expected_risk_reduction, expected_loss_after, information_gain,
  operational_impact, preconditions, dry_run_summary, reversible,
  rollback, verification_query, idempotency_key, created_by
) values (
  '20000000-0000-0000-0000-000000000001',
  'verification-incident',
  'owner-proposal',
  'collect_scoped_telemetry',
  'verification-target',
  'Self-approval regression proposal',
  0, 1, 1, 0,
  '{}'::jsonb,
  'No mutation',
  true,
  'No rollback required',
  'Verify telemetry receipt',
  'verification:owner-proposal',
  '10000000-0000-0000-0000-000000000001'
);

do $verify_self_approval_denied$
begin
  begin
    perform public.approve_triage_proposal(
      '20000000-0000-0000-0000-000000000001',
      'verification-incident',
      'owner-proposal'
    );
    raise exception using
      errcode = 'ZX003',
      message = 'proposal creator approved their own proposal';
  exception
    when raise_exception then
      if sqlerrm not like '%self-approval%' then
        raise;
      end if;
  end;
end
$verify_self_approval_denied$;

reset role;
set local role service_role;
select set_config(
  'request.jwt.claim.sub',
  '10000000-0000-0000-0000-000000000001',
  true
);
select set_config('request.jwt.claim.role', 'service_role', true);
insert into public.triage_action_events(
  workspace_id, incident_id, event_index, event_type, occurred_at
) values (
  '20000000-0000-0000-0000-000000000001',
  'verification-incident',
  0,
  'approval_recorded',
  '2026-01-01T00:00:00Z'
);

reset role;
do $verify_append_only$
begin
  begin
    update public.triage_action_events
    set event_type = 'tampered'
    where workspace_id = '20000000-0000-0000-0000-000000000001'
      and incident_id = 'verification-incident'
      and event_index = 0;
    raise exception using
      errcode = 'ZX004',
      message = 'action event was mutable';
  exception
    when raise_exception then
      if sqlerrm <> 'triage_action_events is append-only' then
        raise;
      end if;
  end;
end
$verify_append_only$;

set local role service_role;
select set_config(
  'request.jwt.claim.sub',
  '10000000-0000-0000-0000-000000000001',
  true
);
select set_config('request.jwt.claim.role', 'service_role', true);

do $verify_queue$
declare
  first_job bigint;
  duplicate_job bigint;
  retry_job bigint;
  claimed record;
begin
  begin
    perform public.enqueue_triage_job(
      '20000000-0000-0000-0000-000000000001',
      'verification-incident',
      'graph_rollout',
      '{"nested":{" Secret ":"must-not-enter-queue"}}'::jsonb,
      repeat('a', 64),
      'verification:nested-secret'
    );
    raise exception using
      errcode = 'ZX005',
      message = 'nested sensitive payload entered the queue';
  exception
    when raise_exception then
      if sqlerrm not like '%prohibited sensitive field%' then
        raise;
      end if;
  end;

  first_job := public.enqueue_triage_job(
    '20000000-0000-0000-0000-000000000001',
    'verification-incident',
    'graph_rollout',
    '{"seed":7}'::jsonb,
    repeat('b', 64),
    'verification:idempotent'
  );
  duplicate_job := public.enqueue_triage_job(
    '20000000-0000-0000-0000-000000000001',
    'verification-incident',
    'graph_rollout',
    '{"seed":7}'::jsonb,
    repeat('b', 64),
    'verification:idempotent'
  );
  if first_job <> duplicate_job then
    raise exception 'idempotent enqueue returned a different job';
  end if;

  select * into claimed
  from public.claim_triage_jobs('verification-worker', 1, 30);
  if claimed.job_id <> first_job or claimed.read_count <> 1 then
    raise exception 'first queue claim was not deterministic';
  end if;
  begin
    perform public.complete_triage_job(
      first_job,
      'verification-worker',
      '{"nested":{"authorization":"must-not-store"}}'::jsonb,
      repeat('c', 64)
    );
    raise exception using
      errcode = 'ZX006',
      message = 'nested sensitive result entered queue history';
  exception
    when raise_exception then
      if sqlerrm not like '%prohibited sensitive field%' then
        raise;
      end if;
  end;
  perform public.complete_triage_job(
    first_job,
    'verification-worker',
    '{"status":"ok"}'::jsonb,
    repeat('c', 64)
  );

  retry_job := public.enqueue_triage_job(
    '20000000-0000-0000-0000-000000000001',
    'verification-incident',
    'integrity_check',
    '{"expected_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}'::jsonb,
    repeat('d', 64),
    'verification:retry'
  );
  select * into claimed
  from public.claim_triage_jobs('verification-worker', 1, 30);
  if claimed.job_id <> retry_job then
    raise exception 'retry fixture was not claimed';
  end if;
  perform public.fail_triage_job(
    retry_job, 'verification-worker', 'transient', true
  );
  select * into claimed
  from public.claim_triage_jobs('verification-worker', 1, 30);
  if claimed.job_id <> retry_job or claimed.read_count <> 2 then
    raise exception 'retry did not preserve the PGMQ job and increment attempt';
  end if;
  perform public.complete_triage_job(
    retry_job,
    'verification-worker',
    '{"status":"recovered"}'::jsonb,
    repeat('e', 64)
  );
end
$verify_queue$;

rollback;

select jsonb_build_object(
  'status', 'ok',
  'validated', jsonb_build_array(
    'rls',
    'approval_separation',
    'append_only_events',
    'pgmq_idempotency',
    'pgmq_retry',
    'recursive_sensitive_field_rejection'
  )
) as schema_verification;
