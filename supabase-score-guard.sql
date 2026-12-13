-- STARFALL v48 server-side score guard, identity dedupe and board cleanup.
-- Run this in Supabase SQL Editor. It keeps the public read path unchanged,
-- validates run bounds in the database, and stops direct anonymous inserts.

create or replace function public.submit_run_secure(
  p_name text,
  p_score bigint,
  p_wave integer,
  p_mode integer,
  p_ts bigint,
  p_user_id uuid,
  p_kills integer,
  p_boss_damage bigint,
  p_elapsed_ms bigint
) returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_uid uuid := auth.uid();
  v_user_id uuid := null;
  v_name text;
  v_score bigint;
  v_wave integer;
  v_mode integer;
  v_ts bigint;
  v_kills bigint;
  v_boss bigint;
  v_elapsed bigint;
  v_cap bigint;
  v_now bigint := (extract(epoch from now()) * 1000)::bigint;
begin
  if v_uid is not null then
    v_user_id := v_uid;
  end if;

  v_name := left(coalesce(nullif(btrim(p_name), ''), '飞行员'), 12);
  v_score := coalesce(p_score, 0);
  v_wave := least(greatest(coalesce(p_wave, 1), 1), 9999);
  v_mode := least(greatest(coalesce(p_mode, 1), 1), 8);
  v_ts := least(greatest(coalesce(p_ts, v_now), 0), v_now + 1000);
  v_kills := least(greatest(coalesce(p_kills, 0), 0), 100000);
  v_boss := least(greatest(coalesce(p_boss_damage, 0), 0), 10000000);
  v_elapsed := least(greatest(coalesce(p_elapsed_ms, 0), 0), 7200000);

  v_cap := greatest(
    80000,
    v_wave * 30000,
    v_kills * 9000,
    v_boss * 18,
    (v_elapsed / 1000) * 1800
  );
  if v_mode = 7 then
    v_cap := (v_cap * 6) / 5;
  end if;
  v_cap := least(v_cap, 12000000);

  if v_score < 0 or v_score > 12000000 then
    raise exception 'invalid score';
  end if;
  if v_score > v_cap then
    raise exception 'invalid score';
  end if;

  -- Keep one best row per identity and mode on the server, not just in the client.
  if v_user_id is not null then
    if exists (
      select 1 from public.leaderboard_runs
      where mode = v_mode and user_id = v_user_id and score >= v_score
    ) then
      return;
    end if;
    delete from public.leaderboard_runs
    where mode = v_mode and user_id = v_user_id and score < v_score;
  else
    if exists (
      select 1 from public.leaderboard_runs
      where mode = v_mode and user_id is null and score >= v_score
        and lower(name) = lower(v_name)
    ) then
      return;
    end if;
    delete from public.leaderboard_runs
    where mode = v_mode and user_id is null and score < v_score
      and lower(name) = lower(v_name);
  end if;

  insert into public.leaderboard_runs (name, score, wave, mode, ts, user_id)
  values (v_name, v_score, v_wave, v_mode, v_ts, v_user_id);

  -- The UI shows at most 1000 rows per mode; keep the stored table in sync.
  with ranked as (
    select id, row_number() over (
      partition by mode order by score desc, ts desc, id desc
    ) as rn
    from public.leaderboard_runs
  )
  delete from public.leaderboard_runs r
  using ranked
  where r.id = ranked.id and ranked.rn > 1000;
end;
$$;

grant execute on function public.submit_run_secure(text, bigint, integer, integer, bigint, uuid, integer, bigint, bigint) to anon, authenticated;

-- Required for the guard to be effective: clients can no longer POST directly
-- to leaderboard_runs and must go through the validating function.
revoke insert on public.leaderboard_runs from anon, authenticated;
revoke insert on public.leaderboard_runs from public;

-- Remove legacy RLS policies that still allow direct inserts.
drop policy if exists anon_insert_runs on public.leaderboard_runs;
drop policy if exists user_insert_runs on public.leaderboard_runs;

-- Reads stay public so the leaderboard keeps working.
grant select on public.leaderboard_runs to anon, authenticated;

-- PostgREST caches permissions; force it to pick up the revoked INSERT right.
notify pgrst, 'reload schema';
