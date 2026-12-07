-- Home Security: lives in the Family Gym Supabase project (free tier allows 2 projects).
-- Isolation: security accounts carry app_metadata.sec = 'owner' (phones) or 'device' (SAE); gym accounts carry
-- app_metadata.profile. Only the service role can set app_metadata, so a gym login can never see security data
-- and a security login can never see gym data. Re-running this file is safe.

create or replace function public.sec_role() returns text language sql stable set search_path = '' as
$$ select coalesce(auth.jwt() -> 'app_metadata' ->> 'sec', '') $$;
revoke all on function public.sec_role() from public, anon;
grant execute on function public.sec_role() to authenticated;

create or replace function public.sec_email() returns text language sql stable set search_path = '' as
$$ select coalesce(auth.jwt() ->> 'email', '') $$;
revoke all on function public.sec_email() from public, anon;
grant execute on function public.sec_email() to authenticated;

-- Gym tables: readable only by gym accounts (security accounts have no profile).
do $$ declare t text; begin
  foreach t in array array['set_log', 'avatar'] loop
    if to_regclass('public.' || t) is not null then
      execute format('drop policy if exists family_read on public.%I', t);
      execute format('create policy family_read on public.%I for select to authenticated using (public.my_profile() <> %L)', t, '');
    end if;
  end loop;
end $$;

-- Alerts written by SAE (one row per uploaded snapshot). snap = object path in the sec-snaps bucket.
create table if not exists public.sec_alert (
  id      bigint generated always as identity primary key,
  at      timestamptz not null default now(),
  kind    text not null check (kind in ('PERSON', 'TEST', 'MOTION', 'SOUND')),
  cam     text not null check (length(cam) between 1 and 64),
  detail  text not null default '' check (length(detail) <= 200),
  snap    text check (snap ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}/[A-Za-z0-9_.-]{1,120}\.jpg$'),
  ack_at  timestamptz,
  ack_by  text check (length(ack_by) <= 120)
);
create index if not exists sec_alert_at on public.sec_alert (at desc);

-- Commands from the phones, executed by SAE (it marks done_at/ok/result).
create table if not exists public.sec_cmd (
  id       bigint generated always as identity primary key,
  at       timestamptz not null default now(),
  by       text not null default public.sec_email() check (length(by) <= 120),
  cmd      text not null check (cmd in ('ack', 'silent_on', 'silent_off', 'camaudio_on', 'camaudio_off', 'test_alert', 'test_push', 'test_phone', 'light_test', 'light_on', 'light_off')),
  arg      text check (length(arg) <= 64),
  done_at  timestamptz,
  ok       boolean,
  result   text check (length(result) <= 300)
);
create index if not exists sec_cmd_at on public.sec_cmd (at desc);
alter table public.sec_cmd drop constraint if exists sec_cmd_cmd_check;
alter table public.sec_cmd add constraint sec_cmd_cmd_check
  check (cmd in ('ack', 'silent_on', 'silent_off', 'camaudio_on', 'camaudio_off', 'test_alert', 'test_push', 'test_phone', 'light_test', 'light_on', 'light_off'));

-- SAE's live status (single row), refreshed every ~30 s and after every command.
create table if not exists public.sec_state (
  id     smallint primary key default 1 check (id = 1),
  at     timestamptz not null default now(),
  state  jsonb not null check (pg_column_size(state) < 30000)
);

-- Web Push subscriptions, one per phone/browser.
create table if not exists public.sec_push (
  endpoint  text primary key check (endpoint ~ '^https://' and length(endpoint) <= 1000),
  sub       jsonb not null check (pg_column_size(sub) < 4000),
  owner     text not null default public.sec_email(),
  at        timestamptz not null default now()
);

-- Two detectors watch the same cameras: ROSEMONT (primary, local RTSP, better picture) and SAE (standby, ezyKam).
-- Each reports through sec_report(); a person both see becomes ONE alert row (src = first reporter, seen = all
-- reporters) and only the first report pushes the phones. A primary report replaces the standby's picture.
alter table public.sec_alert add column if not exists src text not null default 'sae';
alter table public.sec_alert add column if not exists seen text[] not null default '{}';
alter table public.sec_alert add column if not exists last_at timestamptz;
alter table public.sec_alert add column if not exists snap_alt text;
alter table public.sec_alert drop constraint if exists sec_alert_src_check;
alter table public.sec_alert add constraint sec_alert_src_check check (src ~ '^[a-z0-9-]{1,16}$' and cardinality(seen) <= 8);
alter table public.sec_alert drop constraint if exists sec_alert_snap_alt_check;
alter table public.sec_alert add constraint sec_alert_snap_alt_check check (snap_alt ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}/[A-Za-z0-9_.-]{1,120}\.jpg$');
update public.sec_alert set seen = array[src] where seen = '{}';
create index if not exists sec_alert_cam_at on public.sec_alert (cam, id desc);

create or replace function public.sec_report(p_kind text, p_cam text, p_at timestamptz, p_detail text, p_snap text,
  p_src text, p_primary boolean default false, p_window_sec int default 90)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare r public.sec_alert; used boolean := p_snap is not null;
begin
  if public.sec_role() <> 'device' then raise exception 'sec_report: devices only' using errcode = '42501'; end if;
  if p_kind = 'PERSON' then
    -- One reporter at a time per camera, so two detectors that fire together can't both create a row.
    perform pg_advisory_xact_lock(hashtext('sec_report:' || p_cam));
    select * into r from public.sec_alert a
      where a.kind = 'PERSON' and a.cam = p_cam and coalesce(a.last_at, a.at) > now() - make_interval(secs => least(greatest(p_window_sec, 10), 600))
        and not (p_src = any (a.seen))
      order by a.id desc limit 1 for update;
    if found then
      used := p_snap is not null and (r.snap is null or p_primary);
      update public.sec_alert set seen = seen || p_src, last_at = now(),
          snap = case when used then p_snap else snap end,
          snap_alt = case when used and r.snap is not null then r.snap else snap_alt end,
          detail = left(detail || ' | ' || p_src || ' ' || coalesce(p_detail, ''), 200)
        where id = r.id returning * into r;
      return jsonb_build_object('id', r.id, 'at', r.at, 'new', false, 'src', r.src, 'snap_used', used);
    end if;
  end if;
  insert into public.sec_alert (at, kind, cam, detail, snap, src, seen, last_at)
    values (coalesce(p_at, now()), p_kind, p_cam, coalesce(p_detail, ''), p_snap, p_src, array[p_src], now()) returning * into r;
  return jsonb_build_object('id', r.id, 'at', r.at, 'new', true, 'src', r.src, 'snap_used', used);
end $$;
revoke all on function public.sec_report(text, text, timestamptz, text, text, text, boolean, int) from public, anon;
grant execute on function public.sec_report(text, text, timestamptz, text, text, text, boolean, int) to authenticated;

-- One status row per detector: id 1 = SAE, id 2 = ROSEMONT.
alter table public.sec_state drop constraint if exists sec_state_id_check;
alter table public.sec_state add constraint sec_state_id_check check (id between 1 and 8);

alter table public.sec_alert enable row level security;
alter table public.sec_cmd   enable row level security;
alter table public.sec_state enable row level security;
alter table public.sec_push  enable row level security;
revoke all on public.sec_alert, public.sec_cmd, public.sec_state, public.sec_push from anon, authenticated;
grant select, insert, delete on public.sec_alert to authenticated;
grant update (ack_at, ack_by) on public.sec_alert to authenticated;
grant select, insert (cmd, arg), delete on public.sec_cmd to authenticated;
grant update (done_at, ok, result) on public.sec_cmd to authenticated;
grant select, insert, update on public.sec_state to authenticated;
grant select, insert, update, delete on public.sec_push to authenticated;

do $$ declare p record; begin
  for p in select policyname, tablename from pg_policies where schemaname = 'public' and tablename in ('sec_alert', 'sec_cmd', 'sec_state', 'sec_push') loop
    execute format('drop policy %I on public.%I', p.policyname, p.tablename);
  end loop;
end $$;

create policy sec_read     on public.sec_alert for select to authenticated using (public.sec_role() in ('owner', 'device'));
create policy dev_insert   on public.sec_alert for insert to authenticated with check (public.sec_role() = 'device');
create policy dev_delete   on public.sec_alert for delete to authenticated using (public.sec_role() = 'device');
create policy sec_ack      on public.sec_alert for update to authenticated using (public.sec_role() in ('owner', 'device')) with check (public.sec_role() in ('owner', 'device'));

create policy sec_read     on public.sec_cmd for select to authenticated using (public.sec_role() in ('owner', 'device'));
create policy owner_insert on public.sec_cmd for insert to authenticated with check (public.sec_role() = 'owner' and by = public.sec_email());
-- ROSEMONT's dashboard asks SAE (siren + smart light owner) to stop/mute the siren or switch the light.
create policy dev_insert   on public.sec_cmd for insert to authenticated with check (public.sec_role() = 'device' and by = public.sec_email()
  and cmd in ('ack', 'silent_on', 'silent_off', 'light_test', 'light_on', 'light_off'));
create policy dev_update   on public.sec_cmd for update to authenticated using (public.sec_role() = 'device') with check (public.sec_role() = 'device');
create policy dev_delete   on public.sec_cmd for delete to authenticated using (public.sec_role() = 'device');

create policy sec_read     on public.sec_state for select to authenticated using (public.sec_role() in ('owner', 'device'));
create policy dev_insert   on public.sec_state for insert to authenticated with check (public.sec_role() = 'device');
create policy dev_update   on public.sec_state for update to authenticated using (public.sec_role() = 'device') with check (public.sec_role() = 'device');

create policy own_read     on public.sec_push for select to authenticated using ((public.sec_role() = 'owner' and owner = public.sec_email()) or public.sec_role() = 'device');
create policy own_insert   on public.sec_push for insert to authenticated with check (public.sec_role() = 'owner' and owner = public.sec_email());
create policy own_update   on public.sec_push for update to authenticated using (public.sec_role() = 'owner' and owner = public.sec_email()) with check (public.sec_role() = 'owner' and owner = public.sec_email());
create policy own_delete   on public.sec_push for delete to authenticated using ((public.sec_role() = 'owner' and owner = public.sec_email()) or public.sec_role() = 'device');

-- Home / Away / Sleep. ONE shared row both detectors read (a sec_cmd would be run by only one of them).
-- home = nobody armed; away = every camera; sleep = sleep_cams (null: outdoor cameras) between sleep_start and sleep_end
-- (IST, may cross midnight). Cameras arm arm_delay_sec after mode_at so you can leave. mode_at only moves when mode changes.
create table if not exists public.sec_mode (
  id            smallint primary key default 1 check (id = 1),
  mode          text not null default 'away' check (mode in ('home', 'away', 'sleep')),
  sleep_start   text not null default '23:00' check (sleep_start ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
  sleep_end     text not null default '06:00' check (sleep_end ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
  sleep_cams    text[] check (sleep_cams is null or cardinality(sleep_cams) <= 16),
  arm_delay_sec int not null default 60 check (arm_delay_sec between 0 and 600),
  siren_sleep   boolean not null default true,
  mode_at       timestamptz not null default now(),
  set_by        text,
  set_at        timestamptz not null default now()
);
insert into public.sec_mode (id) values (1) on conflict do nothing;
-- Smart light (Tuya relay outside the house, switched by SAE over the Tuya cloud): in EVERY mode, on for light_off_min minutes
-- when one of light_cams (null: the outdoor cameras) sees a person between light_start and light_end (IST, may cross midnight;
-- equal = all day). Commands light_on / light_off switch it by hand (on stays on until switched off).
alter table public.sec_mode add column if not exists light_on_person boolean not null default false;
alter table public.sec_mode add column if not exists light_off_min int not null default 5;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'sec_mode_light_off_min') then
    alter table public.sec_mode add constraint sec_mode_light_off_min check (light_off_min between 1 and 120);
  end if;
end $$;
alter table public.sec_mode add column if not exists light_start text not null default '18:00' check (light_start ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$');
alter table public.sec_mode add column if not exists light_end   text not null default '06:00' check (light_end ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$');
alter table public.sec_mode add column if not exists light_cams  text[] check (light_cams is null or cardinality(light_cams) <= 16);

create table if not exists public.sec_mode_log (
  id      bigint generated always as identity primary key,
  at      timestamptz not null default now(),
  by      text,
  mode    text not null,
  prev    text,
  detail  jsonb
);
create index if not exists sec_mode_log_at on public.sec_mode_log (id desc);

create or replace function public.sec_mode_stamp() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  -- PersonWatch dashboards (device accounts) may switch the mode, the sleep window and the light setting, nothing else.
  if public.sec_role() = 'device' and row(new.sleep_cams, new.arm_delay_sec, new.siren_sleep)
     is distinct from row(old.sleep_cams, old.arm_delay_sec, old.siren_sleep) then
    raise exception 'devices may change only mode, sleep times and the light setting' using errcode = '42501';
  end if;
  new.id := 1;
  new.set_by := public.sec_email();
  new.set_at := now();
  if new.mode is distinct from old.mode then new.mode_at := now(); else new.mode_at := old.mode_at; end if;
  if row(new.mode, new.sleep_start, new.sleep_end, new.sleep_cams, new.arm_delay_sec, new.siren_sleep, new.light_on_person, new.light_off_min, new.light_start, new.light_end, new.light_cams)
     is distinct from row(old.mode, old.sleep_start, old.sleep_end, old.sleep_cams, old.arm_delay_sec, old.siren_sleep, old.light_on_person, old.light_off_min, old.light_start, old.light_end, old.light_cams) then
    insert into public.sec_mode_log (by, mode, prev, detail) values (new.set_by, new.mode, old.mode,
      jsonb_build_object('sleep_start', new.sleep_start, 'sleep_end', new.sleep_end, 'sleep_cams', new.sleep_cams,
                         'arm_delay_sec', new.arm_delay_sec, 'siren_sleep', new.siren_sleep,
                         'light_on_person', new.light_on_person, 'light_off_min', new.light_off_min,
                         'light_start', new.light_start, 'light_end', new.light_end, 'light_cams', new.light_cams));
    delete from public.sec_mode_log where id < (select max(id) - 500 from public.sec_mode_log);
  end if;
  return new;
end $$;
revoke all on function public.sec_mode_stamp() from public, anon, authenticated;
drop trigger if exists sec_mode_stamp on public.sec_mode;
create trigger sec_mode_stamp before update on public.sec_mode for each row execute function public.sec_mode_stamp();

alter table public.sec_mode     enable row level security;
alter table public.sec_mode_log enable row level security;
revoke all on public.sec_mode, public.sec_mode_log from anon, authenticated;
grant select on public.sec_mode, public.sec_mode_log to authenticated;
grant update (mode, sleep_start, sleep_end, sleep_cams, arm_delay_sec, siren_sleep, light_on_person, light_off_min, light_start, light_end, light_cams) on public.sec_mode to authenticated;
do $$ declare p record; begin
  for p in select policyname, tablename from pg_policies where schemaname = 'public' and tablename in ('sec_mode', 'sec_mode_log') loop
    execute format('drop policy %I on public.%I', p.policyname, p.tablename);
  end loop;
end $$;
create policy sec_read     on public.sec_mode     for select to authenticated using (public.sec_role() in ('owner', 'device'));
create policy owner_update on public.sec_mode     for update to authenticated using (public.sec_role() = 'owner') with check (public.sec_role() = 'owner');
create policy device_update on public.sec_mode    for update to authenticated using (public.sec_role() = 'device') with check (public.sec_role() = 'device');
create policy sec_read     on public.sec_mode_log for select to authenticated using (public.sec_role() in ('owner', 'device'));

-- Realtime: SAE listens for new commands; phones may listen for alerts/state; both detectors follow sec_mode.
do $$ declare t text; begin
  foreach t in array array['sec_cmd', 'sec_alert', 'sec_state', 'sec_mode'] loop
    if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t) then
      execute format('alter publication supabase_realtime add table public.%I', t);
    end if;
  end loop;
end $$;

-- Private snapshot bucket (JPEG only, 1 MB max). SAE deletes snapshots older than keepDays.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('sec-snaps', 'sec-snaps', false, 1048576, array['image/jpeg'])
on conflict (id) do update set public = false, file_size_limit = 1048576, allowed_mime_types = array['image/jpeg'];

drop policy if exists sec_snaps_read   on storage.objects;
drop policy if exists sec_snaps_write  on storage.objects;
drop policy if exists sec_snaps_update on storage.objects;
drop policy if exists sec_snaps_delete on storage.objects;
create policy sec_snaps_read   on storage.objects for select to authenticated using (bucket_id = 'sec-snaps' and public.sec_role() in ('owner', 'device'));
create policy sec_snaps_write  on storage.objects for insert to authenticated with check (bucket_id = 'sec-snaps' and public.sec_role() = 'device');
create policy sec_snaps_update on storage.objects for update to authenticated using (bucket_id = 'sec-snaps' and public.sec_role() = 'device') with check (bucket_id = 'sec-snaps' and public.sec_role() = 'device');
create policy sec_snaps_delete on storage.objects for delete to authenticated using (bucket_id = 'sec-snaps' and public.sec_role() = 'device');
