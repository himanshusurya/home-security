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
  cmd      text not null check (cmd in ('ack', 'silent_on', 'silent_off', 'camaudio_on', 'camaudio_off', 'test_alert', 'test_push', 'test_phone')),
  arg      text check (length(arg) <= 64),
  done_at  timestamptz,
  ok       boolean,
  result   text check (length(result) <= 300)
);
create index if not exists sec_cmd_at on public.sec_cmd (at desc);
alter table public.sec_cmd drop constraint if exists sec_cmd_cmd_check;
alter table public.sec_cmd add constraint sec_cmd_cmd_check
  check (cmd in ('ack', 'silent_on', 'silent_off', 'camaudio_on', 'camaudio_off', 'test_alert', 'test_push', 'test_phone'));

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
create policy dev_update   on public.sec_cmd for update to authenticated using (public.sec_role() = 'device') with check (public.sec_role() = 'device');
create policy dev_delete   on public.sec_cmd for delete to authenticated using (public.sec_role() = 'device');

create policy sec_read     on public.sec_state for select to authenticated using (public.sec_role() in ('owner', 'device'));
create policy dev_insert   on public.sec_state for insert to authenticated with check (public.sec_role() = 'device');
create policy dev_update   on public.sec_state for update to authenticated using (public.sec_role() = 'device') with check (public.sec_role() = 'device');

create policy own_read     on public.sec_push for select to authenticated using ((public.sec_role() = 'owner' and owner = public.sec_email()) or public.sec_role() = 'device');
create policy own_insert   on public.sec_push for insert to authenticated with check (public.sec_role() = 'owner' and owner = public.sec_email());
create policy own_update   on public.sec_push for update to authenticated using (public.sec_role() = 'owner' and owner = public.sec_email()) with check (public.sec_role() = 'owner' and owner = public.sec_email());
create policy own_delete   on public.sec_push for delete to authenticated using ((public.sec_role() = 'owner' and owner = public.sec_email()) or public.sec_role() = 'device');

-- Realtime: SAE listens for new commands; phones may listen for alerts/state.
do $$ declare t text; begin
  foreach t in array array['sec_cmd', 'sec_alert', 'sec_state'] loop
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
