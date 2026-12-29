-- 뚜까펫 카드 체크 · 교환 게시판 v1
-- Supabase SQL Editor 에 전부 붙여 넣고 Run. 여러 번 실행해도 됩니다.
--
-- 구조
--   trade_posts   : 게시글 (누구나 최근 7일 글을 읽을 수 있음)
--   trade_secrets : 글 삭제 비밀번호(암호화) · 보낸 곳 표시(IP 를 그대로 두지 않고 해시만) — 사이트에서 못 읽음
--   trade_reports : 신고 (같은 곳에서 한 글에 한 번만, 3번이면 숨김)
-- 쓰기는 아래 함수 3개로만 합니다. 사이트(공개 키)는 표에 직접 넣기·고치기·지우기를 못 합니다.
--   post_trade(...)   글 올리기 (글자 수 검사, 2분에 1번, 하루 10번까지)
--   delete_trade(...) 비밀번호가 맞으면 글 지우기
--   report_trade(...) 신고
-- 관리자는 Supabase 화면의 Table Editor 에서 아무 글이나 지울 수 있습니다.

create extension if not exists pgcrypto with schema extensions;

create table if not exists public.trade_posts (
  id          bigint generated always as identity primary key,
  season      smallint    not null,
  nick        text        not null,
  uid         text        not null,
  body        text        not null,
  need        smallint[]  not null default '{}',
  have        smallint[]  not null default '{}',
  created_at  timestamptz not null default now(),
  reports     smallint    not null default 0,
  hidden      boolean     not null default false
);
create index if not exists trade_posts_created on public.trade_posts (created_at desc);

create table if not exists public.trade_secrets (
  post_id  bigint primary key references public.trade_posts(id) on delete cascade,
  pw_hash  text not null,
  src      text not null
);
create index if not exists trade_secrets_src on public.trade_secrets (src);

create table if not exists public.trade_reports (
  post_id    bigint not null references public.trade_posts(id) on delete cascade,
  src        text   not null,
  created_at timestamptz not null default now(),
  primary key (post_id, src)
);

-- 잠금: 표마다 RLS 켜고, 공개 역할의 권한을 다 걷은 뒤 필요한 것만 연다
alter table public.trade_posts   enable row level security;
alter table public.trade_secrets enable row level security;
alter table public.trade_reports enable row level security;
revoke all on public.trade_posts, public.trade_secrets, public.trade_reports from anon, authenticated;

grant select (id, season, nick, uid, body, need, have, created_at, reports, hidden)
  on public.trade_posts to anon, authenticated;

drop policy if exists "최근 7일 글 읽기" on public.trade_posts;
create policy "최근 7일 글 읽기" on public.trade_posts
  for select to anon, authenticated
  using (not hidden and created_at > now() - interval '7 days');
-- trade_secrets, trade_reports 에는 정책이 없으므로 공개 역할은 한 줄도 못 읽는다.

-- 보낸 곳(IP)을 그대로 저장하지 않고 해시로만 쓴다
create or replace function public._trade_src()
returns text language sql stable set search_path = '' as $$
  select encode(extensions.digest(
    'ttuka-card-check:' || coalesce(
      nullif(split_part(coalesce(nullif(current_setting('request.headers', true), '')::json->>'x-forwarded-for', ''), ',', 1), ''),
      nullif(current_setting('request.headers', true), '')::json->>'cf-connecting-ip',
      'none'),
    'sha256'), 'hex');
$$;
revoke execute on function public._trade_src() from public, anon, authenticated;

create or replace function public.post_trade(
  p_season int, p_nick text, p_uid text, p_body text,
  p_need int[], p_have int[], p_pw text)
returns bigint
language plpgsql security definer set search_path = '' as $$
declare
  v_src  text := public._trade_src();
  v_nick text := btrim(coalesce(p_nick, ''));
  v_uid  text := btrim(coalesce(p_uid, ''));
  v_body text := btrim(coalesce(p_body, ''));
  v_need smallint[];
  v_have smallint[];
  v_id   bigint;
begin
  if p_season is null or p_season < 1 or p_season > 99 then raise exception 'bad_season'; end if;
  if char_length(v_nick) < 1 or char_length(v_nick) > 20 then raise exception 'bad_nick'; end if;
  if char_length(v_uid)  < 1 or char_length(v_uid)  > 30 then raise exception 'bad_uid'; end if;
  if char_length(v_body) < 1 or char_length(v_body) > 2000 then raise exception 'bad_body'; end if;
  if p_pw is null or char_length(p_pw) < 4 or char_length(p_pw) > 30 then raise exception 'bad_pw'; end if;
  if coalesce(array_length(p_need, 1), 0) > 300 or coalesce(array_length(p_have, 1), 0) > 300 then raise exception 'bad_cards'; end if;
  if exists (select 1 from unnest(coalesce(p_need, '{}') || coalesce(p_have, '{}')) x where x is null or x < 1 or x > 300) then
    raise exception 'bad_cards';
  end if;
  select coalesce(array_agg(distinct x::smallint order by x::smallint), '{}') into v_need from unnest(coalesce(p_need, '{}')) x;
  select coalesce(array_agg(distinct x::smallint order by x::smallint), '{}') into v_have from unnest(coalesce(p_have, '{}')) x;

  if exists (select 1 from public.trade_secrets s join public.trade_posts p on p.id = s.post_id
             where s.src = v_src and p.created_at > now() - interval '2 minutes') then
    raise exception 'too_fast';
  end if;
  if (select count(*) from public.trade_secrets s join public.trade_posts p on p.id = s.post_id
      where s.src = v_src and p.created_at > now() - interval '1 day') >= 10 then
    raise exception 'too_many';
  end if;

  insert into public.trade_posts (season, nick, uid, body, need, have)
  values (p_season, v_nick, v_uid, v_body, v_need, v_have)
  returning id into v_id;
  insert into public.trade_secrets (post_id, pw_hash, src)
  values (v_id, extensions.crypt(p_pw, extensions.gen_salt('bf', 8)), v_src);

  -- 30일 지난 글은 올릴 때 같이 치운다 (화면에는 7일까지만 보임)
  delete from public.trade_posts where created_at < now() - interval '30 days';
  return v_id;
end $$;

create or replace function public.delete_trade(p_id bigint, p_pw text)
returns boolean
language plpgsql security definer set search_path = '' as $$
declare v_hash text;
begin
  select pw_hash into v_hash from public.trade_secrets where post_id = p_id;
  if v_hash is null or p_pw is null or extensions.crypt(p_pw, v_hash) <> v_hash then
    return false;
  end if;
  delete from public.trade_posts where id = p_id;
  return true;
end $$;

create or replace function public.report_trade(p_id bigint)
returns boolean
language plpgsql security definer set search_path = '' as $$
declare v_n int;
begin
  insert into public.trade_reports (post_id, src) values (p_id, public._trade_src())
  on conflict do nothing;
  if not found then return false; end if;
  update public.trade_posts set reports = reports + 1, hidden = (reports + 1 >= 3) where id = p_id;
  return true;
exception when foreign_key_violation then
  return false;
end $$;

revoke execute on function public.post_trade(int, text, text, text, int[], int[], text) from public;
revoke execute on function public.delete_trade(bigint, text) from public;
revoke execute on function public.report_trade(bigint) from public;
grant execute on function public.post_trade(int, text, text, text, int[], int[], text) to anon, authenticated;
grant execute on function public.delete_trade(bigint, text) to anon, authenticated;
grant execute on function public.report_trade(bigint) to anon, authenticated;

notify pgrst, 'reload schema';
