-- 뚜까펫 카드 체크 · UID 숨기기 + 교환 요청 v1
-- board_v1.sql, share_v1.sql, board_v2_edit.sql 다음에 실행. Supabase SQL Editor 에 전부 붙여 넣고 Run. 여러 번 실행해도 됩니다.
--
-- 바뀌는 것
--   1) 진짜 UID 는 사이트에서 못 읽는 표(trade_secrets.uid, card_share_keys.uid)에 둔다.
--      공개 표(trade_posts.uid, card_shares.uid)에는 'UID 누구나 보기'를 고른 줄만 UID 를 채우고, 나머지는 비운다(null).
--      이미 올라와 있는 글·공개는 모두 'UID 숨김'이 된다.
--   2) UID 는 숫자 8자리만 받는다. 규칙은 public._uid_ok() 한 곳에만 있다.
--   3) 교환 요청 표 trade_reqs. 사이트는 함수로만 쓰고 읽는다.
--      req_send   요청 보내기 (보내는 사람의 닉네임·UID·원하는 카드·줄 카드)
--      req_box    받은 요청(내 글 비밀번호 / 내 공개 열쇠로 확인) + 보낸 요청(기기 열쇠로 확인)
--      req_answer 수락 / 거절. 수락하면 그때 서로의 UID 가 상대에게 보인다.
--      req_cancel 기다리는 중인 보낸 요청 취소 (취소한 요청도 하루 요청 수에는 센다)
--   4) 글 올리기·고치기·공개는 UID 공개 여부를 받는 새 함수(post_trade2, edit_trade2, share_upsert2)로 한다.
--      옛 함수(post_trade, edit_trade, share_upsert)는 새 함수를 부르는 껍데기로 바꿔서, 옛 화면에서 올려도 UID 는 숨김이 된다.

-- ---------- 1) 표 바꾸기 ----------
alter table public.trade_secrets   add column if not exists uid text;
alter table public.card_share_keys add column if not exists uid text;
alter table public.trade_posts  add column if not exists uid_open boolean not null default false;
alter table public.card_shares  add column if not exists uid_open boolean not null default false;
alter table public.trade_posts  alter column uid drop not null;
alter table public.card_shares  alter column uid drop not null;
grant select (uid_open) on public.trade_posts to anon, authenticated;
grant select (uid_open) on public.card_shares to anon, authenticated;

-- 공개 표의 UID 를 비밀 표로 옮긴 뒤(아직 안 옮긴 줄만), 'UID 누구나 보기'가 아닌 줄은 공개 UID 를 비운다
update public.trade_secrets s set uid = p.uid
  from public.trade_posts p where p.id = s.post_id and s.uid is null and p.uid is not null;
update public.card_share_keys k set uid = c.uid
  from public.card_shares c where c.id = k.share_id and k.uid is null and c.uid is not null;
update public.trade_posts set uid = null where not uid_open and uid is not null;
update public.card_shares set uid = null where not uid_open and uid is not null;

-- ---------- 2) 도우미 ----------
create or replace function public._uid_ok(p text)
returns boolean language sql immutable set search_path = '' as $$
  select coalesce(p ~ '^[0-9]{8}$', false);
$$;

create or replace function public._sha(p text)
returns text language sql immutable set search_path = '' as $$
  select encode(extensions.digest(p, 'sha256'), 'hex');
$$;

-- 카드 번호 목록 검사 + 중복 빼고 정렬
create or replace function public._trade_cards(p int[])
returns smallint[] language plpgsql immutable set search_path = '' as $$
declare v smallint[];
begin
  if coalesce(array_length(p, 1), 0) > 300 then raise exception 'bad_cards'; end if;
  if exists (select 1 from unnest(coalesce(p, '{}')) x where x is null or x < 1 or x > 300) then raise exception 'bad_cards'; end if;
  select coalesce(array_agg(distinct x::smallint order by x::smallint), '{}') into v from unnest(coalesce(p, '{}')) x;
  return v;
end $$;

create or replace function public._post_owner(p_id bigint, p_pw text)
returns boolean language plpgsql stable set search_path = '' as $$
declare v_hash text;
begin
  if p_id is null or p_pw is null then return false; end if;
  select pw_hash into v_hash from public.trade_secrets where post_id = p_id;
  return v_hash is not null and extensions.crypt(p_pw, v_hash) = v_hash;
end $$;

revoke execute on function public._uid_ok(text), public._sha(text), public._trade_cards(int[]), public._post_owner(bigint, text)
  from public, anon, authenticated;

-- ---------- 3) 글 올리기 · 고치기 · 공개 (UID 공개 여부 포함) ----------
create or replace function public.post_trade2(
  p_season int, p_nick text, p_uid text, p_body text,
  p_need int[], p_have int[], p_pw text, p_open boolean)
returns bigint
language plpgsql security definer set search_path = '' as $$
declare
  v_src  text := public._trade_src();
  v_nick text := btrim(coalesce(p_nick, ''));
  v_uid  text := btrim(coalesce(p_uid, ''));
  v_body text := btrim(coalesce(p_body, ''));
  v_open boolean := coalesce(p_open, false);
  v_need smallint[];
  v_have smallint[];
  v_id   bigint;
begin
  if p_season is null or p_season < 1 or p_season > 99 then raise exception 'bad_season'; end if;
  if char_length(v_nick) < 1 or char_length(v_nick) > 20 then raise exception 'bad_nick'; end if;
  if not public._uid_ok(v_uid) then raise exception 'bad_uid'; end if;
  if char_length(v_body) < 1 or char_length(v_body) > 2000 then raise exception 'bad_body'; end if;
  if p_pw is null or char_length(p_pw) < 4 or char_length(p_pw) > 30 then raise exception 'bad_pw'; end if;
  v_need := public._trade_cards(p_need);
  v_have := public._trade_cards(p_have);

  if exists (select 1 from public.trade_secrets s join public.trade_posts p on p.id = s.post_id
             where s.src = v_src and p.created_at > now() - interval '2 minutes') then
    raise exception 'too_fast';
  end if;
  if (select count(*) from public.trade_secrets s join public.trade_posts p on p.id = s.post_id
      where s.src = v_src and p.created_at > now() - interval '1 day') >= 10 then
    raise exception 'too_many';
  end if;

  insert into public.trade_posts (season, nick, uid, uid_open, body, need, have)
  values (p_season, v_nick, case when v_open then v_uid end, v_open, v_body, v_need, v_have)
  returning id into v_id;
  insert into public.trade_secrets (post_id, pw_hash, src, uid)
  values (v_id, extensions.crypt(p_pw, extensions.gen_salt('bf', 8)), v_src, v_uid);

  delete from public.trade_posts where created_at < now() - interval '30 days';
  return v_id;
end $$;

create or replace function public.edit_trade2(
  p_id bigint, p_pw text, p_nick text, p_uid text, p_body text,
  p_need int[], p_have int[], p_open boolean)
returns boolean
language plpgsql security definer set search_path = '' as $$
declare
  v_at   timestamptz;
  v_nick text := btrim(coalesce(p_nick, ''));
  v_uid  text := btrim(coalesce(p_uid, ''));
  v_body text := btrim(coalesce(p_body, ''));
  v_open boolean := coalesce(p_open, false);
  v_need smallint[];
  v_have smallint[];
begin
  if not public._post_owner(p_id, p_pw) then return false; end if;
  select updated_at into v_at from public.trade_posts where id = p_id;
  if v_at is not null and v_at > now() - interval '10 seconds' then raise exception 'too_fast_edit'; end if;
  if char_length(v_nick) < 1 or char_length(v_nick) > 20 then raise exception 'bad_nick'; end if;
  if not public._uid_ok(v_uid) then raise exception 'bad_uid'; end if;
  if char_length(v_body) < 1 or char_length(v_body) > 2000 then raise exception 'bad_body'; end if;
  v_need := public._trade_cards(p_need);
  v_have := public._trade_cards(p_have);

  update public.trade_posts
     set nick = v_nick, uid = case when v_open then v_uid end, uid_open = v_open,
         body = v_body, need = v_need, have = v_have, updated_at = now()
   where id = p_id;
  update public.trade_secrets set uid = v_uid where post_id = p_id;
  return true;
end $$;

create or replace function public.share_upsert2(
  p_key text, p_season int, p_nick text, p_uid text, p_need int[], p_have int[], p_open boolean)
returns bigint
language plpgsql security definer set search_path = '' as $$
declare
  v_src  text := public._trade_src();
  v_hash text;
  v_nick text := btrim(coalesce(p_nick, ''));
  v_uid  text := btrim(coalesce(p_uid, ''));
  v_open boolean := coalesce(p_open, false);
  v_need smallint[];
  v_have smallint[];
  v_id   bigint;
  v_at   timestamptz;
begin
  if p_key is null or char_length(p_key) < 32 or char_length(p_key) > 100 then raise exception 'bad_key'; end if;
  if p_season is null or p_season < 1 or p_season > 99 then raise exception 'bad_season'; end if;
  if char_length(v_nick) < 1 or char_length(v_nick) > 20 then raise exception 'bad_nick'; end if;
  if not public._uid_ok(v_uid) then raise exception 'bad_uid'; end if;
  v_need := public._trade_cards(p_need);
  v_have := public._trade_cards(p_have);
  v_hash := public._sha(p_key);

  select s.id, s.updated_at into v_id, v_at
    from public.card_share_keys k join public.card_shares s on s.id = k.share_id
   where k.key_hash = v_hash;

  if v_id is not null then
    if v_at > now() - interval '3 seconds' then raise exception 'too_fast'; end if;
    update public.card_shares
       set season = p_season, nick = v_nick, uid = case when v_open then v_uid end, uid_open = v_open,
           need = v_need, have = v_have, updated_at = now()
     where id = v_id;
    update public.card_share_keys set uid = v_uid where share_id = v_id;
    return v_id;
  end if;

  if (select count(*) from public.card_share_keys k join public.card_shares s on s.id = k.share_id
      where k.src = v_src and s.created_at > now() - interval '1 day') >= 5 then
    raise exception 'too_many';
  end if;
  insert into public.card_shares (season, nick, uid, uid_open, need, have)
  values (p_season, v_nick, case when v_open then v_uid end, v_open, v_need, v_have)
  returning id into v_id;
  insert into public.card_share_keys (share_id, key_hash, src, uid) values (v_id, v_hash, v_src, v_uid);

  delete from public.card_shares where updated_at < now() - interval '30 days';
  return v_id;
end $$;

-- 옛 함수는 새 함수를 부르는 껍데기로 (옛 화면에서 올리면 UID 숨김, 고치기·공개 갱신은 지금 공개 여부 유지)
create or replace function public.post_trade(
  p_season int, p_nick text, p_uid text, p_body text,
  p_need int[], p_have int[], p_pw text)
returns bigint
language sql security definer set search_path = '' as $$
  select public.post_trade2(p_season, p_nick, p_uid, p_body, p_need, p_have, p_pw, false);
$$;

create or replace function public.edit_trade(
  p_id bigint, p_pw text, p_nick text, p_uid text, p_body text, p_need int[], p_have int[])
returns boolean
language sql security definer set search_path = '' as $$
  select public.edit_trade2(p_id, p_pw, p_nick, p_uid, p_body, p_need, p_have,
    coalesce((select uid_open from public.trade_posts where id = p_id), false));
$$;

create or replace function public.share_upsert(
  p_key text, p_season int, p_nick text, p_uid text, p_need int[], p_have int[])
returns bigint
language sql security definer set search_path = '' as $$
  select public.share_upsert2(p_key, p_season, p_nick, p_uid, p_need, p_have,
    coalesce((select c.uid_open from public.card_share_keys k join public.card_shares c on c.id = k.share_id
               where k.key_hash = public._sha(p_key)), false));
$$;

-- ---------- 4) 교환 요청 ----------
create table if not exists public.trade_reqs (
  id          bigint generated always as identity primary key,
  post_id     bigint references public.trade_posts(id) on delete set null,
  share_id    bigint references public.card_shares(id) on delete set null,
  to_nick     text        not null,
  to_uid      text,                         -- 수락할 때 채운다
  from_hash   text        not null,         -- 보낸 기기 열쇠의 sha256
  from_nick   text        not null,
  from_uid    text        not null,
  want        smallint[]  not null default '{}',   -- 보낸 사람이 받고 싶은 카드
  give        smallint[]  not null default '{}',   -- 보낸 사람이 줄 수 있는 카드
  status      smallint    not null default 0,      -- 0 기다림, 1 수락, 2 거절, 3 보낸 사람이 취소(하루 요청 수에는 계속 셈)
  src         text        not null,
  created_at  timestamptz not null default now(),
  answered_at timestamptz
);
create unique index if not exists trade_reqs_post_from  on public.trade_reqs (post_id, from_hash)  where post_id is not null and status <> 3;
create unique index if not exists trade_reqs_share_from on public.trade_reqs (share_id, from_hash) where share_id is not null and status <> 3;
create index if not exists trade_reqs_from on public.trade_reqs (from_hash);
create index if not exists trade_reqs_src  on public.trade_reqs (src, created_at);

alter table public.trade_reqs enable row level security;
revoke all on public.trade_reqs from anon, authenticated;
-- 정책이 없으므로 사이트(공개 키)는 이 표를 한 줄도 못 읽고 못 쓴다. 아래 함수로만.

create or replace function public.req_send(
  p_dev text, p_post bigint, p_share bigint, p_nick text, p_uid text, p_want int[], p_give int[])
returns bigint
language plpgsql security definer set search_path = '' as $$
declare
  v_src  text := public._trade_src();
  v_from text;
  v_nick text := btrim(coalesce(p_nick, ''));
  v_uid  text := btrim(coalesce(p_uid, ''));
  v_want smallint[];
  v_give smallint[];
  v_to   text;
  v_open boolean;
  v_id   bigint;
begin
  if p_dev is null or char_length(p_dev) < 32 or char_length(p_dev) > 100 then raise exception 'bad_key'; end if;
  if (p_post is null) = (p_share is null) then raise exception 'req_gone'; end if;
  if char_length(v_nick) < 1 or char_length(v_nick) > 20 then raise exception 'bad_nick'; end if;
  if not public._uid_ok(v_uid) then raise exception 'bad_uid'; end if;
  v_want := public._trade_cards(p_want);
  v_give := public._trade_cards(p_give);
  v_from := public._sha(p_dev);

  if p_post is not null then
    select p.nick, p.uid_open into v_to, v_open
      from public.trade_posts p
     where p.id = p_post and not p.hidden and p.created_at > now() - interval '7 days';
  else
    select c.nick, c.uid_open into v_to, v_open
      from public.card_shares c
     where c.id = p_share and c.updated_at > now() - interval '14 days';
  end if;
  if v_to is null then raise exception 'req_gone'; end if;
  if v_open then raise exception 'req_open'; end if;

  if exists (select 1 from public.trade_reqs where (from_hash = v_from or src = v_src)
             and created_at > now() - interval '10 seconds') then
    raise exception 'req_fast';
  end if;
  if (select count(*) from public.trade_reqs where from_hash = v_from and created_at > now() - interval '1 day') >= 20
     or (select count(*) from public.trade_reqs where src = v_src and created_at > now() - interval '1 day') >= 30 then
    raise exception 'req_many';
  end if;

  begin
    insert into public.trade_reqs (post_id, share_id, to_nick, from_hash, from_nick, from_uid, want, give, src)
    values (p_post, p_share, v_to, v_from, v_nick, v_uid, v_want, v_give, v_src)
    returning id into v_id;
  exception when unique_violation then
    raise exception 'req_dup';
  end;

  delete from public.trade_reqs where created_at < now() - interval '14 days';
  return v_id;
end $$;

-- 받은 요청: 비밀번호가 맞는 내 글 + 열쇠가 맞는 내 공개로 온 것. 보낸 요청: 이 기기 열쇠로 보낸 것. 최근 7일만.
-- UID 는 수락된 요청에서만 내준다.
create or replace function public.req_box(
  p_dev text, p_posts bigint[], p_pws text[], p_share_key text)
returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  v_ok   bigint[] := '{}';
  v_sid  bigint;
  v_from text;
  i      int;
begin
  if coalesce(array_length(p_posts, 1), 0) > 20 then raise exception 'req_many_posts'; end if;
  for i in 1 .. coalesce(array_length(p_posts, 1), 0) loop
    if public._post_owner(p_posts[i], p_pws[i]) then v_ok := v_ok || p_posts[i]; end if;
  end loop;
  if p_share_key is not null and char_length(p_share_key) >= 32 then
    select share_id into v_sid from public.card_share_keys where key_hash = public._sha(p_share_key);
  end if;
  if p_dev is not null and char_length(p_dev) >= 32 then v_from := public._sha(p_dev); end if;

  return jsonb_build_object(
    'posts', to_jsonb(v_ok),
    'share', v_sid,
    'in', coalesce((
      select jsonb_agg(jsonb_build_object(
               'id', r.id, 'post', r.post_id, 'share', r.share_id, 'nick', r.from_nick,
               'uid', case when r.status = 1 then r.from_uid end,
               'want', r.want, 'give', r.give, 'status', r.status, 'at', r.created_at)
             order by r.created_at desc)
        from public.trade_reqs r
       where r.created_at > now() - interval '7 days' and r.status <> 3
         and (r.post_id = any(v_ok) or (v_sid is not null and r.share_id = v_sid))), '[]'::jsonb),
    'out', coalesce((
      select jsonb_agg(jsonb_build_object(
               'id', r.id, 'post', r.post_id, 'share', r.share_id, 'nick', r.to_nick,
               'uid', case when r.status = 1 then r.to_uid end,
               'want', r.want, 'give', r.give, 'status', r.status, 'at', r.created_at)
             order by r.created_at desc)
        from public.trade_reqs r
       where v_from is not null and r.from_hash = v_from and r.status <> 3
         and r.created_at > now() - interval '7 days'), '[]'::jsonb));
end $$;

create or replace function public.req_answer(p_id bigint, p_ok boolean, p_pw text, p_share_key text)
returns boolean
language plpgsql security definer set search_path = '' as $$
declare
  r     public.trade_reqs%rowtype;
  v_uid text;
begin
  select * into r from public.trade_reqs where id = p_id;
  if not found or r.status <> 0 then return false; end if;
  if r.post_id is not null then
    if not public._post_owner(r.post_id, p_pw) then return false; end if;
    select uid into v_uid from public.trade_secrets where post_id = r.post_id;
  elsif r.share_id is not null then
    if p_share_key is null then return false; end if;
    select uid into v_uid from public.card_share_keys
     where share_id = r.share_id and key_hash = public._sha(p_share_key);
    if not found then return false; end if;
  else
    return false;
  end if;
  update public.trade_reqs
     set status = case when coalesce(p_ok, false) then 1 else 2 end,
         to_uid = case when coalesce(p_ok, false) then v_uid end,
         answered_at = now()
   where id = p_id;
  return true;
end $$;

create or replace function public.req_cancel(p_dev text, p_id bigint)
returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  if p_dev is null then return false; end if;
  -- 지우지 않고 취소 표시만 한다: 지우면 보내기·취소를 되풀이해 하루 요청 수 제한을 피할 수 있어서
  update public.trade_reqs set status = 3, answered_at = now()
   where id = p_id and from_hash = public._sha(p_dev) and status = 0;
  return found;
end $$;

-- ---------- 5) 실행 권한 ----------
revoke execute on function
  public.post_trade2(int, text, text, text, int[], int[], text, boolean),
  public.edit_trade2(bigint, text, text, text, text, int[], int[], boolean),
  public.share_upsert2(text, int, text, text, int[], int[], boolean),
  public.post_trade(int, text, text, text, int[], int[], text),
  public.edit_trade(bigint, text, text, text, text, int[], int[]),
  public.share_upsert(text, int, text, text, int[], int[]),
  public.req_send(text, bigint, bigint, text, text, int[], int[]),
  public.req_box(text, bigint[], text[], text),
  public.req_answer(bigint, boolean, text, text),
  public.req_cancel(text, bigint)
  from public;
grant execute on function
  public.post_trade2(int, text, text, text, int[], int[], text, boolean),
  public.edit_trade2(bigint, text, text, text, text, int[], int[], boolean),
  public.share_upsert2(text, int, text, text, int[], int[], boolean),
  public.post_trade(int, text, text, text, int[], int[], text),
  public.edit_trade(bigint, text, text, text, text, int[], int[]),
  public.share_upsert(text, int, text, text, int[], int[]),
  public.req_send(text, bigint, bigint, text, text, int[], int[]),
  public.req_box(text, bigint[], text[], text),
  public.req_answer(bigint, boolean, text, text),
  public.req_cancel(text, bigint)
  to anon, authenticated;

notify pgrst, 'reload schema';
