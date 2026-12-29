-- 뚜까펫 카드 체크 · 내 카드 공개 v1
-- board_v1.sql 을 실행한 뒤, 이 파일을 Supabase SQL Editor 에 전부 붙여 넣고 Run. 여러 번 실행해도 됩니다.
--
-- 구조
--   card_shares     : 공개한 사람의 닉네임·UID·없는 카드·줄 수 있는 카드 (누구나 최근 14일 안에 갱신된 것을 읽음)
--   card_share_keys : 기기 열쇠(해시만)와 보낸 곳 해시 — 사이트에서 못 읽음
-- 쓰기는 함수 2개로만 합니다.
--   share_upsert(...) 기기 열쇠가 맞으면 갱신, 처음이면 새로 등록 (새 등록은 같은 곳에서 하루 5번까지)
--   share_delete(...) 기기 열쇠가 맞으면 지우기
-- 기기 열쇠는 사이트가 기기 안에서 만드는 64자리 무작위 값이라, 비밀번호처럼 느린 암호화 대신 sha256 해시로 저장합니다.

create table if not exists public.card_shares (
  id          bigint generated always as identity primary key,
  season      smallint    not null,
  nick        text        not null,
  uid         text        not null,
  need        smallint[]  not null default '{}',
  have        smallint[]  not null default '{}',
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);
create index if not exists card_shares_updated on public.card_shares (updated_at desc);

create table if not exists public.card_share_keys (
  share_id  bigint primary key references public.card_shares(id) on delete cascade,
  key_hash  text not null unique,
  src       text not null
);
create index if not exists card_share_keys_src on public.card_share_keys (src);

alter table public.card_shares     enable row level security;
alter table public.card_share_keys enable row level security;
revoke all on public.card_shares, public.card_share_keys from anon, authenticated;

grant select (id, season, nick, uid, need, have, updated_at)
  on public.card_shares to anon, authenticated;

drop policy if exists "최근 14일 공개 읽기" on public.card_shares;
create policy "최근 14일 공개 읽기" on public.card_shares
  for select to anon, authenticated
  using (updated_at > now() - interval '14 days');

create or replace function public.share_upsert(
  p_key text, p_season int, p_nick text, p_uid text, p_need int[], p_have int[])
returns bigint
language plpgsql security definer set search_path = '' as $$
declare
  v_src  text := public._trade_src();
  v_hash text;
  v_nick text := btrim(coalesce(p_nick, ''));
  v_uid  text := btrim(coalesce(p_uid, ''));
  v_need smallint[];
  v_have smallint[];
  v_id   bigint;
  v_at   timestamptz;
begin
  if p_key is null or char_length(p_key) < 32 or char_length(p_key) > 100 then raise exception 'bad_key'; end if;
  if p_season is null or p_season < 1 or p_season > 99 then raise exception 'bad_season'; end if;
  if char_length(v_nick) < 1 or char_length(v_nick) > 20 then raise exception 'bad_nick'; end if;
  if char_length(v_uid)  < 1 or char_length(v_uid)  > 30 then raise exception 'bad_uid'; end if;
  if coalesce(array_length(p_need, 1), 0) > 300 or coalesce(array_length(p_have, 1), 0) > 300 then raise exception 'bad_cards'; end if;
  if exists (select 1 from unnest(coalesce(p_need, '{}') || coalesce(p_have, '{}')) x where x is null or x < 1 or x > 300) then
    raise exception 'bad_cards';
  end if;
  select coalesce(array_agg(distinct x::smallint order by x::smallint), '{}') into v_need from unnest(coalesce(p_need, '{}')) x;
  select coalesce(array_agg(distinct x::smallint order by x::smallint), '{}') into v_have from unnest(coalesce(p_have, '{}')) x;
  v_hash := encode(extensions.digest(p_key, 'sha256'), 'hex');

  select s.id, s.updated_at into v_id, v_at
    from public.card_share_keys k join public.card_shares s on s.id = k.share_id
   where k.key_hash = v_hash;

  if v_id is not null then
    if v_at > now() - interval '3 seconds' then raise exception 'too_fast'; end if;
    update public.card_shares
       set season = p_season, nick = v_nick, uid = v_uid, need = v_need, have = v_have, updated_at = now()
     where id = v_id;
    return v_id;
  end if;

  if (select count(*) from public.card_share_keys k join public.card_shares s on s.id = k.share_id
      where k.src = v_src and s.created_at > now() - interval '1 day') >= 5 then
    raise exception 'too_many';
  end if;
  insert into public.card_shares (season, nick, uid, need, have)
  values (p_season, v_nick, v_uid, v_need, v_have)
  returning id into v_id;
  insert into public.card_share_keys (share_id, key_hash, src) values (v_id, v_hash, v_src);

  -- 30일 넘게 갱신 안 된 공개는 같이 치운다 (화면에는 14일까지만 보임)
  delete from public.card_shares where updated_at < now() - interval '30 days';
  return v_id;
end $$;

create or replace function public.share_delete(p_key text)
returns boolean
language plpgsql security definer set search_path = '' as $$
declare v_id bigint;
begin
  if p_key is null then return false; end if;
  select share_id into v_id from public.card_share_keys
   where key_hash = encode(extensions.digest(p_key, 'sha256'), 'hex');
  if v_id is null then return false; end if;
  delete from public.card_shares where id = v_id;
  return true;
end $$;

revoke execute on function public.share_upsert(text, int, text, text, int[], int[]) from public;
revoke execute on function public.share_delete(text) from public;
grant execute on function public.share_upsert(text, int, text, text, int[], int[]) to anon, authenticated;
grant execute on function public.share_delete(text) to anon, authenticated;

notify pgrst, 'reload schema';
