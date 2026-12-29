-- 뚜까펫 카드 체크 · 게시글 고치기 (board_v1.sql 다음에 실행)
-- Supabase SQL Editor 에 전부 붙여 넣고 Run. 여러 번 실행해도 됩니다.
--
-- edit_trade(...) : 삭제 비밀번호가 맞으면 닉네임·UID·본문·카드 목록을 고친다.
--   올린 시각(created_at)은 그대로라 고쳐도 목록 맨 위로 올라가지 않고, 7일 뒤 내려가는 것도 그대로다.
--   같은 글은 10초에 한 번만 고칠 수 있다.

alter table public.trade_posts add column if not exists updated_at timestamptz;
grant select (updated_at) on public.trade_posts to anon, authenticated;

create or replace function public.edit_trade(
  p_id bigint, p_pw text, p_nick text, p_uid text, p_body text, p_need int[], p_have int[])
returns boolean
language plpgsql security definer set search_path = '' as $$
declare
  v_hash text;
  v_at   timestamptz;
  v_nick text := btrim(coalesce(p_nick, ''));
  v_uid  text := btrim(coalesce(p_uid, ''));
  v_body text := btrim(coalesce(p_body, ''));
  v_need smallint[];
  v_have smallint[];
begin
  select s.pw_hash, p.updated_at into v_hash, v_at
    from public.trade_secrets s join public.trade_posts p on p.id = s.post_id
   where s.post_id = p_id;
  if v_hash is null or p_pw is null or extensions.crypt(p_pw, v_hash) <> v_hash then
    return false;
  end if;
  if v_at is not null and v_at > now() - interval '10 seconds' then raise exception 'too_fast_edit'; end if;
  if char_length(v_nick) < 1 or char_length(v_nick) > 20 then raise exception 'bad_nick'; end if;
  if char_length(v_uid)  < 1 or char_length(v_uid)  > 30 then raise exception 'bad_uid'; end if;
  if char_length(v_body) < 1 or char_length(v_body) > 2000 then raise exception 'bad_body'; end if;
  if coalesce(array_length(p_need, 1), 0) > 300 or coalesce(array_length(p_have, 1), 0) > 300 then raise exception 'bad_cards'; end if;
  if exists (select 1 from unnest(coalesce(p_need, '{}') || coalesce(p_have, '{}')) x where x is null or x < 1 or x > 300) then
    raise exception 'bad_cards';
  end if;
  select coalesce(array_agg(distinct x::smallint order by x::smallint), '{}') into v_need from unnest(coalesce(p_need, '{}')) x;
  select coalesce(array_agg(distinct x::smallint order by x::smallint), '{}') into v_have from unnest(coalesce(p_have, '{}')) x;

  update public.trade_posts
     set nick = v_nick, uid = v_uid, body = v_body, need = v_need, have = v_have, updated_at = now()
   where id = p_id;
  return true;
end $$;

revoke execute on function public.edit_trade(bigint, text, text, text, text, int[], int[]) from public;
grant execute on function public.edit_trade(bigint, text, text, text, text, int[], int[]) to anon, authenticated;

notify pgrst, 'reload schema';
