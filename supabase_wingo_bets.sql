-- Raja Game Wingo points betting migration
-- Run once in Supabase SQL Editor. These are in-app points only, not cash.

create table if not exists public.wingo_bets (
  id uuid primary key default gen_random_uuid(),
  period text not null references public.wingo_rounds(period) on delete cascade,
  user_id uuid not null references public.game_users(id) on delete cascade,
  bet_type text not null check (bet_type in ('color','number','size')),
  selection text not null,
  amount bigint not null check (amount > 0),
  status text not null default 'pending' check (status in ('pending','won','lost')),
  payout bigint not null default 0,
  created_at timestamptz not null default now(),
  settled_at timestamptz
);

create index if not exists idx_wingo_bets_period_user
  on public.wingo_bets(period, user_id);

alter table public.wingo_bets
  drop constraint if exists wingo_bets_bet_type_check;
alter table public.wingo_bets
  add constraint wingo_bets_bet_type_check
  check (bet_type in ('color','number','size'));

create or replace function public.place_wingo_bet(
  p_user_id uuid,
  p_period text,
  p_bet_type text,
  p_selection text,
  p_amount bigint
) returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  r public.wingo_rounds%rowtype;
  u public.game_users%rowtype;
  b public.wingo_bets%rowtype;
begin
  if p_amount is null or p_amount < 1 or p_amount > 1000000 then
    raise exception 'Invalid bet amount';
  end if;
  if p_bet_type not in ('color','number','size') then
    raise exception 'Invalid bet type';
  end if;
  if p_bet_type = 'color' and p_selection not in ('red','green','violet') then
    raise exception 'Invalid color';
  end if;
  if p_bet_type = 'number' and (p_selection !~ '^[0-9]

  select * into r from public.wingo_rounds where period = p_period for update;
  if not found or r.completed or now() < r.starts_at or now() >= r.ends_at then
    raise exception 'Betting is closed for this period';
  end if;

  select * into u from public.game_users where id = p_user_id for update;
  if not found then raise exception 'Account not found'; end if;
  if coalesce(u.points,0) < p_amount then raise exception 'Not enough points'; end if;

  update public.game_users set points = points - p_amount where id = p_user_id;

  insert into public.point_transactions(user_id,delta,type,description)
  values (p_user_id, -p_amount, 'wingo_bet', 'Wingo bet · ' || p_selection || ' · ' || p_period);

  insert into public.wingo_bets(period,user_id,bet_type,selection,amount)
  values (p_period,p_user_id,p_bet_type,p_selection,p_amount)
  returning * into b;

  return jsonb_build_object('id',b.id,'period',b.period,'amount',b.amount,'status',b.status);
end;
$$;

create or replace function public.settle_wingo_bets(
  p_period text,
  p_result_number integer
) returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  b record;
  result_color text;
  result_size text;
  paid integer := 0;
  payout_amount bigint;
begin
  if p_result_number < 0 or p_result_number > 9 then
    raise exception 'Invalid result number';
  end if;

  -- Wingo mapping: 0=violet, 5=violet; even 2/4/6/8=red; odd 1/3/7/9=green.
  result_color := case
    when p_result_number in (0,5) then 'violet'
    when p_result_number in (2,4,6,8) then 'red'
    else 'green'
  end;
  result_size := case when p_result_number >= 5 then 'big' else 'small' end;

  for b in
    select * from public.wingo_bets
    where period = p_period and status = 'pending'
    for update
  loop
    if (b.bet_type = 'number' and b.selection = p_result_number::text)
       or (b.bet_type = 'color' and b.selection = result_color)
       or (b.bet_type = 'size' and b.selection = result_size) then
      payout_amount := b.amount * 2;
      update public.game_users set points = points + payout_amount where id = b.user_id;
      update public.wingo_bets
        set status='won', payout=payout_amount, settled_at=now()
        where id=b.id;
      insert into public.point_transactions(user_id,delta,type,description)
        values (b.user_id,payout_amount,'wingo_win','Wingo win · ' || p_period);
    else
      update public.wingo_bets set status='lost', payout=0, settled_at=now()
        where id=b.id;
    end if;
    paid := paid + 1;
  end loop;
  return paid;
end;
$$;

revoke all on function public.place_wingo_bet(uuid,text,text,text,bigint) from public, anon, authenticated;
revoke all on function public.settle_wingo_bets(text,integer) from public, anon, authenticated;
grant execute on function public.place_wingo_bet(uuid,text,text,text,bigint) to service_role;
grant execute on function public.settle_wingo_bets(text,integer) to service_role;
) then
    raise exception 'Choose a number from 0 to 9';
  end if;
  if p_bet_type = 'size' and p_selection not in ('big','small') then
    raise exception 'Choose Big or Small';
  end if;

  select * into r from public.wingo_rounds where period = p_period for update;
  if not found or r.completed or now() < r.starts_at or now() >= r.ends_at then
    raise exception 'Betting is closed for this period';
  end if;

  select * into u from public.game_users where id = p_user_id for update;
  if not found then raise exception 'Account not found'; end if;
  if coalesce(u.points,0) < p_amount then raise exception 'Not enough points'; end if;

  update public.game_users set points = points - p_amount where id = p_user_id;

  insert into public.point_transactions(user_id,delta,type,description)
  values (p_user_id, -p_amount, 'wingo_bet', 'Wingo bet · ' || p_selection || ' · ' || p_period);

  insert into public.wingo_bets(period,user_id,bet_type,selection,amount)
  values (p_period,p_user_id,p_bet_type,p_selection,p_amount)
  returning * into b;

  return jsonb_build_object('id',b.id,'period',b.period,'amount',b.amount,'status',b.status);
end;
$$;

create or replace function public.settle_wingo_bets(
  p_period text,
  p_result_number integer
) returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  b record;
  result_color text;
  paid integer := 0;
  payout_amount bigint;
begin
  if p_result_number < 0 or p_result_number > 9 then
    raise exception 'Invalid result number';
  end if;

  -- Wingo mapping: 0=violet, 5=violet; even 2/4/6/8=red; odd 1/3/7/9=green.
  result_color := case
    when p_result_number in (0,5) then 'violet'
    when p_result_number in (2,4,6,8) then 'red'
    else 'green'
  end;

  for b in
    select * from public.wingo_bets
    where period = p_period and status = 'pending'
    for update
  loop
    if (b.bet_type = 'number' and b.selection = p_result_number::text)
       or (b.bet_type = 'color' and b.selection = result_color) then
      payout_amount := b.amount * 2;
      update public.game_users set points = points + payout_amount where id = b.user_id;
      update public.wingo_bets
        set status='won', payout=payout_amount, settled_at=now()
        where id=b.id;
      insert into public.point_transactions(user_id,delta,type,description)
        values (b.user_id,payout_amount,'wingo_win','Wingo win · ' || p_period);
    else
      update public.wingo_bets set status='lost', payout=0, settled_at=now()
        where id=b.id;
    end if;
    paid := paid + 1;
  end loop;
  return paid;
end;
$$;

revoke all on function public.place_wingo_bet(uuid,text,text,text,bigint) from public, anon, authenticated;
revoke all on function public.settle_wingo_bets(text,integer) from public, anon, authenticated;
grant execute on function public.place_wingo_bet(uuid,text,text,text,bigint) to service_role;
grant execute on function public.settle_wingo_bets(text,integer) to service_role;
