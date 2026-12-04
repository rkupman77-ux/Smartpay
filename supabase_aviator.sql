-- RAJA GAME Aviator shared points betting migration
-- Run once in Supabase SQL Editor. Points are in-app points only.

create table if not exists public.aviator_rounds (
  id uuid primary key default gen_random_uuid(),
  status text not null default 'betting' check (status in ('betting','flying','crashed')),
  starts_at timestamptz not null,
  crash_at timestamptz not null,
  crash_multiplier numeric(8,2) not null check (crash_multiplier >= 1.00),
  created_at timestamptz not null default now(),
  crashed_at timestamptz
);

create unique index if not exists aviator_one_active_round
  on public.aviator_rounds ((true))
  where status in ('betting','flying');

create table if not exists public.aviator_bets (
  id uuid primary key default gen_random_uuid(),
  round_id uuid not null references public.aviator_rounds(id) on delete cascade,
  user_id uuid not null references public.game_users(id) on delete cascade,
  amount bigint not null check (amount > 0 and amount <= 1000000),
  status text not null default 'pending' check (status in ('pending','won','lost')),
  cashout_multiplier numeric(8,2),
  payout bigint not null default 0,
  created_at timestamptz not null default now(),
  settled_at timestamptz
);

create index if not exists idx_aviator_bets_user_created
  on public.aviator_bets(user_id, created_at desc);
create index if not exists idx_aviator_bets_round_status
  on public.aviator_bets(round_id, status);

alter table public.aviator_rounds enable row level security;
alter table public.aviator_bets enable row level security;

create or replace function public.aviator_place_bet(
  p_user_id uuid, p_round_id uuid, p_amount bigint
) returns jsonb
language plpgsql security definer set search_path = public
as $$
declare
  r public.aviator_rounds%rowtype;
  u public.game_users%rowtype;
  b public.aviator_bets%rowtype;
begin
  if p_amount is null or p_amount < 1 or p_amount > 1000000 then
    raise exception 'Enter a valid bet amount';
  end if;

  select * into r from public.aviator_rounds where id=p_round_id for update;
  if not found or r.status <> 'betting' or now() >= r.starts_at then
    raise exception 'Betting is closed for this round';
  end if;

  select * into u from public.game_users where id=p_user_id for update;
  if not found then raise exception 'Account not found'; end if;
  if coalesce(u.points,0) < p_amount then raise exception 'Not enough points'; end if;

  if exists(select 1 from public.aviator_bets where round_id=p_round_id and user_id=p_user_id and status='pending') then
    raise exception 'You already have an active bet in this round';
  end if;

  update public.game_users set points=points-p_amount where id=p_user_id;
  insert into public.point_transactions(user_id,delta,type,description)
    values(p_user_id,-p_amount,'aviator_bet','Aviator bet');
  insert into public.aviator_bets(round_id,user_id,amount)
    values(p_round_id,p_user_id,p_amount) returning * into b;

  return jsonb_build_object('id',b.id,'amount',b.amount,'status',b.status);
end;
$$;

create or replace function public.aviator_cashout(
  p_user_id uuid, p_bet_id uuid
) returns jsonb
language plpgsql security definer set search_path = public
as $$
declare
  b public.aviator_bets%rowtype;
  r public.aviator_rounds%rowtype;
  mult numeric(8,2);
  paid bigint;
begin
  -- Lock the round before the bet, matching crash settlement lock order.
  select * into b from public.aviator_bets where id=p_bet_id and user_id=p_user_id;
  if not found then raise exception 'No active bet to cash out'; end if;
  select * into r from public.aviator_rounds where id=b.round_id for update;
  if not found or r.status <> 'flying' or now() >= r.crash_at or now() < r.starts_at then
    raise exception 'Too late — the plane has crashed or has not taken off';
  end if;
  select * into b from public.aviator_bets where id=p_bet_id and user_id=p_user_id for update;
  if not found or b.status <> 'pending' then raise exception 'No active bet to cash out'; end if;

  mult := round((1 + 0.42 * extract(epoch from (now()-r.starts_at)) +
    0.055 * power(extract(epoch from (now()-r.starts_at)),2))::numeric, 2);
  mult := least(mult, r.crash_multiplier);
  paid := floor(b.amount * mult);

  update public.game_users set points=points+paid where id=p_user_id;
  update public.aviator_bets set status='won',cashout_multiplier=mult,payout=paid,settled_at=now()
    where id=b.id;
  insert into public.point_transactions(user_id,delta,type,description)
    values(p_user_id,paid,'aviator_win','Aviator cash out · ' || mult || 'x');

  return jsonb_build_object('status','won','multiplier',mult,'payout',paid);
end;
$$;

create or replace function public.aviator_crash_round(p_round_id uuid)
returns integer
language plpgsql security definer set search_path = public
as $$
declare
  r public.aviator_rounds%rowtype;
  changed integer := 0;
begin
  select * into r from public.aviator_rounds where id=p_round_id for update;
  if not found or r.status='crashed' or now() < r.crash_at then return 0; end if;

  update public.aviator_bets set status='lost',payout=0,settled_at=now()
    where round_id=p_round_id and status='pending';
  get diagnostics changed = row_count;
  update public.aviator_rounds set status='crashed',crashed_at=now() where id=p_round_id;
  return changed;
end;
$$;

revoke all on function public.aviator_place_bet(uuid,uuid,bigint) from public,anon,authenticated;
revoke all on function public.aviator_cashout(uuid,uuid) from public,anon,authenticated;
revoke all on function public.aviator_crash_round(uuid) from public,anon,authenticated;
grant execute on function public.aviator_place_bet(uuid,uuid,bigint) to service_role;
grant execute on function public.aviator_cashout(uuid,uuid) to service_role;
grant execute on function public.aviator_crash_round(uuid) to service_role;
