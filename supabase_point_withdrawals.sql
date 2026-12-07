-- Raja Game point-only withdrawals.
-- Run once in Supabase SQL Editor. No UPI payment or real-money transfer is performed.

create table if not exists public.game_point_withdrawals (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.game_users(id) on delete cascade,
  points bigint not null check (points > 0),
  upi_id text not null,
  status text not null default 'deducted' check (status = 'deducted'),
  created_at timestamptz not null default now()
);

create index if not exists idx_game_point_withdrawals_user_created
  on public.game_point_withdrawals(user_id, created_at desc);

create or replace function public.submit_game_point_withdrawal(
  p_user_id uuid,
  p_points bigint,
  p_upi_id text
) returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  u public.game_users%rowtype;
  w public.game_point_withdrawals%rowtype;
begin
  if p_points is null or p_points < 1 or p_points > 1000000 then
    raise exception 'Enter a valid points amount';
  end if;
  if p_upi_id is null or length(trim(p_upi_id)) < 3 or length(trim(p_upi_id)) > 120 then
    raise exception 'Enter a valid UPI ID';
  end if;

  select * into u
  from public.game_users
  where id = p_user_id
  for update;

  if not found then
    raise exception 'Account not found';
  end if;
  if coalesce(u.points, 0) < p_points then
    raise exception 'Not enough points';
  end if;

  update public.game_users
  set points = points - p_points
  where id = p_user_id;

  insert into public.point_transactions(user_id, delta, type, description)
  values (
    p_user_id,
    -p_points,
    'point_withdrawal',
    'Withdrawal points deducted · ' || trim(p_upi_id)
  );

  insert into public.game_point_withdrawals(user_id, points, upi_id)
  values (p_user_id, p_points, trim(p_upi_id))
  returning * into w;

  return jsonb_build_object(
    'id', w.id,
    'points', w.points,
    'upi_id', w.upi_id,
    'status', w.status,
    'created_at', w.created_at,
    'remaining_points', (u.points - p_points)
  );
end;
$$;

revoke all on function public.submit_game_point_withdrawal(uuid, bigint, text)
  from public, anon, authenticated;
grant execute on function public.submit_game_point_withdrawal(uuid, bigint, text)
  to service_role;

revoke all on table public.game_point_withdrawals from public, anon, authenticated;
