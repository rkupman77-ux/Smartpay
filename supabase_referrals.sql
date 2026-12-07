-- Raja Game referrals: optional inviter code, unique personal code, and invite tracking.
-- Run once in Supabase SQL Editor before deploying the matching server version.

alter table public.game_users
  add column if not exists referral_code text,
  add column if not exists referred_by uuid references public.game_users(id) on delete set null;

-- Give existing accounts a code so every member can invite friends.
update public.game_users
set referral_code = 'RG' || upper(substr(md5(random()::text || clock_timestamp()::text || id::text), 1, 10))
where referral_code is null;

create unique index if not exists game_users_referral_code_uidx
  on public.game_users(referral_code);

create index if not exists game_users_referred_by_idx
  on public.game_users(referred_by);

alter table public.game_users
  alter column referral_code set not null;
