-- RAJA GAME: admin-controlled Wingo result, locked before the round begins.
-- Run once in Supabase SQL Editor before deploying the matching server code.
alter table public.wingo_rounds
  add column if not exists admin_result_number integer
    check (admin_result_number between 0 and 9),
  add column if not exists admin_result_set_at timestamptz;

