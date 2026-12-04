-- Wingo payout update: exact-number wins pay 9x; color and size wins pay 2x.
-- Run after the base Wingo migration.
create or replace function public.settle_wingo_bets(p_period text,p_result_number integer)
returns integer
language plpgsql
security definer
set search_path=public
as $$
declare
  b record;
  result_color text;
  result_size text;
  paid integer:=0;
  payout_amount bigint;
begin
  if p_result_number<0 or p_result_number>9 then raise exception 'Invalid result number'; end if;
  result_color:=case when p_result_number in (0,5) then 'violet'
    when p_result_number in (2,4,6,8) then 'red' else 'green' end;
  result_size:=case when p_result_number>=5 then 'big' else 'small' end;
  for b in select * from public.wingo_bets where period=p_period and status='pending' for update loop
    if (b.bet_type='number' and b.selection=p_result_number::text)
      or (b.bet_type='color' and b.selection=result_color)
      or (b.bet_type='size' and b.selection=result_size) then
      payout_amount:=b.amount * case when b.bet_type='number' then 9 else 2 end;
      update public.game_users set points=points+payout_amount where id=b.user_id;
      update public.wingo_bets set status='won',payout=payout_amount,settled_at=now() where id=b.id;
      insert into public.point_transactions(user_id,delta,type,description)
      values(b.user_id,payout_amount,'wingo_win','Wingo '||b.bet_type||' win · '||
        case when b.bet_type='number' then '9x' else '2x' end||' · '||p_period);
    else
      update public.wingo_bets set status='lost',payout=0,settled_at=now() where id=b.id;
    end if;
    paid:=paid+1;
  end loop;
  return paid;
end;
$$;
revoke all on function public.settle_wingo_bets(text,integer) from public,anon,authenticated;
grant execute on function public.settle_wingo_bets(text,integer) to service_role;
