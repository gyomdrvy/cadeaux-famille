-- À exécuter une seule fois dans un nouveau projet Supabase.
begin;
create table public.households (id uuid primary key default gen_random_uuid(), name text not null);
create table public.members (household_id uuid references public.households on delete cascade, user_id uuid references auth.users on delete cascade, primary key(household_id,user_id));
create function public.is_member(h uuid) returns boolean language sql stable security definer set search_path = '' as $$ select exists(select 1 from public.members where household_id=h and user_id=auth.uid()) $$;
revoke all on function public.is_member(uuid) from public;
grant execute on function public.is_member(uuid) to authenticated;
create table public.records (
 id uuid primary key default gen_random_uuid(),
 household_id uuid not null references public.households on delete cascade,
 owner_id uuid not null default auth.uid() references auth.users,
 kind text not null check(kind in ('person','event','gift','budget')),
 visibility text not null default 'private' check(visibility in ('shared','private','pin')),
 data jsonb not null default '{}'::jsonb,
 updated_at timestamptz not null default now()
);
alter table public.households enable row level security;
alter table public.members enable row level security;
alter table public.records enable row level security;
create policy household_read on public.households for select to authenticated using(public.is_member(id));
create policy member_read on public.members for select to authenticated using(user_id=auth.uid());
create policy record_read on public.records for select to authenticated using(public.is_member(household_id) and (visibility='shared' or owner_id=auth.uid()));
create policy record_insert on public.records for insert to authenticated with check(public.is_member(household_id) and owner_id=auth.uid());
create policy record_update on public.records for update to authenticated using(public.is_member(household_id) and (visibility='shared' or owner_id=auth.uid())) with check(public.is_member(household_id) and (visibility='shared' or owner_id=auth.uid()));
create policy record_delete on public.records for delete to authenticated using(public.is_member(household_id) and (visibility='shared' or owner_id=auth.uid()));
-- Empêcher le transfert de propriété ou de foyer et la privatisation par un autre membre.
create function public.guard_record() returns trigger language plpgsql set search_path='' as $$
begin
 if new.owner_id <> old.owner_id or new.household_id <> old.household_id or new.kind <> old.kind then raise exception 'Immutable fields'; end if;
 if new.visibility <> old.visibility and old.owner_id <> auth.uid() then raise exception 'Owner only'; end if;
 new.updated_at=now(); return new;
end $$;
create trigger guard_record before update on public.records for each row execute function public.guard_record();
commit;
-- Les comptes et leur foyer doivent être provisionnés par un administrateur.
-- Le PIN est une protection d'interface supplémentaire, pas une règle RLS.
-- Les cadeaux privés et leurs métadonnées doivent rester dans des enregistrements privés.
