create table public.profiles (id uuid primary key, user_id uuid, name text);
alter table public.profiles enable row level security;
create policy "owner reads" on public.profiles for select using (auth.uid() = user_id);
create policy "anyone writes" on public.profiles for insert to anon with check (true);

create table notes (id bigint primary key, body text);

create table public.messages (id bigint primary key);
alter table public.messages enable row level security;

-- comment; with semicolon
create or replace function public.make_admin(uid uuid) returns void
language plpgsql security definer as $$
begin
  update profiles set name = 'admin' where id = uid;
end;
$$;
