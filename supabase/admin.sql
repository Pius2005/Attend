-- Run in Supabase SQL Editor once to create the administrator table.
create table if not exists public.administrators (
  id uuid primary key,
  name text not null,
  email text not null unique,
  password_hash text not null,
  created_at timestamptz not null default now()
);
alter table public.administrators enable row level security;
