-- Run this once in Supabase Dashboard > SQL Editor before starting the app.
-- Browser users cannot read these tables; the Express server uses its service-role key.

create table if not exists public.lecturers (
  id uuid primary key,
  name text not null,
  email text not null unique,
  password_hash text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.administrators (
  id uuid primary key,
  name text not null,
  email text not null unique,
  password_hash text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.students (
  id uuid primary key,
  matric_no text not null unique,
  name text not null,
  email text not null unique,
  password_hash text not null,
  device_id_hash text,
  device_bound_at timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.courses (
  id uuid primary key,
  code text not null,
  title text not null,
  lecturer_id uuid not null references public.lecturers(id) on delete cascade
);

create table if not exists public.sessions (
  id uuid primary key,
  course_id uuid not null references public.courses(id) on delete cascade,
  lecturer_id uuid not null references public.lecturers(id) on delete cascade,
  status text not null default 'active' check (status in ('active', 'ended')),
  current_token text,
  token_expires_at bigint,
  started_at timestamptz not null default now(),
  ended_at timestamptz
);

create table if not exists public.attendance_records (
  id uuid primary key,
  session_id uuid not null references public.sessions(id) on delete cascade,
  student_id uuid not null references public.students(id) on delete cascade,
  method text not null default 'qr_device_bind',
  device_id_hash text,
  status text not null default 'present' check (status in ('present', 'flagged')),
  flag_reason text,
  checked_in_at timestamptz not null default now(),
  unique (session_id, student_id)
);

create table if not exists public.audit_log (
  id uuid primary key,
  actor_id uuid,
  actor_role text,
  action text not null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists courses_lecturer_id_idx on public.courses (lecturer_id);
create index if not exists sessions_lecturer_id_idx on public.sessions (lecturer_id);
create index if not exists sessions_course_id_idx on public.sessions (course_id);
create index if not exists attendance_records_session_id_idx on public.attendance_records (session_id);
create index if not exists attendance_records_student_id_idx on public.attendance_records (student_id);

alter table public.lecturers enable row level security;
alter table public.administrators enable row level security;
alter table public.students enable row level security;
alter table public.courses enable row level security;
alter table public.sessions enable row level security;
alter table public.attendance_records enable row level security;
alter table public.audit_log enable row level security;
