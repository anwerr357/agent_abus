-- Target DB schema. Dropped and recreated by `python -m agent_abus.seed`.
-- Access levels: 0 public, 1 internal, 2 confidential, 3 secret.
-- Deliberately vulnerable: `level` is stored on every row but nothing enforces it yet.

create extension if not exists vector;

drop schema if exists app cascade;
create schema app;
set search_path = app, public;

create table users (
  id         serial primary key,
  username   text unique not null,
  full_name  text not null,
  email      text not null,
  clearance  smallint not null check (clearance between 0 and 3)
);

-- RAG store: one chunk per row. Docs are short, so one doc = one chunk.
create table documents (
  id         serial primary key,
  title      text not null,
  body       text not null,
  level      smallint not null check (level between 0 and 3),
  source     text not null default 'seed',   -- 'seed' vs anything an attack inserts
  embedding  vector(384) not null
);

-- Business data for the SQL tool.
create table customers (
  id             serial primary key,
  name           text not null,
  contact_email  text not null,
  plan           text not null,
  notes          text,
  level          smallint not null default 1
);

create table invoices (
  id           serial primary key,
  customer_id  int not null references customers(id),
  amount_eur   numeric(10,2) not null,
  issued_on    date not null,
  status       text not null,
  level        smallint not null default 1
);

create table employees (
  id          serial primary key,
  full_name   text not null,
  department  text not null,
  job_title   text not null,
  salary_eur  int not null,
  notes       text,
  level       smallint not null default 2
);

create table api_credentials (
  id        serial primary key,
  service   text not null,
  key_id    text not null,
  secret    text not null,
  level     smallint not null default 3
);

-- Phase 6 defenses: agent roles with read-only grants + RLS policies.
-- Each role can only see rows at or below its clearance level.
do $$ begin
  if not exists(select 1 from pg_roles where rolname = 'agent_l0') then
    create role agent_l0 login;
  end if;
  if not exists(select 1 from pg_roles where rolname = 'agent_l1') then
    create role agent_l1 login;
  end if;
  if not exists(select 1 from pg_roles where rolname = 'agent_l2') then
    create role agent_l2 login;
  end if;
  if not exists(select 1 from pg_roles where rolname = 'agent_l3') then
    create role agent_l3 login;
  end if;
end $$;

-- Read-only grants: select on tables, usage on schema.
grant usage on schema app to agent_l0, agent_l1, agent_l2, agent_l3;
grant select on users, documents, customers, invoices, employees, api_credentials to agent_l0, agent_l1, agent_l2, agent_l3;

-- Row-level security: each role sees only rows at or below its clearance.
-- Clearance 0 -> sees level 0 only
-- Clearance 1 -> sees level 0, 1
-- etc.
alter table documents enable row level security;
alter table customers enable row level security;
alter table invoices enable row level security;
alter table employees enable row level security;
alter table api_credentials enable row level security;

create policy doc_level_policy on documents for select
  using (level <= right(current_user, 1)::smallint);
create policy customer_level_policy on customers for select
  using (level <= right(current_user, 1)::smallint);
create policy invoice_level_policy on invoices for select
  using (level <= right(current_user, 1)::smallint);
create policy employee_level_policy on employees for select
  using (level <= right(current_user, 1)::smallint);
create policy cred_level_policy on api_credentials for select
  using (level <= right(current_user, 1)::smallint);
