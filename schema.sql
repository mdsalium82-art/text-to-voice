-- AI Voice accounts / OTP / plan / payment tables for Supabase Postgres.
-- Run this once in Supabase -> SQL Editor.
--
-- Account flow (SANTO's decision, 2026-12-21):
--   Sign up: email -> 6-digit OTP by email -> user sets a password.
--   Later login: email + password. Forgot password: OTP -> new password.
--   Continue with Google also creates/links the same app_users row.
-- Passwords are stored ONLY as salted scrypt hashes made by server.py.
-- OTP codes are stored ONLY as HMAC hashes. Plain passwords/codes: never.
-- The browser never talks to these tables. Only server.py does, with the
-- Supabase service-role key kept in Render environment variables.

create extension if not exists pgcrypto;

create table if not exists app_users (
  id uuid primary key default gen_random_uuid(),
  email text not null unique,            -- always saved lower-case by server
  name text,
  picture text,
  password_hash text,                    -- scrypt hash; null = Google-only
  google_sub text unique,                -- Google account id, if linked
  provider text not null default 'email',-- email | google | email+google
  plan text not null default 'free',     -- free | starter | unlimited
  plan_started_at timestamptz,           -- when the paid plan was taken
  plan_until timestamptz,                -- paid plan expiry (30 days)
  chars_limit int,                       -- 20000 free/day; 50000 starter/month; null unlimited
  chars_used_today int not null default 0, -- legacy/owner display counter
  usage_date date not null default current_date,
  free_chars_used int not null default 0, -- Free use in current 24h window
  free_usage_window_started_at timestamptz, -- Free 20,000/day window start
  disabled boolean not null default false, -- owner can switch account off
  disabled_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  last_login_at timestamptz,
  constraint app_users_email_lower check (email = lower(email)),
  constraint app_users_plan_check
    check (plan in ('free', 'starter', 'unlimited'))
);

-- Migration for an existing app_users table (safe to run again):
alter table app_users add column if not exists disabled boolean not null default false;
alter table app_users add column if not exists disabled_at timestamptz;
alter table app_users add column if not exists plan_started_at timestamptz;
alter table app_users add column if not exists free_chars_used int not null default 0;
alter table app_users add column if not exists free_usage_window_started_at timestamptz;
-- Existing Free rows get the new 20,000/day limit and a fresh window.
update app_users
set chars_limit = 20000,
    free_chars_used = 0,
    free_usage_window_started_at = null,
    chars_used_today = 0,
    usage_date = current_date
where plan = 'free'
  and (chars_limit is null or chars_limit <> 20000);

create table if not exists app_settings (
  key text primary key,                  -- e.g. sarvam_enabled
  value text not null,                   -- 'true' / 'false' for switches
  updated_at timestamptz not null default now()
);
-- Owner Dashboard Sarvam Official Voice On/Off switch lives here, so it
-- survives restarts and deploys. Default (no row) = ON when key is set.

create table if not exists auth_otps (
  id uuid primary key default gen_random_uuid(),
  email text not null,
  purpose text not null,                 -- signup | reset
  code_hash text not null,               -- HMAC hash only, never the code
  expires_at timestamptz not null,       -- 5 minutes after sending
  attempts int not null default 0,       -- max 5 wrong tries
  last_sent_at timestamptz not null default now(),
  consumed_at timestamptz,               -- set when used/expired/replaced
  created_at timestamptz not null default now(),
  constraint auth_otps_purpose_check check (purpose in ('signup', 'reset'))
);

create index if not exists auth_otps_lookup_idx
  on auth_otps (email, purpose, created_at desc)
  where consumed_at is null;

create table if not exists payments (
  id bigint generated always as identity primary key,
  user_id uuid references app_users(id) on delete set null,
  provider text not null default 'paypal', -- paypal | upi | razorpay
  provider_txn_id text unique,           -- PayPal txn_id / UPI UTR
  buyer_email text,
  account_email text,                    -- AI Voice login email that paid
  razorpay_payment_id text unique,
  razorpay_order_id text,
  amount_paise int,                      -- UPI/Razorpay amount in paise
  amount_usd numeric(10,2),              -- PayPal: 10.00 starter / 20.00 unlimited
  amount_inr numeric(10,2),              -- UPI: 800 starter / 1500 unlimited
  plan text,                             -- starter | unlimited
  status text not null,                  -- completed | captured | failed | refunded
  created_at timestamptz not null default now()
);

create table if not exists creations (
  id bigint generated always as identity primary key,
  user_id uuid references app_users(id) on delete cascade,
  voice text not null,
  chars int not null,
  created_at timestamptz not null default now()
);
-- My Voice / History audio still lives in the user's browser (IndexedDB).
-- This table is only the foundation if server-side history is added later.

-- Lock the tables down: no browser/anon access at all. The server's
-- service-role key bypasses RLS; anon/authenticated keys get nothing.
alter table app_users enable row level security;
alter table app_settings enable row level security;
alter table auth_otps enable row level security;
alter table payments enable row level security;
alter table creations enable row level security;

revoke all on app_users, app_settings, auth_otps, payments, creations from anon;
revoke all on app_users, app_settings, auth_otps, payments, creations from authenticated;

-- RLS bypass is not a table grant. New Supabase projects may not grant
-- these SQL-created tables to service_role automatically, and PostgREST
-- then rejects even the sb_secret_/service-role server key. Grant only
-- the server role; anon/authenticated above stay locked out.
grant usage on schema public to service_role;
grant all on app_users, app_settings, auth_otps, payments, creations to service_role;
grant usage, select on all sequences in schema public to service_role;
