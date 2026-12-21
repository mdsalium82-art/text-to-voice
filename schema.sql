-- User / plan / payment tables for Supabase (Postgres) free project.
-- Login itself: use Supabase Auth (email + password, Google login optional).
-- Passwords are NEVER stored in these tables; Supabase Auth handles them.

create table if not exists profiles (
  id uuid primary key,                 -- Supabase Auth user id
  email text not null,
  plan text not null default 'free',   -- free | unlimited
  plan_until timestamptz,              -- unlimited expiry date
  chars_used_today int not null default 0,
  usage_date date not null default current_date,
  created_at timestamptz not null default now()
);

create table if not exists payments (
  id bigint generated always as identity primary key,
  user_id uuid references profiles(id),
  razorpay_payment_id text unique,
  razorpay_order_id text,
  amount_paise int not null,           -- 9900 = Rs 99
  status text not null,                -- captured | failed | refunded
  created_at timestamptz not null default now()
);

create table if not exists creations (
  id bigint generated always as identity primary key,
  user_id uuid references profiles(id),
  voice text not null,
  chars int not null,
  created_at timestamptz not null default now()
);
-- Audio files: keep in Supabase Storage (1 GB free) only if you want
-- "My Creations" playback later; otherwise let users download MP3 directly.
