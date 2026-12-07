-- Production Least-Privilege PostgreSQL Read-Only Role Setup for AI Coding Agents
-- Run as a database superuser or schema owner, replacing <TARGET_DB> and <STRONG_PASSWORD>.

-- 1. Create dedicated login role with zero administrative privileges
CREATE ROLE ai_agent_ro
  LOGIN
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOINHERIT
  NOREPLICATION
  CONNECTION LIMIT 5
  PASSWORD '<STRONG_PASSWORD>';

-- 2. Enforce session-level read-only transactions and strict resource timeouts
ALTER ROLE ai_agent_ro SET default_transaction_read_only = on;
ALTER ROLE ai_agent_ro SET statement_timeout = '5s';
ALTER ROLE ai_agent_ro SET lock_timeout = '1500ms';
ALTER ROLE ai_agent_ro SET idle_in_transaction_session_timeout = '10s';
ALTER ROLE ai_agent_ro SET temp_file_limit = '64MB';

-- 3. Prevent untrusted object creation in public schema (PostgreSQL 14 and earlier default)
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- 4. Grant explicit least-privilege read access to approved schemas/tables only
GRANT CONNECT ON DATABASE "<TARGET_DB>" TO ai_agent_ro;
GRANT USAGE ON SCHEMA public TO ai_agent_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO ai_agent_ro;

-- Optional: grant SELECT on future tables created by app_migrator
-- ALTER DEFAULT PRIVILEGES FOR ROLE app_migrator IN SCHEMA public
--   GRANT SELECT ON TABLES TO ai_agent_ro;

-- 5. Optional: column-level exclusion for tables holding credentials or PII
-- REVOKE SELECT ON TABLE public.users FROM ai_agent_ro;
-- GRANT SELECT (id, created_at, plan_tier, country_code) ON TABLE public.users TO ai_agent_ro;

-- 6. Verification query (should raise SQLSTATE 25006: cannot execute CREATE TABLE in a read-only transaction)
-- SET ROLE ai_agent_ro;
-- CREATE TEMP TABLE probe(id int);
