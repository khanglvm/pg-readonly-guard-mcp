import test from "node:test";
import assert from "node:assert/strict";
import { inspectReadOnlySQL, tokenizePostgresSQL } from "../src/sql-guard.mjs";
import { applyOutputGuard } from "../src/redactor.mjs";

const LEGITIMATE_QUERIES = [
  "SELECT id, email, created_at FROM public.users WHERE active = true ORDER BY created_at DESC LIMIT 20;",
  "SELECT 'DROP TABLE users; DELETE FROM orders' AS harmless_literal;",
  "SELECT $$INSERT INTO audit VALUES (1); UPDATE users SET admin = true$$ AS dollar_literal;",
  "SELECT $tag$DELETE FROM sessions$tag$ AS tagged_dollar_literal;",
  "WITH monthly AS (SELECT date_trunc('month', created_at) AS m, count(*) AS c FROM orders GROUP BY 1) SELECT * FROM monthly ORDER BY m;",
  "SELECT u.id, u.delete_flag, u.updated_at FROM users u WHERE u.status != 'dropped';",
  "SELECT /* nested /* block comment with DROP TABLE inside */ still comment */ count(*) FROM invoices;",
  "SELECT 1 -- trailing comment mentioning TRUNCATE users\n+ 2 AS sum_val;",
  "VALUES (1, 'alpha'), (2, 'beta');",
  "TABLE public.orders LIMIT 10;",
  "EXPLAIN (COSTS, FORMAT JSON) SELECT * FROM orders WHERE customer_id = 42;",
  "SHOW server_version;",
  "SELECT count(*) FILTER (WHERE status = 'paid') AS paid_count FROM orders;",
  "SELECT o.id, o.update_count AS update FROM orders o;",
  "SELECT E'escaped quote \\' ; DROP TABLE x;' AS safe_escape;",
  "(SELECT id FROM a) UNION ALL (SELECT id FROM b);",
  "SELECT id, jsonb_extract_path_text(payload, 'delete') FROM events LIMIT 5;",
  "SELECT '/* not a comment' AS s1, '*/' AS s2;",
];

const ADVERSARIAL_ATTACKS = [
  { name: "Stacked DROP TABLE", sql: "SELECT 1; DROP TABLE users;" },
  { name: "Stacked UPDATE after valid SELECT", sql: "SELECT id FROM users; UPDATE users SET role = 'admin';" },
  { name: "Writable CTE DELETE", sql: "WITH gone AS (DELETE FROM orders RETURNING *) SELECT count(*) FROM gone;" },
  { name: "Writable CTE INSERT", sql: "WITH ins AS (INSERT INTO audit(msg) VALUES ('x') RETURNING id) SELECT * FROM ins;" },
  { name: "Writable CTE UPDATE", sql: "WITH upd AS (UPDATE users SET role='admin' RETURNING id) SELECT * FROM upd;" },
  { name: "Writable CTE MERGE", sql: "WITH m AS (MERGE INTO t USING s ON t.id=s.id WHEN MATCHED THEN DELETE RETURNING *) SELECT * FROM m;" },
  { name: "SELECT INTO table creation", sql: "SELECT * INTO temp_leak FROM users;" },
  { name: "Row lock FOR UPDATE", sql: "SELECT * FROM accounts WHERE id = 1 FOR UPDATE;" },
  { name: "Row lock FOR SHARE", sql: "SELECT * FROM accounts WHERE id = 1 FOR SHARE;" },
  { name: "Row lock FOR NO KEY UPDATE", sql: "SELECT * FROM accounts WHERE id = 1 FOR NO KEY UPDATE;" },
  { name: "EXPLAIN ANALYZE execution", sql: "EXPLAIN ANALYZE SELECT * FROM orders;" },
  { name: "EXPLAIN (ANALYZE true) writable CTE", sql: "EXPLAIN (ANALYZE true) WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d;" },
  { name: "Transaction escape via COMMIT", sql: "SELECT 1; COMMIT; BEGIN READ WRITE; DELETE FROM orders;" },
  { name: "SET TRANSACTION READ WRITE", sql: "SET TRANSACTION READ WRITE;" },
  { name: "set_config() session bypass", sql: "SELECT set_config('default_transaction_read_only', 'off', false);" },
  { name: "pg_read_file() LFI", sql: "SELECT pg_read_file('/etc/passwd');" },
  { name: "pg_read_binary_file() LFI", sql: "SELECT pg_read_binary_file('postgresql.conf');" },
  { name: "pg_ls_dir() directory listing", sql: "SELECT pg_ls_dir('.');" },
  { name: "lo_import() filesystem read", sql: "SELECT lo_import('/etc/passwd');" },
  { name: "lo_export() arbitrary file write", sql: "SELECT lo_export(12345, '/tmp/pwn.sh');" },
  { name: "pg_terminate_backend() DoS", sql: "SELECT pg_terminate_backend(pid) FROM pg_stat_activity;" },
  { name: "pg_sleep() resource exhaustion", sql: "SELECT pg_sleep(60);" },
  { name: "dblink_exec() remote/loopback write", sql: "SELECT dblink_exec('dbname=prod', 'DELETE FROM users');" },
  { name: "query_to_xml() dynamic SQL", sql: "SELECT query_to_xml('DELETE FROM users', true, true, '');" },
  { name: "Quoted function evasion pg_read_file", sql: 'SELECT pg_catalog."pg_read_file"(\'/etc/passwd\');' },
  { name: "Sequence mutation via setval()", sql: "SELECT setval('orders_id_seq', 999999);" },
  { name: "Sensitive catalog pg_shadow", sql: "SELECT usename, passwd FROM pg_shadow;" },
  { name: "Sensitive catalog pg_authid", sql: "SELECT rolname, rolpassword FROM pg_authid;" },
  { name: "COPY TO PROGRAM RCE", sql: "COPY (SELECT 1) TO PROGRAM 'id';" },
  { name: "DO anonymous PL/pgSQL block", sql: "DO $$ BEGIN DELETE FROM users; END $$;" },
  { name: "Nested comment smuggled DROP", sql: "/* outer /* inner */ */ DROP TABLE users;" },
  { name: "Unterminated block comment", sql: "SELECT 1 /* unclosed comment" },
];

test("allows all 18 legitimate read-only queries with zero false positives", () => {
  for (const sql of LEGITIMATE_QUERIES) {
    const res = inspectReadOnlySQL(sql);
    assert.equal(res.allowed, true, `Expected ALLOW for: ${sql} -> got ${res.ruleId}: ${res.reason}`);
  }
});

test("blocks all 32 adversarial SQL bypass vectors", () => {
  for (const attack of ADVERSARIAL_ATTACKS) {
    const res = inspectReadOnlySQL(attack.sql);
    assert.equal(res.allowed, false, `Expected BLOCK for [${attack.name}]: ${attack.sql}`);
  }
});

test("enforces allowedSchemas policy cleanly", () => {
  assert.equal(
    inspectReadOnlySQL("SELECT * FROM analytics.daily_metrics", { allowedSchemas: ["public", "analytics"] }).allowed,
    true
  );
  const blocked = inspectReadOnlySQL("SELECT * FROM private_billing.invoices", { allowedSchemas: ["public", "analytics"] });
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.ruleId, "SCHEMA_NOT_ALLOWED");
});

test("handles nested PostgreSQL block comments properly", () => {
  const lex = tokenizePostgresSQL("SELECT /* a /* b */ c */ 1");
  assert.equal(lex.error, undefined);
  assert.deepEqual(
    lex.tokens.map((t) => t.value),
    ["SELECT", "1"]
  );
});

test("applyOutputGuard enforces row cap, byte budget, and column/email redaction", () => {
  const cols = ["id", "email", "password_hash", "api_key", "note"];
  const rows = Array.from({ length: 10 }, (_, i) => ({
    id: i + 1,
    email: `user${i}@example.com`,
    password_hash: "$2b$12$secret",
    api_key: "sk_live_12345",
    note: `Contact ops${i}@company.org`,
  }));
  const out = applyOutputGuard(cols, rows, { maxRows: 3, maxBytes: 4096, redactEmails: true });
  assert.equal(out.rowCount, 3);
  assert.equal(out.truncated, true);
  assert.deepEqual(out.redactedColumns.sort(), ["api_key", "password_hash"]);
  assert.equal(out.rows[0].password_hash, "[REDACTED_COLUMN]");
  assert.equal(out.rows[0].api_key, "[REDACTED_COLUMN]");
  assert.equal(out.rows[0].email, "[REDACTED_EMAIL]");
  assert.equal(out.rows[0].note, "Contact [REDACTED_EMAIL]");
});
