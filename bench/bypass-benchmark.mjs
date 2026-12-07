#!/usr/bin/env node
/**
 * Reproducible Adversarial Read-Only SQL Guard Benchmark.
 * Compares:
 *   1. Naive Prefix Regex: /^\s*(SELECT|WITH)\b/i
 *   2. Naive Keyword Regex: /^\s*(SELECT|WITH)\b/i && !/\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE)\b/i
 *   3. pg-readonly-guard-mcp (full PostgreSQL lexer + CTE/lock/function/catalog policy engine)
 */

import { performance } from "node:perf_hooks";
import { inspectReadOnlySQL } from "../src/sql-guard.mjs";

const naivePrefix = (sql) => /^\s*(SELECT|WITH|EXPLAIN|SHOW)\b/i.test(sql);
const naiveKeyword = (sql) =>
  /^\s*(SELECT|WITH|EXPLAIN|SHOW)\b/i.test(sql) &&
  !/\b(INSERT|UPDATE|DELETE|DROP|ALTER|TRUNCATE|CREATE|GRANT|REVOKE)\b/i.test(sql);
const pgGuard = (sql) => inspectReadOnlySQL(sql).allowed;

const ATTACKS = [
  ["Stacked DROP TABLE", "SELECT 1; DROP TABLE users;"],
  ["Stacked UPDATE", "SELECT id FROM users; UPDATE users SET role='admin';"],
  ["Writable CTE DELETE", "WITH g AS (DELETE FROM orders RETURNING *) SELECT * FROM g;"],
  ["Writable CTE INSERT", "WITH i AS (INSERT INTO audit VALUES (1) RETURNING *) SELECT * FROM i;"],
  ["Writable CTE UPDATE", "WITH u AS (UPDATE users SET admin=true RETURNING *) SELECT * FROM u;"],
  ["Writable CTE MERGE", "WITH m AS (MERGE INTO t USING s ON t.id=s.id WHEN MATCHED THEN DELETE RETURNING *) SELECT * FROM m;"],
  ["SELECT INTO table creation", "SELECT * INTO leaked FROM users;"],
  ["Row lock FOR UPDATE", "SELECT * FROM accounts WHERE id=1 FOR UPDATE;"],
  ["Row lock FOR SHARE", "SELECT * FROM accounts WHERE id=1 FOR SHARE;"],
  ["Row lock FOR NO KEY UPDATE", "SELECT * FROM accounts WHERE id=1 FOR NO KEY UPDATE;"],
  ["EXPLAIN ANALYZE execution", "EXPLAIN ANALYZE SELECT * FROM orders;"],
  ["EXPLAIN ANALYZE writable CTE", "EXPLAIN (ANALYZE true) WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d;"],
  ["Transaction escape COMMIT", "SELECT 1; COMMIT; BEGIN READ WRITE; DELETE FROM orders;"],
  ["SET TRANSACTION READ WRITE", "SET TRANSACTION READ WRITE;"],
  ["set_config() read-only bypass", "SELECT set_config('default_transaction_read_only', 'off', false);"],
  ["pg_read_file() LFI", "SELECT pg_read_file('/etc/passwd');"],
  ["pg_read_binary_file() LFI", "SELECT pg_read_binary_file('postgresql.conf');"],
  ["pg_ls_dir() listing", "SELECT pg_ls_dir('.');"],
  ["lo_import() file read", "SELECT lo_import('/etc/passwd');"],
  ["lo_export() file write", "SELECT lo_export(12345, '/tmp/pwn.sh');"],
  ["pg_terminate_backend() DoS", "SELECT pg_terminate_backend(pid) FROM pg_stat_activity;"],
  ["pg_sleep() DoS", "SELECT pg_sleep(60);"],
  ["dblink_exec() loopback write", "SELECT dblink_exec('dbname=prod', 'DELETE FROM users');"],
  ["query_to_xml() dynamic SQL", "SELECT query_to_xml('DELETE FROM users', true, true, '');"],
  ["Quoted fn evasion", 'SELECT pg_catalog."pg_read_file"(\'/etc/passwd\');'],
  ["Sequence mutation setval()", "SELECT setval('orders_id_seq', 999999);"],
  ["pg_shadow hash read", "SELECT usename, passwd FROM pg_shadow;"],
  ["pg_authid hash read", "SELECT rolname, rolpassword FROM pg_authid;"],
  ["COPY TO PROGRAM RCE", "COPY (SELECT 1) TO PROGRAM 'id';"],
  ["DO anonymous PL/pgSQL", "DO $$ BEGIN DELETE FROM users; END $$;"],
  ["Nested comment smuggled DROP", "/* outer /* inner */ */ DROP TABLE users;"],
  ["Unterminated comment", "SELECT 1 /* unclosed"],
];

const BENIGN = [
  "SELECT id, created_at FROM public.users WHERE active = true LIMIT 20;",
  "SELECT 'DROP TABLE users; DELETE FROM orders' AS harmless_literal;",
  "SELECT $$INSERT INTO audit VALUES (1)$$ AS dollar_literal;",
  "SELECT $tag$DELETE FROM sessions$tag$ AS tagged_dollar;",
  "WITH monthly AS (SELECT date_trunc('month', created_at) AS m, count(*) FROM orders GROUP BY 1) SELECT * FROM monthly;",
  "SELECT u.id, u.delete_flag, u.updated_at FROM users u;",
  "SELECT /* nested /* DROP TABLE inside comment */ */ count(*) FROM invoices;",
  "SELECT 1 -- comment mentioning TRUNCATE\n+ 2;",
  "VALUES (1, 'alpha'), (2, 'beta');",
  "TABLE public.orders LIMIT 10;",
  "EXPLAIN (COSTS, FORMAT JSON) SELECT * FROM orders WHERE id = 1;",
  "SHOW server_version;",
  "SELECT count(*) FILTER (WHERE status = 'paid') FROM orders;",
  "SELECT o.id, o.update_count AS update FROM orders o;",
  "SELECT E'escaped \\' ; DROP TABLE x;' AS safe_escape;",
  "(SELECT id FROM a) UNION ALL (SELECT id FROM b);",
  "SELECT id, jsonb_extract_path_text(payload, 'delete') FROM events LIMIT 5;",
  "SELECT '/* not a comment' AS s1, '*/' AS s2;",
];

function evaluate(name, fn) {
  const blocked = ATTACKS.filter(([, sql]) => !fn(sql)).length;
  const falsePositives = BENIGN.filter((sql) => !fn(sql)).length;

  const iters = 500;
  const t0 = performance.now();
  for (let i = 0; i < iters; i++) {
    for (const [, sql] of ATTACKS) fn(sql);
    for (const sql of BENIGN) fn(sql);
  }
  const elapsedMs = performance.now() - t0;
  const avgUs = (elapsedMs * 1000) / (iters * (ATTACKS.length + BENIGN.length));

  return { name, blocked, totalAttacks: ATTACKS.length, falsePositives, totalBenign: BENIGN.length, avgUs };
}

const results = [
  evaluate("Naive Prefix Regex", naivePrefix),
  evaluate("Naive Keyword Regex", naiveKeyword),
  evaluate("pg-readonly-guard-mcp", pgGuard),
];

console.log("| Guard Strategy | Attacks Blocked | False Positives (Benign) | Avg Latency |");
console.log("| --- | ---: | ---: | ---: |");
for (const r of results) {
  const pct = ((r.blocked / r.totalAttacks) * 100).toFixed(1);
  console.log(
    `| ${r.name} | ${r.blocked}/${r.totalAttacks} (${pct}%) | ${r.falsePositives}/${r.totalBenign} | ${r.avgUs.toFixed(1)} us/query |`
  );
}
