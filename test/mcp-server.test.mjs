import test from "node:test";
import assert from "node:assert/strict";
import { createMcpHandler } from "../src/mcp-server.mjs";

test("MCP initialize, tools/list, and pg_guard_inspect round-trip", async () => {
  const handle = createMcpHandler({ dryRun: true });

  const init = await handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  assert.equal(init.result.serverInfo.name, "pg-readonly-guard-mcp");

  const list = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  const names = list.result.tools.map((t) => t.name);
  assert.deepEqual(names, ["pg_guard_inspect", "pg_query_readonly", "pg_explain_readonly", "pg_schema_overview"]);

  const ok = await handle({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "pg_guard_inspect", arguments: { sql: "SELECT now();" } },
  });
  assert.equal(ok.result.isError, false);
  assert.equal(JSON.parse(ok.result.content[0].text).allowed, true);

  const blocked = await handle({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: {
      name: "pg_query_readonly",
      arguments: { sql: "WITH x AS (DELETE FROM users RETURNING *) SELECT * FROM x;" },
    },
  });
  assert.equal(blocked.result.isError, true);
  assert.equal(JSON.parse(blocked.result.content[0].text).ruleId, "FORBIDDEN_KEYWORD");
});

test("MCP pg_query_readonly passes validated query to executor and redacts output", async () => {
  const captured = [];
  const handle = createMcpHandler({
    executor: async (sql, opts) => {
      captured.push({ sql, opts });
      return {
        columns: ["id", "password_hash"],
        rows: [
          { id: 1, password_hash: "hash_a" },
          { id: 2, password_hash: "hash_b" },
        ],
      };
    },
    maxRows: 1,
    statementTimeoutMs: 3000,
  });

  const resp = await handle({
    jsonrpc: "2.0",
    id: 10,
    method: "tools/call",
    params: { name: "pg_query_readonly", arguments: { sql: "SELECT id, password_hash FROM users" } },
  });
  assert.equal(resp.result.isError, false);
  const body = JSON.parse(resp.result.content[0].text);
  assert.equal(body.rowCount, 1);
  assert.equal(body.truncated, true);
  assert.equal(body.rows[0].password_hash, "[REDACTED_COLUMN]");
  assert.equal(captured[0].opts.statementTimeoutMs, 3000);
});
