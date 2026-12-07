/**
 * Standards-compliant MCP (Model Context Protocol 2024-11-05) stdio JSON-RPC 2.0 server
 * for defense-in-depth read-only PostgreSQL access.
 */

import readline from "node:readline";
import { inspectReadOnlySQL } from "./sql-guard.mjs";
import { applyOutputGuard } from "./redactor.mjs";
import { ReadOnlyPgClient } from "./wire-pg.mjs";

const PROTOCOL_VERSION = "2024-11-05";
const SERVER_INFO = {
  name: "pg-readonly-guard-mcp",
  version: "1.0.0",
};

const TOOLS = [
  {
    name: "pg_guard_inspect",
    description:
      "Statically inspect a PostgreSQL SQL query through the lexical, multi-statement, writable-CTE, lock-clause, catalog, and dangerous-function read-only guardrail without touching the database.",
    inputSchema: {
      type: "object",
      properties: {
        sql: { type: "string", description: "SQL statement to inspect." },
      },
      required: ["sql"],
    },
  },
  {
    name: "pg_query_readonly",
    description:
      "Execute a read-only PostgreSQL SELECT/WITH/VALUES/TABLE query through all 5 guardrail layers: static SQL lexer, READ ONLY transaction envelope, statement/lock timeout, row/byte budget, and sensitive-column redaction.",
    inputSchema: {
      type: "object",
      properties: {
        sql: { type: "string", description: "Single read-only SQL query." },
        maxRows: { type: "integer", description: "Optional row cap override (1..500)." },
      },
      required: ["sql"],
    },
  },
  {
    name: "pg_explain_readonly",
    description:
      "Run EXPLAIN (COSTS, FORMAT JSON) on a validated read-only query without executing it (EXPLAIN ANALYZE is blocked by default).",
    inputSchema: {
      type: "object",
      properties: {
        sql: { type: "string", description: "Read-only SELECT/WITH query to explain." },
      },
      required: ["sql"],
    },
  },
  {
    name: "pg_schema_overview",
    description:
      "Inspect tables and columns from information_schema for allowlisted non-system schemas.",
    inputSchema: {
      type: "object",
      properties: {
        schema: { type: "string", description: "Target schema name (default: public)." },
      },
    },
  },
];

export function createMcpHandler(config = {}) {
  const {
    databaseUrl = process.env.DATABASE_URL || null,
    maxRows = 200,
    maxBytes = 65536,
    statementTimeoutMs = 5000,
    lockTimeoutMs = 1500,
    allowedSchemas = null,
    redactEmails = false,
    dryRun = false,
    executor = null,
  } = config;

  async function runQuery(sql, rowLimit) {
    if (executor) {
      return await executor(sql, { statementTimeoutMs, lockTimeoutMs });
    }
    if (dryRun || !databaseUrl) {
      return {
        columns: ["mode", "validated_sql"],
        rows: [
          {
            mode: dryRun ? "dry_run" : "no_database_url",
            validated_sql: sql,
          },
        ],
      };
    }
    const client = new ReadOnlyPgClient(databaseUrl);
    await client.connect();
    try {
      return await client.executeInReadOnlyTx(sql, { statementTimeoutMs, lockTimeoutMs });
    } finally {
      await client.close();
    }
  }

  return async function handleMessage(msg) {
    if (!msg || typeof msg !== "object") return null;
    const { id, method, params = {} } = msg;

    // Notifications (no id) produce no response
    if (method === "notifications/initialized" || method === "notifications/cancelled") {
      return null;
    }

    if (method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
        },
      };
    }

    if (method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
    }

    if (method === "tools/call") {
      const toolName = params.name;
      const args = params.arguments || {};

      try {
        if (toolName === "pg_guard_inspect") {
          const verdict = inspectReadOnlySQL(args.sql, { allowedSchemas });
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(verdict, null, 2) }],
              isError: !verdict.allowed,
            },
          };
        }

        if (toolName === "pg_query_readonly") {
          const verdict = inspectReadOnlySQL(args.sql, { allowedSchemas });
          if (!verdict.allowed) {
            return {
              jsonrpc: "2.0",
              id,
              result: {
                content: [{ type: "text", text: JSON.stringify({ blocked: true, ...verdict }, null, 2) }],
                isError: true,
              },
            };
          }
          const cappedRows = Math.max(1, Math.min(500, Number(args.maxRows || maxRows)));
          const raw = await runQuery(args.sql, cappedRows);
          const guarded = applyOutputGuard(raw.columns, raw.rows, {
            maxRows: cappedRows,
            maxBytes,
            redactSensitiveColumns: true,
            redactEmails,
          });
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify({ guard: verdict, ...guarded }, null, 2) }],
              isError: false,
            },
          };
        }

        if (toolName === "pg_explain_readonly") {
          const verdict = inspectReadOnlySQL(args.sql, { allowedSchemas, allowExplainAnalyze: false });
          if (!verdict.allowed) {
            return {
              jsonrpc: "2.0",
              id,
              result: {
                content: [{ type: "text", text: JSON.stringify({ blocked: true, ...verdict }, null, 2) }],
                isError: true,
              },
            };
          }
          const explainSql = verdict.statementType === "EXPLAIN" ? args.sql : `EXPLAIN (COSTS, FORMAT JSON) ${args.sql}`;
          const raw = await runQuery(explainSql, 50);
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify({ guard: verdict, plan: raw.rows }, null, 2) }],
              isError: false,
            },
          };
        }

        if (toolName === "pg_schema_overview") {
          const schema = String(args.schema || "public").trim();
          if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(schema)) {
            return {
              jsonrpc: "2.0",
              id,
              result: {
                content: [{ type: "text", text: JSON.stringify({ blocked: true, reason: "Invalid schema identifier." }) }],
                isError: true,
              },
            };
          }
          if (Array.isArray(allowedSchemas) && allowedSchemas.length > 0 && !allowedSchemas.includes(schema)) {
            return {
              jsonrpc: "2.0",
              id,
              result: {
                content: [{ type: "text", text: JSON.stringify({ blocked: true, reason: `Schema '${schema}' not allowlisted.` }) }],
                isError: true,
              },
            };
          }
          const sql = `SELECT table_name, column_name, data_type, is_nullable FROM information_schema.columns WHERE table_schema = '${schema}' ORDER BY table_name, ordinal_position`;
          const raw = await runQuery(sql, maxRows);
          const guarded = applyOutputGuard(raw.columns, raw.rows, { maxRows, maxBytes });
          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [{ type: "text", text: JSON.stringify(guarded, null, 2) }],
              isError: false,
            },
          };
        }

        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown tool: ${toolName}` },
        };
      } catch (err) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify({ error: err.message, sqlstate: err.sqlstate || null }) }],
            isError: true,
          },
        };
      }
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    };
  };
}

export function startStdioServer(config = {}) {
  const handle = createMcpHandler(config);
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
      return;
    }
    const resp = await handle(parsed);
    if (resp) {
      process.stdout.write(JSON.stringify(resp) + "\n");
    }
  });
}
