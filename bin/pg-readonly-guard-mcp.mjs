#!/usr/bin/env node
import { startStdioServer } from "../src/mcp-server.mjs";

function parseArgs(argv) {
  const cfg = {
    databaseUrl: process.env.DATABASE_URL || null,
    maxRows: Number(process.env.PG_GUARD_MAX_ROWS || 200),
    maxBytes: Number(process.env.PG_GUARD_MAX_BYTES || 65536),
    statementTimeoutMs: Number(process.env.PG_GUARD_STATEMENT_TIMEOUT_MS || 5000),
    lockTimeoutMs: Number(process.env.PG_GUARD_LOCK_TIMEOUT_MS || 1500),
    allowedSchemas: process.env.PG_GUARD_ALLOWED_SCHEMAS
      ? process.env.PG_GUARD_ALLOWED_SCHEMAS.split(",").map((s) => s.trim()).filter(Boolean)
      : null,
    redactEmails: process.env.PG_GUARD_REDACT_EMAILS === "1",
    dryRun: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--database-url" && argv[i + 1]) cfg.databaseUrl = argv[++i];
    else if (a === "--max-rows" && argv[i + 1]) cfg.maxRows = Number(argv[++i]);
    else if (a === "--max-bytes" && argv[i + 1]) cfg.maxBytes = Number(argv[++i]);
    else if (a === "--statement-timeout-ms" && argv[i + 1]) cfg.statementTimeoutMs = Number(argv[++i]);
    else if (a === "--lock-timeout-ms" && argv[i + 1]) cfg.lockTimeoutMs = Number(argv[++i]);
    else if (a === "--allowed-schemas" && argv[i + 1]) {
      cfg.allowedSchemas = argv[++i].split(",").map((s) => s.trim()).filter(Boolean);
    } else if (a === "--redact-emails") cfg.redactEmails = true;
    else if (a === "--dry-run") cfg.dryRun = true;
    else if (a === "--help" || a === "-h") {
      console.error(
        "Usage: pg-readonly-guard-mcp [--database-url postgres://...] [--max-rows 200] [--max-bytes 65536] [--statement-timeout-ms 5000] [--allowed-schemas public,analytics] [--redact-emails] [--dry-run]"
      );
      process.exit(0);
    }
  }
  return cfg;
}

startStdioServer(parseArgs(process.argv.slice(2)));
