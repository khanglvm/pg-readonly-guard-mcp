# pg-readonly-guard-mcp

Zero-dependency Model Context Protocol (MCP) server and five-layer read-only SQL guardrail for giving AI coding agents safe access to PostgreSQL databases. Runs on Node.js 20+ with no external npm packages.

## Quick start

Prerequisites: Node.js 20 or newer.

1. Clone the repository:

```bash
git clone https://github.com/khanglvm/pg-readonly-guard-mcp.git
cd pg-readonly-guard-mcp
```

2. Run the unit tests and the 32-vector adversarial bypass benchmark:

```bash
npm test
npm run bench
```

You should see 7 passing tests and the benchmark table below.

3. Start the MCP server in dry-run mode (no database required) or pointed at a least-privilege PostgreSQL role:

```bash
node ./bin/pg-readonly-guard-mcp.mjs --dry-run
# or against PostgreSQL:
DATABASE_URL="postgres://ai_agent_ro:password@127.0.0.1:5432/appdb?sslmode=require" \
  node ./bin/pg-readonly-guard-mcp.mjs --max-rows 200 --statement-timeout-ms 5000
```

## Adversarial bypass benchmark

Measured on Node.js v24.21.0 with `npm run bench` across 32 PostgreSQL write/exfiltration/DoS bypass payloads (writable CTEs, stacked statements, `SELECT INTO`, `FOR UPDATE`, `EXPLAIN ANALYZE`, `set_config`, `pg_read_file`, `lo_export`, `dblink_exec`, `query_to_xml`, `pg_shadow`, nested block comments) and 18 legitimate analytics queries:

| Guard Strategy | Attacks Blocked | False Positives (Benign) | Avg Latency |
| --- | ---: | ---: | ---: |
| Naive Prefix Regex | 4/32 (12.5%) | 3/18 | 0.0 us/query |
| Naive Keyword Regex | 16/32 (50.0%) | 11/18 | 0.1 us/query |
| pg-readonly-guard-mcp | 32/32 (100.0%) | 0/18 | 1.6 us/query |

## Five defense-in-depth layers

1. **PostgreSQL lexical and policy guard (`src/sql-guard.mjs`)**: Handles single-quoted strings, `E'...'` escapes, dollar-quoted literals (`$$...$$`, `$tag$...$tag$`), double-quoted identifiers, line comments, and nested C-style block comments. Enforces single-statement execution, allowlists top-level `SELECT`, `WITH`, `VALUES`, `TABLE`, `EXPLAIN`, and `SHOW`, and blocks writable CTEs, `SELECT INTO`, row-locking clauses (`FOR UPDATE`, `FOR SHARE`), `EXPLAIN ANALYZE`, sensitive catalogs (`pg_authid`, `pg_shadow`, `pg_hba_file_rules`), and side-effect functions (`pg_read_file`, `lo_import`, `lo_export`, `set_config`, `dblink_exec`, `query_to_xml`, `pg_sleep`, `setval`).
2. **Protocol-level read-only startup (`src/wire-pg.mjs`)**: Connects with startup parameter `options=-c default_transaction_read_only=on` over TCP or TLS (trust, cleartext, MD5, and SCRAM-SHA-256).
3. **Mandatory read-only transaction envelope (`src/wire-pg.mjs`)**: Wraps every user query inside `BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY`, applies `SET LOCAL statement_timeout` and `SET LOCAL lock_timeout`, and finishes with `ROLLBACK`.
4. **Least-privilege role template (`sql/setup-readonly-role.sql`)**: Ready-to-run SQL for creating a `NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION` role with session-level read-only defaults, `temp_file_limit`, and explicit table or column grants.
5. **Output budget and redaction (`src/redactor.mjs`)**: Caps returned rows (`--max-rows`), enforces a JSON byte budget (`--max-bytes`), redacts credential-like columns (`password*`, `secret`, `api_key`, `access_token`, `ssn`), and optionally redacts email addresses (`--redact-emails`).

## MCP tools

| Tool | Purpose |
| --- | --- |
| `pg_guard_inspect` | Static-analyzes any SQL query against Layer 1 rules offline without touching PostgreSQL. |
| `pg_query_readonly` | Validates and runs a read-only query inside the read-only transaction envelope with output capping and redaction. |
| `pg_explain_readonly` | Runs `EXPLAIN (COSTS, FORMAT JSON)` on a validated read-only query (`EXPLAIN ANALYZE` blocked by default). |
| `pg_schema_overview` | Lists tables and columns from `information_schema.columns` for allowlisted schemas. |

## Client configuration

Add to Claude Desktop, Cursor, or any stdio MCP host:

```json
{
  "mcpServers": {
    "pg-readonly-guard": {
      "command": "node",
      "args": [
        "/absolute/path/to/pg-readonly-guard-mcp/bin/pg-readonly-guard-mcp.mjs",
        "--max-rows",
        "200",
        "--statement-timeout-ms",
        "5000",
        "--allowed-schemas",
        "public,analytics"
      ],
      "env": {
        "DATABASE_URL": "postgres://ai_agent_ro:password@127.0.0.1:5432/appdb?sslmode=require"
      }
    }
  }
}
```

## Glama MCP server listing

Inspect this server on [Glama MCP Servers](https://glama.ai/mcp/servers/@khanglvm/pg-readonly-guard-mcp) to browse its tools, check its quality score, or test it online with [MCP Inspector](https://glama.ai/mcp/inspector).

## License

MIT. See [LICENSE](LICENSE).

---

### More developer and creator kits
- **[DevCraft Studio Bundle ($45)](https://whop.com/khang-le/devcraft-studio-bundle-soniclaunch-pro-shaderloop-pro/)** - SonicLaunch Pro + ShaderLoop Pro combined
- **[3D Creator Studio Bundle ($59)](https://whop.com/khang-le/3d-creator-studio-bundle-studiolume-terrakit-formaprops/)** - StudioLume Pro + TerraKit Pro + FormaProps Pro together
- **[SonicLaunch](https://khanglvm.github.io/soniclaunch/)** - Zero-dependency TypeScript Web Audio engine and UI SFX
- **[ShaderLoop](https://khanglvm.github.io/shaderloop/)** - 12 loop-exact 4K/60fps GPU hero backgrounds for React and Tailwind
- **[ClipVault](https://khanglvm.github.io/clipvault/)** - 36 UCS v8.2 48 kHz/24-bit editing SFX and 12 Content-ID-safe music beds
- **[TerraKit](https://khanglvm.github.io/terrakit/)** - 12 hydraulically eroded 16-bit terrain biomes for UE5, Unity, Godot, and Blender
- **[StudioLume](https://khanglvm.github.io/studiolume/)** - 24 GPU-rendered 4K 32-bit studio HDRIs for Blender Cycles and Three.js
- **[FormaProps](https://khanglvm.github.io/formaprops/)** - 16 watertight parametric hard-surface 3D props (GLB, FBX, OBJ, STL, `.blend`, `.forma`)
