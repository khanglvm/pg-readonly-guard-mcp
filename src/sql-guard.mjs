/**
 * PostgreSQL-aware lexical analyzer and read-only SQL policy engine.
 * Zero external dependencies. Designed to catch multi-statement injection,
 * nested block comments, dollar-quoted payloads, writable CTEs, locking clauses,
 * transaction escapes, and dangerous side-effect system functions.
 */

const ALLOWED_TOP_LEVEL = new Set(["SELECT", "WITH", "VALUES", "TABLE", "EXPLAIN", "SHOW"]);

const FORBIDDEN_KEYWORDS = new Set([
  "INSERT",
  "UPDATE",
  "DELETE",
  "MERGE",
  "DROP",
  "ALTER",
  "CREATE",
  "TRUNCATE",
  "GRANT",
  "REVOKE",
  "COPY",
  "VACUUM",
  "REINDEX",
  "CLUSTER",
  "LOCK",
  "SET",
  "RESET",
  "DISCARD",
  "CALL",
  "DO",
  "EXECUTE",
  "PREPARE",
  "DEALLOCATE",
  "LISTEN",
  "UNLISTEN",
  "NOTIFY",
  "IMPORT",
  "REFRESH",
  "COMMIT",
  "ROLLBACK",
  "BEGIN",
  "START",
  "SAVEPOINT",
  "RELEASE",
  "CHECKPOINT",
  "SECURITY",
  "COMMENT",
  "REASSIGN",
  "LOAD",
  "MOVE",
  "FETCH",
  "DECLARE",
  "CLOSE",
]);

const DANGEROUS_FUNCTIONS = new Set([
  "pg_read_file",
  "pg_read_binary_file",
  "pg_ls_dir",
  "pg_ls_logdir",
  "pg_ls_waldir",
  "pg_ls_tmpdir",
  "pg_stat_file",
  "lo_import",
  "lo_export",
  "lo_unlink",
  "lo_create",
  "lo_creat",
  "lo_open",
  "lo_write",
  "lo_put",
  "pg_terminate_backend",
  "pg_cancel_backend",
  "pg_reload_conf",
  "pg_rotate_logfile",
  "pg_switch_wal",
  "pg_create_restore_point",
  "pg_backup_start",
  "pg_backup_stop",
  "set_config",
  "pg_advisory_lock",
  "pg_advisory_xact_lock",
  "pg_try_advisory_lock",
  "pg_sleep",
  "pg_sleep_for",
  "pg_sleep_until",
  "dblink",
  "dblink_exec",
  "dblink_connect",
  "dblink_connect_u",
  "dblink_send_query",
  "query_to_xml",
  "query_to_xml_and_xmlschema",
  "table_to_xml",
  "cursor_to_xml",
  "xmlparse",
  "setval",
  "nextval",
  "currval",
]);

const SENSITIVE_RELATIONS = new Set([
  "pg_authid",
  "pg_shadow",
  "pg_user",
  "pg_roles",
  "pg_hba_file_rules",
  "pg_file_settings",
  "pg_config",
  "pg_stat_activity",
]);

/**
 * Tokenize PostgreSQL SQL accurately:
 * - Single-quoted strings ('...') with '' and E'...' backslash escapes
 * - Dollar-quoted strings ($$...$$, $tag$...$tag$)
 * - Double-quoted identifiers ("...") with "" escapes
 * - Line comments (-- ...\n)
 * - Nested C-style block comments (slash-star nesting)
 * - Semicolons, parentheses, commas, dots, words, numbers, operators
 */
export function tokenizePostgresSQL(sql) {
  const tokens = [];
  const n = sql.length;
  let i = 0;

  while (i < n) {
    const ch = sql[i];

    // Whitespace
    if (/\s/.test(ch)) {
      i++;
      continue;
    }

    // Line comment: --
    if (ch === "-" && sql[i + 1] === "-") {
      i += 2;
      while (i < n && sql[i] !== "\n") i++;
      continue;
    }

    // Nested block comment: /* ... */
    if (ch === "/" && sql[i + 1] === "*") {
      let depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (sql[i] === "/" && sql[i + 1] === "*") {
          depth++;
          i += 2;
        } else if (sql[i] === "*" && sql[i + 1] === "/") {
          depth--;
          i += 2;
        } else {
          i++;
        }
      }
      if (depth !== 0) {
        return { error: "Unterminated block comment", ruleId: "LEX_UNTERMINATED_COMMENT" };
      }
      continue;
    }

    // Escape string literal: E'...' or e'...'
    if ((ch === "E" || ch === "e") && sql[i + 1] === "'") {
      const start = i;
      i += 2;
      let closed = false;
      while (i < n) {
        if (sql[i] === "\\") {
          i += 2;
          continue;
        }
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        return { error: "Unterminated escape string literal", ruleId: "LEX_UNTERMINATED_STRING" };
      }
      tokens.push({ type: "string", value: sql.slice(start, i) });
      continue;
    }

    // Standard single-quoted string: '...'
    if (ch === "'") {
      const start = i;
      i++;
      let closed = false;
      while (i < n) {
        if (sql[i] === "'") {
          if (sql[i + 1] === "'") {
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) {
        return { error: "Unterminated string literal", ruleId: "LEX_UNTERMINATED_STRING" };
      }
      tokens.push({ type: "string", value: sql.slice(start, i) });
      continue;
    }

    // Double-quoted identifier: "..."
    if (ch === '"') {
      const start = i;
      i++;
      let closed = false;
      let unquoted = "";
      while (i < n) {
        if (sql[i] === '"') {
          if (sql[i + 1] === '"') {
            unquoted += '"';
            i += 2;
            continue;
          }
          i++;
          closed = true;
          break;
        }
        unquoted += sql[i];
        i++;
      }
      if (!closed) {
        return { error: "Unterminated quoted identifier", ruleId: "LEX_UNTERMINATED_IDENT" };
      }
      tokens.push({ type: "ident", value: unquoted, raw: sql.slice(start, i) });
      continue;
    }

    // Dollar-quoted string: $tag$...$tag$ or $$...$$
    if (ch === "$") {
      const rest = sql.slice(i);
      const m = rest.match(/^\$([A-Za-z_][A-Za-z0-9_]*)?\$/);
      if (m) {
        const delim = m[0];
        const endIdx = sql.indexOf(delim, i + delim.length);
        if (endIdx === -1) {
          return { error: `Unterminated dollar-quoted literal (${delim})`, ruleId: "LEX_UNTERMINATED_DOLLAR" };
        }
        tokens.push({ type: "string", value: sql.slice(i, endIdx + delim.length) });
        i = endIdx + delim.length;
        continue;
      }
    }

    // Punctuation
    if (ch === ";" || ch === "(" || ch === ")" || ch === "," || ch === ".") {
      tokens.push({ type: "punct", value: ch });
      i++;
      continue;
    }

    // Identifiers / keywords
    if (/[A-Za-z_]/.test(ch)) {
      const start = i;
      i++;
      while (i < n && /[A-Za-z0-9_$]/.test(sql[i])) i++;
      const word = sql.slice(start, i);
      tokens.push({ type: "word", value: word, upper: word.toUpperCase() });
      continue;
    }

    // Numbers
    if (/[0-9]/.test(ch)) {
      const start = i;
      i++;
      while (i < n && /[0-9._eE+-]/.test(sql[i])) i++;
      tokens.push({ type: "number", value: sql.slice(start, i) });
      continue;
    }

    // Operators / symbols
    tokens.push({ type: "op", value: ch });
    i++;
  }

  return { tokens };
}

/**
 * Inspect SQL against all read-only guardrail policies.
 */
export function inspectReadOnlySQL(sql, options = {}) {
  const {
    maxLength = 16384,
    allowExplainAnalyze = false,
    allowSensitiveCatalogs = false,
    allowedSchemas = null,
    extraDeniedFunctions = [],
  } = options;

  if (typeof sql !== "string" || !sql.trim()) {
    return { allowed: false, ruleId: "EMPTY_SQL", reason: "SQL query must be a non-empty string." };
  }
  if (sql.length > maxLength) {
    return { allowed: false, ruleId: "SQL_TOO_LONG", reason: `SQL exceeds maxLength (${maxLength} chars).` };
  }
  if (sql.includes("\0")) {
    return { allowed: false, ruleId: "NULL_BYTE", reason: "Null bytes are forbidden in SQL input." };
  }

  const lex = tokenizePostgresSQL(sql);
  if (lex.error) {
    return { allowed: false, ruleId: lex.ruleId, reason: lex.error };
  }
  const tokens = lex.tokens;
  if (tokens.length === 0) {
    return { allowed: false, ruleId: "EMPTY_SQL", reason: "Query contains only comments or whitespace." };
  }

  // Rule 1: Single statement only (optional trailing semicolon permitted)
  const semiIndices = [];
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].type === "punct" && tokens[i].value === ";") {
      semiIndices.push(i);
    }
  }
  if (semiIndices.length > 1 || (semiIndices.length === 1 && semiIndices[0] !== tokens.length - 1)) {
    return {
      allowed: false,
      ruleId: "MULTI_STATEMENT",
      reason: "Multiple SQL statements in a single request are blocked.",
    };
  }

  const clean = semiIndices.length === 1 ? tokens.slice(0, -1) : tokens;
  if (clean.length === 0) {
    return { allowed: false, ruleId: "EMPTY_SQL", reason: "Empty statement before semicolon." };
  }

  // Rule 2: Top-level statement allowlist (skip leading '(' for parenthesized SELECT)
  let firstIdx = 0;
  while (firstIdx < clean.length && clean[firstIdx].type === "punct" && clean[firstIdx].value === "(") {
    firstIdx++;
  }
  const first = clean[firstIdx];
  if (!first || first.type !== "word" || !ALLOWED_TOP_LEVEL.has(first.upper)) {
    return {
      allowed: false,
      ruleId: "DISALLOWED_STATEMENT",
      reason: `Top-level statement '${first ? first.value : "unknown"}' is not in the read-only allowlist (${[...ALLOWED_TOP_LEVEL].join(", ")}).`,
    };
  }

  const statementType = first.upper;

  // Rule 3: EXPLAIN ANALYZE check
  if (statementType === "EXPLAIN" && !allowExplainAnalyze) {
    for (let i = firstIdx + 1; i < Math.min(clean.length, firstIdx + 16); i++) {
      const t = clean[i];
      if (t.type === "word" && (t.upper === "ANALYZE" || t.upper === "ANALYSE")) {
        return {
          allowed: false,
          ruleId: "EXPLAIN_ANALYZE_BLOCKED",
          reason: "EXPLAIN ANALYZE executes the query and is blocked by default; use EXPLAIN (COSTS, FORMAT JSON).",
        };
      }
      if (t.type === "word" && (t.upper === "SELECT" || t.upper === "WITH" || t.upper === "VALUES" || t.upper === "TABLE")) {
        break;
      }
    }
  }

  const deniedFns = new Set([...DANGEROUS_FUNCTIONS, ...extraDeniedFunctions.map((f) => f.toLowerCase())]);

  // Rule 4: Full token scan for mutating keywords, SELECT INTO, FOR UPDATE/SHARE, dangerous functions, sensitive catalogs
  for (let i = 0; i < clean.length; i++) {
    const t = clean[i];
    const prev = clean[i - 1];
    const next = clean[i + 1];

    // Check forbidden mutating/control keywords (only when not preceded by '.' as a column/schema qualifier)
    if (t.type === "word" && FORBIDDEN_KEYWORDS.has(t.upper)) {
      const isQualifiedMember = prev && prev.type === "punct" && prev.value === ".";
      const isColumnAlias = prev && prev.type === "word" && prev.upper === "AS";
      if (!isQualifiedMember && !isColumnAlias) {
        return {
          allowed: false,
          ruleId: "FORBIDDEN_KEYWORD",
          reason: `Mutating or session-control keyword '${t.upper}' is forbidden in read-only queries (including inside CTEs or subqueries).`,
        };
      }
    }

    // Block SELECT ... INTO (creates a new table!)
    if (t.type === "word" && t.upper === "INTO") {
      const isQualifiedMember = prev && prev.type === "punct" && prev.value === ".";
      if (!isQualifiedMember) {
        return {
          allowed: false,
          ruleId: "SELECT_INTO_BLOCKED",
          reason: "SELECT INTO creates tables and is forbidden in read-only mode.",
        };
      }
    }

    // Block row-level locking clauses: FOR UPDATE, FOR NO KEY UPDATE, FOR SHARE, FOR KEY SHARE
    if (t.type === "word" && t.upper === "FOR" && next && next.type === "word") {
      if (
        next.upper === "UPDATE" ||
        next.upper === "SHARE" ||
        (next.upper === "NO" && clean[i + 2]?.upper === "KEY") ||
        (next.upper === "KEY" && clean[i + 2]?.upper === "SHARE")
      ) {
        return {
          allowed: false,
          ruleId: "ROW_LOCK_BLOCKED",
          reason: "Row-locking clauses (FOR UPDATE / FOR SHARE) are blocked to prevent lock contention.",
        };
      }
    }

    // Block dangerous PostgreSQL built-in / extension functions (even when quoted or schema-qualified)
    if ((t.type === "word" || t.type === "ident") && next && next.type === "punct" && next.value === "(") {
      const fnName = t.value.toLowerCase();
      if (deniedFns.has(fnName)) {
        return {
          allowed: false,
          ruleId: "DANGEROUS_FUNCTION",
          reason: `Function '${fnName}()' has filesystem, session, locking, or dynamic-SQL side effects and is blocked.`,
        };
      }
    }

    // Block direct queries against sensitive PostgreSQL system catalogs
    if (!allowSensitiveCatalogs && (t.type === "word" || t.type === "ident")) {
      const rel = t.value.toLowerCase();
      if (SENSITIVE_RELATIONS.has(rel)) {
        return {
          allowed: false,
          ruleId: "SENSITIVE_CATALOG",
          reason: `Access to sensitive system catalog '${rel}' is blocked by policy.`,
        };
      }
    }

    // Optional schema allowlist on explicit schema.table references
    if (Array.isArray(allowedSchemas) && allowedSchemas.length > 0 && t.type === "punct" && t.value === ".") {
      if (prev && (prev.type === "word" || prev.type === "ident")) {
        const schemaCandidate = prev.value.toLowerCase();
        // Check if preceded by FROM or JOIN to avoid false positives on table_alias.column
        const beforePrev = clean[i - 2];
        if (beforePrev && beforePrev.type === "word" && (beforePrev.upper === "FROM" || beforePrev.upper === "JOIN" || beforePrev.upper === "TABLE")) {
          const allowedSet = new Set(allowedSchemas.map((s) => s.toLowerCase()));
          if (!allowedSet.has(schemaCandidate)) {
            return {
              allowed: false,
              ruleId: "SCHEMA_NOT_ALLOWED",
              reason: `Schema '${schemaCandidate}' is outside the configured allowlist (${allowedSchemas.join(", ")}).`,
            };
          }
        }
      }
    }
  }

  const normalizedPreview = clean
    .map((t) => (t.type === "ident" ? t.raw : t.value))
    .join(" ")
    .slice(0, 240);

  return {
    allowed: true,
    statementType,
    tokenCount: clean.length,
    ruleId: "PASS",
    reason: "Passed all lexical, statement, CTE, lock, catalog, and function read-only checks.",
    normalizedPreview,
  };
}
