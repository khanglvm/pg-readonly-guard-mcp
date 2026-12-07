/**
 * Output guard: enforces row limits, payload byte caps, and PII/secret redaction
 * before returning database rows to an AI coding agent.
 */

const DEFAULT_SENSITIVE_COL_PATTERNS = [
  /password/i,
  /passwd/i,
  /secret/i,
  /api[_-]?key/i,
  /access[_-]?token/i,
  /refresh[_-]?token/i,
  /private[_-]?key/i,
  /\bssn\b/i,
  /credit[_-]?card/i,
  /card[_-]?number/i,
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

export function applyOutputGuard(columns, rows, options = {}) {
  const {
    maxRows = 200,
    maxBytes = 65536,
    redactSensitiveColumns = true,
    redactEmails = false,
  } = options;

  const sensitiveCols = new Set();
  if (redactSensitiveColumns) {
    for (const col of columns) {
      if (DEFAULT_SENSITIVE_COL_PATTERNS.some((re) => re.test(col))) {
        sensitiveCols.add(col);
      }
    }
  }

  const sliced = rows.slice(0, maxRows);
  let truncatedByRows = rows.length > maxRows;
  let truncatedByBytes = false;
  const outputRows = [];
  let byteCount = 2; // []

  for (const row of sliced) {
    const cleanRow = {};
    for (const col of columns) {
      let val = row[col];
      if (sensitiveCols.has(col) && val !== null && val !== undefined) {
        val = "[REDACTED_COLUMN]";
      } else if (redactEmails && typeof val === "string") {
        val = val.replace(EMAIL_RE, "[REDACTED_EMAIL]");
      }
      cleanRow[col] = val;
    }
    const serializedLen = Buffer.byteLength(JSON.stringify(cleanRow), "utf8") + 1;
    if (byteCount + serializedLen > maxBytes) {
      truncatedByBytes = true;
      break;
    }
    byteCount += serializedLen;
    outputRows.push(cleanRow);
  }

  return {
    columns,
    rows: outputRows,
    rowCount: outputRows.length,
    totalInputRows: rows.length,
    redactedColumns: [...sensitiveCols],
    truncated: truncatedByRows || truncatedByBytes,
    truncatedReason: truncatedByBytes
      ? `Payload byte cap (${maxBytes} bytes) reached`
      : truncatedByRows
        ? `Row cap (${maxRows} rows) reached`
        : null,
  };
}
