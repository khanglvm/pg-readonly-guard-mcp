/**
 * Minimal zero-dependency PostgreSQL Wire Protocol v3 client.
 * Supports trust, cleartext, MD5, and SCRAM-SHA-256 authentication over TCP/TLS,
 * enforces default_transaction_read_only=on at startup, and wraps every user query
 * in an explicit READ ONLY transaction with statement_timeout and lock_timeout,
 * terminating with ROLLBACK.
 */

import net from "node:net";
import tls from "node:tls";
import crypto from "node:crypto";

function md5Hex(input) {
  return crypto.createHash("md5").update(input).digest("hex");
}

function hmacSha256(key, msg) {
  return crypto.createHmac("sha256", key).update(msg).digest();
}

function sha256(buf) {
  return crypto.createHash("sha256").update(buf).digest();
}

function xorBuffers(a, b) {
  const out = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

function buildStartupMessage(params) {
  const parts = [];
  const ver = Buffer.alloc(4);
  ver.writeInt32BE(196608, 0); // protocol 3.0
  parts.push(ver);
  for (const [k, v] of Object.entries(params)) {
    parts.push(Buffer.from(k + "\0", "utf8"));
    parts.push(Buffer.from(String(v) + "\0", "utf8"));
  }
  parts.push(Buffer.from([0]));
  const body = Buffer.concat(parts);
  const len = Buffer.alloc(4);
  len.writeInt32BE(body.length + 4, 0);
  return Buffer.concat([len, body]);
}

function buildTypedMessage(typeChar, payload) {
  const buf = Buffer.alloc(5 + payload.length);
  buf.write(typeChar, 0, 1, "ascii");
  buf.writeInt32BE(4 + payload.length, 1);
  payload.copy(buf, 5);
  return buf;
}

function parseErrorFields(payload) {
  const fields = {};
  let offset = 0;
  while (offset < payload.length) {
    const code = String.fromCharCode(payload[offset++]);
    if (code === "\0") break;
    const end = payload.indexOf(0, offset);
    if (end === -1) break;
    fields[code] = payload.slice(offset, end).toString("utf8");
    offset = end + 1;
  }
  return fields;
}

export function parseDatabaseUrl(urlStr) {
  const u = new URL(urlStr);
  if (u.protocol !== "postgres:" && u.protocol !== "postgresql:") {
    throw new Error(`Unsupported protocol '${u.protocol}'. Expected postgres:// or postgresql://`);
  }
  const sslmode = u.searchParams.get("sslmode") || "prefer";
  return {
    host: u.hostname || "127.0.0.1",
    port: u.port ? Number(u.port) : 5432,
    user: decodeURIComponent(u.username || "postgres"),
    password: decodeURIComponent(u.password || ""),
    database: decodeURIComponent((u.pathname || "/postgres").replace(/^\//, "")) || "postgres",
    ssl: sslmode === "require" || sslmode === "verify-full" || sslmode === "verify-ca",
    rejectUnauthorized: sslmode === "verify-full" || sslmode === "verify-ca",
  };
}

export class ReadOnlyPgClient {
  constructor(config) {
    this.config = typeof config === "string" ? parseDatabaseUrl(config) : config;
    this.socket = null;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
  }

  _pushData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    while (this.buffer.length >= 5) {
      const type = String.fromCharCode(this.buffer[0]);
      const length = this.buffer.readInt32BE(1);
      if (this.buffer.length < 1 + length) break;
      const payload = this.buffer.slice(5, 1 + length);
      this.buffer = this.buffer.slice(1 + length);
      const waiter = this.waiters.shift();
      if (waiter) {
        waiter.resolve({ type, payload });
      }
    }
  }

  _nextMessage(timeoutMs = 15000) {
    return new Promise((resolve, reject) => {
      if (this.buffer.length >= 5) {
        const type = String.fromCharCode(this.buffer[0]);
        const length = this.buffer.readInt32BE(1);
        if (this.buffer.length >= 1 + length) {
          const payload = this.buffer.slice(5, 1 + length);
          this.buffer = this.buffer.slice(1 + length);
          return resolve({ type, payload });
        }
      }
      const timer = setTimeout(() => {
        const idx = this.waiters.findIndex((w) => w.timer === timer);
        if (idx !== -1) this.waiters.splice(idx, 1);
        reject(new Error(`PostgreSQL socket timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.waiters.push({
        timer,
        resolve: (msg) => {
          clearTimeout(timer);
          resolve(msg);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
    });
  }

  async connect(timeoutMs = 10000) {
    const { host, port, user, password, database, ssl, rejectUnauthorized } = this.config;
    const rawSocket = await new Promise((resolve, reject) => {
      const s = net.createConnection({ host, port });
      const t = setTimeout(() => {
        s.destroy();
        reject(new Error(`Connection timeout to ${host}:${port}`));
      }, timeoutMs);
      s.once("connect", () => {
        clearTimeout(t);
        resolve(s);
      });
      s.once("error", (err) => {
        clearTimeout(t);
        reject(err);
      });
    });

    if (ssl) {
      // Send SSLRequest
      const sslReq = Buffer.alloc(8);
      sslReq.writeInt32BE(8, 0);
      sslReq.writeInt32BE(80877103, 4);
      rawSocket.write(sslReq);
      const respByte = await new Promise((resolve, reject) => {
        rawSocket.once("data", (d) => resolve(String.fromCharCode(d[0])));
        rawSocket.once("error", reject);
      });
      if (respByte !== "S") {
        rawSocket.destroy();
        throw new Error("PostgreSQL server declined SSL upgrade.");
      }
      this.socket = tls.connect({ socket: rawSocket, servername: host, rejectUnauthorized });
      await new Promise((resolve, reject) => {
        this.socket.once("secureConnect", resolve);
        this.socket.once("error", reject);
      });
    } else {
      this.socket = rawSocket;
    }

    this.socket.on("data", (chunk) => this._pushData(chunk));
    this.socket.on("error", (err) => {
      while (this.waiters.length) this.waiters.shift().reject(err);
    });

    // Startup packet forces protocol-level default_transaction_read_only=on
    const startup = buildStartupMessage({
      user,
      database,
      application_name: "pg-readonly-guard-mcp",
      options: "-c default_transaction_read_only=on",
    });
    this.socket.write(startup);

    let scramState = null;

    while (true) {
      const msg = await this._nextMessage(timeoutMs);
      if (msg.type === "R") {
        const authType = msg.payload.readInt32BE(0);
        if (authType === 0) {
          continue; // AuthOK
        } else if (authType === 3) {
          this.socket.write(buildTypedMessage("p", Buffer.from(password + "\0", "utf8")));
        } else if (authType === 5) {
          const salt = msg.payload.slice(4, 8);
          const inner = md5Hex(Buffer.concat([Buffer.from(password, "utf8"), Buffer.from(user, "utf8")]));
          const outer = "md5" + md5Hex(Buffer.concat([Buffer.from(inner, "ascii"), salt]));
          this.socket.write(buildTypedMessage("p", Buffer.from(outer + "\0", "ascii")));
        } else if (authType === 10) {
          // SASL SCRAM-SHA-256
          const clientNonce = crypto.randomBytes(18).toString("base64");
          const clientFirstBare = `n=,r=${clientNonce}`;
          const clientFirstMsg = `n,,${clientFirstBare}`;
          scramState = { clientNonce, clientFirstBare };
          const mech = Buffer.from("SCRAM-SHA-256\0", "ascii");
          const lenBuf = Buffer.alloc(4);
          lenBuf.writeInt32BE(Buffer.byteLength(clientFirstMsg, "utf8"), 0);
          this.socket.write(buildTypedMessage("p", Buffer.concat([mech, lenBuf, Buffer.from(clientFirstMsg, "utf8")])));
        } else if (authType === 11) {
          const serverFirst = msg.payload.slice(4).toString("utf8");
          const attrs = Object.fromEntries(serverFirst.split(",").map((kv) => [kv[0], kv.slice(2)]));
          const salt = Buffer.from(attrs.s, "base64");
          const iter = Number(attrs.i);
          const saltedPassword = crypto.pbkdf2Sync(password, salt, iter, 32, "sha256");
          const clientKey = hmacSha256(saltedPassword, "Client Key");
          const storedKey = sha256(clientKey);
          const clientFinalWithoutProof = `c=biws,r=${attrs.r}`;
          const authMessage = `${scramState.clientFirstBare},${serverFirst},${clientFinalWithoutProof}`;
          const clientSig = hmacSha256(storedKey, authMessage);
          const proof = xorBuffers(clientKey, clientSig).toString("base64");
          const clientFinal = `${clientFinalWithoutProof},p=${proof}`;
          this.socket.write(buildTypedMessage("p", Buffer.from(clientFinal, "utf8")));
        } else if (authType === 12) {
          continue; // SASLFinal
        } else {
          throw new Error(`Unsupported PostgreSQL auth method code: ${authType}`);
        }
      } else if (msg.type === "E") {
        const f = parseErrorFields(msg.payload);
        throw new Error(`PostgreSQL error (${f.C || "unknown"}): ${f.M || "startup failed"}`);
      } else if (msg.type === "Z") {
        return; // ReadyForQuery
      }
    }
  }

  async _simpleQuery(sql, timeoutMs = 15000) {
    this.socket.write(buildTypedMessage("Q", Buffer.from(sql + "\0", "utf8")));
    let columns = [];
    const rows = [];
    let error = null;

    while (true) {
      const msg = await this._nextMessage(timeoutMs);
      if (msg.type === "T") {
        const count = msg.payload.readInt16BE(0);
        columns = [];
        let offset = 2;
        for (let i = 0; i < count; i++) {
          const end = msg.payload.indexOf(0, offset);
          const name = msg.payload.slice(offset, end).toString("utf8");
          columns.push(name);
          offset = end + 1 + 18;
        }
      } else if (msg.type === "D") {
        const count = msg.payload.readInt16BE(0);
        let offset = 2;
        const row = {};
        for (let i = 0; i < count; i++) {
          const colLen = msg.payload.readInt32BE(offset);
          offset += 4;
          const colName = columns[i] ?? `col_${i}`;
          if (colLen === -1) {
            row[colName] = null;
          } else {
            row[colName] = msg.payload.slice(offset, offset + colLen).toString("utf8");
            offset += colLen;
          }
        }
        rows.push(row);
      } else if (msg.type === "E") {
        const f = parseErrorFields(msg.payload);
        error = new Error(`PostgreSQL error (${f.C || "unknown"}): ${f.M || "query failed"}`);
        error.sqlstate = f.C;
      } else if (msg.type === "Z") {
        if (error) throw error;
        return { columns, rows };
      }
    }
  }

  /**
   * Executes a single pre-validated read-only query inside an explicit
   * READ ONLY transaction with local timeouts, always finishing with ROLLBACK.
   */
  async executeInReadOnlyTx(sql, { statementTimeoutMs = 5000, lockTimeoutMs = 1500 } = {}) {
    const st = Math.max(100, Math.min(60000, Math.floor(statementTimeoutMs)));
    const lt = Math.max(100, Math.min(10000, Math.floor(lockTimeoutMs)));
    await this._simpleQuery(
      `BEGIN TRANSACTION ISOLATION LEVEL READ COMMITTED READ ONLY; SET LOCAL statement_timeout = '${st}ms'; SET LOCAL lock_timeout = '${lt}ms';`,
      st + 5000
    );
    try {
      const res = await this._simpleQuery(sql, st + 5000);
      return res;
    } finally {
      try {
        await this._simpleQuery("ROLLBACK;", 5000);
      } catch {
        // connection may already be closed
      }
    }
  }

  async close() {
    if (!this.socket) return;
    try {
      this.socket.write(buildTypedMessage("X", Buffer.alloc(0)));
    } catch {
      // ignore
    }
    this.socket.end();
    this.socket.destroy();
    this.socket = null;
  }
}
