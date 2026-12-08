/**
 * Batitong provider-egress redactor.
 *
 * Purpose: the DASHBOARD keeps raw evidence; only the payload sent to an LLM
 * provider is redacted. Sensitive values are replaced by stable opaque tokens
 * (`__BTNG_SEC_<16hex>__`) and the raw value is stored in a loopback-only vault
 * directory (mode 0700/0600). The MCP server detokenizes tool arguments before
 * execution, so shell commands / dashboard writes still receive the real value
 * while the provider never does.
 *
 * This is deliberately deterministic and local:
 *   - no network calls
 *   - no third-party service
 *   - no raw secret in logs
 *   - vault entry = one JSON file per token
 */
import crypto from "crypto";
import fs from "fs";
import path from "path";

export const VAULT_DIR =
  process.env.BATITONG_REDACTION_VAULT ||
  "/opt/batitong/mcp/server/data/llm_redaction_vault";

const TOKEN_RE = /__BTNG_SEC_[a-f0-9]{16}__/g;
const TOKEN_FULL_RE = /^__BTNG_SEC_[a-f0-9]{16}__$/;
const MAX_RAW_BYTES = 64 * 1024;
// Evidence artifacts can be large base64 blobs (cap 8 MB in the dashboard);
// tokenizing the whole blob keeps the provider request small while the MCP
// detokenizer can still hand the raw bytes to dashboard_save_artifact.
const MAX_BASE64_BYTES = 12 * 1024 * 1024;
const B64_KEY_RE = /(?:^|[_.-])(?:base64|b64|content[_.-]?b64|file[_.-]?b64|artifact[_.-]?b64|payload[_.-]?b64)(?:$|[_.-])/i;

const SECRET_KEY_RE =
  // NOTE: bare `session` / `session_id` is deliberately NOT a secret key. It is
  // an OpenCode/MCP correlation id, not a credential. Tokenizing it made the
  // provider see `__BTNG_SEC_*__` in its own tool call and spend reasoning
  // turns trying to reconcile the token with the real id (2026-12-07 incident).
  // Actual session cookies/tokens are still caught by `cookie`, `authorization`,
  // `access_token`, `auth_token`, etc.
  /(?:^|[_.-])(?:pass(?:word|wd)?|pwd|secret|client[_.-]?secret|api[_.-]?key|apikey|access[_.-]?token|refresh[_.-]?token|auth[_.-]?token|authorization|cookie|set[_.-]?cookie|csrf|private[_.-]?key|credential(?:s)?|token|bearer|x[_.-]?api[_.-]?key|x[_.-]?client[_.-]?key|passwordhash|passwdhash|hash)(?:$|[_.-])/i;

const PII_KEY_RE =
  /(?:^|[_.-])(?:e?mail|phone|mobile|first[_.-]?name|last[_.-]?name|full[_.-]?name|address|ssn|social[_.-]?security|dob|birth|credit[_.-]?card|card[_.-]?number|iban|account[_.-]?number)(?:$|[_.-])/i;

function ensureVault() {
  try {
    fs.mkdirSync(VAULT_DIR, { recursive: true, mode: 0o700 });
  } catch {
    // best-effort
  }
  try {
    fs.chmodSync(VAULT_DIR, 0o700);
  } catch {
    // best-effort (non-owner / read-only FS)
  }
}

/** Remove old token mappings so the loopback vault cannot grow forever. */
export function pruneVault(maxAgeMs = 7 * 24 * 3600 * 1000) {
  try {
    const now = Date.now();
    for (const name of fs.readdirSync(VAULT_DIR)) {
      if (!name.endsWith(".json")) continue;
      const p = path.join(VAULT_DIR, name);
      try {
        const st = fs.statSync(p);
        if (now - st.mtimeMs > maxAgeMs) fs.unlinkSync(p);
      } catch {
        // ignore
      }
    }
  } catch {
    // vault may not exist yet
  }
}

function tokenFor(raw, kind = "secret", maxBytes = MAX_RAW_BYTES) {
  if (!raw || raw.length > maxBytes) return raw;
  ensureVault();
  const id = crypto.createHash("sha256").update(raw).digest("hex").slice(0, 16);
  const token = `__BTNG_SEC_${id}__`;
  const file = path.join(VAULT_DIR, `${token}.json`);
  if (!fs.existsSync(file)) {
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    try {
      fs.writeFileSync(
        tmp,
        JSON.stringify({ raw, kind, created_at: Date.now() }),
        { mode: 0o600 }
      );
      try {
        fs.chmodSync(tmp, 0o600);
      } catch {
        // best-effort
      }
      fs.renameSync(tmp, file);
    } catch {
      try {
        fs.unlinkSync(tmp);
      } catch {
        // ignore
      }
    }
  }
  return token;
}

function isToken(value) {
  return typeof value === "string" && TOKEN_FULL_RE.test(value);
}

function replaceAllMatches(value, re, replacement, counter) {
  return value.replace(re, (...args) => {
    const result = replacement(...args);
    if (result !== undefined) counter.count += 1;
    return result === undefined ? args[0] : result;
  });
}

/**
 * Redact one string. `force` means the caller knows this value is a secret/PII
 * (e.g. its JSON key is `password`), so the whole value is tokenized.
 */
function redactString(value, force = false, kind = "secret") {
  const counter = { count: 0 };
  if (typeof value !== "string" || !value) return { value, count: 0 };
  if (TOKEN_FULL_RE.test(value)) return { value, count: 0 };

  if (force) {
    const maxBytes = kind === "base64" ? MAX_BASE64_BYTES : MAX_RAW_BYTES;
    counter.count = 1;
    return { value: tokenFor(value, kind, maxBytes), count: 1 };
  }

  let out = value;

  // PEM private key blocks first (multi-line).
  out = out.replace(
    /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/g,
    (m) => {
      counter.count += 1;
      return tokenFor(m, "private_key");
    }
  );

  // Authorization / Proxy-Authorization header values.
  out = replaceAllMatches(
    out,
    /(\b(?:proxy-)?authorization\s*:\s*(?:bearer|basic)\s+)([A-Za-z0-9._~+/=-]{8,})/gi,
    (_m, prefix, credential) => {
      if (isToken(credential)) return _m;
      return prefix + tokenFor(credential, "authorization");
    },
    counter
  );

  // Cookie / Set-Cookie header values.
  out = replaceAllMatches(
    out,
    /(\b(?:set-)?cookie\s*:\s*)([^\r\n]+)/gi,
    (_m, prefix, valuePart) => {
      if (isToken(valuePart)) return _m;
      return prefix + tokenFor(valuePart, "cookie");
    },
    counter
  );

  // URL userinfo: scheme://user:pass@host -> scheme://__TOKEN__@host
  out = replaceAllMatches(
    out,
    /(https?:\/\/)([^/\s:@]+):([^@\s/]+)@/gi,
    (_m, scheme, _user, pass) => {
      if (isToken(pass)) return _m;
      return `${scheme}${tokenFor(`${_user}:${pass}`, "url_userinfo")}@`;
    },
    counter
  );

  // Large base64 blobs (file/artifact payloads, screenshots, HAR fragments).
  out = replaceAllMatches(
    out,
    /[A-Za-z0-9+/]{1024,}={0,2}/g,
    (m) => tokenFor(m, "base64", MAX_BASE64_BYTES),
    counter
  );

  // JWT (three base64url segments).
  out = replaceAllMatches(
    out,
    /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    (m) => tokenFor(m, "jwt"),
    counter
  );

  // AWS access key IDs.
  out = replaceAllMatches(
    out,
    /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    (m) => tokenFor(m, "aws_key"),
    counter
  );

  // Password hashes (MD5 / SHA1 / SHA256 / SHA512 hex).
  out = replaceAllMatches(
    out,
    /\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{96}|[a-f0-9]{128})\b/gi,
    (m) => tokenFor(m, "hash"),
    counter
  );

  // Generic key/value assignments in free text / shell output.
  out = replaceAllMatches(
    out,
    /(\b(?:pass(?:word|wd)?|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|bearer)\b\s*[:=]\s*["']?)([^\s"',;}]{4,})/gi,
    (_m, prefix, secret) => {
      if (isToken(secret)) return _m;
      return prefix + tokenFor(secret, "assignment");
    },
    counter
  );

  // Email addresses (PII).
  out = replaceAllMatches(
    out,
    /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b/g,
    (m) => tokenFor(m, "email"),
    counter
  );

  return { value: out, count: counter.count };
}

function redactGeneric(value, force = false, kind = "secret") {
  if (typeof value === "string") {
    return redactString(value, force, kind);
  }
  if (Array.isArray(value)) {
    let count = 0;
    const out = value.map((item) => {
      const r = redactGeneric(item, force, kind);
      count += r.count;
      return r.value;
    });
    return { value: out, count };
  }
  if (value && typeof value === "object") {
    let count = 0;
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      const sensitive =
        force ||
        SECRET_KEY_RE.test(key) ||
        PII_KEY_RE.test(key) ||
        B64_KEY_RE.test(key);
      const childKind = B64_KEY_RE.test(key)
        ? "base64"
        : SECRET_KEY_RE.test(key)
          ? key.toLowerCase()
          : kind;
      if (
        typeof item === "string" &&
        /^(?:arguments|args|input|content|payload|body)$/i.test(key)
      ) {
        // Tool-call arguments are often a JSON string; parse so key-based
        // detection also applies inside them.
        const parsed = tryParseJson(item);
        if (parsed !== undefined) {
          const r = redactGeneric(parsed, sensitive, childKind);
          out[key] = JSON.stringify(r.value);
          count += r.count;
          continue;
        }
      }
      const r = redactGeneric(item, sensitive, childKind);
      out[key] = r.value;
      count += r.count;
    }
    return { value: out, count };
  }
  return { value, count: 0 };
}

function tryParseJson(text) {
  const t = String(text || "").trim();
  if (!t || (t[0] !== "{" && t[0] !== "[")) return undefined;
  try {
    return JSON.parse(t);
  } catch {
    return undefined;
  }
}

function redactMessage(msg) {
  if (!msg || typeof msg !== "object") return { value: msg, count: 0 };
  let count = 0;
  const out = { ...msg };

  if (typeof out.content === "string") {
    const r = redactString(out.content, false, "content");
    out.content = r.value;
    count += r.count;
  } else if (Array.isArray(out.content)) {
    out.content = out.content.map((part) => {
      if (part && typeof part === "object" && typeof part.text === "string") {
        const r = redactString(part.text, false, "content");
        count += r.count;
        return { ...part, text: r.value };
      }
      return part;
    });
  }

  if (Array.isArray(out.tool_calls)) {
    out.tool_calls = out.tool_calls.map((call) => {
      if (!call || typeof call !== "object") return call;
      const fn = call.function;
      if (!fn || typeof fn !== "object" || typeof fn.arguments !== "string") {
        return call;
      }
      const parsed = tryParseJson(fn.arguments);
      if (parsed !== undefined) {
        const r = redactGeneric(parsed, false, "tool_arguments");
        count += r.count;
        return { ...call, function: { ...fn, arguments: JSON.stringify(r.value) } };
      }
      const r = redactString(fn.arguments, false, "tool_arguments");
      count += r.count;
      return { ...call, function: { ...fn, arguments: r.value } };
    });
  }

  if (out.function_call && typeof out.function_call === "object") {
    const fn = out.function_call;
    if (typeof fn.arguments === "string") {
      const r = redactString(fn.arguments, false, "tool_arguments");
      count += r.count;
      out.function_call = { ...fn, arguments: r.value };
    }
  }

  return { value: out, count };
}

/** Redact the provider-bound portion of an OpenAI-compatible request body. */
export function redactJsonRequest(text) {
  const parsed = tryParseJson(text);
  if (parsed === undefined || parsed === null || typeof parsed !== "object") {
    return { text, count: 0, redacted: false };
  }
  let count = 0;
  const body = { ...parsed };

  if (Array.isArray(body.messages)) {
    body.messages = body.messages.map((msg) => {
      const r = redactMessage(msg);
      count += r.count;
      return r.value;
    });
  }
  if (typeof body.prompt === "string") {
    const r = redactString(body.prompt, false, "prompt");
    body.prompt = r.value;
    count += r.count;
  }
  if (typeof body.input === "string") {
    const r = redactString(body.input, false, "input");
    body.input = r.value;
    count += r.count;
  } else if (Array.isArray(body.input)) {
    body.input = body.input.map((item) => {
      if (typeof item === "string") {
        const r = redactString(item, false, "input");
        count += r.count;
        return r.value;
      }
      return item;
    });
  }

  if (!count) return { text, count: 0, redacted: false };
  return { text: JSON.stringify(body), count, redacted: true };
}

/** Generic object redaction (useful for tests and non-chat payloads). */
export function redactJsonObject(obj) {
  const r = redactGeneric(obj, false, "generic");
  return { value: r.value, count: r.count };
}

/** Read the raw value for a token from the loopback vault. */
export function rawForToken(token) {
  if (typeof token !== "string" || !TOKEN_FULL_RE.test(token)) return undefined;
  try {
    const data = JSON.parse(
      fs.readFileSync(path.join(VAULT_DIR, `${token}.json`), "utf8")
    );
    return typeof data.raw === "string" ? data.raw : undefined;
  } catch {
    return undefined;
  }
}

/** Detokenize a string (used by tests; Python MCP has the production path). */
export function detokenizeText(text) {
  if (typeof text !== "string") return text;
  return text.replace(TOKEN_RE, (token) => {
    const raw = rawForToken(token);
    return raw === undefined ? token : raw;
  });
}
