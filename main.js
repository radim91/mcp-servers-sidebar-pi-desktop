"use strict";

/**
 * MCP Servers — PI-Desktop plugin (work-panel view).
 *
 * Plugin id: local.mcp-servers
 * View:      contributes.views[0] -> views/index.html (right work panel)
 *
 * Purpose: list the MCP servers installed on this machine, grouped by the
 * config file they come from, each with an enable/disable toggle.
 *
 * Why raw node:fs (same rationale as the bundled pi.file-manager):
 *   The host `pi.fs` gateway is scoped to a workspace root and refuses whole-
 *   tree write scopes, and it rejects absolute paths outside the registered
 *   roots. MCP configs live in the user's home directory (outside any project),
 *   so discovery and write-back go through Node's fs inside this plugin's own
 *   process. We therefore own the safety: a credential deny list, JSON-only
 *   parsing, and atomic writes (temp file + rename).
 *
 * Channels: the view calls window.pluginBridge.invoke("mcp.<op>", payload),
 *   which the host forwards to onPanelInvoke below (custom channels are not
 *   permission-gated by the host; we validate every payload ourselves).
 */

const fs = require("node:fs/promises");
const path = require("node:path");
const os = require("node:os");

// ── limits ──────────────────────────────────────────────────────────────────
const MAX_CONFIG_BYTES = 512 * 1024; // a config file with servers is small
const MAX_SERVERS = 200; // per source, and overall
const MAX_WRITE_BYTES = 1024 * 1024;

// ── credential / sensitive path deny list (refuse to read or write these) ──
const DENY_SEGMENTS = new Set([
  ".git",
  ".ssh",
  ".aws",
  ".gnupg",
  ".gpg",
  ".npmrc",
  ".git-credentials",
  ".netrc",
  "_netrc",
]);
const DENY_EXACT_NAMES = new Set([".env"]);
const DENY_NAME_PREFIXES = [".env.", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
const DENY_EXTENSIONS = new Set([".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"]);

// ── module state ────────────────────────────────────────────────────────────
let settings = {}; // pi.plugin settings for this plugin
let lastScan = null; // { at, sources } — short cache so list/toggle agree
let scanInFlight = null; // de-dup concurrent scans

// ── error helpers ───────────────────────────────────────────────────────────
function fail(code, message) {
  const error = new Error(message || code);
  error.code = code;
  return error;
}

function toFailure(error) {
  return {
    ok: false,
    code: typeof error?.code === "string" ? error.code : "INTERNAL",
    message: String(error?.message ?? error),
  };
}

// ── path safety ─────────────────────────────────────────────────────────────
function segmentsOf(target) {
  return String(target)
    .replace(/\\/g, "/")
    .split("/")
    .filter((part) => part && part !== ".");
}

function isDenied(target) {
  for (const segment of segmentsOf(target)) {
    const lower = segment.toLowerCase();
    if (DENY_SEGMENTS.has(lower)) return true;
    if (DENY_EXACT_NAMES.has(lower)) return true;
    if (DENY_NAME_PREFIXES.some((prefix) => lower.startsWith(prefix))) return true;
    if (DENY_EXTENSIONS.has(path.extname(lower))) return true;
  }
  return false;
}

/**
 * Expand a path template against the user's home dir and platform env vars.
 * Returns an absolute path, or null if it cannot be resolved.
 */
function resolveTemplate(template) {
  const home = os.homedir();
  const env = process.env;
  let value = String(template || "");
  value = value
    .replace(/\$\{HOME\}/g, home)
    .replace(/\$HOME\b/g, home)
    .replace(/\$\{APPDATA\}/g, env.APPDATA || "")
    .replace(/\$\{LOCALAPPDATA\}/g, env.LOCALAPPDATA || "")
    .replace(/\$\{XDG_CONFIG_HOME\}/g, env.XDG_CONFIG_HOME || path.join(home, ".config"));
  // Tilde form.
  if (value.startsWith("~/")) value = path.join(home, value.slice(2));
  else if (value === "~") value = home;
  return path.resolve(value);
}

// ── pick selectors (module scope: shared by discovery and write-back) ──────
const PICK_MCP_SERVERS = "mcpServers";
const PICK_SERVERS = "servers";
const PICK_TOP = "$top";
const PICK_VSCODE_MCP = "vscode.mcp";
const PICK_GEMINI_MCP = "$gemini-mcp";
const PICK_TOML_MCP = "$toml-mcp";

/**
 * Well-known MCP config locations. Each source has:
 *   id       stable identifier (used to build server keys)
 *   label    human-friendly name shown in the UI
 *   formats  array of { path, pick } — `pick` selects the object that holds
 *            the server map from the parsed JSON.
 *
 * The server map is `{ name: { command, args, env } }` (stdio) or
 * `{ name: { url, headers } }` (http/sse). We accept a few common wrappers:
 *   - { mcpServers: { ... } }   (Claude / Codex / generic / PI-Desktop)
 *   - { servers:    { ... } }   (some tools)
 *   - { ... }                   (a bare top-level map)
 *   - VS Code / Cursor store MCP under a "mcp" key inside settings.json.
 */
function sourceDescriptors() {
  const home = os.homedir();
  const xdg = process.env.XDG_CONFIG_HOME || path.join(home, ".config");
  const appdata = process.env.APPDATA || path.join(home, "AppData", "Roaming");
  const localappdata =
    process.env.LOCALAPPDATA || path.join(home, "AppData", "Local");

  return [
    {
      id: "pi-desktop",
      label: "PI-Desktop",
      formats: [
        { path: path.join(home, ".pi", "agent", "mcp.json"), pick: PICK_MCP_SERVERS },
      ],
    },
    {
      id: "generic",
      label: "~/.mcp.json",
      formats: [{ path: path.join(home, ".mcp.json"), pick: PICK_MCP_SERVERS }],
    },
    {
      id: "cursor",
      label: "Cursor",
      formats: [{ path: path.join(home, ".cursor", "mcp.json"), pick: PICK_MCP_SERVERS }],
    },
    {
      id: "claude-desktop",
      label: "Claude Desktop",
      formats: [
        // macOS
        {
          path: path.join(
            home,
            "Library",
            "Application Support",
            "Claude",
            "claude_desktop_config.json",
          ),
          pick: PICK_MCP_SERVERS,
        },
        // Linux / Windows
        { path: path.join(appdata, "Claude", "claude_desktop_config.json"), pick: PICK_MCP_SERVERS },
      ],
    },
    {
      id: "codex",
      label: "Codex",
      formats: [
        { path: path.join(home, ".codex", "mcp.json"), pick: PICK_MCP_SERVERS },
        { path: path.join(home, ".codex", "config.toml"), pick: PICK_TOML_MCP },
      ],
    },
    {
      id: "gemini",
      label: "Gemini CLI",
      formats: [
        { path: path.join(xdg, "gemini", "settings.json"), pick: PICK_GEMINI_MCP },
        { path: path.join(appdata, "gemini", "settings.json"), pick: PICK_GEMINI_MCP },
      ],
    },
    {
      id: "vscode",
      label: "VS Code",
      formats: [
        { path: path.join(xdg, "Code", "User", "settings.json"), pick: PICK_VSCODE_MCP },
        { path: path.join(appdata, "Code", "User", "settings.json"), pick: PICK_VSCODE_MCP },
      ],
    },
    {
      id: "vscode-insiders",
      label: "VS Code Insiders",
      formats: [
        {
          path: path.join(xdg, "Code - Insiders", "User", "settings.json"),
          pick: PICK_VSCODE_MCP,
        },
        {
          path: path.join(appdata, "Code - Insiders", "User", "settings.json"),
          pick: PICK_VSCODE_MCP,
        },
      ],
    },
    {
      id: "generic-mcp-dir",
      label: "~/.config/mcp/mcp.json",
      formats: [{ path: path.join(xdg, "mcp", "mcp.json"), pick: PICK_MCP_SERVERS }],
    },
  ];
}

// ── parsing ─────────────────────────────────────────────────────────────────
function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Pull the server map out of a parsed config object using a `pick` selector.
 * Returns a plain object `{ name: serverDef }` or null.
 */
function extractServerMap(parsed, pick) {
  if (!isPlainObject(parsed)) return null;

  if (pick === PICK_MCP_SERVERS) {
    return isPlainObject(parsed.mcpServers) ? parsed.mcpServers : null;
  }
  if (pick === PICK_SERVERS) {
    return isPlainObject(parsed.servers) ? parsed.servers : null;
  }
  if (pick === PICK_TOP) {
    // A bare top-level map of server defs. Only accept if it "looks like" a
    // server map (at least one value has command/url/type).
    const values = Object.values(parsed);
    if (values.length === 0) return null;
    const looksLikeServers = values.some(
      (v) =>
        isPlainObject(v) &&
        ("command" in v || "url" in v || "type" in v || "args" in v),
    );
    return looksLikeServers ? parsed : null;
  }
  if (pick === PICK_VSCODE_MCP) {
    // VS Code stores MCP servers under the "mcp" setting:
    //   "mcp": { "servers": { name: { type, url | command, ... } } }
    const mcp = parsed.mcp;
    if (!isPlainObject(mcp)) return null;
    return isPlainObject(mcp.servers) ? mcp.servers : null;
  }
  if (pick === PICK_GEMINI_MCP) {
    // Gemini CLI: { "mcpServers": { name: {...} } } (same as generic).
    if (isPlainObject(parsed.mcpServers)) return parsed.mcpServers;
    return null;
  }
  if (pick === PICK_TOML_MCP) {
    // Codex config.toml: [mcp_servers.<name>] sections. We do a light parse of
    // the TOML without a dependency: collect [mcp_servers.x] tables and their
    // command/args/url keys. Returns null on any ambiguity.
    return parseTomlMcpServers(typeof parsed === "string" ? parsed : null);
  }
  return null;
}

/**
 * Minimal, dependency-free reader for Codex's `[mcp_servers.<name>]` TOML
 * sections. Only understands the subset Codex uses: `command = "..."`,
 * `args = ["..."]`, `url = "..."`, and a `enabled = bool`. Anything fancier
 * yields null (we then skip the source) rather than guess.
 */
function parseTomlMcpServers(text) {
  if (typeof text !== "string" || !text) return null;
  const lines = text.split(/\r?\n/);
  const servers = {};
  let current = null;
  let inSection = false;

  const tableRe = /^\s*\[\s*mcp_servers\s*\.\s*("?)([^"\]]+)\1\s*\]\s*$/;
  const kvRe = /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$/;

  for (const raw of lines) {
    const line = raw.replace(/#.*$/, "").trim();
    if (!line) continue;
    if (line.startsWith("[[")) {
      current = null;
      inSection = false;
      continue;
    }
    const table = tableRe.exec(line);
    if (table) {
      inSection = true;
      current = table[2].trim();
      servers[current] = servers[current] || {};
      continue;
    }
    if (line.startsWith("[")) {
      // Some other table: leave the mcp_servers section.
      inSection = false;
      current = null;
      continue;
    }
    if (!inSection || !current) continue;
    const kv = kvRe.exec(line);
    if (!kv) continue;
    const key = kv[1];
    servers[current][key] = parseTomlValue(kv[2]);
  }
  return Object.keys(servers).length > 0 ? servers : null;
}

function parseTomlValue(raw) {
  const value = raw.trim();
  if (value === "true") return true;
  if (value === "false") return false;
  // String (single or double quoted).
  if (
    (value.startsWith('"') && value.endsWith('"')) ||
    (value.startsWith("'") && value.endsWith("'"))
  ) {
    return value.slice(1, -1);
  }
  // Array of strings.
  if (value.startsWith("[") && value.endsWith("]")) {
    const inner = value.slice(1, -1).trim();
    if (!inner) return [];
    return inner
      .split(",")
      .map((part) => parseTomlValue(part))
      .filter((part) => part !== undefined);
  }
  // Bare number.
  if (/^-?\d+(\.\d+)?$/.test(value)) return Number(value);
  return value;
}

/**
 * Normalize a raw server definition into the shape the UI consumes.
 */
function normalizeServer(name, def) {
  if (!isPlainObject(def)) {
    // Some configs allow a bare string shortcut: { name: "command" }.
    if (typeof def === "string" && def) {
      return {
        name,
        transport: "stdio",
        command: def,
        args: [],
        url: null,
        hasEnv: false,
      };
    }
    return null;
  }

  let transport = "stdio";
  if (def.type) {
    const t = String(def.type).toLowerCase();
    if (t === "http" || t === "sse" || t === "streamable-http") transport = t === "sse" ? "sse" : "http";
    else if (t === "stdio") transport = "stdio";
  }
  if (!def.type && def.url) transport = "http";

  const args = Array.isArray(def.args) ? def.args.map(String) : [];
  const command = typeof def.command === "string" ? def.command : null;
  const url = typeof def.url === "string" ? def.url : null;
  const hasEnv = isPlainObject(def.env) && Object.keys(def.env).length > 0;

  return { name, transport, command, args, url, hasEnv };
}

// ── discovery ───────────────────────────────────────────────────────────────
/**
 * Read one source descriptor: find the first existing, readable config file,
 * parse it, and return { source, file, servers } or null if nothing is there.
 */
async function readSource(source) {
  for (const format of source.formats) {
    let filePath;
    try {
      filePath = resolveTemplate(format.path);
    } catch {
      continue;
    }
    if (!filePath || isDenied(filePath)) continue;

    let text;
    try {
      const stat = await fs.stat(filePath);
      if (!stat.isFile() || stat.size > MAX_CONFIG_BYTES) continue;
      text = await fs.readFile(filePath, "utf8");
    } catch {
      continue; // not present / unreadable -> try the next format
    }

    let parsed;
    const pick = format.pick;
    if (pick === PICK_TOML_MCP) {
      parsed = text; // handled inside extractServerMap
    } else {
      try {
        parsed = JSON.parse(text);
      } catch {
        continue; // not JSON -> skip
      }
    }

    const serverMap = extractServerMap(parsed, pick);
    if (!serverMap || Object.keys(serverMap).length === 0) continue;

    const servers = [];
    for (const [name, def] of Object.entries(serverMap)) {
      if (servers.length >= MAX_SERVERS) break;
      const normalized = normalizeServer(name, def);
      if (!normalized) continue;
      servers.push({
        ...normalized,
        // The file's own enabled flag, if present. Absent -> undefined.
        fileEnabled: typeof def.enabled === "boolean" ? def.enabled : undefined,
      });
    }

    if (servers.length === 0) continue;

    return {
      sourceId: source.id,
      sourceLabel: source.label,
      file: filePath,
      format: pick === PICK_TOML_MCP ? "toml" : "json",
      servers,
    };
  }
  return null;
}

/**
 * Scan all sources and merge with the persisted toggle state.
 *
 * Effective enabled = plugin setting (if the user toggled it) else the file's
 * own `enabled` flag (if present) else true.
 */
async function scan() {
  if (scanInFlight) return scanInFlight;
  scanInFlight = (async () => {
    const sources = await Promise.all(sourceDescriptors().map(readSource));
    const found = sources.filter(Boolean);

    const state = (settings && settings.mcpState) || {};
    const writeBack = settings?.writeBackToSource !== false; // default true

    const allServers = [];
    const sourceList = [];
    for (const source of found) {
      const rows = source.servers.map((server) => {
        const key = `${source.sourceId}::${server.name}`;
        const override = state[key];
        let enabled;
        if (typeof override === "boolean") enabled = override;
        else if (typeof server.fileEnabled === "boolean") enabled = server.fileEnabled;
        else enabled = true;
        return {
          key,
          name: server.name,
          transport: server.transport,
          command: server.command,
          args: server.args,
          url: server.url,
          hasEnv: server.hasEnv,
          enabled,
        };
      });
      allServers.push(...rows);
      sourceList.push({
        sourceId: source.sourceId,
        sourceLabel: source.sourceLabel,
        file: source.file,
        format: source.format,
        count: rows.length,
        enabledCount: rows.filter((row) => row.enabled).length,
        servers: rows,
      });
    }

    const result = {
      at: Date.now(),
      writeBack,
      total: allServers.length,
      enabledTotal: allServers.filter((row) => row.enabled).length,
      sources: sourceList,
    };
    lastScan = result;
    return result;
  })();
  try {
    return await scanInFlight;
  } finally {
    scanInFlight = null;
  }
}

// ── write-back ──────────────────────────────────────────────────────────────
/**
 * Atomically write text to a path (temp file + rename), respecting the
 * credential deny list and size cap.
 */
async function atomicWrite(filePath, text) {
  if (isDenied(filePath)) throw fail("DENIED_PATH", `refused path: ${filePath}`);
  const buffer = Buffer.from(text, "utf8");
  if (buffer.length > MAX_WRITE_BYTES) throw fail("LIMIT_EXCEEDED", "config too large to write");
  const dir = path.dirname(filePath);
  const tmp = path.join(dir, `.${path.basename(filePath)}.${Date.now()}.tmp`);
  try {
    await fs.writeFile(tmp, buffer, "utf8");
    await fs.rename(tmp, filePath);
  } catch (error) {
    await fs.unlink(tmp).catch(() => {});
    throw error;
  }
}

/**
 * Set the `enabled` flag on one server inside a JSON config file.
 * Locates the server map using the same pick logic as discovery.
 */
async function writeEnabledToSource(file, format, pick, serverName, enabled) {
  let text;
  try {
    text = await fs.readFile(file, "utf8");
  } catch (error) {
    throw fail("READ_FAILED", `cannot read ${file}: ${error?.message ?? error}`);
  }

  if (format === "toml") {
    // Toggle `enabled = bool` on the [mcp_servers.<name>] table.
    const updated = toggleTomlEnabled(text, serverName, enabled);
    if (updated === null) throw fail("UNSUPPORTED", "could not locate the TOML table");
    await atomicWrite(file, updated);
    return;
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw fail("INVALID_JSON", "source is not valid JSON; not modified");
  }

  const map = locateServerMap(parsed, pick);
  if (!map || !Object.prototype.hasOwnProperty.call(map, serverName)) {
    throw fail("NOT_FOUND", `server "${serverName}" not found in ${file}`);
  }
  const entry = map[serverName];
  if (!isPlainObject(entry)) {
    throw fail("UNSUPPORTED", "server entry is not an object; not modified");
  }
  entry.enabled = enabled;

  await atomicWrite(file, `${JSON.stringify(parsed, null, 2)}\n`);
}

/**
 * Find the object that holds the server map for a given pick selector.
 * Returns the object (so a mutation of its entry persists) or null.
 */
function locateServerMap(parsed, pick) {
  if (!isPlainObject(parsed)) return null;
  switch (pick) {
    case "mcpServers":
      return isPlainObject(parsed.mcpServers) ? parsed.mcpServers : null;
    case "servers":
      return isPlainObject(parsed.servers) ? parsed.servers : null;
    case "$top":
      return parsed;
    case "vscode.mcp":
      if (!isPlainObject(parsed.mcp)) return null;
      return isPlainObject(parsed.mcp.servers) ? parsed.mcp.servers : null;
    case PICK_GEMINI_MCP:
      return isPlainObject(parsed.mcpServers) ? parsed.mcpServers : null;
    default:
      return null;
  }
}

/**
 * Toggle `enabled = bool` inside `[mcp_servers.<name>]` in a TOML string.
 * Returns the new text, or null if the table cannot be found unambiguously.
 */
function toggleTomlEnabled(text, name, enabled) {
  const tableRe = new RegExp(
    `^\\s*\\[\\s*mcp_servers\\s*\\.\\s*"?${escapeRegex(name)}"?\\s*\\]\\s*$`,
    "m",
  );
  const match = tableRe.exec(text);
  if (!match) return null;

  const lines = text.split(/\r?\n/);
  const startLine = text.slice(0, match.index).split(/\r?\n/).length - 1;
  // Find the end of the table (next line starting with '[').
  let endLine = lines.length;
  for (let i = startLine + 1; i < lines.length; i += 1) {
    if (/^\s*\[/.test(lines[i])) {
      endLine = i;
      break;
    }
  }

  const enabledRe = /^\s*enabled\s*=\s*(true|false)\s*$/;
  let found = false;
  for (let i = startLine + 1; i < endLine; i += 1) {
    if (enabledRe.test(lines[i])) {
      lines[i] = `enabled = ${enabled ? "true" : "false"}`;
      found = true;
      break;
    }
  }
  if (!found) {
    // Insert right after the table header.
    lines.splice(startLine + 1, 0, `enabled = ${enabled ? "true" : "false"}`);
  }
  return lines.join("\n");
}

function escapeRegex(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// ── channel handlers ────────────────────────────────────────────────────────
async function handleList() {
  return { ok: true, ...(await scan()) };
}

async function handleToggle(payload) {
  const key = typeof payload?.key === "string" ? payload.key : "";
  if (!key) throw fail("INVALID_ARGUMENT", "key is required");
  const parts = key.split("::");
  const sourceId = parts[0];
  const serverName = parts.slice(1).join("::");
  if (!sourceId || !serverName) throw fail("INVALID_ARGUMENT", "key must be <source>::<server>");

  const scanResult = await scan();
  const source = scanResult.sources.find((entry) => entry.sourceId === sourceId);
  const server = source?.servers.find((row) => row.key === key);
  if (!server) throw fail("NOT_FOUND", `server not found: ${key}`);

  const nextEnabled = !server.enabled;

  // 1) Persist the override in plugin settings.
  const state = (settings.mcpState || {}) ;
  state[key] = nextEnabled;
  settings = { ...settings, mcpState: state };
  try {
    await pi.plugin.setSettings({ mcpState: state });
  } catch {
    /* in-memory state already updated; settings write is best-effort */
  }

  // 2) Optionally write back to the source config file.
  let wroteSource = false;
  let sourceError = null;
  if (settings.writeBackToSource !== false && source) {
    try {
      // Derive the pick selector and file format for this source file.
      // `source` here is the scan-result entry (has `format`), while the
      // descriptor carries the `formats` list with each `pick`.
      const descriptor = sourceDescriptors().find((entry) => entry.id === sourceId);
      const pick = descriptor?.formats.find((entry) => entry.path === source.file)?.pick;
      const isToml = source.format === "toml" || pick === PICK_TOML_MCP;
      if (pick) {
        if (isToml) {
          await writeEnabledToSource(source.file, "toml", pick, serverName, nextEnabled);
        } else {
          await writeEnabledToSource(source.file, "json", pick, serverName, nextEnabled);
        }
        wroteSource = true;
      }
    } catch (error) {
      sourceError = toFailure(error);
    }
  }

  // Refresh the cached scan so the response reflects the new state.
  lastScan = null;
  const fresh = await scan();

  return {
    ok: true,
    key,
    enabled: nextEnabled,
    wroteSource,
    sourceError,
    total: fresh.total,
    enabledTotal: fresh.enabledTotal,
  };
}

async function handleSettings() {
  return {
    ok: true,
    writeBackToSource: settings.writeBackToSource !== false,
  };
}

async function handleSetSetting(payload) {
  const key = payload?.key;
  const value = payload?.value;
  if (key === "writeBackToSource" && typeof value === "boolean") {
    settings = { ...settings, writeBackToSource: value };
    await pi.plugin.setSettings({ writeBackToSource: value });
    return { ok: true, writeBackToSource: value };
  }
  throw fail("INVALID_ARGUMENT", "unsupported setting");
}

// ── lifecycle ───────────────────────────────────────────────────────────────
async function onLoad() {
  try {
    settings = (await pi.plugin.getSettings()) || {};
  } catch {
    settings = {};
  }
  // Pre-warm the scan so the first list call is fast.
  scan().catch(() => {});
}

function onUnload() {
  scanInFlight = null;
  lastScan = null;
}

async function onPanelInvoke(channel, payload) {
  switch (channel) {
    case "mcp.list":
      return handleList();
    case "mcp.toggle":
      return handleToggle(payload);
    case "mcp.refresh":
      lastScan = null;
      return handleList();
    case "mcp.settings":
      return handleSettings();
    case "mcp.setSetting":
      return handleSetSetting(payload);
    default:
      throw fail("UNSUPPORTED", `unknown channel: ${channel}`);
  }
}

module.exports = { onLoad, onUnload, onPanelInvoke };
