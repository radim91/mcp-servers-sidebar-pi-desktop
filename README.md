# MCP Servers

A [PI-Desktop](https://github.com/vastsa/PI-Desktop) plugin that lists every Model Context Protocol (MCP) server installed on your machine in the right **work panel**, each with a one-click enable/disable toggle.

## Features

- **Discovers MCP servers from well-known config files** across the tools you already use:
  - PI-Desktop (`~/.pi/agent/mcp.json`)
  - Generic `~/.mcp.json`
  - Cursor, Claude Desktop, Codex (JSON + TOML), Gemini CLI, VS Code / VS Code Insiders
- **Grouped by source** — each server shows which config file it came from, its transport (`stdio` / `http` / `sse`), and the resolved command or URL.
- **Toggle switches** to enable or disable any server at a glance; disabled servers are visually dimmed with a strikethrough name.
- **Persistent state** — toggle state is saved in plugin settings.
- **Optional write-back** — when enabled (default), toggles are written back to the original config file (JSON or TOML) using atomic writes (temp file + rename), so the change is visible to the host tool too.
- **Theme-aware** — uses PI-Desktop CSS variables, so it adapts to light and dark themes.

## Safety

Discovery and write-back run in the plugin's own process via Node `fs`, since MCP configs live in the user's home directory (outside any workspace). The plugin enforces its own safety model:

- A credential deny list refuses to read or write sensitive paths (`.ssh`, `.aws`, `.env`, `.pem`, `id_rsa`, etc.).
- JSON-only parsing for config files; TOML is handled with a minimal dependency-free reader for Codex's `[mcp_servers.*]` tables.
- Size caps on reads (512 KB) and writes (1 MB), and a per-source server limit.
- Atomic writes: a temp file is written and renamed over the target, with cleanup on failure.

## Installation

Drop the plugin folder into your PI-Desktop plugins directory (or register it via the plugin manager):

```
mcp-servers/
├── manifest.json
├── main.js
└── views/
    └── index.html
```

No build step required — the view is a single self-contained HTML file.

Then restart PI-Desktop (or reload plugins). **MCP Servers** appears in the right work panel's header menu (server icon).

## Permissions

| Permission | Purpose |
|------------|---------|
| `ui.view` | Dock the server list in the right work panel |

## Configuration

| Setting | Type | Default | Description |
|---------|------|---------|-------------|
| `writeBackToSource` | boolean | `true` | Write toggle state back to the source config file |

## License

MIT
