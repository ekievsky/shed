<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
    <img alt="shed — macOS Disk Audit CLI" src="assets/banner-dark.svg" width="560">
  </picture>
</p>

<p align="center">
  <strong>Hybrid macOS disk-audit CLI</strong> — fast local scanning, read-only verification by your own AI agent, and an interactive terminal UI where <em>you</em> decide what gets removed.
</p>

<p align="center">
  <img alt="Platform: macOS" src="https://img.shields.io/badge/platform-macOS-000000?logo=apple&logoColor=white">
  <img alt="Built with Go" src="https://img.shields.io/badge/built%20with-Go-00ADD8?logo=go&logoColor=white">
  <img alt="Agents: Claude, Codex, Antigravity" src="https://img.shields.io/badge/agents-Claude%20%7C%20Codex%20%7C%20Antigravity-4ADE80">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue"></a>
</p>

> [!IMPORTANT]
> **Privacy & Safety:** **No data is ever sent to the tool creator.** `shed` has no backend, server, or telemetry. Scanning runs 100% locally on your Mac, and only a compact summary of directory sizes/paths is passed to your selected agent CLI (`claude`, `codex`, or `agy`) under your own account. **Nothing is ever deleted automatically.**

## Why `shed`?

- **Fast local scan first (0 tokens):** Measures APFS allocated sizes (sparse-safe, hardlink-deduplicated, skips iCloud Drive stalls), known dev hotspots, project artifacts, and duplicate archives.
- **Smart read-only verification:** Your own AI agent double-checks only flagged unknowns and anomalies, deduplicates overlapping paths, and groups everything into **Tier 1 (safe)**, **Tier 2 (re-download cost)**, and **Tier 3 (user judgment)**.
- **Safe interactive cleanup:** Browse findings in a Bubble Tea TUI, reveal items in Finder, and delete only what you select and confirm — moving files to macOS Trash and running only whitelisted CLI commands.

## Screenshots

![shed scanning screen with privacy disclaimer](assets/screenshot-scan.png)

![shed tiered disk audit report](assets/screenshot-report.png)

## Install

Requires **macOS** and at least one installed agent CLI (`claude`, `codex`, or `agy`). No Go runtime is required for Homebrew or prebuilt binaries.

### Homebrew
```zsh
brew install ekievsky/tap/shed
```

### Prebuilt Binary (GitHub Releases)
Copy and paste into your terminal to install the latest release (auto-detects Apple Silicon `arm64` or Intel `amd64`):

```zsh
ARCH=$(uname -m | sed 's/x86_64/amd64/')
TAG=$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/ekievsky/shed/releases/latest | sed 's|.*/||')
curl -fsSL "https://github.com/ekievsky/shed/releases/download/${TAG}/shed_${TAG#v}_darwin_${ARCH}.tar.gz" | tar -xz shed
sudo mkdir -p /usr/local/bin && sudo mv shed /usr/local/bin/shed
```

Or download manually from [GitHub Releases](https://github.com/ekievsky/shed/releases).

### Go Install *(requires Go 1.25+)*
```zsh
go install github.com/ekievsky/shed/cmd/shed@latest
```

### Build from Source *(requires Go 1.25+)*
```zsh
git clone https://github.com/ekievsky/shed.git
cd shed
go build -o shed ./cmd/shed
```

> **Tip:** Grant your terminal **Full Disk Access** (System Settings → Privacy & Security → Full Disk Access) so `shed` can scan `~/Desktop`, `~/Documents`, `~/Downloads`, and `~/Library` completely.

## Usage

```zsh
shed                  # Scan disk, verify with your AI agent, and review results
shed --agent [name]   # Pick or switch AI agent (claude, codex, agy)
shed --model <name>   # Optional model override (defaults to agent's own default)
shed --version        # Print version
shed --help           # Show help and privacy notice
```

On first run, `shed` detects installed agent CLIs, prompts you once, and saves your choice to `~/.config/shed/config.json`.

### Interactive TUI Controls

| Key | Action |
| :--- | :--- |
| `↑` / `↓` or `j` / `k` | Navigate items |
| `Space` | Toggle item selection |
| `1` | Select all actionable Tier 1 items |
| `c` | Clear selection |
| `o` | Reveal highlighted path in Finder |
| `d` | Open confirmation modal for selected items |
| `q` | Quit |

## Supported Agents (Bring Your Own Agent)

`shed` provides no API keys or hosted models — it invokes the agent CLI you already have installed and logged in (works with both subscriptions and API keys, using each CLI's own default model unless `--model` is set).

| Agent | CLI | Behavior |
| :--- | :--- | :--- |
| **Claude Code** | `claude` | Read-only plan mode; write/edit tools blocked; MCP servers disabled (`--strict-mcp-config`) |
| **Codex** | `codex` | OS-level `read-only` sandbox; structured JSON schema output; skips user config/MCP (`--ignore-user-config`) |
| **Antigravity** | `agy` | Plan mode with session-only read-only permissions; streams progress (`stream-json`) with 45s MCP stall diagnostics |

## What It Scans

- **Mobile:** CoreSimulator devices & runtimes (keeps newest iOS/watchOS separate), Xcode (`DerivedData`, old `iOS DeviceSupport` keeping newest, `Previews`, `IB Support`, `DocumentationCache`, `Archives`), CocoaPods, SwiftPM, Android SDK/NDK/AVDs, Flutter `~/.pub-cache`, Kotlin/Native `~/.konan`, Unity `Library/`.
- **Frontend / JS:** `node_modules`, npm, pnpm, Yarn, Bun, `.next` / `.nuxt` / `.turbo` / `.parcel-cache`, Playwright, Cypress.
- **Backend:** Go (`go-build`, `~/go/pkg/mod` hint), Rust (`Cargo.toml` + `target/`, Cargo registry), Python (`venv`/`.venv`, `pip`, `uv`, Poetry, Conda), Elixir (`mix.exs` + `_build`), Gradle, Maven, Ivy/sbt.
- **DevOps & Cloud:** Docker Desktop VM (`Docker.raw` + prune), Colima, Lima, Minikube, Terraform (`.terraform/` + plugin cache), Helm, Homebrew cache.
- **AI / ML:** Ollama, LM Studio, HuggingFace, PyTorch Hub, Whisper (`~/.cache/*` split individually to avoid double-counting).
- **General:** Auto-discovers `~/Desktop`, `~/Documents`, `~/Projects`, `~/Developer`, `~/Code`, `~/Workspace`, `~/Workspaces`, `~/src`, `~/Repos`, `~/dev`, `~/work`, `~/git`; flags VS Code unregistered extension versions & `CachedExtensionVSIXs`, duplicate `foo.zip` + `foo/` pairs, leftover installers (`.dmg`/`.pkg`/`.bin`), Trash, and system-managed `com.apple.os.update-*` snapshots (noted only, never deleted).

## Safety Guarantees

- **Runtime-enforced read-only verification:** Agents run with read-only runtime controls (OS Seatbelt sandbox on Codex; plan mode + tool/command allowlists on Claude Code and Antigravity), not just prompt instructions.
- **No arbitrary shell execution:** The agent only returns typed action descriptors (`trash_path`, `simctl_delete_unavailable`, `simctl_delete_runtime`, `simctl_erase_previews`, `brew_cleanup`, `docker_prune`, `manual_hint`) mapped to hardcoded Go executors.
- **Trash for files, explicit confirmation for CLI tools:** Filesystem removals (`trash_path`) move items to macOS Trash via Finder (with `~/.Trash` fallback — never `rm -rf`). Tool-managed actions (`simctl`, `brew cleanup`, `docker prune`) run directly and are permanent (regenerable/re-downloadable), with the exact command previewed in the confirmation modal before you press `y`.
- **Hardcoded denylist:** Enforced in Go (raw + symlink-resolved, case-insensitive) blocking `/System`, critical OS roots, `~/Library/Group Containers`, Chrome/Safari profiles, `Code/User`, `Cursor/User`, `Photos Library.photoslibrary`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `Keychains`, `Mail`, `Messages`, and `com.apple.os.update-*`.

## License

MIT — see [LICENSE](LICENSE).
