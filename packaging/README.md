# Packaging

The repository doubles as a Homebrew tap and a Scoop bucket for the latest
release binaries.

## Homebrew (macOS and Linux)

```sh
brew tap Amirhosseing/agent-preflight https://github.com/Amirhosseing/agent-preflight
brew install agent-preflight
```

The formula lives at [`Formula/agent-preflight.rb`](../Formula/agent-preflight.rb).

## Scoop (Windows)

```powershell
scoop bucket add agent-preflight https://github.com/Amirhosseing/agent-preflight
scoop install agent-preflight
```

The manifest lives at [`bucket/agent-preflight.json`](../bucket/agent-preflight.json)
and supports both 64-bit and arm64 Windows releases.

## Install scripts

```sh
# Linux/macOS
curl -fsSL https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.sh | sh
```

```powershell
# Windows PowerShell
irm https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.ps1 | iex
```

The release workflow refreshes the Homebrew formula and Scoop bucket from the
release `SHA256SUMS` after publishing a tag.
