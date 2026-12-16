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
# Linux/macOS (latest release)
curl -fsSL https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.sh | sh

# or from a specific release asset, pinned to that version
curl -fsSL https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.1/install.sh \
  | AGENT_PREFLIGHT_VERSION=v0.2.1 sh
```

```powershell
# Windows PowerShell (latest release)
irm https://raw.githubusercontent.com/Amirhosseing/agent-preflight/main/scripts/install.ps1 | iex

# or from a specific release asset, pinned to that version
Invoke-WebRequest https://github.com/Amirhosseing/agent-preflight/releases/download/v0.2.1/install.ps1 -OutFile install.ps1
./install.ps1 -Version v0.2.1
```

Both scripts verify the downloaded binary against the release `SHA256SUMS`.
`latest` is resolved by following the GitHub `releases/latest` redirect, so
shared CI/NAT addresses do not hit unauthenticated API rate limits; both scripts
also accept `GITHUB_TOKEN`/`GH_TOKEN` as an API fallback. The release workflow
stages `install.sh` and `install.ps1` as release assets, refreshes the Homebrew
formula and Scoop bucket from `SHA256SUMS` after publishing a tag, and CI
smoke-tests the installers on Linux, macOS and Windows.
The Homebrew formula uses `livecheck` with the GitHub latest-release strategy,
and the Scoop `autoupdate` block reads hashes from the release `SHA256SUMS`.
