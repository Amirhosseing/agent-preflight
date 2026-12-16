param(
  [string]$Version = "latest",
  [string]$InstallDir = "$env:LOCALAPPDATA\Programs\agent-preflight"
)

$ErrorActionPreference = "Stop"
$repo = "Amirhosseing/agent-preflight"
$bin = "agent-preflight"
$headers = @{ "User-Agent" = "agent-preflight-installer" }

function Resolve-LatestVersion {
  # Follow the releases/latest redirect first; this avoids unauthenticated
  # GitHub API rate limits on shared CI and NAT addresses.
  try {
    $request = [System.Net.HttpWebRequest]::Create("https://github.com/$repo/releases/latest")
    $request.AllowAutoRedirect = $false
    $request.Method = "HEAD"
    $request.UserAgent = "agent-preflight-installer"
    $response = $request.GetResponse()
    $location = $response.Headers["Location"]
    $response.Close()
    if ($location -match "/releases/tag/([^/]+)$") { return $Matches[1] }
  } catch {
    # Fall through to the API.
  }
  $apiHeaders = @{ "User-Agent" = "agent-preflight-installer" }
  $token = if ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } elseif ($env:GH_TOKEN) { $env:GH_TOKEN } else { "" }
  if ($token) { $apiHeaders["Authorization"] = "Bearer $token" }
  $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers $apiHeaders
  return $release.tag_name
}

if ($Version -eq "latest") {
  $Version = Resolve-LatestVersion
}
if (-not $Version) { throw "could not determine latest version" }
$ver = $Version.TrimStart("v")
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "amd64" }
$asset = "${bin}_${ver}_windows_${arch}.exe"
$base = "https://github.com/$repo/releases/download/$Version"
$tmp = Join-Path $env:TEMP ("agent-preflight-install-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
  Write-Host "Downloading $asset ($Version)..."
  Invoke-WebRequest -Uri "$base/$asset" -OutFile (Join-Path $tmp $asset) -UseBasicParsing -Headers $headers
  $sums = Invoke-RestMethod -Uri "$base/SHA256SUMS" -UseBasicParsing -Headers $headers
  if ($sums -notmatch '(?m)^[0-9a-fA-F]{64}\s{2}') {
    throw "downloaded SHA256SUMS is not a checksum file; the release asset may still be uploading"
  }
  $line = ($sums -split "`n" | Where-Object { $_ -match [regex]::Escape($asset) } | Select-Object -First 1)
  if (-not $line) { throw "checksum entry not found for $asset" }
  $expected = ($line -split "\s+")[0]
  $actual = (Get-FileHash (Join-Path $tmp $asset) -Algorithm SHA256).Hash.ToLower()
  if ($expected.ToLower() -ne $actual) { throw "checksum verification failed for $asset" }
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  Copy-Item (Join-Path $tmp $asset) (Join-Path $InstallDir "$bin.exe") -Force
  Write-Host "Installed $bin $Version to $(Join-Path $InstallDir "$bin.exe")"
  Write-Host "Add $InstallDir to PATH to run $bin from any shell."
} finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
