# Installs the adera CLI on Windows: a single adera.exe, no Go or other runtime needed, no administrator rights.
#
#   powershell -c "irm https://github.com/MATII-Technologies/matii-sc/releases/latest/download/install.ps1 | iex"
#   powershell -c "irm https://secrets.example.com/cli/install.ps1 | iex"      # from your console (uses its mirror, if any)
#
# Environment:
#   ADERA_CLI_DOWNLOAD_URL  https mirror holding adera_windows_<arch>.exe and SHA256SUMS (default: GitHub releases)
#   ADERA_VERSION           release to install, e.g. v1.0.1 (default: latest; ignored with a mirror)
#   ADERA_INSTALL_DIR       target folder (default %LOCALAPPDATA%\Programs\adera)
#   ADERA_NO_MODIFY_PATH    set to 1 to leave the user PATH unchanged
#   ADERA_RELEASES_URL      releases root laid out like GitHub's (latest/download/…, download/<tag>/…)
#
# A console serving this script may set, in an enclosing scope, $AderaDefaultDownloadUrl (its mirror),
# $AderaReleasesUrl (its own /cli/releases) and $AderaConsoleHost (shown in the sign-in hint).
& {
  $ErrorActionPreference = 'Stop'
  $ProgressPreference = 'SilentlyContinue'
  # Windows PowerShell 5.1 may not offer TLS 1.2 by default.
  [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

  $releases = 'https://github.com/MATII-Technologies/matii-sc/releases'
  if ($env:ADERA_RELEASES_URL) { $releases = $env:ADERA_RELEASES_URL }
  elseif (Test-Path variable:AderaReleasesUrl) { $releases = $AderaReleasesUrl }
  $releases = $releases.TrimEnd('/')
  $console = if (Test-Path variable:AderaConsoleHost) { $AderaConsoleHost } else { 'https://<your console>' }
  $base = $env:ADERA_CLI_DOWNLOAD_URL
  if (-not $base -and (Test-Path variable:AderaDefaultDownloadUrl)) { $base = $AderaDefaultDownloadUrl }
  if (-not $base) {
    if ($env:ADERA_VERSION) {
      $tag = $env:ADERA_VERSION
      if (-not $tag.StartsWith('v')) { $tag = "v$tag" }
      $base = "$releases/download/$tag"
    } else {
      $base = "$releases/latest/download"
    }
  }
  if ($base -notmatch '^https://') { throw 'adera install: the download address must be https' }
  $base = $base.TrimEnd('/')

  $cpu = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
  switch ($cpu) {
    'AMD64' { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    default { throw "adera install: unsupported architecture $cpu" }
  }
  $name = "adera_windows_$arch.exe"

  $tmp = Join-Path ([IO.Path]::GetTempPath()) ("adera-install-" + [Guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $tmp | Out-Null
  try {
    Write-Host "Downloading adera for Windows ($arch)"
    foreach ($file in @($name, 'SHA256SUMS')) {
      try { Invoke-WebRequest -UseBasicParsing -Uri "$base/$file" -OutFile (Join-Path $tmp $file) }
      catch { throw "adera install: download failed ($file): $($_.Exception.Message)" }
    }

    $expected = $null
    foreach ($line in Get-Content (Join-Path $tmp 'SHA256SUMS')) {
      $parts = $line.Trim() -split '\s+'
      if ($parts.Count -eq 2 -and $parts[1].TrimStart('*') -eq $name) { $expected = $parts[0].ToLowerInvariant() }
    }
    $actual = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $tmp $name)).Hash.ToLowerInvariant()
    if (-not $expected -or $expected -ne $actual) { throw "adera install: checksum mismatch for $name" }

    $dir = $env:ADERA_INSTALL_DIR
    if (-not $dir) { $dir = Join-Path $env:LOCALAPPDATA 'Programs\adera' }
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $exe = Join-Path $dir 'adera.exe'
    $old = "$exe.old"
    if (Test-Path $old) { Remove-Item -Force $old -ErrorAction SilentlyContinue }
    if (Test-Path $exe) {
      # A running adera.exe (adera update) cannot be overwritten, but it can be renamed.
      try { Remove-Item -Force $exe } catch { Move-Item -Force $exe $old }
    }
    Move-Item -Force (Join-Path $tmp $name) $exe
  } finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
  }

  Write-Host "Installed $(& $exe version) to $exe"
  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  $onPath = @($userPath -split ';' | Where-Object { $_.TrimEnd('\') -ieq $dir.TrimEnd('\') }).Count -gt 0
  if (-not $onPath) {
    if ($env:ADERA_NO_MODIFY_PATH -eq '1') {
      Write-Host "$dir is not on your PATH; add it to run adera from any folder."
    } else {
      $newPath = if ($userPath) { "$userPath;$dir" } else { $dir }
      [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
      $env:Path = "$env:Path;$dir"
      Write-Host "Added $dir to your user PATH. Open a new terminal to use adera there."
    }
  }
  Write-Host "Next: adera auth login --host $console"
}
