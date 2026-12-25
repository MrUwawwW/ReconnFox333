#Requires -Version 5.1
<#
  ReconnFox333 dependency installer (Windows / PowerShell)

  Installs, per-user (no admin required):
    - Node.js LTS (portable zip)
    - Go (portable zip)
    - subfinder, assetfinder, httpx, katana, gau, waybackurls (go install)
    - dirsearch (pip --user)

  Then runs 'node reconfox.js --doctor'.

  Usage:
    powershell -ExecutionPolicy Bypass -File .\install.ps1
    powershell -ExecutionPolicy Bypass -File .\install.ps1 -SkipNode -SkipGo
#>
[CmdletBinding()]
param(
  [switch]$SkipNode,
  [switch]$SkipGo,
  [switch]$SkipDirsearch
)

$ErrorActionPreference = 'Stop'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 } catch { }

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProgramsDir = Join-Path $env:LOCALAPPDATA 'Programs'
$NodeHome = Join-Path $ProgramsDir 'nodejs'
$GoHome = Join-Path $ProgramsDir 'go'
$GoWorkspace = Join-Path $env:USERPROFILE 'go'
$GoBin = Join-Path $GoWorkspace 'bin'

function Write-Step([string]$Message) {
  Write-Host ""
  Write-Host "==> $Message" -ForegroundColor DarkYellow
}

function Write-Ok([string]$Message) {
  Write-Host "    [ok] $Message" -ForegroundColor Green
}

function Write-Warn2([string]$Message) {
  Write-Host "    [!!] $Message" -ForegroundColor Yellow
}

function Have([string]$Command) {
  return [bool](Get-Command $Command -ErrorAction SilentlyContinue)
}

function Add-UserPath([string]$Dir) {
  if ([string]::IsNullOrWhiteSpace($Dir)) { return }
  $Dir = $Dir.TrimEnd('\')
  if (-not (Test-Path -LiteralPath $Dir)) { return }

  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if ($null -eq $userPath) { $userPath = '' }
  $isPresent = $false
  foreach ($part in $userPath.Split(';')) {
    if ($part.TrimEnd('\') -ieq $Dir) { $isPresent = $true; break }
  }
  if (-not $isPresent) {
    $newPath = ($userPath.TrimEnd(';') + ';' + $Dir).TrimStart(';')
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
    Write-Ok "Added to user PATH: $Dir"
  }

  $inSession = $false
  foreach ($part in $env:Path.Split(';')) {
    if ($part.TrimEnd('\') -ieq $Dir) { $inSession = $true; break }
  }
  if (-not $inSession) {
    $env:Path = $env:Path.TrimEnd(';') + ';' + $Dir
  }
}

function Refresh-SessionPath {
  $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
  $user = [Environment]::GetEnvironmentVariable('Path', 'User')
  $parts = @()
  if ($machine) { $parts += $machine }
  if ($user) { $parts += $user }
  $env:Path = ($parts -join ';')
}

function Get-RemoteFile([string]$Url, [string]$OutFile) {
  if (Test-Path -LiteralPath $OutFile) {
    Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
  }
  $curl = Get-Command curl.exe -ErrorAction SilentlyContinue
  if (-not $curl) { $curl = Get-Command curl -ErrorAction SilentlyContinue }
  if ($curl) {
    Write-Host "    downloading with curl..." -ForegroundColor DarkGray
    & $curl.Source -L --fail --retry 4 --retry-delay 2 --connect-timeout 20 --silent --show-error -o $OutFile $Url
    $item = Get-Item -LiteralPath $OutFile -ErrorAction SilentlyContinue
    if ($LASTEXITCODE -eq 0 -and $item -and $item.Length -gt 0) { return }
    Write-Warn2 "curl download failed (exit $LASTEXITCODE); falling back to WebClient"
  }
  $client = New-Object System.Net.WebClient
  try {
    $client.Headers.Add('User-Agent', 'ReconnFox333-installer')
    $client.DownloadFile($Url, $OutFile)
  } finally {
    $client.Dispose()
  }
  $item = Get-Item -LiteralPath $OutFile -ErrorAction SilentlyContinue
  if (-not $item -or $item.Length -eq 0) { throw "Download failed: $Url" }
}

function Expand-ZipFast([string]$Zip, [string]$Destination) {
  $tar = Get-Command tar.exe -ErrorAction SilentlyContinue
  if (-not $tar) { $tar = Get-Command tar -ErrorAction SilentlyContinue }
  if ($tar) {
    & $tar.Source -xf $Zip -C $Destination
    if ($LASTEXITCODE -eq 0) { return }
    Write-Warn2 'tar extraction failed; falling back to Expand-Archive'
  }
  Expand-Archive -LiteralPath $Zip -DestinationPath $Destination -Force
}

function Install-Tree([string]$Source, [string]$Destination) {
  if (Test-Path -LiteralPath $Destination) {
    Remove-Item -LiteralPath $Destination -Recurse -Force
  }
  try {
    Move-Item -LiteralPath $Source -Destination $Destination -Force
    return
  } catch {
    Write-Warn2 'fast move failed; copying files instead'
  }
  New-Item -ItemType Directory -Path $Destination -Force | Out-Null
  Copy-Item -Path (Join-Path $Source '*') -Destination $Destination -Recurse -Force
}

function Install-PortableNode {
  if (Have 'node') {
    $v = & node --version
    Write-Ok "Node.js already available: $v"
    return
  }
  Write-Step "Downloading Node.js LTS (portable)"
  $index = Invoke-RestMethod -Uri 'https://nodejs.org/dist/index.json' -UseBasicParsing
  $lts = $index | Where-Object { $_.lts -ne $false } | Select-Object -First 1
  if (-not $lts) { throw 'Could not resolve the latest Node.js LTS version' }

  $ver = $lts.version
  $zip = Join-Path $env:TEMP "reconfox-node-$ver.zip"
  $tmp = Join-Path $env:TEMP "reconfox-node-$ver"
  $url = "https://nodejs.org/dist/$ver/node-$ver-win-x64.zip"
  Write-Host "    source: $url" -ForegroundColor DarkGray
  Get-RemoteFile $url $zip

  if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
  New-Item -ItemType Directory -Path $tmp -Force | Out-Null
  Expand-ZipFast $zip $tmp
  $inner = Get-ChildItem -LiteralPath $tmp -Directory | Select-Object -First 1
  if (-not $inner) { throw 'Node.js archive did not contain a folder' }

  Install-Tree $inner.FullName $NodeHome

  Add-UserPath $NodeHome
  if (-not (Have 'node')) {
    $env:Path = $env:Path + ';' + $NodeHome
  }
  Write-Ok "Node.js $ver installed to $NodeHome"
}

function Install-PortableGo {
  if (Have 'go') {
    $v = & go version
    Write-Ok "Go already available: $v"
    return
  }
  Write-Step "Downloading Go (portable)"
  $info = Invoke-RestMethod -Uri 'https://go.dev/dl/?mode=json' -UseBasicParsing
  $file = $info[0].files | Where-Object { $_.os -eq 'windows' -and $_.arch -eq 'amd64' -and $_.kind -eq 'archive' } | Select-Object -First 1
  if (-not $file) { throw 'Could not resolve a Windows amd64 Go archive' }

  $zip = Join-Path $env:TEMP $file.filename
  $tmp = Join-Path $env:TEMP 'reconfox-go-extract'
  $url = 'https://go.dev/dl/' + $file.filename
  Write-Host "    source: $url" -ForegroundColor DarkGray
  Get-RemoteFile $url $zip

  if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force }
  New-Item -ItemType Directory -Path $tmp -Force | Out-Null
  Expand-ZipFast $zip $tmp
  $inner = Join-Path $tmp 'go'
  if (-not (Test-Path -LiteralPath $inner)) { throw 'Go archive did not contain a go folder' }

  Install-Tree $inner $GoHome

  Add-UserPath (Join-Path $GoHome 'bin')
  if (-not (Have 'go')) {
    $env:Path = $env:Path + ';' + (Join-Path $GoHome 'bin')
  }
  Write-Ok "Go installed to $GoHome"
}

function Resolve-Go {
  if (Have 'go') { return 'go' }
  $candidate = Join-Path $GoHome 'bin\go.exe'
  if (Test-Path -LiteralPath $candidate) { return $candidate }
  return $null
}

function Install-GoTools {
  $go = Resolve-Go
  if (-not $go) {
    Write-Warn2 'Go is unavailable - skipping Go-based recon tools'
    return
  }

  New-Item -ItemType Directory -Path $GoBin -Force | Out-Null
  $env:GOBIN = $GoBin
  if (-not $env:GOPATH) { $env:GOPATH = $GoWorkspace }
  Add-UserPath $GoBin

  $tools = @(
    @{ Name = 'subfinder';   Pkgs = @('github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest') },
    @{ Name = 'assetfinder'; Pkgs = @('github.com/tomnomnom/assetfinder@latest') },
    @{ Name = 'httpx';       Pkgs = @('github.com/projectdiscovery/httpx/cmd/httpx@latest') },
    @{ Name = 'katana';      Pkgs = @('github.com/projectdiscovery/katana/cmd/katana@latest') },
    @{ Name = 'gau';         Pkgs = @('github.com/lc/gau/v2/cmd/gau@latest') },
    @{ Name = 'waybackurls'; Pkgs = @('github.com/tomnomnom/waybackurls@latest') }
  )

  foreach ($tool in $tools) {
    $exe = Join-Path $GoBin ($tool.Name + '.exe')
    if (Test-Path -LiteralPath $exe) {
      Write-Ok "$($tool.Name) already installed"
      continue
    }
    Write-Step "Installing $($tool.Name)"
    $installed = $false
    foreach ($pkg in $tool.Pkgs) {
      & $go install $pkg
      if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $exe)) {
        $installed = $true
        break
      }
      Write-Warn2 "Package $pkg failed (exit $LASTEXITCODE); trying fallback..."
    }
    if ($installed) {
      Write-Ok "$($tool.Name) installed"
    } else {
      Write-Warn2 "Failed to install $($tool.Name)"
    }
  }
}

function Resolve-Python {
  foreach ($candidate in @('python', 'python3', 'py')) {
    if (Have $candidate) { return $candidate }
  }
  return $null
}

function Install-Dirsearch {
  if (Have 'dirsearch') {
    Write-Ok 'dirsearch already available'
    return
  }
  $py = Resolve-Python
  if (-not $py) {
    Write-Warn2 'Python is unavailable - skipping dirsearch (install Python 3, then: pip install --user dirsearch)'
    return
  }
  Write-Step 'Installing dirsearch via pip --user'
  & $py -m pip install --user --upgrade dirsearch
  if ($LASTEXITCODE -ne 0) {
    Write-Warn2 "pip install dirsearch failed (exit $LASTEXITCODE)"
  } else {
    Write-Ok 'dirsearch installed'
  }

  $userScripts = $null
  try {
    $userScripts = (& $py -c "import sysconfig;print(sysconfig.get_path('scripts','nt_user'))" 2>$null | Select-Object -First 1)
  } catch { }
  if ($userScripts) { Add-UserPath $userScripts }

  try {
    $userBase = (& $py -c "import site;print(site.USER_BASE)" 2>$null | Select-Object -First 1)
    if ($userBase) { Add-UserPath (Join-Path $userBase 'Scripts') }
  } catch { }

  if (-not (Have 'dirsearch')) {
    $known = @()
    if ($userScripts) { $known += (Join-Path $userScripts 'dirsearch.exe') }
    if ($userBase) { $known += (Join-Path (Join-Path $userBase 'Scripts') 'dirsearch.exe') }
    foreach ($k in $known) {
      if ($k -and (Test-Path -LiteralPath $k)) {
        $env:Path = $env:Path + ';' + (Split-Path -Parent $k)
      }
    }
  }
}

Write-Host ""
Write-Host "  ReconnFox333 - dependency installer" -ForegroundColor DarkYellow
Write-Host "  Project: $ProjectRoot" -ForegroundColor DarkGray
Write-Step 'Refreshing environment PATH'
Refresh-SessionPath
Write-Ok 'PATH refreshed'

if (-not $SkipNode) { Install-PortableNode }
if (-not $SkipGo) {
  Install-PortableGo
  Install-GoTools
}
if (-not $SkipDirsearch) { Install-Dirsearch }

Add-UserPath $GoBin
if (Test-Path -LiteralPath $NodeHome) { Add-UserPath $NodeHome }
if (Test-Path -LiteralPath (Join-Path $GoHome 'bin')) { Add-UserPath (Join-Path $GoHome 'bin') }

Write-Step 'Verifying toolchain'
Push-Location $ProjectRoot
try {
  if (Have 'node') {
    & node .\reconfox.js --doctor
  } else {
    $nodeExe = Join-Path $NodeHome 'node.exe'
    if (Test-Path -LiteralPath $nodeExe) {
      & $nodeExe .\reconfox.js --doctor
    } else {
      Write-Warn2 'Node.js is not available yet. Open a new terminal and run: node .\reconfox.js --doctor'
    }
  }
} finally {
  Pop-Location
}

Write-Host ""
Write-Host "  Installation complete." -ForegroundColor DarkYellow
Write-Host "  If a tool is still missing, open a NEW terminal so PATH updates apply." -ForegroundColor Gray
Write-Host ""
Write-Host "  Start the web app:   double-click start.bat" -ForegroundColor Gray
Write-Host "  Stop the web app:    double-click stop.bat" -ForegroundColor Gray
Write-Host "  URL:                 http://localhost:3333" -ForegroundColor Gray
Write-Host ""
