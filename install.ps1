# Windows PowerShell installation script for Lite-Plus-agent

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

# Logging functions with colors
function Log-Info { param([string]$Message) Write-Host "$Message"    -ForegroundColor Cyan }
function Log-Success { param([string]$Message) Write-Host "$Message"    -ForegroundColor Green }
function Log-Warning { param([string]$Message) Write-Host "[WARNING] $Message"    -ForegroundColor Yellow }
function Log-Error { param([string]$Message) Write-Host "[ERROR] $Message"    -ForegroundColor Red }
function Log-Step { param([string]$Message) Write-Host "$Message"    -ForegroundColor Magenta }
function Log-Config { param([string]$Message) Write-Host "- $Message"    -ForegroundColor White }

function Redact-AgentArgs {
    param([string[]]$ArgList)
    $out = New-Object System.Collections.Generic.List[string]
    $hideNext = $false
    foreach ($item in @($ArgList)) {
        if ($hideNext) {
            $out.Add("***") | Out-Null
            $hideNext = $false
            continue
        }
        if ($item -eq "-t" -or $item -eq "--token" -or $item -eq "--cf-access-client-secret") {
            $out.Add($item) | Out-Null
            $hideNext = $true
            continue
        }
        if ($item -like "--token=*") {
            $out.Add("--token=***") | Out-Null
            continue
        }
        if ($item -like "--cf-access-client-secret=*") {
            $out.Add("--cf-access-client-secret=***") | Out-Null
            continue
        }
        $out.Add($item) | Out-Null
    }
    return ($out -join " ")
}

# Resolve native Program Files even when running inside 32-bit PowerShell (WOW64) on 64-bit Windows
$NativeProgramFiles = if ([Environment]::Is64BitOperatingSystem -and $Env:ProgramW6432) { $Env:ProgramW6432 } else { $Env:ProgramFiles }

# Default parameters
$InstallDir = Join-Path $NativeProgramFiles "Lite-Plus"
$ServiceName = "lite-plus-agent"
$GitHubProxy = ""
$AgentArgs = @()
$InstallVersion = ""
$GitHubRepo = "nuomiiiii/Lite-Plus-agent"
$LiteDir = Join-Path $NativeProgramFiles "Lite"
$LiteServiceName = "lite-agent"
$CustomLayout = $false

# Parse script arguments
for ($i = 0; $i -lt $args.Count; $i++) {
    switch ($args[$i]) {
        "--install-dir" {
            if (($i + 1) -ge $args.Count) { Log-Error "Missing value for --install-dir"; exit 1 }
            $InstallDir = $args[$i + 1]; $CustomLayout = $true; $i++; continue
        }
        "--install-service-name" {
            if (($i + 1) -ge $args.Count) { Log-Error "Missing value for --install-service-name"; exit 1 }
            $ServiceName = $args[$i + 1]; $CustomLayout = $true; $i++; continue
        }
        "--install-ghproxy" {
            if (($i + 1) -ge $args.Count) { Log-Error "Missing value for --install-ghproxy"; exit 1 }
            $GitHubProxy = $args[$i + 1]; $i++; continue
        }
        "--install-version" {
            if (($i + 1) -ge $args.Count) { Log-Error "Missing value for --install-version"; exit 1 }
            $InstallVersion = $args[$i + 1]; $i++; continue
        }
        Default { $AgentArgs += $args[$i] }
    }
}

if ([string]::IsNullOrWhiteSpace($ServiceName) -or $ServiceName -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$' -or $ServiceName -match '\.\.') {
    Log-Error "Invalid service name: $ServiceName (allowed: letters, digits, ., _, -)"
    exit 1
}
if ($InstallVersion -ne '' -and ($InstallVersion -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*$' -or $InstallVersion -match '\.\.')) {
    Log-Error "Invalid install version: $InstallVersion (allowed: letters, digits, ., _, -)"
    exit 1
}
if ($GitHubProxy -ne '') {
    $parsedProxy = $null
    if (-not [uri]::TryCreate($GitHubProxy, [UriKind]::Absolute, [ref]$parsedProxy) -or $parsedProxy.Scheme -ne 'https' -or [string]::IsNullOrWhiteSpace($parsedProxy.Host)) {
        Log-Error "GitHub proxy must be a valid https:// URL: $GitHubProxy"
        exit 1
    }
}

# Ensure running as Administrator
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)) {
    Log-Error "Please run this script as Administrator."
    exit 1
}

# Prepare GitHub proxy display
if ($GitHubProxy -ne '') { $ProxyDisplay = $GitHubProxy } else { $ProxyDisplay = '(direct)' }

# Detect architecture early for constructing binary name (check PROCESSOR_ARCHITEW6432 for 32-bit PowerShell on 64-bit OS)
$effectiveArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
switch ($effectiveArch.ToUpperInvariant()) {
    'AMD64' { $arch = 'amd64' }
    'ARM64' { $arch = 'arm64' }
    'X86'   { $arch = '386' }
    Default { Log-Error "Unsupported architecture: $effectiveArch"; exit 1 }
}

# Ensure installation directory exists for nssm and agent
Log-Step "Ensuring installation directory exists: $InstallDir"
New-Item -ItemType Directory -Path $InstallDir -Force -ErrorAction Stop | Out-Null # Ensure $InstallDir exists

# Check for nssm and download if not present
$nssmExeToUse = Join-Path $InstallDir "nssm.exe"

# Only use Administrator-owned $InstallDir\nssm.exe to prevent PATH hijacking when elevated.
$nssmCmd = $null
if (Test-Path $nssmExeToUse) {
    Log-Info "nssm found at $nssmExeToUse."
    try {
        $nssmVersionOutput = & $nssmExeToUse version 2>&1
        $nssmCmd = $nssmExeToUse
    }
    catch {
        Log-Warning "nssm from $InstallDir failed to execute 'nssm version'. Error: $_"
        $nssmCmd = $null
    }
}

# If still no usable local nssm command, download and verify official nssm 2.24
if (-not $nssmCmd) {
    Log-Info "nssm not found at $nssmExeToUse. Downloading official nssm 2.24..."
    $NssmVersion = "2.24"
    $NssmExpectedSha256 = "727D1E42275C605E0F04ABA98095C38A8E1E46DEF453CDFFCE42869428AA6743"
    $NssmZipUrl = "https://nssm.cc/release/nssm-$NssmVersion.zip"
    $RandTag = [guid]::NewGuid().ToString("N")
    $TempNssmZipPath = Join-Path $InstallDir ".nssm-$NssmVersion-$RandTag.zip"
    $TempExtractDir = Join-Path $InstallDir ".nssm_extract_$RandTag"

    try {
        Log-Info "Downloading nssm from $NssmZipUrl..."
        Invoke-WebRequest -Uri $NssmZipUrl -OutFile $TempNssmZipPath -UseBasicParsing -ErrorAction Stop

        $actualNssmSha256 = (Get-FileHash -Path $TempNssmZipPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
        if ($actualNssmSha256 -ne $NssmExpectedSha256) {
            Log-Error "nssm-$NssmVersion.zip SHA-256 verification failed (expected $NssmExpectedSha256, got $actualNssmSha256). Aborting."
            exit 1
        }
        Log-Success "Verified nssm-$NssmVersion.zip integrity (SHA-256)."

        if (Test-Path $TempExtractDir) { Remove-Item -Recurse -Force $TempExtractDir -ErrorAction Stop }
        New-Item -ItemType Directory -Path $TempExtractDir -Force -ErrorAction Stop | Out-Null

        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($TempNssmZipPath)
        try {
            $entry = $zip.Entries | Where-Object { ($_.FullName -replace '\\', '/') -eq "nssm-$NssmVersion/win32/nssm.exe" } | Select-Object -First 1
            if (-not $entry) {
                Log-Error "Could not find nssm-$NssmVersion/win32/nssm.exe inside nssm archive."
                exit 1
            }
            $NssmSourceExePath = Join-Path $TempExtractDir "nssm.exe"
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $NssmSourceExePath, $true)
        }
        finally {
            $zip.Dispose()
        }

        Copy-Item -Path $NssmSourceExePath -Destination $nssmExeToUse -Force -ErrorAction Stop
        $nssmCmd = $nssmExeToUse
        Log-Success "Downloaded and verified nssm at $nssmCmd."
    }
    catch {
        Log-Error "Failed to download or configure nssm: $_"
        Log-Error "Please install nssm manually from https://nssm.cc into $InstallDir\nssm.exe."
        exit 1
    }
    finally {
        if (Test-Path $TempNssmZipPath) { Remove-Item $TempNssmZipPath -Force -ErrorAction SilentlyContinue }
        if (Test-Path $TempExtractDir) { Remove-Item -Recurse -Force $TempExtractDir -ErrorAction SilentlyContinue }
    }
}

# Final check that nssm is operational
try {
    $nssmVersionOutput = & $nssmCmd version 2>&1
}
catch {
    Log-Error "nssm command ($nssmCmd) failed to execute. Error: $_"
    exit 1
}

Log-Step "Installation configuration:"
Log-Config "Service name: $ServiceName"
Log-Config "Install directory: $InstallDir"
Log-Config "Process: $(Join-Path $InstallDir 'Lite-Plus-agent.exe')"
Log-Config "GitHub proxy: $ProxyDisplay"
Log-Config "Agent arguments: $(Redact-AgentArgs $AgentArgs)"
if ($InstallVersion -ne "") {
    Log-Config "Specified agent version: $InstallVersion"
} else {
    Log-Config "Agent version: Latest"
}

# Paths
$BinaryName = "Lite-Plus-agent-windows-$arch.exe"
$AgentPath = Join-Path $InstallDir "Lite-Plus-agent.exe"

function Remove-AgentService {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return }
    if (-not (Test-AgentServiceExists $Name)) { return }
    $serviceStatus = (& $nssmCmd status $Name 2>&1 | Out-String) -replace "`0", ""
    if ($serviceStatus -notmatch "SERVICE_STOPPED") {
        Log-Info "Stopping service $Name..."
        & $nssmCmd stop $Name 2>&1 | Out-Null
    }
    Log-Info "Removing service $Name..."
    $removeOutput = (& $nssmCmd remove $Name confirm 2>&1 | Out-String) -replace "`0", ""
    if ($LASTEXITCODE -eq 0) {
        return
    }
    if ($removeOutput -match "Can't open service" -or $removeOutput -match "No such service" -or $removeOutput -match "does not exist") {
        return
    }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) {
        Stop-Service $Name -Force -ErrorAction SilentlyContinue
        sc.exe delete $Name | Out-Null
    }
}

function Wait-AgentService {
    param([string]$Name)
    for ($i = 0; $i -lt 15; $i++) {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -eq 'Running') { return $true }
        $status = (& $nssmCmd status $Name 2>&1 | Out-String) -replace "`0", ""
        if ($status -match 'SERVICE_RUNNING') { return $true }
        Start-Sleep -Seconds 1
    }
    return $false
}

function Test-AgentServiceExists {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $false }
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if ($svc) { return $true }
    $status = (& $nssmCmd status $Name 2>&1 | Out-String) -replace "`0", ""
    if ($status -match 'SERVICE_(STOPPED|RUNNING|PAUSED|START_PENDING|STOP_PENDING|CONTINUE_PENDING|PAUSE_PENDING)') {
        return $true
    }
    return $false
}

function Get-ServiceAppParameters {
    param([string]$Name)
    # Read AppParameters directly from Registry to avoid NSSM 2.24 UTF-16LE stdout
    # null-byte corruption under Windows PowerShell 5.1.
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name\Parameters"
    if (Test-Path $regPath) {
        try {
            $props = Get-ItemProperty -Path $regPath -Name AppParameters -ErrorAction Stop
            if ($null -ne $props -and $null -ne $props.AppParameters) {
                return @{ Ok = $true; Value = ([string]$props.AppParameters -replace "`0", "") }
            }
        }
        catch {}
    }
    if (-not $nssmCmd) {
        return @{ Ok = $false; Value = "" }
    }
    try {
        $global:LASTEXITCODE = 0
        $raw = (& $nssmCmd get $Name AppParameters 2>&1 | Out-String)
        if ($LASTEXITCODE -eq 0) {
            return @{ Ok = $true; Value = ($raw -replace "`0", "") }
        }
    }
    catch {}
    return @{ Ok = $false; Value = "" }
}

function Set-ServiceAppParameters {
    param([string]$Name, [string]$Value)
    # Write AppParameters directly to Registry as REG_SZ (not ExpandString) so
    # Windows PowerShell 5.1 quoting rules and %VAR% expansion cannot mangle args.
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name\Parameters"
    if (-not (Test-Path $regPath)) {
        New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
    }
    New-ItemProperty -Path $regPath -Name AppParameters -Value $Value -PropertyType String -Force -ErrorAction Stop | Out-Null
}

function ConvertFrom-ArgString {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $tokens = New-Object System.Collections.Generic.List[string]
    $current = New-Object System.Text.StringBuilder
    $inQuote = $false
    $hasToken = $false
    for ($idx = 0; $idx -lt $Text.Length; $idx++) {
        $ch = $Text[$idx]
        if ($ch -eq '\') {
            $bsCount = 0
            while ($idx -lt $Text.Length -and $Text[$idx] -eq '\') {
                $bsCount++
                $idx++
            }
            if ($idx -lt $Text.Length -and $Text[$idx] -eq '"') {
                $literalBs = [int][math]::Floor($bsCount / 2)
                if ($literalBs -gt 0) { $current.Append('\', $literalBs) | Out-Null }
                if (($bsCount % 2) -eq 1) {
                    $current.Append('"') | Out-Null
                }
                else {
                    $inQuote = -not $inQuote
                }
                $hasToken = $true
                continue
            }
            $current.Append('\', $bsCount) | Out-Null
            $hasToken = $true
            $idx--
            continue
        }
        if ($ch -eq '"') {
            $inQuote = -not $inQuote
            $hasToken = $true
            continue
        }
        if (-not $inQuote -and [char]::IsWhiteSpace($ch)) {
            if ($hasToken) {
                $tokens.Add($current.ToString()) | Out-Null
                $current.Clear() | Out-Null
                $hasToken = $false
            }
            continue
        }
        $current.Append($ch) | Out-Null
        $hasToken = $true
    }
    if ($hasToken) {
        $tokens.Add($current.ToString()) | Out-Null
    }
    return @($tokens.ToArray())
}

function Format-QuotedArgList {
    param([string[]]$ArgList)
    $formatted = New-Object System.Collections.Generic.List[string]
    foreach ($item in @($ArgList)) {
        if ($null -eq $item) { continue }
        $s = [string]$item
        if ($s -eq '' -or $s -match '[\s"]') {
            $escaped = $s -replace '(\\*)"', '$1$1\"'
            $escaped = $escaped -replace '(\\+)$', '$1$1'
            $formatted.Add('"' + $escaped + '"') | Out-Null
        }
        else {
            $formatted.Add($s) | Out-Null
        }
    }
    return ($formatted -join ' ')
}

function Test-HasNamedFlag {
    param([string[]]$ArgList, [string]$Name)
    foreach ($item in @($ArgList)) {
        if ($item -eq "--$Name" -or $item -like "--$Name=*") { return $true }
    }
    return $false
}

function Get-NamedFlagValue {
    param([string[]]$ArgList, [string]$Name)
    foreach ($item in @($ArgList)) {
        if ($item -eq "--$Name") { return "true" }
        if ($item.StartsWith("--$Name=")) { return $item.Substring("--$Name=".Length) }
    }
    return "true"
}

function Get-FlagArgValue {
    param([string[]]$ArgList, [string]$Name)
    $items = @($ArgList)
    for ($i = 0; $i -lt $items.Count; $i++) {
        $item = $items[$i]
        if ($item -eq "--$Name") {
            if (($i + 1) -lt $items.Count -and -not $items[$i + 1].StartsWith("-")) {
                return $items[$i + 1]
            }
            return ""
        }
        if ($item.StartsWith("--$Name=")) {
            return $item.Substring("--$Name=".Length)
        }
    }
    return ""
}

function Preserve-ExistingConfigArg {
    param([string[]]$Incoming, [string[]]$ExistingArgs)
    if (Test-HasNamedFlag $Incoming "config") {
        return @($Incoming)
    }
    $cfg = Get-FlagArgValue $ExistingArgs "config"
    if ([string]::IsNullOrWhiteSpace($cfg) -or -not (Test-Path $cfg)) {
        return @($Incoming)
    }
    $dest = Join-Path $InstallDir (Split-Path $cfg -Leaf)
    if ($cfg -ne $dest -and -not (Test-Path $dest)) {
        Log-Info "Copying config $(Split-Path $cfg -Leaf) to $InstallDir"
        Copy-Item $cfg $dest -Force -ErrorAction Stop
    }
    if (Test-Path $dest) {
        Log-Info "Keeping existing --config $dest"
        return @($Incoming + "--config" + $dest)
    }
    return @($Incoming)
}

function ConvertTo-BoolFlag {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $true }
    switch ($Value.Trim().ToLowerInvariant()) {
        "false" { return $false }
        "0" { return $false }
        "no" { return $false }
        "off" { return $false }
        default { return $true }
    }
}

function Add-RemoteControlArg {
    param([string[]]$ArgList, [bool]$Enabled)
    $trimmed = @($ArgList | Where-Object {
            $_ -notmatch '^--enable-remote-control(=|$)' -and $_ -notmatch '^--disable-web-ssh(=|$)'
        })
    if ($Enabled) {
        return @($trimmed + "--enable-remote-control=true")
    }
    return @($trimmed + "--enable-remote-control=false")
}

function Resolve-RemoteControlInstallArgs {
    param(
        [string[]]$Incoming,
        [bool]$ManagedExists,
        [string[]]$ExistingArgs,
        [bool]$ParseFailed = $false
    )
    if (Test-HasNamedFlag $Incoming "enable-remote-control") {
        return @($Incoming)
    }
    if (Test-HasNamedFlag $Incoming "disable-web-ssh") {
        $disabled = ConvertTo-BoolFlag (Get-NamedFlagValue $Incoming "disable-web-ssh")
        return @(Add-RemoteControlArg $Incoming (-not $disabled))
    }
    if (-not $ManagedExists -or $ParseFailed) {
        return @(Add-RemoteControlArg $Incoming $false)
    }
    if (Test-HasNamedFlag $ExistingArgs "enable-remote-control") {
        $enabled = ConvertTo-BoolFlag (Get-NamedFlagValue $ExistingArgs "enable-remote-control")
        return @(Add-RemoteControlArg $Incoming $enabled)
    }
    if (Test-HasNamedFlag $ExistingArgs "disable-web-ssh") {
        $disabled = ConvertTo-BoolFlag (Get-NamedFlagValue $ExistingArgs "disable-web-ssh")
        return @(Add-RemoteControlArg $Incoming (-not $disabled))
    }
    return @(Add-RemoteControlArg $Incoming $true)
}

$managedExists = $false
$parseFailed = $false
$existingArgs = @()
if (Test-AgentServiceExists $ServiceName) {
    $managedExists = $true
    $appParamsResult = Get-ServiceAppParameters $ServiceName
    if ($appParamsResult.Ok) {
        $existingArgs = ConvertFrom-ArgString $appParamsResult.Value
    }
    else {
        $parseFailed = $true
        Log-Warning "Existing service parameters for $ServiceName could not be read; defaulting remote control to disabled"
    }
}
elseif (-not $CustomLayout -and (Test-AgentServiceExists $LiteServiceName)) {
    $managedExists = $true
    $appParamsResult = Get-ServiceAppParameters $LiteServiceName
    if ($appParamsResult.Ok) {
        $existingArgs = ConvertFrom-ArgString $appParamsResult.Value
    }
    else {
        $parseFailed = $true
        Log-Warning "Existing service parameters for $LiteServiceName could not be read; defaulting remote control to disabled"
    }
}
$AgentArgs = @(Resolve-RemoteControlInstallArgs -Incoming $AgentArgs -ManagedExists $managedExists -ExistingArgs $existingArgs -ParseFailed $parseFailed)
$AgentArgs = @(Preserve-ExistingConfigArg -Incoming $AgentArgs -ExistingArgs $existingArgs)

function Get-DownloadUrl {
    param([string]$Repo, [string]$Tag, [string]$Name)
    $ReleasePath = if ([string]::IsNullOrWhiteSpace($Tag) -or $Tag -eq "latest") {
        "latest/download/$Name"
    }
    else {
        "download/$Tag/$Name"
    }
    $Url = "https://github.com/$Repo/releases/$ReleasePath"
    if ($GitHubProxy) {
        return "$($GitHubProxy.TrimEnd('/'))/$Url"
    }
    return $Url
}

function Get-ReleaseApiUrl {
    param([string]$Repo, [string]$Tag)
    if ([string]::IsNullOrWhiteSpace($Tag) -or $Tag -eq "latest") {
        return "https://api.github.com/repos/$Repo/releases/latest"
    }
    return "https://api.github.com/repos/$Repo/releases/tags/$Tag"
}

function Get-ExpectedSha256FromSums {
    param([string]$SumsPath, [string]$TargetName)
    foreach ($line in (Get-Content -Path $SumsPath -ErrorAction Stop)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $trimmed = $line.Trim()
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(?:\./)?(.+)$') {
            if ($Matches[2].Trim() -ceq $TargetName) {
                return $Matches[1].ToUpperInvariant()
            }
        }
    }
    return $null
}

function Get-ExpectedSha256FromGitHubRelease {
    param([string]$Repo, [string]$Tag, [string]$TargetName)
    $apiUrl = Get-ReleaseApiUrl $Repo $Tag
    $headers = @{
        "User-Agent" = "Lite-Plus-agent-installer"
        "Accept"     = "application/vnd.github+json"
    }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -ErrorAction Stop
    if ($null -eq $release -or $null -eq $release.assets) {
        return $null
    }
    foreach ($asset in @($release.assets)) {
        if ($null -ne $asset -and ($asset.name -ceq $TargetName) -and ($asset.digest -is [string]) -and ($asset.digest -cmatch '^sha256:([0-9a-fA-F]{64})$')) {
            return $Matches[1].ToUpperInvariant()
        }
    }
    return $null
}

$versionToInstall = "latest"
if ($InstallVersion -ne "") {
    Log-Info "Attempting to install specified version: $InstallVersion"
    $versionToInstall = $InstallVersion
}
else {
    Log-Info "No version specified, installing the latest version."
}
Log-Success "Installing Lite-Plus-agent version: $versionToInstall"

# Stage binary and SHA256SUMS inside $InstallDir and verify checksum BEFORE
# stopping or removing any existing service or overwriting $AgentPath so the
# installed executable inherits $InstallDir's Administrators/SYSTEM ACL rather
# than %TEMP%'s DACL.
$DownloadTag = [guid]::NewGuid().ToString("N")
$TempAgentPath = Join-Path $InstallDir ".Lite-Plus-agent-$DownloadTag.tmp"
$TempSumsPath = Join-Path $InstallDir ".Lite-Plus-agent-SHA256SUMS-$DownloadTag.tmp"
$UserAgent = "Lite-Plus-agent-install (+https://github.com/nuomiiiii/Lite-Plus-agent)"
$downloaded = $false
try {
    $DownloadUrl = Get-DownloadUrl $GitHubRepo $versionToInstall $BinaryName
    $SumsUrl = Get-DownloadUrl $GitHubRepo $versionToInstall "SHA256SUMS"
    Log-Info "URL: $DownloadUrl"
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $TempAgentPath -UseBasicParsing -UserAgent $UserAgent -ErrorAction Stop

    $expectedHash = $null
    $sumsError = $null
    try {
        Log-Info "Downloading SHA256SUMS: $SumsUrl"
        Invoke-WebRequest -Uri $SumsUrl -OutFile $TempSumsPath -UseBasicParsing -UserAgent $UserAgent -ErrorAction Stop
        $expectedHash = Get-ExpectedSha256FromSums -SumsPath $TempSumsPath -TargetName $BinaryName
        if (-not $expectedHash) {
            $sumsError = "SHA256SUMS does not contain a valid SHA-256 entry for $BinaryName"
        }
    }
    catch {
        $sumsError = $_.Exception.Message
    }

    if (-not $expectedHash) {
        $apiUrl = Get-ReleaseApiUrl $GitHubRepo $versionToInstall
        Log-Warning "SHA256SUMS unavailable ($sumsError); falling back to GitHub Release API digest: $apiUrl"
        try {
            $expectedHash = Get-ExpectedSha256FromGitHubRelease -Repo $GitHubRepo -Tag $versionToInstall -TargetName $BinaryName
        }
        catch {
            Log-Error "Failed to obtain SHA-256 checksum from SHA256SUMS or GitHub Release API ($apiUrl): $_. Refusing to install unverified binary."
            exit 1
        }
    }
    if (-not $expectedHash) {
        Log-Error "Neither SHA256SUMS nor GitHub Release API provided a valid SHA-256 digest for $BinaryName. Refusing to install unverified binary."
        exit 1
    }

    $actualHash = (Get-FileHash -Path $TempAgentPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
    if ($actualHash -ne $expectedHash) {
        Log-Error "SHA-256 verification failed for $BinaryName (expected $expectedHash, got $actualHash). Aborting."
        exit 1
    }
    Log-Success "Verified $BinaryName SHA-256 checksum."
    $downloaded = $true
}
catch {
    Log-Error "Download or verification failed: $_"
    exit 1
}
finally {
    if (-not $downloaded -and (Test-Path $TempAgentPath)) { Remove-Item $TempAgentPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path $TempSumsPath) { Remove-Item $TempSumsPath -Force -ErrorAction SilentlyContinue }
}
if (-not $downloaded) {
    Log-Error "Download failed"
    exit 1
}

# Stop the destination Lite-Plus-agent service only after verified binary is ready.
try {
    if (Test-AgentServiceExists $ServiceName) {
        Remove-AgentService -Name $ServiceName
    }
    Move-Item -Path $TempAgentPath -Destination $AgentPath -Force -ErrorAction Stop
    Log-Success "Verified and installed to $AgentPath"
}
catch {
    Log-Error "Failed to install verified binary to ${AgentPath}: $_"
    exit 1
}
finally {
    if (Test-Path $TempAgentPath) { Remove-Item $TempAgentPath -Force -ErrorAction SilentlyContinue }
}

# Register and start service
Log-Step "Configuring Windows service with nssm..."
$argString = Format-QuotedArgList -ArgList $AgentArgs
& $nssmCmd install $ServiceName $AgentPath
if (-not [string]::IsNullOrWhiteSpace($argString)) {
    Set-ServiceAppParameters -Name $ServiceName -Value $argString
}
& $nssmCmd set $ServiceName DisplayName "Lite-Plus Agent Service"
& $nssmCmd set $ServiceName Start SERVICE_AUTO_START
& $nssmCmd set $ServiceName AppExit Default Restart
& $nssmCmd set $ServiceName AppRestartDelay 5000
& $nssmCmd set $ServiceName AppDirectory $InstallDir
& $nssmCmd start $ServiceName
if (-not (Wait-AgentService -Name $ServiceName)) {
    Log-Error "Lite-Plus-agent service $ServiceName did not become running"
    exit 1
}
if (-not $CustomLayout -and $ServiceName -ne $LiteServiceName -and (Test-AgentServiceExists $LiteServiceName)) {
    Log-Step "Retiring previous service $LiteServiceName after Lite-Plus-agent is running..."
    & $nssmCmd set $LiteServiceName AppExit Default Exit 2>&1 | Out-Null
    Remove-AgentService -Name $LiteServiceName
}
Log-Success "Service $ServiceName installed and started using nssm."

Log-Success "Lite-Plus-agent installation completed!"
Log-Config "Service name: $ServiceName"
Log-Config "Process: $AgentPath"
Log-Config "Arguments: $(Redact-AgentArgs $AgentArgs)"
