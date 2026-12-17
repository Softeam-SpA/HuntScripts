<#
.SYNOPSIS
    Hunts an IIS server for signs of NemesIIS exploitation attempts.

.DESCRIPTION
    1) Web-log hunt: scans IIS W3C access logs and HTTP.sys HTTPERR logs (since -Since) for:
         - Smart/fullwidth quote and line-separator encodings: %E2%80%9C  %E2%80%9D  %EF%BC%82  %E2%80%A8
           (also double-encoded and already-decoded forms)
         - Cookieless session tokens: /(X(  /(S(  /(A(  /(F(  ...
         - /.../ path segments
         - aspnet_webadmin and WinSxS paths
         - Payload strings (Blackpoint): Shared+Sub+New, WScript.Shell, StdOut.ReadAll
       Every match is reported, whatever the response code.

    2) Host hunt:
         - w3wp.exe spawning cmd.exe / powershell.exe / whoami.exe / vbc.exe (+ other LOLBins)
           from Sysmon (Event 1), Security 4688 and live processes
         - Outbound network connections owned by w3wp.exe (live + Sysmon Event 3)
         - Files created by w3wp.exe (Sysmon Event 11)
         - New/modified files in IIS web roots and "Temporary ASP.NET Files"
         - ASP.NET 1309 events whose text matches the indicators

    Results are written as CSV files plus a summary.txt in -OutputDir.
    Run elevated (Administrator) so the Security log, Sysmon log and all folders are readable.

.PARAMETER Since
    Start of the hunt window. Default: 2026-12-08. Note: IIS logs use UTC dates.

.PARAMETER IisLogPath
    One or more IIS log folders. Default: read from applicationHost.config, plus %SystemDrive%\inetpub\logs\LogFiles.

.PARAMETER HttpErrLogPath
    HTTPERR folder(s). Default: from the HTTP service registry key, else %windir%\System32\LogFiles\HTTPERR.

.PARAMETER WebRoot
    Extra web-root folders to check for new files (IIS site physical paths are added automatically).

.PARAMETER OutputDir
    Where reports are written. Default: C:\Users\Public\NemesIIS-Hunt-<timestamp>

.PARAMETER SkipLogs
    Skip the web-log hunt.

.PARAMETER SkipHost
    Skip the host hunt.

.EXAMPLE
    .\Hunt-NemesIIS.ps1

.EXAMPLE
    .\Hunt-NemesIIS.ps1 -Since '2026-12-01' -IisLogPath 'D:\IISLogs' -OutputDir 'D:\IR\nemesiis'

.NOTES
    Exit code: 0 = no findings, 1 = findings to review, 2 = script error.
    Compatible with Windows PowerShell 5.1 and PowerShell 7.
#>
[CmdletBinding()]
param(
    [datetime]$Since = [datetime]'2026-12-08',
    [string[]]$IisLogPath,
    [string[]]$HttpErrLogPath,
    [string[]]$WebRoot,
    [string]$OutputDir = (Join-Path $env:PUBLIC ('NemesIIS-Hunt-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [switch]$SkipLogs,
    [switch]$SkipHost
)

$ErrorActionPreference = 'Continue'
$sinceStr = $Since.ToString('yyyy-MM-dd')

# ----------------------------------------------------------------------------------------------
# Indicators
# ----------------------------------------------------------------------------------------------
$Indicators = [ordered]@{
    'SmartQuote-Encoded'       = '%E2%80%9[CD]|%EF%BC%82|%E2%80%A8'
    'SmartQuote-DoubleEncoded' = '%25E2%2580%259[CD]|%25EF%25BC%2582|%25E2%2580%25A8'
    'SmartQuote-Decoded'       = '[\u201C\u201D\uFF02\u2028]'
    'Cookieless-Token'         = '/(?:\(|%28)[A-Z](?:\(|%28)'
    'TripleDot-Segment'        = '/(?:\.|%2E){3}(?:/|%2F|\\|%5C|\?|\s|$)'
    'aspnet_webadmin'          = 'aspnet_webadmin'
    'WinSxS-Path'              = 'winsxs'
    'Payload-SharedSubNew'     = 'Shared(?:\+|%20|%2B|\s)+Sub(?:\+|%20|%2B|\s)+New'
    'Payload-WScriptShell'     = 'WScript(?:\.|%2E)Shell'
    'Payload-StdOutReadAll'    = 'StdOut(?:\.|%2E)ReadAll'
}
$rxOpts = [Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled'
$IndicatorRx = [ordered]@{}
foreach ($k in $Indicators.Keys) { $IndicatorRx[$k] = New-Object Text.RegularExpressions.Regex($Indicators[$k], $rxOpts) }
$CombinedRx = New-Object Text.RegularExpressions.Regex((($Indicators.Values | ForEach-Object { "(?:$_)" }) -join '|'), $rxOpts)

function Get-MatchedIndicators([string]$Text) {
    $hits = foreach ($k in $IndicatorRx.Keys) { if ($IndicatorRx[$k].IsMatch($Text)) { $k } }
    ($hits -join ';')
}

# Processes that should never (or rarely) be children of w3wp.exe
$PrimaryChildren = @('cmd.exe', 'powershell.exe', 'pwsh.exe', 'whoami.exe', 'vbc.exe')
$ExtraChildren   = @('csc.exe', 'cscript.exe', 'wscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe',
                     'certutil.exe', 'bitsadmin.exe', 'curl.exe', 'net.exe', 'net1.exe', 'nltest.exe',
                     'systeminfo.exe', 'tasklist.exe', 'ipconfig.exe', 'hostname.exe', 'quser.exe',
                     'query.exe', 'reg.exe', 'sc.exe', 'schtasks.exe', 'wmic.exe', 'msbuild.exe')
$WatchedChildren = $PrimaryChildren + $ExtraChildren

$InterestingExt = @('.aspx', '.ashx', '.asmx', '.asp', '.asa', '.cer', '.cshtml', '.vbhtml', '.svc', '.soap',
                    '.config', '.dll', '.exe', '.vb', '.cs', '.ps1', '.bat', '.cmd', '.vbs', '.js', '.jsp',
                    '.php', '.compiled', '.cmdline', '.out', '.txt')

# ----------------------------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------------------------
function Write-Section([string]$Text) { Write-Host ''; Write-Host "=== $Text ===" -ForegroundColor Cyan }

function Expand-PathVar([string]$p) { if ($p) { [Environment]::ExpandEnvironmentVariables($p).Trim() } }

function Get-EventDataMap($evt) {
    $x = [xml]$evt.ToXml()
    $h = @{}
    foreach ($d in $x.Event.EventData.Data) { $h[$d.Name] = $d.'#text' }
    $h
}

function Get-LeafName([string]$p) { if ($p) { [IO.Path]::GetFileName($p).ToLowerInvariant() } else { '' } }

function Get-IpScope([string]$ip) {
    if (-not $ip) { return 'Unknown' }
    if ($ip -match '^(127\.|::1$|0\.0\.0\.0$|::$)') { return 'Loopback' }
    if ($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|fc|fd)') { return 'Private' }
    'PUBLIC'
}

function Export-Findings($List, [string]$Name) {
    $path = Join-Path $OutputDir $Name
    if ($List -and $List.Count -gt 0) { $List | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8 }
    $path
}

# ----------------------------------------------------------------------------------------------
# Setup
# ----------------------------------------------------------------------------------------------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Not running as Administrator: Security/Sysmon logs and some folders may be unreadable.' }

New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
Write-Host "NemesIIS hunt - window since $sinceStr - output: $OutputDir" -ForegroundColor Green

# Read applicationHost.config (handle 32-bit PowerShell on 64-bit Windows)
$appHost = $null
$appHostCandidates = @(
    (Join-Path $env:windir 'Sysnative\inetsrv\config\applicationHost.config'),
    (Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config')
)
foreach ($c in $appHostCandidates) {
    if (Test-Path -LiteralPath $c) {
        try { [xml]$appHost = Get-Content -LiteralPath $c -Raw -ErrorAction Stop; break } catch { Write-Warning "Cannot parse $c : $_" }
    }
}

$logDirs  = New-Object System.Collections.Generic.List[string]
$webRoots = New-Object System.Collections.Generic.List[string]

if ($appHost) {
    $sitesNode = $appHost.configuration.'system.applicationHost'.sites
    if ($sitesNode.siteDefaults.logFile.directory) { $logDirs.Add((Expand-PathVar $sitesNode.siteDefaults.logFile.directory)) }
    foreach ($s in $sitesNode.site) {
        if ($s.logFile -and $s.logFile.directory) { $logDirs.Add((Expand-PathVar $s.logFile.directory)) }
        foreach ($app in $s.application) {
            foreach ($vd in $app.virtualDirectory) {
                if ($vd.physicalPath) { $webRoots.Add((Expand-PathVar $vd.physicalPath)) }
            }
        }
    }
    $central = $appHost.configuration.'system.applicationHost'.log.centralW3CLogFile
    if ($central -and $central.directory) { $logDirs.Add((Expand-PathVar $central.directory)) }
}
$logDirs.Add((Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'))
$webRoots.Add((Join-Path $env:SystemDrive 'inetpub\wwwroot'))
if ($IisLogPath) { $logDirs.Clear(); $IisLogPath | ForEach-Object { $logDirs.Add($_) } }
if ($WebRoot)    { $WebRoot | ForEach-Object { $webRoots.Add($_) } }

if (-not $HttpErrLogPath) {
    $HttpErrLogPath = @()
    try {
        $reg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction Stop
        if ($reg.ErrorLoggingDir) { $HttpErrLogPath += (Join-Path (Expand-PathVar $reg.ErrorLoggingDir) 'HTTPERR') }
    } catch { }
    $HttpErrLogPath += (Join-Path $env:windir 'System32\LogFiles\HTTPERR')
}

$logDirs  = @($logDirs  | Where-Object { $_ } | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
$errDirs  = @($HttpErrLogPath | Where-Object { $_ } | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
$webRoots = @($webRoots | Where-Object { $_ } | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })

# Result containers
$LogHits      = New-Object System.Collections.Generic.List[object]
$ProcHits     = New-Object System.Collections.Generic.List[object]
$NetHits      = New-Object System.Collections.Generic.List[object]
$FileHits     = New-Object System.Collections.Generic.List[object]
$AspNetHits   = New-Object System.Collections.Generic.List[object]
$Notes        = New-Object System.Collections.Generic.List[string]

# ----------------------------------------------------------------------------------------------
# 1) WEB-LOG HUNT
# ----------------------------------------------------------------------------------------------
function Search-W3CLogFile {
    param([string]$Path, [string]$LogType)

    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    try { $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share) }
    catch { Write-Warning "Cannot open $Path : $($_.Exception.Message)"; return }

    $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)
    $fields = @{}
    $lineNo = 0
    try {
        while ($null -ne ($line = $sr.ReadLine())) {
            $lineNo++
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                if ($line.StartsWith('#Fields:')) {
                    $fields = @{}
                    $names = $line.Substring(8).Trim() -split '\s+'
                    for ($i = 0; $i -lt $names.Count; $i++) { $fields[$names[$i]] = $i }
                }
                continue
            }
            if (-not $CombinedRx.IsMatch($line)) { continue }

            $cols = $line -split ' '
            $get = {
                param($n)
                if ($fields.ContainsKey($n) -and $fields[$n] -lt $cols.Count) { $v = $cols[$fields[$n]]; if ($v -ne '-') { $v } }
            }
            $date = & $get 'date'
            if ($date -and ($date -lt $sinceStr)) { continue }   # ISO dates compare correctly as strings

            $stem = & $get 'cs-uri-stem'; if (-not $stem) { $stem = & $get 'cs-uri' }
            $query = & $get 'cs-uri-query'
            $full = if ($query) { "$stem`?$query" } else { "$stem" }
            $decoded = $full
            try { $decoded = [Uri]::UnescapeDataString(($full -replace '\+', ' ')) } catch { }

            $raw = if ($line.Length -gt 2000) { $line.Substring(0, 2000) + '...' } else { $line }

            $LogHits.Add([pscustomobject]@{
                LogType    = $LogType
                File       = $Path
                Line       = $lineNo
                DateUtc    = $date
                TimeUtc    = (& $get 'time')
                ClientIP   = (& $get 'c-ip')
                XFF        = (& $get 'X-Forwarded-For')
                Method     = (& $get 'cs-method')
                Uri        = $full
                UriDecoded = $decoded
                Status     = (& $get 'sc-status')
                SubStatus  = (& $get 'sc-substatus')
                Win32      = (& $get 'sc-win32-status')
                Reason     = (& $get 's-reason')
                SiteId     = (@((& $get 's-sitename'), (& $get 's-siteid')) | Where-Object { $_ } | Select-Object -First 1)
                UserAgent  = (& $get 'cs(User-Agent)')
                Indicators = (Get-MatchedIndicators $line)
                RawLine    = $raw
            })
        }
    }
    finally { $sr.Dispose(); $fs.Dispose() }
}

if (-not $SkipLogs) {
    Write-Section 'Web-log hunt (IIS access + HTTPERR)'
    if (-not $logDirs) { Write-Warning 'No IIS log folder found. Use -IisLogPath.'; $Notes.Add('No IIS access-log folder found.') }
    if (-not $errDirs) { Write-Warning 'No HTTPERR folder found. Use -HttpErrLogPath.'; $Notes.Add('No HTTPERR folder found.') }

    $sets = @()
    foreach ($d in $logDirs) { $sets += [pscustomobject]@{ Dir = $d; Type = 'IIS' } }
    foreach ($d in $errDirs) { $sets += [pscustomobject]@{ Dir = $d; Type = 'HTTPERR' } }

    foreach ($set in $sets) {
        $files = @(Get-ChildItem -LiteralPath $set.Dir -Recurse -File -Filter '*.log' -Force -ErrorAction SilentlyContinue |
                   Where-Object { $_.LastWriteTime -ge $Since.AddDays(-1) })
        Write-Host ("  {0,-8} {1}  ({2} file(s) in window)" -f $set.Type, $set.Dir, $files.Count)
        $i = 0
        foreach ($f in $files) {
            $i++
            Write-Progress -Activity "Scanning $($set.Type) logs" -Status $f.Name -PercentComplete (($i / [math]::Max($files.Count, 1)) * 100)
            Search-W3CLogFile -Path $f.FullName -LogType $set.Type
        }
        Write-Progress -Activity "Scanning $($set.Type) logs" -Completed
    }
    Write-Host ("  Matches: {0}" -f $LogHits.Count) -ForegroundColor $(if ($LogHits.Count) { 'Red' } else { 'Green' })
}

# ----------------------------------------------------------------------------------------------
# 2) HOST HUNT
# ----------------------------------------------------------------------------------------------
if (-not $SkipHost) {

    # --- 2a. Process creation: Sysmon Event 1 ---
    Write-Section 'Process creation by w3wp.exe'
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $Since } -ErrorAction Stop
        foreach ($e in $ev) {
            $xml = $e.ToXml()
            if ($xml -notmatch 'w3wp\.exe') { continue }
            $d = Get-EventDataMap $e
            if ((Get-LeafName $d.ParentImage) -ne 'w3wp.exe') { continue }
            $child = Get-LeafName $d.Image
            $ProcHits.Add([pscustomobject]@{
                Source      = 'Sysmon-1'
                Time        = $e.TimeCreated
                Severity    = $(if ($PrimaryChildren -contains $child) { 'HIGH' } elseif ($WatchedChildren -contains $child) { 'MEDIUM' } else { 'REVIEW' })
                Child       = $d.Image
                CommandLine = $d.CommandLine
                Parent      = $d.ParentImage
                ParentCmd   = $d.ParentCommandLine
                User        = $d.User
                ProcessId   = $d.ProcessId
                Hashes      = $d.Hashes
                Indicators  = (Get-MatchedIndicators "$($d.CommandLine)")
            })
        }
        Write-Host '  Sysmon Event 1: checked'
    } catch {
        $msg = 'Sysmon Event 1 not available (Sysmon not installed, no events, or access denied).'
        Write-Host "  $msg" -ForegroundColor Yellow; $Notes.Add($msg)
    }

    # --- 2b. Process creation: Security 4688 ---
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $Since } -ErrorAction Stop
        foreach ($e in $ev) {
            $xml = $e.ToXml()
            if ($xml -notmatch 'w3wp\.exe') { continue }
            $d = Get-EventDataMap $e
            if ((Get-LeafName $d.ParentProcessName) -ne 'w3wp.exe') { continue }
            $child = Get-LeafName $d.NewProcessName
            $ProcHits.Add([pscustomobject]@{
                Source      = 'Security-4688'
                Time        = $e.TimeCreated
                Severity    = $(if ($PrimaryChildren -contains $child) { 'HIGH' } elseif ($WatchedChildren -contains $child) { 'MEDIUM' } else { 'REVIEW' })
                Child       = $d.NewProcessName
                CommandLine = $d.CommandLine
                Parent      = $d.ParentProcessName
                ParentCmd   = $null
                User        = ('{0}\{1}' -f $d.SubjectDomainName, $d.SubjectUserName)
                ProcessId   = $d.NewProcessId
                Hashes      = $null
                Indicators  = (Get-MatchedIndicators "$($d.CommandLine)")
            })
        }
        Write-Host '  Security 4688: checked'
    } catch {
        $msg = 'Security 4688 not available (process-creation auditing off, no events, or access denied).'
        Write-Host "  $msg" -ForegroundColor Yellow; $Notes.Add($msg)
    }

    # --- 2c. Live processes ---
    $allProcs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $w3wp = @($allProcs | Where-Object { $_.Name -ieq 'w3wp.exe' })
    $w3wpPids = @($w3wp | ForEach-Object { [int]$_.ProcessId })
    $poolByPid = @{}
    foreach ($p in $w3wp) {
        $pool = if ($p.CommandLine -match '-ap\s+"([^"]+)"') { $Matches[1] } else { '?' }
        $poolByPid[[int]$p.ProcessId] = $pool
    }
    Write-Host ("  Running w3wp.exe: {0} ({1})" -f $w3wp.Count, (($poolByPid.Values | Sort-Object -Unique) -join ', '))

    # Walk descendants of w3wp (children, grandchildren...)
    $queue = New-Object System.Collections.Generic.Queue[int]
    $w3wpPids | ForEach-Object { $queue.Enqueue($_) }
    $seen = @{}
    while ($queue.Count -gt 0) {
        $ppid = $queue.Dequeue()
        foreach ($c in ($allProcs | Where-Object { $_.ParentProcessId -eq $ppid -and $_.ProcessId -ne $ppid })) {
            if ($seen.ContainsKey([int]$c.ProcessId)) { continue }
            $seen[[int]$c.ProcessId] = $true
            $queue.Enqueue([int]$c.ProcessId)
            $child = $c.Name.ToLowerInvariant()
            $owner = $null
            try { $o = Invoke-CimMethod -InputObject $c -MethodName GetOwner -ErrorAction Stop; if ($o.User) { $owner = "$($o.Domain)\$($o.User)" } } catch { }
            $ProcHits.Add([pscustomobject]@{
                Source      = 'Live'
                Time        = $c.CreationDate
                Severity    = $(if ($PrimaryChildren -contains $child) { 'HIGH' } elseif ($WatchedChildren -contains $child) { 'MEDIUM' } else { 'REVIEW' })
                Child       = $c.ExecutablePath
                CommandLine = $c.CommandLine
                Parent      = "PID $ppid" + $(if ($poolByPid.ContainsKey($ppid)) { " (w3wp, pool '$($poolByPid[$ppid])')" } else { ' (descendant of w3wp)' })
                ParentCmd   = $null
                User        = $owner
                ProcessId   = $c.ProcessId
                Hashes      = $null
                Indicators  = (Get-MatchedIndicators "$($c.CommandLine)")
            })
        }
    }
    $high = @($ProcHits | Where-Object Severity -eq 'HIGH').Count
    Write-Host ("  w3wp child-process findings: {0} (HIGH: {1})" -f $ProcHits.Count, $high) -ForegroundColor $(if ($high) { 'Red' } elseif ($ProcHits.Count) { 'Yellow' } else { 'Green' })

    # --- 2d. Network: live outbound connections owned by w3wp ---
    Write-Section 'Outbound connections from w3wp.exe'
    # Inbound HTTP is accepted by http.sys (PID 4), so TCP sockets owned by w3wp are outbound by nature.
    if ($w3wpPids.Count -gt 0) {
        try {
            $conns = @(Get-NetTCPConnection -OwningProcess $w3wpPids -ErrorAction Stop | Where-Object { $_.State -ne 'Listen' })
            foreach ($c in $conns) {
                $NetHits.Add([pscustomobject]@{
                    Source     = 'Live'
                    Time       = $c.CreationTime
                    Pid        = $c.OwningProcess
                    AppPool    = $poolByPid[[int]$c.OwningProcess]
                    Protocol   = 'TCP'
                    LocalAddr  = "$($c.LocalAddress):$($c.LocalPort)"
                    RemoteIP   = $c.RemoteAddress
                    RemotePort = $c.RemotePort
                    RemoteHost = $null
                    Scope      = (Get-IpScope $c.RemoteAddress)
                    State      = $c.State
                })
            }
        } catch { $Notes.Add("Get-NetTCPConnection failed: $($_.Exception.Message)") }
    }

    # Sysmon Event 3 history
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 3; StartTime = $Since } -ErrorAction Stop
        foreach ($e in $ev) {
            if ($e.ToXml() -notmatch 'w3wp\.exe') { continue }
            $d = Get-EventDataMap $e
            if ((Get-LeafName $d.Image) -ne 'w3wp.exe') { continue }
            if ($d.Initiated -ne 'true') { continue }
            $NetHits.Add([pscustomobject]@{
                Source     = 'Sysmon-3'
                Time       = $e.TimeCreated
                Pid        = $d.ProcessId
                AppPool    = $null
                Protocol   = $d.Protocol
                LocalAddr  = "$($d.SourceIp):$($d.SourcePort)"
                RemoteIP   = $d.DestinationIp
                RemotePort = $d.DestinationPort
                RemoteHost = $d.DestinationHostname
                Scope      = (Get-IpScope $d.DestinationIp)
                State      = 'Initiated'
            })
        }
    } catch { $Notes.Add('Sysmon Event 3 (network) not available.') }

    $pub = @($NetHits | Where-Object Scope -eq 'PUBLIC').Count
    Write-Host ("  w3wp outbound connections: {0} (to PUBLIC IPs: {1})" -f $NetHits.Count, $pub) -ForegroundColor $(if ($pub) { 'Red' } elseif ($NetHits.Count) { 'Yellow' } else { 'Green' })

    # --- 2e. Files written by w3wp (Sysmon Event 11) ---
    Write-Section 'New files (web roots, Temporary ASP.NET Files, w3wp writes)'
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 11; StartTime = $Since } -ErrorAction Stop
        foreach ($e in $ev) {
            if ($e.ToXml() -notmatch 'w3wp\.exe') { continue }
            $d = Get-EventDataMap $e
            if ((Get-LeafName $d.Image) -ne 'w3wp.exe') { continue }
            $ext = [IO.Path]::GetExtension($d.TargetFilename).ToLowerInvariant()
            $FileHits.Add([pscustomobject]@{
                Source    = 'Sysmon-11 (written by w3wp)'
                Interest  = $(if ($InterestingExt -contains $ext) { 'HIGH' } else { 'REVIEW' })
                Path      = $d.TargetFilename
                Created   = $d.CreationUtcTime
                Modified  = $e.TimeCreated
                SizeBytes = $null
                Owner     = $d.User
                SHA256    = $null
            })
        }
    } catch { $Notes.Add('Sysmon Event 11 (file create) not available.') }

    # --- 2f. Filesystem sweep ---
    $tempAsp = @(Get-ChildItem -Path (Join-Path $env:windir 'Microsoft.NET\Framework*\v*\Temporary ASP.NET Files') -Directory -ErrorAction SilentlyContinue |
                 ForEach-Object { $_.FullName })
    $sweep = @()
    foreach ($r in $webRoots) { $sweep += [pscustomobject]@{ Root = $r; Kind = 'WebRoot' } }
    foreach ($r in $tempAsp)  { $sweep += [pscustomobject]@{ Root = $r; Kind = 'TempASP.NET' } }

    foreach ($s in $sweep) {
        Write-Host ("  {0,-12} {1}" -f $s.Kind, $s.Root)
        Get-ChildItem -LiteralPath $s.Root -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since } |
            ForEach-Object {
                $ext = $_.Extension.ToLowerInvariant()
                $interest = 'REVIEW'
                if ($InterestingExt -contains $ext) { $interest = 'HIGH' }
                # In Temporary ASP.NET Files, compiled DLLs are normal after deployments; leftover .vb/.cs/.cmdline sources are not.
                if ($s.Kind -eq 'TempASP.NET' -and $ext -in @('.dll', '.compiled', '.ccu', '.pdb', '.xml', '.cache')) { $interest = 'REVIEW' }
                if ($s.Kind -eq 'TempASP.NET' -and $ext -in @('.vb', '.cs', '.cmdline', '.out', '.err')) { $interest = 'HIGH' }

                $hash = $null
                if ($interest -eq 'HIGH' -and $_.Length -lt 50MB) {
                    try { $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
                }
                $owner = $null
                try { $owner = (Get-Acl -LiteralPath $_.FullName -ErrorAction Stop).Owner } catch { }

                $FileHits.Add([pscustomobject]@{
                    Source    = $s.Kind
                    Interest  = $interest
                    Path      = $_.FullName
                    Created   = $_.CreationTime
                    Modified  = $_.LastWriteTime
                    SizeBytes = $_.Length
                    Owner     = $owner
                    SHA256    = $hash
                })
            }
    }
    $hf = @($FileHits | Where-Object Interest -eq 'HIGH').Count
    Write-Host ("  New/modified files: {0} (HIGH interest: {1})" -f $FileHits.Count, $hf) -ForegroundColor $(if ($hf) { 'Red' } elseif ($FileHits.Count) { 'Yellow' } else { 'Green' })

    # --- 2g. ASP.NET 1309 events mentioning indicators ---
    Write-Section 'ASP.NET application events'
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Application'; Id = 1309; StartTime = $Since } -ErrorAction Stop |
              Where-Object { $_.ProviderName -like 'ASP.NET*' }
        foreach ($e in $ev) {
            $text = $e.Message
            if (-not $text) { $text = $e.ToXml() }
            if (-not $CombinedRx.IsMatch($text)) { continue }
            $url = if ($text -match 'Request URL:\s*(\S+)') { $Matches[1] } else { $null }
            $ip  = if ($text -match 'User host address:\s*(\S+)') { $Matches[1] } else { $null }
            $AspNetHits.Add([pscustomobject]@{
                Time       = $e.TimeCreated
                Provider   = $e.ProviderName
                RequestUrl = $url
                ClientIP   = $ip
                Indicators = (Get-MatchedIndicators $text)
                Message    = $(if ($text.Length -gt 3000) { $text.Substring(0, 3000) + '...' } else { $text })
            })
        }
        Write-Host ("  ASP.NET 1309 events matching indicators: {0}" -f $AspNetHits.Count) -ForegroundColor $(if ($AspNetHits.Count) { 'Red' } else { 'Green' })
    } catch { Write-Host '  No ASP.NET 1309 events in window.' }
}

# ----------------------------------------------------------------------------------------------
# Reports
# ----------------------------------------------------------------------------------------------
Write-Section 'Reports'
$f1 = Export-Findings $LogHits    'weblog_matches.csv'
$f2 = Export-Findings ($ProcHits | Sort-Object Time) 'w3wp_child_processes.csv'
$f3 = Export-Findings ($NetHits  | Sort-Object Time) 'w3wp_outbound_connections.csv'
$f4 = Export-Findings ($FileHits | Sort-Object Interest, Modified) 'new_files.csv'
$f5 = Export-Findings $AspNetHits 'aspnet_events.csv'

$summary = New-Object System.Collections.Generic.List[string]
$summary.Add("NemesIIS hunt on $env:COMPUTERNAME - run $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') - window since $sinceStr")
$summary.Add('')
$summary.Add("IIS log folders     : $($logDirs -join '; ')")
$summary.Add("HTTPERR folders     : $($errDirs -join '; ')")
$summary.Add("Web roots           : $($webRoots -join '; ')")
$summary.Add('')
$summary.Add("Web-log matches     : $($LogHits.Count)")
if ($LogHits.Count) {
    foreach ($g in ($LogHits | ForEach-Object { $_.Indicators -split ';' } | Group-Object | Sort-Object Count -Descending)) {
        $summary.Add(("    {0,-26} {1}" -f $g.Name, $g.Count))
    }
    $summary.Add('  By status code:')
    foreach ($g in ($LogHits | Group-Object Status | Sort-Object Count -Descending)) { $summary.Add(("    {0,-26} {1}" -f $(if ($g.Name) { $g.Name } else { '(none)' }), $g.Count)) }
    $summary.Add('  Top source IPs:')
    foreach ($g in ($LogHits | Group-Object ClientIP | Sort-Object Count -Descending | Select-Object -First 15)) { $summary.Add(("    {0,-26} {1}" -f $g.Name, $g.Count)) }
    $summary.Add(("  First / last hit (UTC): {0} {1}  /  {2} {3}" -f `
        ($LogHits | Sort-Object DateUtc, TimeUtc | Select-Object -First 1).DateUtc, ($LogHits | Sort-Object DateUtc, TimeUtc | Select-Object -First 1).TimeUtc,
        ($LogHits | Sort-Object DateUtc, TimeUtc | Select-Object -Last 1).DateUtc,  ($LogHits | Sort-Object DateUtc, TimeUtc | Select-Object -Last 1).TimeUtc))
}
$summary.Add('')
$summary.Add("w3wp child processes: $($ProcHits.Count)  (HIGH: $(@($ProcHits | Where-Object Severity -eq 'HIGH').Count), MEDIUM: $(@($ProcHits | Where-Object Severity -eq 'MEDIUM').Count))")
foreach ($p in ($ProcHits | Where-Object Severity -ne 'REVIEW' | Sort-Object Time | Select-Object -First 25)) {
    $summary.Add(("    [{0}] {1} {2} -> {3}" -f $p.Severity, $p.Time, $p.Source, $p.CommandLine))
}
$summary.Add("w3wp outbound conns : $($NetHits.Count)  (PUBLIC: $(@($NetHits | Where-Object Scope -eq 'PUBLIC').Count))")
foreach ($n in ($NetHits | Where-Object Scope -eq 'PUBLIC' | Sort-Object RemoteIP -Unique | Select-Object -First 25)) {
    $summary.Add(("    {0}:{1} {2}" -f $n.RemoteIP, $n.RemotePort, $n.RemoteHost))
}
$summary.Add("New/modified files  : $($FileHits.Count)  (HIGH interest: $(@($FileHits | Where-Object Interest -eq 'HIGH').Count))")
foreach ($f in ($FileHits | Where-Object Interest -eq 'HIGH' | Sort-Object Modified | Select-Object -First 25)) {
    $summary.Add(("    {0}  {1}" -f $f.Modified, $f.Path))
}
$summary.Add("ASP.NET 1309 matches: $($AspNetHits.Count)")
if ($Notes.Count) { $summary.Add(''); $summary.Add('Notes / coverage gaps:'); $Notes | ForEach-Object { $summary.Add("  - $_") } }
$summary.Add('')
$summary.Add('Reminder: investigate every web-log match whatever its status code; a 404/500 can still mean the payload reached the app.')
$summary.Add('vbc.exe/csc.exe under w3wp is normal right after a deployment or app-pool recycle (dynamic compilation): verify against change windows.')

$summaryPath = Join-Path $OutputDir 'summary.txt'
$summary | Set-Content -LiteralPath $summaryPath -Encoding UTF8
$summary | ForEach-Object { Write-Host $_ }
Write-Host ''
Write-Host "Reports written to $OutputDir" -ForegroundColor Green

$total = $LogHits.Count + @($ProcHits | Where-Object Severity -ne 'REVIEW').Count + @($NetHits | Where-Object Scope -eq 'PUBLIC').Count +
         @($FileHits | Where-Object Interest -eq 'HIGH').Count + $AspNetHits.Count
if ($total -gt 0) { Write-Host 'FINDINGS TO REVIEW.' -ForegroundColor Red; exit 1 } else { Write-Host 'No indicators found in the checked sources.' -ForegroundColor Green; exit 0 }
