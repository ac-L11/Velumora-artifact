<#
.SYNOPSIS
    Collect a selected part of C:\Windows (all files, not only PE) for PE_emulator and pack it into one tar.gz.

.DESCRIPTION
    Selected trees (relative to %windir%):
      System32 (minus DriverStore, config, logs, catalogs, Recovery, ...), SysWOW64, Globalization,
      Microsoft.NET, assembly (minus NativeImages_*), WinSxS\Manifests + Win32 SxS assemblies
      (amd64_/x86_ microsoft.windows.*, microsoft.vc*, policy.*), apppatch, Fonts, SystemResources,
      Resources, Registration, and the files directly under %windir%.
    Nothing is copied to a staging folder: the archive is built straight from the live files.
    Files that cannot be read (locked) are left out and listed in errors.log.

    Output folder  <Dest>\win11-<DisplayVersion>-<Build.UBR>-full\
        windows-files.tar.gz   (paths inside start with "<WindowsDirName>/", e.g. "Windows/System32/...")
        manifest.csv           (RelPath, Size, SHA256, FileVersion, Machine)   RelPath is relative to %windir%
        filelist.txt           (exact list given to tar)
        info.txt, hotfixes.csv, errors.log

.PARAMETER Dest
    Output root. Must NOT be inside %windir%. Needs free space of about the total size (reported before packing).
.PARAMETER NoCompress
    Write windows-files.tar (no gzip). Faster, bigger.
.PARAMETER Force
    Continue even if the free-space check fails.

.EXAMPLE
    # 64-bit PowerShell, "Run as Administrator"
    Set-ExecutionPolicy -Scope Process Bypass
    .\collect_ref_windows.ps1 -Dest C:\ref     # any existing drive or share, not inside C:\Windows
#>
param(
    [string]$Dest = "C:\ref",
    [switch]$NoCompress,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$sw = [Diagnostics.Stopwatch]::StartNew()

# ---------- preflight ----------
if (-not [Environment]::Is64BitProcess) {
    Write-Error "Run this in 64-bit PowerShell. In a 32-bit process System32 is redirected to SysWOW64."
    exit 1
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning "Not running as Administrator. More files may be skipped (see errors.log)."
}
$tar = Get-Command tar.exe -ErrorAction SilentlyContinue
if (-not $tar) { Write-Error "tar.exe not found (expected in System32 on Windows 10 1803+)."; exit 1 }

$winRoot = (Get-Item -LiteralPath $env:windir).FullName.TrimEnd('\')          # e.g. C:\Windows
$sysDrv  = [IO.Path]::GetPathRoot($winRoot)                                     # e.g. C:\
$winName = Split-Path -Leaf $winRoot                                            # e.g. Windows
$destFull = [IO.Path]::GetFullPath($Dest).TrimEnd('\')
if (-not (Test-Path -LiteralPath ([IO.Path]::GetPathRoot($destFull)))) {
    Write-Error ("Drive or share for -Dest not found: {0}  (existing drives: {1})" -f [IO.Path]::GetPathRoot($destFull), ((Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Root }) -join ' ')); exit 1
}
if ($destFull.ToLowerInvariant().StartsWith($winRoot.ToLowerInvariant())) {
    Write-Error "Dest must not be inside $winRoot"; exit 1
}

# ---------- build info / output root ----------
$cv        = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$fullBuild = "{0}.{1}" -f $cv.CurrentBuild, $cv.UBR
$script:Root = Join-Path $destFull ("win11-{0}-{1}-full" -f $cv.DisplayVersion, $fullBuild)
New-Item -ItemType Directory -Force -Path $script:Root | Out-Null
$script:ErrLog = Join-Path $script:Root 'errors.log'
Set-Content -LiteralPath $script:ErrLog -Value "# kind`tpath`tmessage" -Encoding UTF8

function Write-Err([string]$Kind, [string]$Path, [string]$Msg) {
    Add-Content -LiteralPath $script:ErrLog -Value ("{0}`t{1}`t{2}" -f $Kind, $Path, $Msg) -Encoding UTF8
}

# ---------- PE machine (or '' if not PE) ----------
function Get-PeMachine([string]$Path) {
    $fs = $null
    try {
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
        if ($fs.Length -lt 0x40) { return '' }
        $br = New-Object IO.BinaryReader($fs)
        if ($br.ReadUInt16() -ne 0x5A4D) { return '' }
        $fs.Position = 0x3C
        $peOff = $br.ReadInt32()
        if ($peOff -le 0 -or ($peOff + 6) -gt $fs.Length) { return 'MZ-only' }
        $fs.Position = $peOff
        if ($br.ReadUInt32() -ne 0x00004550) { return 'MZ-only' }
        $m = [int]$br.ReadUInt16()
        switch ($m) {
            0x8664  { return 'x64' }
            0x014C  { return 'x86' }
            0xAA64  { return 'arm64' }
            default { return ('0x{0:X4}' -f $m) }
        }
    } catch {
        return ''
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

# ---------- walk that never follows reparse points ----------
# $ExcludeDirs: full paths (lower case, no trailing \). $ExcludeLeafLike: wildcard on the directory name.
function Get-FilesNoReparse([string]$Dir, [string[]]$ExcludeDirs, [string[]]$ExcludeLeafLike) {
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Dir)
    while ($stack.Count -gt 0) {
        $d = $stack.Pop()
        try { $items = ([IO.DirectoryInfo]$d).GetFileSystemInfos() }
        catch { Write-Err 'LIST' $d $_.Exception.Message; continue }
        foreach ($it in $items) {
            if ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) { Write-Err 'SKIP-REPARSE' $it.FullName ''; continue }
            if ($it.Attributes -band [IO.FileAttributes]::Directory) {
                $low = $it.FullName.TrimEnd('\').ToLowerInvariant()
                $skip = $false
                if ($ExcludeDirs -and ($ExcludeDirs -contains $low)) { $skip = $true }
                if (-not $skip -and $ExcludeLeafLike) { foreach ($p in $ExcludeLeafLike) { if ($it.Name -like $p) { $skip = $true; break } } }
                if ($skip) { Write-Err 'SKIP-EXCLUDED' $it.FullName ''; continue }
                $stack.Push($it.FullName)
            } else { $it }
        }
    }
}

function W([string]$rel) { return (Join-Path $winRoot $rel).ToLowerInvariant() }

# ---------- selection ----------
$sys32Excl = @(
    'DriverStore','config','LogFiles','winevt','sru','catroot','catroot2','spool','WDI','SleepStudy',
    'wbem\Repository','wbem\Logs','Microsoft\Protect','Tasks','MsDtc','Recovery','WebThreatDefSvc'
) | ForEach-Object { W ("System32\" + $_) }

$treeSpecs = @(
    @{ Rel = 'System32';        Excl = $sys32Excl; Leaf = @() },
    @{ Rel = 'SysWOW64';        Excl = @();        Leaf = @() },
    @{ Rel = 'Globalization';   Excl = @();        Leaf = @() },
    @{ Rel = 'Microsoft.NET';   Excl = @();        Leaf = @('Temporary ASP.NET Files') },
    @{ Rel = 'assembly';        Excl = @();        Leaf = @('NativeImages_*','temp','tmp') },
    @{ Rel = 'WinSxS\Manifests';Excl = @();        Leaf = @() },
    @{ Rel = 'apppatch';        Excl = @();        Leaf = @() },
    @{ Rel = 'Fonts';           Excl = @();        Leaf = @() },
    @{ Rel = 'SystemResources'; Excl = @();        Leaf = @() },
    @{ Rel = 'Resources';       Excl = @();        Leaf = @() },
    @{ Rel = 'Registration';    Excl = @();        Leaf = @() }
)
$trees = New-Object System.Collections.Generic.List[hashtable]
foreach ($t in $treeSpecs) { $trees.Add($t) }
# Win32 side-by-side assemblies directly under WinSxS (dot after "microsoft" = Win32 assembly, not component store)
$sxsLike = @('amd64_microsoft.windows.*','x86_microsoft.windows.*','amd64_microsoft.vc*','x86_microsoft.vc*','amd64_policy.*','x86_policy.*')
$sxsRoot = Join-Path $winRoot 'WinSxS'
foreach ($dir in ([IO.DirectoryInfo]$sxsRoot).GetDirectories()) {
    if ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
    foreach ($p in $sxsLike) {
        if ($dir.Name -like $p) { $trees.Add(@{ Rel = ('WinSxS\' + $dir.Name); Excl = @(); Leaf = @() }); break }
    }
}

# ---------- enumerate ----------
Write-Host "[*] listing files under $winRoot"
$files = New-Object System.Collections.Generic.List[IO.FileInfo]
foreach ($f in ([IO.DirectoryInfo]$winRoot).GetFiles()) {                      # files directly under %windir%
    if (-not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $files.Add($f) }
}
foreach ($t in $trees) {
    $src = Join-Path $winRoot $t.Rel
    if (-not (Test-Path -LiteralPath $src)) { Write-Err 'MISSING-TREE' $src ''; continue }
    foreach ($f in (Get-FilesNoReparse $src $t.Excl $t.Leaf)) { $files.Add($f) }
}
$total = ($files | Measure-Object -Property Length -Sum).Sum
Write-Host ("    {0} files, {1:N1} GB" -f $files.Count, ($total / 1GB))

$free = $null
try { $free = (New-Object IO.DriveInfo([IO.Path]::GetPathRoot($destFull))).AvailableFreeSpace } catch { Write-Warning "Cannot check free space for $destFull (network share?). Continuing." }
if ($free -ne $null -and $free -lt $total -and -not $Force) {
    Write-Error ("Not enough free space at {0}: need about {1:N1} GB, have {2:N1} GB. Use another -Dest or -Force." -f $destFull, ($total/1GB), ($free/1GB))
    exit 1
}

# ---------- manifest (hash = readability check; unreadable files are left out) ----------
Write-Host "[*] hashing (unreadable files are skipped)"
$manifest = New-Object System.Collections.Generic.List[object]
$list     = New-Object System.Collections.Generic.List[string]
$peExt = @('.dll','.exe','.sys','.drv','.ocx','.cpl','.ax','.acm','.efi','.mui','.tlb','.scr','.com','.mun')
$i = 0
foreach ($f in $files) {
    $i++
    if ($i % 2000 -eq 0) { Write-Host ("    {0} / {1}" -f $i, $files.Count) }
    try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash }
    catch { Write-Err 'UNREADABLE' $f.FullName $_.Exception.Message; continue }
    $rel = $f.FullName.Substring($winRoot.Length + 1)
    $ver = ''; $mach = ''
    if ($peExt -contains $f.Extension.ToLowerInvariant()) {
        $mach = Get-PeMachine $f.FullName
        try { $ver = [Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName).FileVersion } catch { $ver = '' }
    }
    $manifest.Add([pscustomobject]@{ RelPath = $rel; Size = $f.Length; SHA256 = $h; FileVersion = $ver; Machine = $mach })
    $list.Add(($winName + '\' + $rel).Replace('\', '/'))
}
$manifest | Export-Csv -LiteralPath (Join-Path $script:Root 'manifest.csv') -NoTypeInformation -Encoding UTF8
$listFile = Join-Path $script:Root 'filelist.txt'
[IO.File]::WriteAllLines($listFile, $list, [Text.Encoding]::Default)             # tar reads names in the ANSI code page

# ---------- info ----------
$acp = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage').ACP
$info = @(
    "collected_at_utc : $((Get-Date).ToUniversalTime().ToString('o'))",
    "product_name     : $($cv.ProductName)   (note: may read 'Windows 10' even on Windows 11)",
    "edition_id       : $($cv.EditionID)",
    "display_version  : $($cv.DisplayVersion)",
    "full_build       : $fullBuild",
    "build_lab_ex     : $($cv.BuildLabEx)",
    "system_locale    : $((Get-WinSystemLocale).Name)",
    "ansi_codepage    : $acp",
    "windows_dir      : $winRoot",
    "files / bytes    : $($manifest.Count) / $total",
    "collector        : collect_ref_windows.ps1 (NoCompress=$NoCompress)"
)
Set-Content -LiteralPath (Join-Path $script:Root 'info.txt') -Value $info -Encoding UTF8
try {
    Get-HotFix | Select-Object HotFixID, Description, InstalledOn |
        Export-Csv -LiteralPath (Join-Path $script:Root 'hotfixes.csv') -NoTypeInformation -Encoding UTF8
} catch { Write-Err 'HOTFIX' '' $_.Exception.Message }

# ---------- pack ----------
$archive = Join-Path $script:Root ($(if ($NoCompress) { 'windows-files.tar' } else { 'windows-files.tar.gz' }))
Write-Host "[*] packing -> $archive  (this can take a while)"
Push-Location $sysDrv
try {
    if ($NoCompress) { & $tar.Source -c -f $archive -T $listFile }
    else             { & $tar.Source -c -z -f $archive -T $listFile }
    $tarExit = $LASTEXITCODE
} finally { Pop-Location }
if ($tarExit -ne 0) { Write-Err 'TAR' $archive "tar exit code $tarExit (some files may be missing; compare with manifest.csv)" }

# ---------- summary ----------
$sw.Stop()
Write-Host ""
Write-Host "=== summary ==="
Write-Host ("output  : {0}" -f $script:Root)
Write-Host ("build   : {0}  ({1}, {2})" -f $fullBuild, $cv.DisplayVersion, $cv.EditionID)
Write-Host ("files   : {0}  ({1:N1} GB before packing)" -f $manifest.Count, ($total / 1GB))
Write-Host ("archive : {0:N1} GB" -f ((Get-Item -LiteralPath $archive).Length / 1GB))
$manifest | Group-Object { ($_.RelPath -split '\\')[0] } | Sort-Object Count -Descending |
    Select-Object -First 15 | ForEach-Object { Write-Host ("  {0,-34} {1,8}" -f $_.Name, $_.Count) }
$errCount = (Get-Content -LiteralPath $script:ErrLog | Measure-Object).Count - 1
Write-Host ("errors  : {0}  (see errors.log)   tar exit: {1}" -f $errCount, $tarExit)
Write-Host ("time    : {0:N0} s" -f $sw.Elapsed.TotalSeconds)
