<#
.SYNOPSIS
    Collect the listed Windows files and registry data and folder listings.
.DESCRIPTION
    Run in an elevated 64-bit Windows PowerShell 5.1 process.
    Registry and folder names are collected before the Windows archive.
    Microsoft files stay on your machines; no download is performed.
.PARAMETER Dest
    Output folder outside the Windows directory (default C:\ref).
.PARAMETER Force
    Pass -Force to the registry collector and skip the free-space check.
.EXAMPLE
    .\collect_windows.ps1 -Dest C:\ref
#>
param([string]$Dest = 'C:\ref', [switch]$Force)
$ErrorActionPreference = 'Stop'
$watch = [Diagnostics.Stopwatch]::StartNew()
$utf8 = New-Object Text.UTF8Encoding $false
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run as Administrator.'
}
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit Windows PowerShell.' }
$tar = (Get-Command tar.exe -ErrorAction Stop).Source
$windows = [IO.Path]::GetFullPath($env:windir).TrimEnd('\')
$Dest = [IO.Path]::GetFullPath($Dest).TrimEnd('\')
if ($Dest -ieq $windows -or $Dest.StartsWith($windows + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Dest must be outside the Windows directory.'
}
$version = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$build = '{0}.{1}' -f $version.CurrentBuild, $version.UBR
$locale = (Get-WinSystemLocale).Name
$acp = [int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage').ACP
if ($build -ne '26100.9457') { Write-Warning "Reference build is 26100.9457; found $build" }
if ($locale -ne 'ko-KR') { Write-Warning "Reference system locale is ko-KR; found $locale" }
if ($acp -ne 949) { Write-Warning "Reference ANSI code page is 949; found $acp" }
New-Item -ItemType Directory -Force -Path $Dest | Out-Null
# Run the registry collector in a child process because it calls exit.
$registryOK = $false
try {
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File',
        (Join-Path $PSScriptRoot 'collect_ref_reg_users.ps1'), '-Dest', $Dest)
    if ($Force) { $arguments += '-Force' }
    & "$PSHOME\powershell.exe" @arguments
    $registryExit = $LASTEXITCODE
    $registryOK = ($registryExit -eq 0)
    if (-not $registryOK) { Write-Warning "Registry collector exit: $registryExit" }
} catch {
    Write-Warning ('Registry collection failed: ' + $_.Exception.Message)
}
$tarExit = -1
$tarBytes = 0
$tarSha = ''
$missing = New-Object 'Collections.Generic.List[string]'
$different = New-Object 'Collections.Generic.List[string]'
$present = New-Object 'Collections.Generic.List[string]'
$rows = @(Import-Csv -LiteralPath (Join-Path $PSScriptRoot 'windows_files.csv'))
$archive = Join-Path $Dest 'windows-files.tar'
$shaFile = $archive + '.sha256'
foreach ($old in @($archive, $shaFile)) {
    if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force }
}
try {
    [long]$total = 0
    foreach ($row in $rows) {
        $total += [long]$row.size
        $file = Join-Path $windows $row.path.Replace('/', '\')
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            $missing.Add($row.path)
            continue
        }
        $present.Add($row.path)
        if ((Get-Item -LiteralPath $file).Length -ne [long]$row.size) { $different.Add($row.path) }
    }
    $drive = (Get-Item -LiteralPath $Dest).PSDrive
    if (-not $Force -and ($null -eq $drive.Free -or $drive.Free -lt ($total + 1GB))) {
        throw 'Insufficient or unknown free space; use -Force to override.'
    }
    $list = Join-Path $Dest 'windows-files-list.txt'
    $listText = if ($present.Count -gt 0) { [string]::Join("`n", $present) + "`n" } else { '' }
    [IO.File]::WriteAllText($list, $listText, [Text.Encoding]::ASCII)
    $tarLog = Join-Path $Dest 'windows-files-tar.log'
    $tarArgs = '-c -f "{0}" -C "{1}" -T "{2}"' -f $archive, $windows.Replace('\', '/'), $list
    $process = Start-Process -FilePath $tar -ArgumentList $tarArgs -Wait -PassThru -NoNewWindow -RedirectStandardError $tarLog
    $tarExit = $process.ExitCode
    if (Test-Path -LiteralPath $archive) { $tarBytes = (Get-Item -LiteralPath $archive).Length }
    if ($tarExit -eq 0) {
        $tarSha = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
        [IO.File]::WriteAllText($shaFile, $tarSha + "  windows-files.tar`n", $utf8)
    }
} catch {
    $tarExit = -1
    Write-Warning ('Windows collection failed: ' + $_.Exception.Message)
}
$report = @(
    'collected_at_utc : ' + [DateTime]::UtcNow.ToString('o')
    'full_build : ' + $build
    'edition_id : ' + $version.EditionID
    'display_version : ' + $version.DisplayVersion
    'system_locale : ' + $locale
    'ansi_codepage : ' + $acp
    'time_zone : ' + [TimeZoneInfo]::Local.Id
    'list_rows : ' + $rows.Count
    'present : ' + $present.Count
    'missing : ' + $missing.Count
    'size_differ : ' + $different.Count
    'tar_exit : ' + $tarExit
    'tar_bytes : ' + $tarBytes
    'tar_sha256 : ' + $tarSha
    'elapsed_s : ' + [int]$watch.Elapsed.TotalSeconds
)
foreach ($path in $missing) { $report += 'missing ' + $path }
foreach ($path in $different) { $report += 'size_differ ' + $path }
[IO.File]::WriteAllText((Join-Path $Dest 'windows-files.txt'), ($report -join "`n") + "`n", [Text.Encoding]::ASCII)
if ($missing.Count -gt 0) { Write-Warning "Missing files: $($missing.Count)" }
if ($different.Count -gt 0) { Write-Warning "Size differences: $($different.Count)" }
Write-Host "Registry success: $registryOK; Windows tar exit: $tarExit"
Write-Host "Copy the whole $Dest folder to Linux <artifact>/incoming/vm/ and run ./prepare_windows.sh incoming/vm"
if (-not $registryOK -or $tarExit -ne 0) { exit 1 }
exit 0
