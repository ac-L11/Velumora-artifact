<#
.SYNOPSIS
    Dump five registry roots (raw key/value bytes as JSON lines) and a name/size listing of five disk
    roots for the emulator, then pack them into one tar.gz.

.DESCRIPTION
    Registry roots (NT paths; the user is the one who runs this script):
      \Registry\Machine\SOFTWARE, \Registry\Machine\SYSTEM, \Registry\Machine\HARDWARE,
      \Registry\User\<user SID> (HKCU), \Registry\User\<user SID>_Classes
    Every key is opened once without following symbolic links (REG_OPTION_OPEN_LINK). A link key is
    written with its target and is not entered. Values are written as raw bytes (type number + hex).
    Disk roots (names, sizes and attributes only - no file contents):
      %SystemDrive%\ (one level), ProfilesDirectory (all), %ProgramData% (all),
      %ProgramFiles% and %ProgramFiles(x86)% (all), %windir% (folders only).
      Reparse points (junctions, symbolic links) are listed and never entered.

    Never opened: HKLM\SAM, HKLM\SECURITY, HKLM\BCD00000000, hives of other users,
      HKU\.DEFAULT and service accounts (S-1-5-18, S-1-5-19, S-1-5-20). No hive files are written.
    Not recorded: key class names, security descriptors, last write times, volatile flags.
    Exclusion rules (the table between the "rules begin" and "rules end" lines below, also in info.txt):
      K1  key path ends with one of the listed usage-history keys: listed as skipped, not entered
      K2  last key name ends with MRU: same as K1
      V1  value name contains password or productkey, starts with DigitalProductId, or is AppCompatCache:
          the value is left out (key, name, type and size go to registry/excluded.jsonl, no data)
      D1  listed browser cache and history folders under each user profile: listed as skip, not entered

    Output folder  <Dest>\win11-<DisplayVersion>-<Build.UBR>-reg-users\
        reg-users.tar.gz          registry/ and disk/ below, packed by tar.exe
        reg-users.tar.gz.sha256   "<sha256>  reg-users.tar.gz" (check with sha256sum -c)
        info.txt, manifest.csv, identity.csv, errors.log
      inside reg-users.tar.gz:
        registry/machine_software.jsonl, registry/machine_system.jsonl, registry/machine_hardware.jsonl,
        registry/user.jsonl, registry/user_classes.jsonl, registry/excluded.jsonl, disk/tree.csv
    The unpacked registry\ and disk\ folders are removed only after tar exits 0 and the .sha256 is written.

.PARAMETER Dest
    Output root. Must NOT be inside %windir%. Needs about 3 GB of free space.
.PARAMETER Force
    Continue even if the free-space check fails.

.EXAMPLE
    # 64-bit Windows PowerShell 5.1, "Run as Administrator", logged on as the usual user
    Set-ExecutionPolicy -Scope Process Bypass
    .\collect_ref_reg_users.ps1 -Dest C:\ref     # any existing drive or share, not inside C:\Windows
#>
param(
    [string]$Dest = "C:\ref",
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$sw = [Diagnostics.Stopwatch]::StartNew()
$TargetBuild  = '26100.9457'       # build the emulator emulates
$MinFreeBytes = 3GB
$Utf8NoBom    = New-Object Text.UTF8Encoding $false

# ---------- registry roots (<SID> = SID of the user running this script) ----------
# roots begin
$RegRoots = @(
    @{ File = 'machine_software.jsonl'; Hive = 'HKLM'; Sub = 'SOFTWARE';      Nt = '\Registry\Machine\SOFTWARE' },
    @{ File = 'machine_system.jsonl';   Hive = 'HKLM'; Sub = 'SYSTEM';        Nt = '\Registry\Machine\SYSTEM' },
    @{ File = 'machine_hardware.jsonl'; Hive = 'HKLM'; Sub = 'HARDWARE';      Nt = '\Registry\Machine\HARDWARE' },
    @{ File = 'user.jsonl';             Hive = 'HKU';  Sub = '<SID>';         Nt = '\Registry\User\<SID>' },
    @{ File = 'user_classes.jsonl';     Hive = 'HKU';  Sub = '<SID>_Classes'; Nt = '\Registry\User\<SID>_Classes' }
)
# roots end

# ---------- exclusion rules (case-insensitive) ----------
# rules begin
$RuleK1KeySuffix = @(
    'Explorer\RecentDocs', 'Explorer\RunMRU', 'Explorer\TypedPaths', 'Explorer\UserAssist',
    'Explorer\ComDlg32', 'Explorer\WordWheelQuery', 'Explorer\FeatureUsage',
    'Internet Explorer\TypedURLs', 'Internet Explorer\TypedURLsTime',
    'Shell\BagMRU', 'Shell\Bags', 'Shell\MuiCache', 'IdentityCRL', 'Terminal Server Client',
    'AppCompatFlags\Compatibility Assistant', 'Services\bam\State\UserSettings'
)
$RuleK2LeafSuffix = @('MRU')
$RuleV1Contains   = @('password', 'productkey')
$RuleV1Prefix     = @('DigitalProductId')
$RuleV1Equals     = @('AppCompatCache')
$RuleD1ProfileDirs = @(
    'AppData\Local\Microsoft\Windows\INetCache', 'AppData\Local\Microsoft\Windows\INetCookies',
    'AppData\Local\Microsoft\Windows\WebCache', 'AppData\Local\Microsoft\Windows\History',
    'AppData\Roaming\Microsoft\Windows\Recent', 'AppData\Local\Google\Chrome\User Data',
    'AppData\Local\Microsoft\Edge\User Data', 'AppData\Roaming\Mozilla\Firefox\Profiles',
    'AppData\Local\Mozilla\Firefox\Profiles'
)
# rules end

# ---------- VM-specific values (identity.csv) ----------
$IdentitySources = @(
    @{ Kind = 'user_name';        Source = '[Environment]::UserName' },
    @{ Kind = 'user_domain';      Source = '[Environment]::UserDomainName' },
    @{ Kind = 'user_sid';         Source = '[Security.Principal.WindowsIdentity]::GetCurrent().User.Value' },
    @{ Kind = 'user_profile';     Source = '$env:USERPROFILE' },
    @{ Kind = 'computer_name';    Source = '$env:COMPUTERNAME' },
    @{ Kind = 'dns_host_name';    Source = '[Net.Dns]::GetHostName()' },
    @{ Kind = 'machine_guid';     Source = '(Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Cryptography").MachineGuid' },
    @{ Kind = 'interactive_user'; Source = '(Get-CimInstance Win32_ComputerSystem).UserName' }
)

# ---------- registry walker (C# 5 only: compiled by Windows PowerShell 5.1 Add-Type) ----------
$WalkerSource = @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class RegUsersWalker
{
    // Win32 constants: docs/ms-registry.md
    const int KEY_READ = 0x20019;
    const int KEY_WOW64_64KEY = 0x0100;
    const int REG_OPTION_OPEN_LINK = 0x8;
    const int REG_LINK = 6;
    const int ERROR_FILE_NOT_FOUND = 2;
    const int ERROR_MORE_DATA = 234;
    const int ERROR_NO_MORE_ITEMS = 259;
    const int MAX_DEPTH = 512;
    const int MAX_RETRY = 3;
    const int MAX_FAILURES_IN_A_ROW = 64;
    const long PROGRESS_KEYS = 50000;
    const int KEYS = 0, VALUES = 1, LINKS = 2, SKIPPED = 3, DENIED = 4, EXCLUDED_VALUES = 5;
    static readonly IntPtr HKEY_LOCAL_MACHINE = new IntPtr(unchecked((int)0x80000002));
    static readonly IntPtr HKEY_USERS = new IntPtr(unchecked((int)0x80000003));

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegOpenKeyExW(IntPtr hKey, string subKey, int options, int samDesired, out IntPtr result);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegEnumKeyExW(IntPtr hKey, int index, [Out] char[] name, ref int nameLength,
        IntPtr reserved, IntPtr className, IntPtr classLength, IntPtr lastWriteTime);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegEnumValueW(IntPtr hKey, int index, [Out] char[] name, ref int nameLength,
        IntPtr reserved, out int type, [Out] byte[] data, ref int dataLength);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegQueryInfoKeyW(IntPtr hKey, IntPtr className, IntPtr classLength, IntPtr reserved,
        IntPtr subKeys, IntPtr maxSubKeyLength, IntPtr maxClassLength, IntPtr values,
        out int maxValueNameLength, out int maxValueLength, IntPtr securityDescriptor, IntPtr lastWriteTime);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegQueryValueExW(IntPtr hKey, string valueName, IntPtr reserved, out int type,
        [Out] byte[] data, ref int dataLength);
    [DllImport("advapi32.dll")]
    static extern int RegCloseKey(IntPtr hKey);

    static string[] k1KeySuffix = new string[0];
    static string[] k2LeafSuffix = new string[0];
    static string[] v1Contains = new string[0];
    static string[] v1Prefix = new string[0];
    static string[] v1Equals = new string[0];
    static StreamWriter outWriter;
    static StreamWriter excludedWriter;
    static StreamWriter errorWriter;
    static long[] counts = new long[6];
    static string progressLabel = "";
    static char[] keyNameBuffer = new char[512];
    static char[] valueNameBuffer = new char[512];
    static byte[] dataBuffer = new byte[4096];
    static byte[] linkBuffer = new byte[1024];

    /// Exclusion rules K1, K2, V1 (same arrays as the rules table of the script).
    public static void SetRules(string[] k1, string[] k2, string[] contains, string[] prefix, string[] equals)
    {
        k1KeySuffix = k1;
        k2LeafSuffix = k2;
        v1Contains = contains;
        v1Prefix = prefix;
        v1Equals = equals;
    }

    /// Walk one root. Returns keys, values, links, skipped, denied, excluded_values.
    public static long[] WalkRoot(string hive, string subKey, string ntRoot,
        string outPath, string excludedPath, string errorsPath, string label)
    {
        counts = new long[6];
        progressLabel = label;
        outWriter = OpenWriter(outPath, FileMode.Create);
        excludedWriter = OpenWriter(excludedPath, FileMode.Append);
        errorWriter = OpenWriter(errorsPath, FileMode.Append);
        try { WalkRootKey(hive == "HKLM" ? HKEY_LOCAL_MACHINE : HKEY_USERS, subKey, ntRoot); }
        finally
        {
            outWriter.Dispose();
            excludedWriter.Dispose();
            errorWriter.Dispose();
        }
        return counts;
    }

    static StreamWriter OpenWriter(string path, FileMode mode)
    {
        FileStream stream = new FileStream(path, mode, FileAccess.Write, FileShare.Read);
        return new StreamWriter(stream, new UTF8Encoding(false), 65536);
    }

    static void WalkRootKey(IntPtr hive, string subKey, string ntRoot)
    {
        IntPtr key;
        int rc = RegOpenKeyExW(hive, subKey, REG_OPTION_OPEN_LINK, KEY_READ | KEY_WOW64_64KEY, out key);
        if (rc == ERROR_FILE_NOT_FOUND) { WriteError("MISSING-ROOT", ntRoot, "Win32 error " + rc); return; }
        if (rc != 0) { WriteDenied(ntRoot, rc); return; }
        try { WalkKey(key, ntRoot, 0); }
        finally { RegCloseKey(key); }
    }

    static void WalkKey(IntPtr key, string path, int depth)
    {
        string target = ReadLinkTarget(key);
        if (target != null)
        {
            WriteKeyLine(path, "\"link\":" + Json(target), "");
            counts[LINKS]++;
            return;
        }
        string values = ReadValues(key, path);
        WriteKeyLine(path, "", values);
        List<string> names = ReadSubKeyNames(key, path);
        foreach (string name in names) WalkChild(key, path, name, depth + 1);
    }

    static void WalkChild(IntPtr parent, string parentPath, string name, int depth)
    {
        string path = parentPath + "\\" + name;
        string rule = MatchKeyRule(path, name);
        if (rule != null)
        {
            WriteKeyLine(path, "\"skipped\":\"" + rule + "\"", "");
            excludedWriter.Write("{\"kind\":\"key\",\"key\":" + Json(path) + ",\"rule\":\"" + rule + "\"}\n");
            counts[SKIPPED]++;
            return;
        }
        if (depth > MAX_DEPTH) { WriteError("DEPTH", path, "depth limit " + MAX_DEPTH); return; }
        IntPtr key;
        int rc = RegOpenKeyExW(parent, name, REG_OPTION_OPEN_LINK, KEY_READ | KEY_WOW64_64KEY, out key);
        if (rc != 0) { WriteDenied(path, rc); return; }
        try { WalkKey(key, path, depth); }
        finally { RegCloseKey(key); }
    }

    static void WriteDenied(string path, int rc)
    {
        WriteKeyLine(path, "\"denied\":" + rc, "");
        WriteError("DENIED-KEY", path, "Win32 error " + rc);
        counts[DENIED]++;
    }

    static string MatchKeyRule(string path, string name)
    {
        foreach (string suffix in k1KeySuffix)
            if (path.EndsWith("\\" + suffix, StringComparison.OrdinalIgnoreCase)) return "K1";
        foreach (string suffix in k2LeafSuffix)
            if (name.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) return "K2";
        return null;
    }

    static bool MatchValueRule(string name)
    {
        if (name.Length == 0) return false;
        foreach (string part in v1Contains)
            if (name.IndexOf(part, StringComparison.OrdinalIgnoreCase) >= 0) return true;
        foreach (string prefix in v1Prefix)
            if (name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return true;
        foreach (string whole in v1Equals)
            if (string.Equals(name, whole, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    static string ReadLinkTarget(IntPtr key)
    {
        int type;
        int length = linkBuffer.Length;
        int rc = RegQueryValueExW(key, "SymbolicLinkValue", IntPtr.Zero, out type, linkBuffer, ref length);
        if (rc == ERROR_MORE_DATA)
        {
            linkBuffer = new byte[length];
            rc = RegQueryValueExW(key, "SymbolicLinkValue", IntPtr.Zero, out type, linkBuffer, ref length);
        }
        if (rc != 0 || type != REG_LINK) return null;
        return BytesToChars(linkBuffer, length).TrimEnd('\0');
    }

    // UTF-16LE code units one by one (unpaired surrogates are kept as they are)
    static string BytesToChars(byte[] data, int length)
    {
        char[] chars = new char[length / 2];
        for (int i = 0; i < chars.Length; i++) chars[i] = (char)(data[2 * i] | (data[2 * i + 1] << 8));
        return new string(chars);
    }

    static void QueryValueMaxima(IntPtr key, out int maxName, out int maxData)
    {
        int rc = RegQueryInfoKeyW(key, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
            IntPtr.Zero, IntPtr.Zero, out maxName, out maxData, IntPtr.Zero, IntPtr.Zero);
        if (rc != 0) { maxName = 0; maxData = 0; }
    }

    // name: characters without NUL (+1 for NUL); data: bytes
    static void EnsureValueBuffers(int maxName, int maxData)
    {
        if (valueNameBuffer.Length < maxName + 1) valueNameBuffer = new char[maxName + 1];
        if (dataBuffer.Length < maxData) dataBuffer = new byte[maxData];
    }

    static void GrowValueBuffers(IntPtr key, int dataLength)
    {
        int maxName, maxData;
        QueryValueMaxima(key, out maxName, out maxData);
        EnsureValueBuffers(Math.Max(maxName, valueNameBuffer.Length * 2),
            Math.Max(Math.Max(maxData, dataLength), dataBuffer.Length * 2));
    }

    static string ReadValues(IntPtr key, string path)
    {
        int maxName, maxData;
        QueryValueMaxima(key, out maxName, out maxData);
        EnsureValueBuffers(maxName, maxData);
        StringBuilder values = new StringBuilder();
        int failures = 0;
        for (int index = 0; ; index++)
        {
            int rc = ReadValueAt(key, path, index, values);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            failures = (rc == 0) ? 0 : failures + 1;
            if (failures >= MAX_FAILURES_IN_A_ROW) { WriteError("VALUE", path, "too many failures, rest skipped"); break; }
        }
        return values.ToString();
    }

    static int ReadValueAt(IntPtr key, string path, int index, StringBuilder values)
    {
        int rc = 0;
        for (int attempt = 0; attempt <= MAX_RETRY; attempt++)
        {
            int nameLength = valueNameBuffer.Length;
            int dataLength = dataBuffer.Length;
            int type;
            rc = RegEnumValueW(key, index, valueNameBuffer, ref nameLength, IntPtr.Zero, out type, dataBuffer, ref dataLength);
            if (rc == ERROR_MORE_DATA && attempt < MAX_RETRY) { GrowValueBuffers(key, dataLength); continue; }
            if (rc == ERROR_NO_MORE_ITEMS) return rc;
            if (rc != 0) break;
            AddValue(path, new string(valueNameBuffer, 0, nameLength), (uint)type, dataLength, values);
            return 0;
        }
        WriteError("VALUE", path + " (value index " + index + ")", "Win32 error " + rc);
        return rc;
    }

    static void AddValue(string path, string name, uint type, int length, StringBuilder values)
    {
        if (MatchValueRule(name))
        {
            excludedWriter.Write("{\"kind\":\"value\",\"key\":" + Json(path) + ",\"name\":" + Json(name)
                + ",\"type\":" + type + ",\"size\":" + length + ",\"rule\":\"V1\"}\n");
            counts[EXCLUDED_VALUES]++;
            return;
        }
        if (values.Length > 0) values.Append(',');
        values.Append("{\"name\":").Append(Json(name)).Append(",\"type\":").Append(type).Append(",\"hex\":\"");
        AppendHex(values, dataBuffer, length);
        values.Append("\"}");
        counts[VALUES]++;
    }

    static List<string> ReadSubKeyNames(IntPtr key, string path)
    {
        List<string> names = new List<string>();
        for (int index = 0; ; index++)
        {
            int length = keyNameBuffer.Length;
            int rc = RegEnumKeyExW(key, index, keyNameBuffer, ref length, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (rc == ERROR_MORE_DATA && keyNameBuffer.Length < 65536)
            {
                keyNameBuffer = new char[keyNameBuffer.Length * 2];
                index--;
                continue;
            }
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != 0) { WriteError("DENIED-KEY", path, "subkey index " + index + ": Win32 error " + rc); break; }
            names.Add(new string(keyNameBuffer, 0, length));
        }
        return names;
    }

    // one JSON line: {"key":...,<mark>,"values":[...]}
    static void WriteKeyLine(string path, string mark, string values)
    {
        outWriter.Write("{\"key\":");
        outWriter.Write(Json(path));
        if (mark.Length > 0) { outWriter.Write(','); outWriter.Write(mark); }
        outWriter.Write(",\"values\":[");
        outWriter.Write(values);
        outWriter.Write("]}\n");
        counts[KEYS]++;
        if (counts[KEYS] % PROGRESS_KEYS == 0) Console.WriteLine("    " + progressLabel + ": " + counts[KEYS] + " keys");
    }

    static void WriteError(string kind, string path, string message)
    {
        errorWriter.Write(kind + "\t" + path + "\t" + message + "\n");
    }

    // ASCII-only JSON string: 0x20..0x7E as is, everything else as \uXXXX (UTF-16 code units)
    static string Json(string text)
    {
        StringBuilder sb = new StringBuilder(text.Length + 2);
        sb.Append('"');
        foreach (char c in text)
        {
            if (c == '"') sb.Append("\\\"");
            else if (c == '\\') sb.Append("\\\\");
            else if (c >= ' ' && c <= '~') sb.Append(c);
            else sb.Append("\\u").Append(((int)c).ToString("x4"));
        }
        return sb.Append('"').ToString();
    }

    static void AppendHex(StringBuilder sb, byte[] data, int length)
    {
        const string digits = "0123456789abcdef";
        for (int i = 0; i < length; i++) sb.Append(digits[data[i] >> 4]).Append(digits[data[i] & 15]);
    }
}
'@

# ---------- helpers ----------
function Write-Err([string]$Kind, [string]$Path, [string]$Msg) {
    Add-Content -LiteralPath $script:ErrLog -Value ("{0}`t{1}`t{2}" -f $Kind, $Path, $Msg) -Encoding UTF8
}

function Add-Info([string]$Name, $Value) {
    $script:Info.Add(("{0,-28}: {1}" -f $Name, $Value))
}

function Format-RegCounts($C) {
    return ("keys {0} values {1} links {2} skipped {3} denied {4} excluded_values {5}" -f $C[0], $C[1], $C[2], $C[3], $C[4], $C[5])
}

function Format-DiskKinds {
    $k = $script:DiskKinds
    return ("dir {0} file {1} link {2} skip {3} denied {4}" -f $k['dir'], $k['file'], $k['link'], $k['skip'], $k['denied'])
}

function Get-IdentityRow([string]$Kind, [string]$Source) {
    $value = ''
    try { $value = [string](& ([scriptblock]::Create($Source))) }
    catch { Write-Err 'IDENTITY' $Kind $_.Exception.Message }
    [pscustomobject]@{ Kind = $Kind; Value = $value; Source = $Source }
}

function Get-ManifestRow([string]$Rel, [long]$Rows) {
    $path = Join-Path $script:Root ($Rel.Replace('/', '\'))
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
    [pscustomobject]@{ RelPath = $Rel; Size = (Get-Item -LiteralPath $path).Length; SHA256 = $hash; Rows = $Rows }
}

# ---------- disk listing (never follows reparse points) ----------
function New-TreeRow([IO.FileSystemInfo]$Item, [string]$Kind) {
    $size = 0
    if ($Kind -eq 'file') { $size = $Item.Length }
    $script:DiskKinds[$Kind] = $script:DiskKinds[$Kind] + 1
    [pscustomobject]@{ Path = $Item.FullName; Kind = $Kind; Size = $size; Attributes = [int]$Item.Attributes; LinkType = ''; Target = '' }
}

function New-LinkRow([IO.FileSystemInfo]$Item) {
    $row = New-TreeRow $Item 'link'
    try {
        $gi = Get-Item -LiteralPath $Item.FullName -Force
        $row.LinkType = [string]$gi.LinkType
        $row.Target = (@($gi.Target) | Where-Object { $_ }) -join ';'
    } catch { Write-Err 'LINK' $Item.FullName $_.Exception.Message }
    $row
}

# D1: <profiles root>\<one profile name>\<rule path>
function Test-D1Skip([string]$Full, [string]$Root) {
    $rel = $Full.Substring($Root.TrimEnd('\').Length).TrimStart('\')
    $cut = $rel.IndexOf('\')
    if ($cut -lt 0) { return $false }
    $tail = $rel.Substring($cut + 1)
    foreach ($r in $RuleD1ProfileDirs) {
        if ([string]::Equals($tail, $r, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    }
    return $false
}

# Mode: one = root and its direct children only, full = everything, dirs = folders only
function Get-ChildRow([IO.FileSystemInfo]$It, [string]$Mode, [bool]$UseD1, [string]$Root, $SubDirs) {
    if ($It.Attributes -band [IO.FileAttributes]::ReparsePoint) { return (New-LinkRow $It) }
    if ($It -is [IO.DirectoryInfo]) {
        if ($UseD1 -and (Test-D1Skip $It.FullName $Root)) { return (New-TreeRow $It 'skip') }
        if ($Mode -eq 'one') { return (New-TreeRow $It 'dir') }
        $SubDirs.Add($It)
        return
    }
    if ($Mode -ne 'dirs') { New-TreeRow $It 'file' }
}

function Get-TreeRows([string]$Root, [string]$Mode, [bool]$UseD1) {
    if (-not $Root) { Write-Err 'MISSING-TREE' '' 'empty path'; return }
    $rootInfo = New-Object IO.DirectoryInfo($Root)
    if (-not $rootInfo.Exists) { Write-Err 'MISSING-TREE' $Root ''; return }
    if ($rootInfo.Attributes -band [IO.FileAttributes]::ReparsePoint) { New-LinkRow $rootInfo; return }
    $stack = New-Object 'System.Collections.Generic.Stack[IO.DirectoryInfo]'
    $stack.Push($rootInfo)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        try { $items = $dir.GetFileSystemInfos() }
        catch { New-TreeRow $dir 'denied'; Write-Err 'LIST' $dir.FullName $_.Exception.Message; continue }
        New-TreeRow $dir 'dir'
        $subDirs = New-Object 'System.Collections.Generic.List[IO.DirectoryInfo]'
        foreach ($item in $items) { Get-ChildRow $item $Mode $UseD1 $Root $subDirs }
        for ($i = $subDirs.Count - 1; $i -ge 0; $i--) { $stack.Push($subDirs[$i]) }
    }
}

# ---------- preflight ----------
if (-not [Environment]::Is64BitProcess) {
    Write-Error "Run this in 64-bit PowerShell. In a 32-bit process the registry and System32 are redirected."
    exit 1
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning "Not running as Administrator. More keys and folders may be denied (see errors.log)."
}
$tar = Get-Command tar.exe -ErrorAction SilentlyContinue
if (-not $tar) { Write-Error "tar.exe not found (expected in System32 on Windows 10 1803+)."; exit 1 }
if (-not ('RegUsersWalker' -as [type])) { Add-Type -TypeDefinition $WalkerSource -Language CSharp }

$winRoot  = (Get-Item -LiteralPath $env:windir).FullName.TrimEnd('\')          # e.g. C:\Windows
$sysDrv   = $env:SystemDrive + '\'                                              # e.g. C:\
$destFull = [IO.Path]::GetFullPath($Dest).TrimEnd('\')
if (-not (Test-Path -LiteralPath ([IO.Path]::GetPathRoot($destFull)))) {
    Write-Error ("Drive or share for -Dest not found: {0}  (existing drives: {1})" -f [IO.Path]::GetPathRoot($destFull), ((Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Root }) -join ' ')); exit 1
}
if ($destFull.ToLowerInvariant().StartsWith($winRoot.ToLowerInvariant())) {
    Write-Error "Dest must not be inside $winRoot"; exit 1
}
$free = $null
try { $free = (New-Object IO.DriveInfo([IO.Path]::GetPathRoot($destFull))).AvailableFreeSpace } catch { Write-Warning "Cannot check free space for $destFull (network share?). Continuing." }
if ($free -ne $null -and $free -lt $MinFreeBytes -and -not $Force) {
    Write-Error ("Not enough free space at {0}: need about {1:N1} GB, have {2:N1} GB. Use another -Dest or -Force." -f $destFull, ($MinFreeBytes / 1GB), ($free / 1GB))
    exit 1
}
$cv        = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$fullBuild = "{0}.{1}" -f $cv.CurrentBuild, $cv.UBR
if ($fullBuild -ne $TargetBuild) {
    Write-Warning ("This VM is build {0}, the emulator emulates {1}. Continuing (the build is in the folder name)." -f $fullBuild, $TargetBuild)
}

# ---------- output folder ----------
$script:Root = Join-Path $destFull ("win11-{0}-{1}-reg-users" -f $cv.DisplayVersion, $fullBuild)
$regDir  = Join-Path $script:Root 'registry'
$diskDir = Join-Path $script:Root 'disk'
New-Item -ItemType Directory -Force -Path $regDir | Out-Null
New-Item -ItemType Directory -Force -Path $diskDir | Out-Null
$script:ErrLog = Join-Path $script:Root 'errors.log'
Set-Content -LiteralPath $script:ErrLog -Value "# kind`tpath`tmessage" -Encoding UTF8
$excludedPath = Join-Path $regDir 'excluded.jsonl'
[IO.File]::WriteAllText($excludedPath, '', $Utf8NoBom)

# ---------- identity ----------
Write-Host "[*] identity"
$identity = @($IdentitySources | ForEach-Object { Get-IdentityRow $_.Kind $_.Source })
$identity | Export-Csv -LiteralPath (Join-Path $script:Root 'identity.csv') -NoTypeInformation -Encoding UTF8
$id = @{}
foreach ($row in $identity) { $id[$row.Kind] = $row.Value }
$scriptUser = "{0}\{1}" -f $id['user_domain'], $id['user_name']
if (-not [string]::Equals($id['interactive_user'], $scriptUser, [StringComparison]::OrdinalIgnoreCase)) {
    Write-Warning ("Logged-on user '{0}' is not the user running this script '{1}'. HKCU and the profile are of '{1}'." -f $id['interactive_user'], $scriptUser)
}
$sid = $id['user_sid']
if (-not $sid) { Write-Error "Cannot read the SID of the current user (see errors.log)."; exit 1 }

# ---------- registry ----------
[RegUsersWalker]::SetRules([string[]]$RuleK1KeySuffix, [string[]]$RuleK2LeafSuffix, [string[]]$RuleV1Contains, [string[]]$RuleV1Prefix, [string[]]$RuleV1Equals)
$RegCounts = [ordered]@{}
foreach ($r in $RegRoots) {
    $sub = $r.Sub.Replace('<SID>', $sid)
    $nt  = $r.Nt.Replace('<SID>', $sid)
    Write-Host "[*] registry $nt"
    $RegCounts[$r.File] = [RegUsersWalker]::WalkRoot($r.Hive, $sub, $nt, (Join-Path $regDir $r.File), $excludedPath, $script:ErrLog, $r.File)
}

# ---------- disk ----------
$profilesDir = [Environment]::ExpandEnvironmentVariables((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').ProfilesDirectory)
$DiskRoots = @(
    @{ Name = 'system_drive';      Path = $sysDrv;                  Mode = 'one';  D1 = $false },
    @{ Name = 'users';             Path = $profilesDir;             Mode = 'full'; D1 = $true },
    @{ Name = 'program_data';      Path = $env:ProgramData;         Mode = 'full'; D1 = $false },
    @{ Name = 'program_files';     Path = $env:ProgramFiles;        Mode = 'full'; D1 = $false },
    @{ Name = 'program_files_x86'; Path = ${env:ProgramFiles(x86)}; Mode = 'full'; D1 = $false },
    @{ Name = 'windows';           Path = $winRoot;                 Mode = 'dirs'; D1 = $false }
)
$script:DiskKinds = @{ dir = 0; file = 0; link = 0; skip = 0; denied = 0 }
$treePath = Join-Path $diskDir 'tree.csv'
& {
    foreach ($d in $DiskRoots) {
        Write-Host ("[*] disk {0} ({1})" -f $d.Path, $d.Mode)
        Get-TreeRows $d.Path $d.Mode $d.D1
    }
} | Export-Csv -LiteralPath $treePath -NoTypeInformation -Encoding UTF8

# ---------- manifest (files inside the archive) ----------
Write-Host "[*] manifest"
$innerRows = [ordered]@{}
$excludedRows = 0
foreach ($r in $RegRoots) {
    $innerRows['registry/' + $r.File] = $RegCounts[$r.File][0]
    $excludedRows += $RegCounts[$r.File][3] + $RegCounts[$r.File][5]
}
$innerRows['registry/excluded.jsonl'] = $excludedRows
$treeRows = 0
foreach ($k in @($script:DiskKinds.Keys)) { $treeRows += $script:DiskKinds[$k] }
$innerRows['disk/tree.csv'] = $treeRows
$manifest = @(@($innerRows.Keys) | ForEach-Object { Get-ManifestRow $_ $innerRows[$_] })
$manifest | Export-Csv -LiteralPath (Join-Path $script:Root 'manifest.csv') -NoTypeInformation -Encoding UTF8

# ---------- info ----------
$script:Info = New-Object System.Collections.Generic.List[string]
Add-Info 'collected_at_utc' ((Get-Date).ToUniversalTime().ToString('o'))
Add-Info 'product_name' ("{0}   (note: may read 'Windows 10' even on Windows 11)" -f $cv.ProductName)
Add-Info 'edition_id' $cv.EditionID
Add-Info 'display_version' $cv.DisplayVersion
Add-Info 'full_build' $fullBuild
Add-Info 'build_lab_ex' $cv.BuildLabEx
Add-Info 'system_locale' ((Get-WinSystemLocale).Name)
Add-Info 'ui_culture' ("{0} / {1}" -f (Get-Culture).Name, (Get-UICulture).Name)
Add-Info 'ansi_codepage' ((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Nls\CodePage').ACP)
Add-Info 'time_zone' ((Get-TimeZone).Id)
Add-Info 'collector' ("collect_ref_reg_users.ps1 (Dest={0}, Force={1})" -f $Dest, $Force)
Add-Info 'script_user' $scriptUser
Add-Info 'interactive_user' $id['interactive_user']
foreach ($d in $DiskRoots) { Add-Info ('disk_root_' + $d.Name) $d.Path }
foreach ($r in $RegRoots) { Add-Info ('reg_' + [IO.Path]::GetFileNameWithoutExtension($r.File)) (Format-RegCounts $RegCounts[$r.File]) }
Add-Info 'disk_kinds' (Format-DiskKinds)
Add-Info 'rule_K1' ($RuleK1KeySuffix -join ' | ')
Add-Info 'rule_K2' ($RuleK2LeafSuffix -join ' | ')
Add-Info 'rule_V1_contains' ($RuleV1Contains -join ' | ')
Add-Info 'rule_V1_prefix' ($RuleV1Prefix -join ' | ')
Add-Info 'rule_V1_equals' ($RuleV1Equals -join ' | ')
Add-Info 'rule_D1' ($RuleD1ProfileDirs -join ' | ')
$infoPath = Join-Path $script:Root 'info.txt'
Set-Content -LiteralPath $infoPath -Value $script:Info -Encoding UTF8

# ---------- pack ----------
$archive = Join-Path $script:Root 'reg-users.tar.gz'
$shaPath = $archive + '.sha256'
if (Test-Path -LiteralPath $shaPath) { Remove-Item -LiteralPath $shaPath -Force }
Write-Host "[*] packing -> $archive"
& $tar.Source -c -z -f $archive -C $script:Root registry disk
$tarExit = $LASTEXITCODE
$archiveSha = ''
$archiveBytes = 0
if ($tarExit -eq 0) {
    $archiveBytes = (Get-Item -LiteralPath $archive).Length
    $archiveSha = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText($shaPath, ($archiveSha + '  reg-users.tar.gz' + "`n"), $Utf8NoBom)
} else {
    Write-Err 'TAR' $archive "tar exit code $tarExit (registry\ and disk\ are kept)"
}

# ---------- info tail (archive is known only now) ----------
$errCount = (Get-Content -LiteralPath $script:ErrLog | Measure-Object).Count - 1
$script:Info = New-Object System.Collections.Generic.List[string]
Add-Info 'archive_name' 'reg-users.tar.gz'
Add-Info 'archive_bytes' $archiveBytes
Add-Info 'archive_sha256' $archiveSha
Add-Info 'tar_exit' $tarExit
Add-Info 'errors' $errCount
Add-Info 'elapsed_s' ([int]$sw.Elapsed.TotalSeconds)
Add-Content -LiteralPath $infoPath -Value $script:Info -Encoding UTF8

# ---------- remove unpacked folders (only after a good tar run and the .sha256) ----------
if ($tarExit -eq 0 -and (Test-Path -LiteralPath $shaPath)) {
    Remove-Item -LiteralPath $regDir -Recurse -Force
    Remove-Item -LiteralPath $diskDir -Recurse -Force
}

# ---------- summary ----------
$sw.Stop()
Write-Host ""
Write-Host "=== summary ==="
Write-Host ("output  : {0}" -f $script:Root)
Write-Host ("build   : {0}  ({1}, {2})" -f $fullBuild, $cv.DisplayVersion, $cv.EditionID)
foreach ($r in $RegRoots) { Write-Host ("  {0,-24} {1}" -f $r.File, (Format-RegCounts $RegCounts[$r.File])) }
Write-Host ("disk    : {0}" -f (Format-DiskKinds))
Write-Host ("archive : {0} bytes  sha256 {1}" -f $archiveBytes, $archiveSha)
Write-Host ("errors  : {0}  (see errors.log)   tar exit: {1}" -f $errCount, $tarExit)
Write-Host ("time    : {0:N0} s" -f $sw.Elapsed.TotalSeconds)
if ($tarExit -ne 0) { Write-Warning "tar failed: registry\ and disk\ were kept and no .sha256 was written. See errors.log." }
Write-Host "next    : copy this whole folder to the host (see windows/README.md; do not extract)"
