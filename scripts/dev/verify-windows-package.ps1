param(
    [Parameter(Mandatory)][string]$ZipPath,
    [Parameter(Mandatory)][string]$CompiledDir,
    [Parameter(Mandatory)][string]$Version
)

$ErrorActionPreference = 'Stop'
$hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ((Get-Content "$ZipPath.sha256" -Raw) -cne "$hash  sbc-windows-amd64.zip`n") { throw 'Invalid ZIP checksum' }
$archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
try {
  $entries = $archive.Entries
  if ($entries.Count -ne 2 -or $entries[0].FullName -cne 'sbc-host.exe' -or $entries[1].FullName -cne 'sbc.exe') {
    throw 'Unexpected ZIP entries'
  }
} finally { $archive.Dispose() }

$dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
[System.IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $dir)

$subsystems = @{
  'sbc.exe' = [System.Reflection.PortableExecutable.Subsystem]::WindowsCui
  'sbc-host.exe' = [System.Reflection.PortableExecutable.Subsystem]::WindowsGui
}
foreach ($name in $subsystems.Keys) {
  $exe = Join-Path $dir $name
  if ((Get-FileHash $exe -Algorithm SHA256).Hash -ne (Get-FileHash "$CompiledDir\$name" -Algorithm SHA256).Hash) {
    throw "Compiled binary mismatch: $name"
  }
  $stream = [IO.File]::OpenRead($exe)
  try {
    $reader = [System.Reflection.PortableExecutable.PEReader]::new($stream)
    try {
      $headers = $reader.PEHeaders
      if ($headers.CoffHeader.Machine -ne [System.Reflection.PortableExecutable.Machine]::Amd64 -or
          $headers.PEHeader.Subsystem -ne $subsystems[$name]) { throw "Invalid PE headers: $name" }
    } finally { $reader.Dispose() }
  } finally { $stream.Dispose() }
}
$actualVersion = & "$dir\sbc.exe" version
if ($LASTEXITCODE -ne 0 -or $actualVersion -cne "sbc $Version") { throw "Unexpected version: $actualVersion" }
& "$dir\sbc.exe" --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'CLI help failed' }

$localAppData = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
function Invoke-IsolatedHost {
  $psi = [Diagnostics.ProcessStartInfo]::new("$dir\sbc-host.exe")
  $psi.UseShellExecute = $false
  $psi.Environment['LOCALAPPDATA'] = $localAppData
  $proc = [Diagnostics.Process]::Start($psi)
  try {
    if (!$proc.WaitForExit(30000)) {
      $proc.Kill($true)
      throw 'Host timed out'
    }
    return $proc.ExitCode
  } finally { $proc.Dispose() }
}
if ((Invoke-IsolatedHost) -ne 0) { throw 'Default Off host failed' }
$log = Get-Content "$localAppData\sbc\sing-box.log" -Raw
if (!$log.Contains("sbc-host $Version starting") -or !$log.Contains('capture mode is off')) { throw 'Missing host events' }
Set-Content "$localAppData\sbc\config.toml" 'invalid = ['
if ((Invoke-IsolatedHost) -eq 0) { throw 'Host accepted malformed TOML' }

Write-Host '=== WINRT TOAST IDENTITY PROBE ==='
$probeScript = @'
param([string]$HostExe, [string]$ZipPath, [string]$HostDir)
$ErrorActionPreference = 'Stop'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
Write-Host ("OS={0} DisplayVersion={1} Build={2}.{3} SessionId={4} UserInteractive={5} User={6}" -f $cv.ProductName, $cv.DisplayVersion, $cv.CurrentBuild, $cv.UBR, (Get-Process -Id $PID).SessionId, [Environment]::UserInteractive, [Security.Principal.WindowsIdentity]::GetCurrent().Name)
Get-Service Wpn* -ErrorAction SilentlyContinue | ForEach-Object { Write-Host ("Service: {0} Status={1} StartType={2}" -f $_.Name, $_.Status, $_.StartType) }

[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.UI.Notifications.NotificationSetting, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class ShortcutAumid {
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    public struct PROPERTYKEY {
        public Guid fmtid;
        public uint pid;
    }

    [StructLayout(LayoutKind.Explicit, Size = 24)]
    public struct PROPVARIANT {
        [FieldOffset(0)] public ushort vt;
        [FieldOffset(8)] public IntPtr ptr;
    }

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IPropertyStore {
        void GetCount(out uint cProps);
        void GetAt(uint iProp, out PROPERTYKEY pkey);
        void GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
        void SetValue(ref PROPERTYKEY key, ref PROPVARIANT pv);
        void Commit();
    }

    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    static extern void SHGetPropertyStoreFromParsingName(
        string pszPath, IntPtr pbc, uint flags, ref Guid riid,
        [MarshalAs(UnmanagedType.Interface)] out IPropertyStore ppv);

    [DllImport("ole32.dll")]
    static extern int PropVariantClear(ref PROPVARIANT pvar);

    public static void SetAumid(string lnkPath, string aumid) {
        Guid iid = new Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99");
        IPropertyStore store;
        SHGetPropertyStoreFromParsingName(lnkPath, IntPtr.Zero, 2, ref iid, out store);
        var key = new PROPERTYKEY { fmtid = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), pid = 5 };
        var pv = new PROPVARIANT { vt = 31, ptr = Marshal.StringToCoTaskMemUni(aumid) };
        try {
            store.SetValue(ref key, ref pv);
            store.Commit();
        } finally {
            PropVariantClear(ref pv);
            Marshal.ReleaseComObject(store);
        }
    }
}
"@

function Test-ToastCase([string]$Label, [string]$Aumid, [string]$Tag) {
    Write-Host "--- CASE: $Label ($Aumid) ---"
    $notifier = $null
    try {
        $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($Aumid)
        Write-Host ("  CreateToastNotifier OK: isNull={0} type={1}" -f ($null -eq $notifier), $(if ($null -ne $notifier) { $notifier.GetType().FullName } else { '<null>' }))
    } catch {
        Write-Host ("  CreateToastNotifier THREW: hr=0x{0:X8} msg={1}" -f $_.Exception.HResult, $_.Exception.Message)
        return
    }
    if ($null -eq $notifier) { return }

    if ($Label -eq 'Control-PowerShell') {
        $members = ($notifier | Get-Member -MemberType Property, Method | ForEach-Object { "$($_.MemberType):$($_.Name)" }) -join ', '
        Write-Host "  Members: $members"
    }

    $psSetting = $notifier.Setting
    Write-Host ("  PS .Setting={0}" -f $(if ($null -eq $psSetting) { '<null>' } else { "$psSetting" }))

    try {
        $prop = $notifier.GetType().GetProperty('Setting')
        if ($null -eq $prop) {
            Write-Host '  Reflection GetProperty(Setting)=<null>'
            $ifaces = ($notifier.GetType().GetInterfaces() | ForEach-Object { $_.FullName }) -join ', '
            Write-Host "  Interfaces: $ifaces"
            foreach ($iface in $notifier.GetType().GetInterfaces()) {
                $ip = $iface.GetProperty('Setting')
                if ($null -ne $ip) {
                    try {
                        $val = $ip.GetValue($notifier, $null)
                        Write-Host ("  Interface {0}.Setting={1}" -f $iface.Name, $val)
                    } catch {
                        $inner = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
                        Write-Host ("  Interface {0}.Setting THREW: hr=0x{1:X8} type={2} msg={3}" -f $iface.Name, $inner.HResult, $inner.GetType().FullName, $inner.Message)
                    }
                }
            }
        } else {
            $val = $prop.GetValue($notifier, $null)
            Write-Host ("  Reflection .Setting={0}" -f $val)
        }
    } catch {
        $inner = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
        Write-Host ("  Reflection .Setting THREW: hr=0x{0:X8} type={1} msg={2}" -f $inner.HResult, $inner.GetType().FullName, $inner.Message)
    }

    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>sbc probe $Label</text><text>tag=$Tag</text></binding></visual></toast>")
    $toast = New-Object Windows.UI.Notifications.ToastNotification $xml
    $toast.Tag = $Tag
    $toast.Group = 'sbc-probe'
    $sub = Register-ObjectEvent -InputObject $toast -EventName Failed -SourceIdentifier "ToastFail-$Tag"
    try {
        $notifier.Show($toast)
        Write-Host '  Show()=OK'
    } catch {
        $inner = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
        Write-Host ("  Show() THREW: hr=0x{0:X8} type={1} msg={2}" -f $inner.HResult, $inner.GetType().FullName, $inner.Message)
    }
    Start-Sleep -Milliseconds 1500
    $ev = Get-Event -SourceIdentifier "ToastFail-$Tag" -ErrorAction SilentlyContinue
    if ($ev) {
        foreach ($e in $ev) {
            $ec = $e.SourceEventArgs.ErrorCode
            Write-Host ("  Failed event FIRED: hr=0x{0:X8} msg={1}" -f $ec.HResult, $ec.Message)
        }
        Remove-Event -SourceIdentifier "ToastFail-$Tag" -ErrorAction SilentlyContinue
    } else {
        Write-Host '  Failed event: none'
    }
    Unregister-Event -SourceIdentifier "ToastFail-$Tag" -ErrorAction SilentlyContinue

    try {
        $hist = [Windows.UI.Notifications.ToastNotificationManager]::History.GetHistory($Aumid)
        $tags = ($hist | ForEach-Object { "$($_.Group)/$($_.Tag)" }) -join ', '
        Write-Host ("  History.GetHistory count={0} items=[{1}]" -f $hist.Count, $tags)
    } catch {
        $inner = if ($_.Exception.InnerException) { $_.Exception.InnerException } else { $_.Exception }
        Write-Host ("  History.GetHistory THREW: hr=0x{0:X8} msg={1}" -f $inner.HResult, $inner.Message)
    }
}

$nonce = "{0}-{1}" -f $PID, ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
$psAumid = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
$aumidA = "io.sbc.probe.$nonce.a"
$aumidB = "io.sbc.probe.$nonce.b"
$aumidC = "io.sbc.probe.$nonce.c"
$keyA = "Software\Classes\AppUserModelId\$aumidA"
$keyB = "Software\Classes\AppUserModelId\$aumidB"
$lnkPath = Join-Path ([Environment]::GetFolderPath('Programs')) "sbc-probe-$nonce.lnk"

try {
    Test-ToastCase 'Control-PowerShell' $psAumid 'ctrl1'

    $kA = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($keyA)
    try { $kA.SetValue('DisplayName', 'sbc', [Microsoft.Win32.RegistryValueKind]::ExpandString) } finally { $kA.Dispose() }
    Test-ToastCase 'HKCU-ExpandSz-DisplayName-Only' $aumidA 'a1'

    $kB = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($keyB)
    try {
        $kB.SetValue('DisplayName', 'sbc', [Microsoft.Win32.RegistryValueKind]::String)
        $kB.SetValue('ShowInSettings', 1, [Microsoft.Win32.RegistryValueKind]::DWord)
    } finally { $kB.Dispose() }
    Test-ToastCase 'HKCU-Sz-DisplayName-ShowInSettings' $aumidB 'b1'

    $wsh = New-Object -ComObject WScript.Shell
    $sc = $wsh.CreateShortcut($lnkPath)
    $sc.TargetPath = $HostExe
    $sc.WorkingDirectory = $HostDir
    $sc.Description = 'sbc probe'
    $sc.Save()
    [ShortcutAumid]::SetAumid($lnkPath, $aumidC)
    Start-Sleep -Milliseconds 1000
    Test-ToastCase 'StartMenu-Shortcut-AUMID' $aumidC 'c1'

    # Simulate archive host upgrade (replace sbc.exe and sbc-host.exe) and resend
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stage = Join-Path ([IO.Path]::GetTempPath()) "sbc-stage-$nonce"
    [IO.Compression.ZipFile]::ExtractToDirectory($ZipPath, $stage)
    try {
        foreach ($bin in @('sbc.exe', 'sbc-host.exe')) {
            $dst = Join-Path $HostDir $bin
            Move-Item -Path $dst -Destination "$dst.old" -Force
            Move-Item -Path (Join-Path $stage $bin) -Destination $dst -Force
            Remove-Item -Path "$dst.old" -Force
        }
    } finally {
        if (Test-Path $stage) { Remove-Item -Path $stage -Recurse -Force }
    }
    Test-ToastCase 'HKCU-ExpandSz-PostUpgrade' $aumidA 'a2'
    Test-ToastCase 'StartMenu-Shortcut-PostUpgrade' $aumidC 'c2'
} finally {
    foreach ($id in @($psAumid, $aumidA, $aumidB, $aumidC)) {
        try { [Windows.UI.Notifications.ToastNotificationManager]::History.Clear($id) } catch {}
    }
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($keyA, $false)
    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKey($keyB, $false)
    if (Test-Path $lnkPath) { Remove-Item -Path $lnkPath -Force }
    Write-Host '=== WINRT TOAST IDENTITY PROBE CLEANED UP ==='
}
'@
$probeFile = Join-Path ([IO.Path]::GetTempPath()) "sbc-toast-probe-$([guid]::NewGuid().ToString()).ps1"
Set-Content -Path $probeFile -Value $probeScript -Encoding ASCII
try {
  & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $probeFile -HostExe "$dir\sbc-host.exe" -ZipPath $ZipPath -HostDir $dir
  if ($LASTEXITCODE -ne 0) { throw "Toast probe exited with $LASTEXITCODE" }
} finally {
  Remove-Item -Path $probeFile -Force -ErrorAction SilentlyContinue
}
