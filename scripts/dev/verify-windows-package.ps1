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
