#Requires -Version 5.1
# Fixture-only bootstrapper tests: no real registry, tasks or client installation.
$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot '..\..\scripts\client\install.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}

function Assert-Test {
    param([bool] $Condition, [string] $Message)
    if (-not $Condition) { throw $Message }
}
function Assert-Throws {
    param([scriptblock] $Body, [string] $Message)
    $failure = ''
    try { & $Body } catch { $failure = $_.Exception.Message }
    Assert-Test ($failure -like ('*' + $Message + '*')) "Expected failure '$Message', got '$failure'"
}
function Format-FixtureTrace {
    param([string] $Text)
    # Do not rely on the code under test for safe diagnostics.
    $safe = $Text.Replace($script:fixtureLink, '[subscription link]')
    $safe = $safe -replace '/sub/[A-Za-z0-9_-]{22}|abcdefghijklmnopqrstuv|zyxwvutsrqponmlkjihgfe', '[subscription token]'
    $json = ConvertTo-Json -InputObject $safe -Compress
    return [regex]::Replace($json, '[^\x20-\x7E]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
}
function Write-Fixture {
    param([string] $Path, [string] $Content)
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    [IO.File]::WriteAllText($Path, $Content)
}

$engine = (Get-Process -Id $PID).Path
$source = '$value = [Console]::In.ReadToEnd(); [Console]::Out.Write($value); [Console]::Error.Write("child stderr progress=$env:SBC_PROGRESS"); exit 7'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source))
$script:fixtureLink = 'https://vpn.example.com/sub/abcdefghijklmnopqrstuv'
$trace = Format-FixtureTrace ($script:fixtureLink + "`r`n" + [char]0xfeff + 'abcdefghijklmnopqrstuv')
Assert-Test ($trace.Contains('\r\n') -and $trace -match '\\ufeff' -and $trace -notmatch 'abcdefghijklmnopqrstuv') 'Unsafe failure trace'
$result = Invoke-SbcProgram $engine @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) $script:fixtureLink
Assert-Test ($result.Code -eq 7) 'Child exit status was lost'
Assert-Test ($result.Output.Contains('[subscription link]') -and $result.Output.Contains('child stderr')) 'Pipe output was lost'
Assert-Test (-not $result.Output.Contains('abcdefghijklmnopqrstuv')) 'Child output leaked a credential'
Assert-Test ($result.Output.Contains('progress=0')) 'Captured child enabled progress'

# Both StringReader queues are ready before the first drain.
& {
    function Get-SbcConsoleWidth { return 6 }
    function Write-Host {
        param([string] $Object, [switch] $NoNewline)
        [void]$seen.Append($Object)
        if (-not $NoNewline) { [void]$seen.Append("`n") }
    }
    foreach ($summary in @('', "installed`n")) {
        $seen = New-Object Text.StringBuilder
        $pipes = @{
            StandardError = [IO.StringReader]::new("spinner`r       `r")
            StandardOutput = [IO.StringReader]::new($summary)
        }
        $output = Receive-SbcOutput $pipes '' -Stream
        Assert-Test ($output -eq ("spinner`r       `r" + $summary).Trim()) 'Summary preceded the stderr clear'
        Assert-Test ($seen.ToString() -eq "spinne`r      `r$summary") 'Wrapped progress or extra line after clear'
    }
}

# Split a three-byte character at the first 4096-byte read boundary. Only
# the initial BOM is a preamble; a later U+FEFF is part of the text.
$expected = ('x' * 4092) + [char]0x2713 + [char]0xfeff + 'tail'
$bytes = [Text.Encoding]::UTF8.GetBytes([string][char]0xfeff + $expected)
$reader = [IO.StreamReader]::new([IO.MemoryStream]::new($bytes))
try {
    $pipes = @{ StandardError = $reader; StandardOutput = [IO.StringReader]::new('') }
    $decoded = Receive-SbcOutput $pipes ''
    Assert-Test ([string]::Equals($decoded, $expected, [StringComparison]::Ordinal)) 'Split UTF-8 character or BOM mishandled'
}
finally { $reader.Dispose() }

# Write UTF-8 bytes independent of the console code page. The child waits for
# acknowledgement of its first CR frame, so buffering until exit cannot pass.
$source = @'
# Read UTF-8 without consuming a BOM, just as the native client would.
$stdin = [IO.StreamReader]::new([Console]::OpenStandardInput(), [Text.UTF8Encoding]::new($false), $false)
$link = $stdin.ReadToEnd()
if ($link.Length -and [int]$link[0] -eq 0xfeff) { [Console]::Error.WriteLine('BOM on stdin'); exit 8 }
$link = $link.Trim()
if (-not $env:SBC_TEST_FRAME) { [Console]::Error.WriteLine('Missing acknowledgement path'); exit 10 }
$out = [Console]::OpenStandardOutput()
$err = [Console]::OpenStandardError()
function Send-Bytes($pipe, $text) {
    $bytes = [Text.Encoding]::UTF8.GetBytes($text)
    $pipe.Write($bytes, 0, $bytes.Length)
    $pipe.Flush()
}
# Start a new frame even if the encoded-command host wrote a prelude.
Send-Bytes $err "`rprogress=$env:SBC_PROGRESS $link`r"
$timer = [Diagnostics.Stopwatch]::StartNew()
while (-not [IO.File]::Exists($env:SBC_TEST_FRAME)) {
    if ($timer.ElapsedMilliseconds -gt 10000) { exit 9 }
    [Threading.Thread]::Sleep(20)
}
# Cross a read boundary inside the token, then exceed a pipe buffer while stdout is idle.
Send-Bytes $err (('x' * (4096 - $link.Length + 10)) + $link + "`r")
Send-Bytes $err (('y' * 100000) + $link + "`n")
Send-Bytes $err ([string][char]0x2717 + "`r/sub/zyxwvutsrqponmlkjihgfe`n")
Send-Bytes $out "columns=$env:COLUMNS`n"
Send-Bytes $out ([string][char]0x2713 + [char]0x4e2d + [char]0x6587 + "`r`n")
Send-Bytes $out ($link.Substring($link.Length - 22))
'@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source))
$oldFrame = $env:SBC_TEST_FRAME
$oldProgress = $env:SBC_PROGRESS
$oldColumns = $env:COLUMNS
$framePath = Join-Path ([IO.Path]::GetTempPath()) ('sbc-frame-' + [Guid]::NewGuid().ToString('N'))
try {
    $env:SBC_TEST_FRAME = $framePath
    $env:SBC_PROGRESS = ''
    $env:COLUMNS = $null
    & {
        function Get-SbcConsoleWidth { return 48 }
        $seen = New-Object Text.StringBuilder
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $timing = @{ First = -1; Ack = -1 }
        function Write-Host {
            param([string] $Object, [switch] $NoNewline)
            if ($timing.First -lt 0) { $timing.First = $clock.ElapsedMilliseconds }
            [void]$seen.Append($Object)
            if (-not $NoNewline) { [void]$seen.Append("`n") }
            if ($NoNewline -and $Object -eq "progress=1 [subscription link]`r") {
                $timing.Ack = $clock.ElapsedMilliseconds
                [IO.File]::WriteAllText($env:SBC_TEST_FRAME, 'seen')
            }
        }
        $before = try { [Console]::InputEncoding } catch { $null }
        $result = Invoke-SbcProgram $engine @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) $script:fixtureLink -Stream
        if ($result.Code -ne 0) {
            $rendered = Format-FixtureTrace $seen.ToString()
            $captured = Format-FixtureTrace $result.Output
            $encodingInfo = 'console input encoding unavailable'
            if ($null -ne $before) {
                $encodingInfo = "inputCP=$($before.CodePage), preambleBytes=$($before.GetPreamble().Length)"
            }
            throw ("Live progress failed (exit code $($result.Code), firstMs=$($timing.First), ackMs=$($timing.Ack), " +
                "$encodingInfo); seen=$rendered; output=$captured")
        }
        $after = try { [Console]::InputEncoding } catch { $null }
        if ($null -ne $before -and $null -ne $after) {
            Assert-Test ($before.Equals($after)) 'Console input encoding was not restored'
        }
        $length = $seen.Length
        Assert-Test (Show-SbcResult $result) 'Streamed command failed'
        Assert-Test ($length -eq $seen.Length) 'Show-SbcResult replayed streamed output'
        foreach ($text in @($result.Output, $seen.ToString())) {
            Assert-Test ($text.Contains('columns=48')) 'Child did not receive the console width'
            Assert-Test ($text.Contains([string][char]0x2713 + [char]0x4e2d + [char]0x6587)) 'UTF-8 stdout was corrupted'
            Assert-Test ($text.Contains([string][char]0x2717)) 'UTF-8 stderr was corrupted'
            Assert-Test ($text.Contains("[subscription link]`r")) 'Lost CR frame'
            Assert-Test ($text.Contains('[long line omitted]')) 'Oversized line was not discarded'
            Assert-Test ($text.Contains('[subscription token]')) 'Unterminated final segment was lost'
            Assert-Test ($text -notmatch 'abcdefghij|mnopqrstuv|zyxwvutsrq|vpn\.example\.com') 'Stream leaked a credential'
        }
    }
    $env:SBC_PROGRESS = '0'
    Assert-Test ((Get-SbcConsoleWidth) -eq 0) 'Explicit progress opt-out was ignored'
}
finally {
    [IO.File]::Delete($framePath)
    $env:SBC_TEST_FRAME = $oldFrame
    $env:SBC_PROGRESS = $oldProgress
    $env:COLUMNS = $oldColumns
}

$known = Format-SbcDownload 1MB 2MB 1000
Assert-Test ($known -match '\[=+ +\] +50%' -and $known.Contains('MiB/s')) 'Missing known-length progress bar'
$unknown = Format-SbcDownload 1MB -1 1000
Assert-Test ($unknown -match 'Windows [-\\|/] ' -and $unknown.Contains('MiB/s') -and -not $unknown.Contains('%')) 'Missing spinner'
if ([Console]::IsOutputRedirected -or [Console]::IsErrorRedirected) {
    Assert-Test ((Get-SbcConsoleWidth) -eq 0) 'Redirected console enabled progress'
}

foreach ($value in @($script:fixtureLink, ($script:fixtureLink + '/'), 'http://127.0.0.1:8123/sub/abcdefghijklmnopqrstuv')) {
    [void](Get-SbcUri $value)
}
foreach ($value in @('', 'http://vpn.example.com/sub/abcdefghijklmnopqrstuv', ($script:fixtureLink + '?x=1'), ($script:fixtureLink + '#x'),
        'https://user:pass@vpn.example.com/sub/abcdefghijklmnopqrstuv', 'file:///sub/abcdefghijklmnopqrstuv',
        'https://vpn.example.com/sub/short', 'https://vpn.example.com/sub/abcdefghijklmnopqrstuv/extra')) {
    Assert-Throws { Get-SbcUri $value } 'not a subscription link'
}
$policies = Get-ExecutionPolicy -List | Out-String
& ([scriptblock]::Create([IO.File]::ReadAllText($installer))) -Help
Assert-Test ((Get-ExecutionPolicy -List | Out-String) -eq $policies) 'Help changed execution policy'

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Write-FixtureZip {
    param([string] $Path, [string[]] $Names)
    $zip = [IO.Compression.ZipFile]::Open($Path, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($name in $Names) {
            $writer = [IO.StreamWriter]::new($zip.CreateEntry($name).Open())
            try { $writer.Write($name) } finally { $writer.Dispose() }
        }
    }
    finally { $zip.Dispose() }
}

$fixture = Join-Path ([IO.Path]::GetTempPath()) ('sbc fixtures ' + [Guid]::NewGuid().ToString('N'))
try {
    $creds = Join-Path $fixture 'credentials.json'
    $state = Join-Path $fixture 'state.json'
    $pending = 'https://vpn.example.com/sub/zyxwvutsrqponmlkjihgfe/'
    $values = @{ subscription_link = " $script:fixtureLink " }
    Write-Fixture $creds (ConvertTo-Json $values)
    Assert-Test ((Get-SbcStoredLink $fixture) -ceq $script:fixtureLink) 'Stored link not trimmed'
    $values.pending_link = $pending
    Write-Fixture $creds (ConvertTo-Json $values)
    Assert-Test ((Get-SbcStoredLink $fixture) -ceq '') 'Guessed without state'
    Write-Fixture $state '{'
    Assert-Test ((Get-SbcStoredLink $fixture) -ceq '') 'Guessed with corrupt state'
    Write-Fixture $state '{"link_id":"different"}'
    Assert-Test ((Get-SbcStoredLink $fixture) -ceq $script:fixtureLink) 'Used uncommitted link'
    Write-Fixture $state '{"link_id":"F44CA25F8414300C575A29DF12B9CC0ACEF40824841814E5E394A8B84B5B7E49"}'
    Assert-Test ((Get-SbcStoredLink $fixture) -ceq $pending) 'Lost committed raw link'

    $binary = Join-Path $fixture 'sbc.exe'
    $archive = Join-Path $fixture 'sbc.zip'
    Write-FixtureZip $archive @('sbc-host.exe', 'sbc.exe')
    Expand-SbcCli $archive $binary
    Assert-Test ([IO.File]::ReadAllText($binary) -ceq 'sbc.exe') 'Wrong ZIP member'
    Assert-Test (-not (Test-Path (Join-Path $fixture 'sbc-host.exe'))) 'Extracted the host'
    foreach ($names in @(@('SBC.EXE', 'dir/sbc.exe'), @('sbc.exe', 'sbc.exe'))) {
        [IO.File]::Delete($archive)
        Write-FixtureZip $archive $names
        Assert-Throws { Expand-SbcCli $archive $binary } 'exactly one'
    }

    [IO.File]::Delete($archive)
    $zip = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Create)
    try { [void]$zip.CreateEntry('sbc.exe') } finally { $zip.Dispose() }
    Assert-Throws { Expand-SbcCli $archive $binary } 'Invalid sbc.exe size'

    $probe = Join-Path $fixture 'argv probe.ps1'
    Write-Fixture $probe '[Console]::WriteLine(([Environment]::GetCommandLineArgs()[-2..-1] -join "|"))'
    $result = Invoke-SbcProgram $engine @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $probe, '--archive', 'C:\spaced path\sbc.zip')
    Assert-Test ($result.Code -eq 0 -and $result.Output -ceq '--archive|C:\spaced path\sbc.zip') 'Split archive argument'
}
finally { Remove-Item -LiteralPath $fixture -Recurse -Force }

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    Write-Host 'Passed portable bootstrapper fixtures; Windows-only scenarios skipped.'
    return
}

$oldLocal = $env:LOCALAPPDATA
$oldLanguage = $env:SBC_LANG
$oldAllowAdmin = $env:SBC_ALLOW_ADMIN
$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('sbc-bootstrap-test-' + [Guid]::NewGuid().ToString('N'))
$script:cases = 0
$script:events = New-Object 'Collections.Generic.List[string]'
$script:downloads = New-Object 'Collections.Generic.List[string]'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    try {
        $env:SBC_ALLOW_ADMIN = ''
        Assert-Throws { Assert-SbcWindows } 'without administrator rights'
        $env:SBC_ALLOW_ADMIN = '1'
        Assert-SbcWindows
    }
    finally {
        $env:SBC_ALLOW_ADMIN = $oldAllowAdmin
    }
}
$env:SBC_ALLOW_ADMIN = '1'
function Read-SbcLink { $script:events.Add('prompt'); return $script:fixtureLink }
function Invoke-SbcRequest {
    param([Uri] $Uri, [string] $Destination = '')
    Assert-Test ($Uri.AbsoluteUri -eq ($script:fixtureLink + '/files/sbc/windows-amd64/sbc.zip')) 'Wrong binary URL'
    $script:downloads.Add($Destination)
    if ($script:downloadFailure) { throw 'fixture download failure' }
    Write-FixtureZip $Destination @('sbc.exe', 'sbc-host.exe')
}
function Invoke-SbcProgram {
    param([string] $Binary, [string[]] $Arguments, [string] $InputText = '', [switch] $Stream)
    Assert-Test (-not (($Arguments -join ' ').Contains('abcdefghijklmnopqrstuv'))) 'Credential in command arguments'
    if ($Arguments[0] -eq 'install') { Assert-Test ($InputText -eq $script:fixtureLink) 'Install did not receive link on stdin' }
    else { Assert-Test (-not $InputText) 'Unexpected credential on another command' }
    Assert-Test ($Arguments[1] -eq '--archive' -and $Arguments[2] -ceq $script:downloads[0]) 'Missing downloaded archive'
    Assert-Test ([IO.File]::Exists($Arguments[2]) -and [IO.File]::Exists($Binary)) 'Missing install files'
    $command = $Arguments -join ' '
    $script:events.Add($command)
    $code = 0
    if ($Arguments[0] -eq $script:failedCommand) { $code = 1 }
    return @{ Code = $code; Output = '' }
}
function Reset-Fixture {
    $script:cases++
    $env:LOCALAPPDATA = Join-Path $testRoot ([string]$script:cases)
    [void][IO.Directory]::CreateDirectory($env:LOCALAPPDATA)
    $script:events.Clear()
    $script:downloads.Clear()
    $script:downloadFailure = $false
    $script:failedCommand = ''
}
function Assert-CleanDownload {
    foreach ($path in $script:downloads) {
        Assert-Test (-not (Test-Path -LiteralPath (Split-Path $path -Parent))) 'Temporary download directory remains'
    }
}

try {
    $env:SBC_LANG = 'en'
    Reset-Fixture
    Install-Sbc
    Assert-Test (($script:events -join ',') -eq ("prompt,install --archive " + $script:downloads[0])) 'Fresh install failed'
    Assert-CleanDownload

    Reset-Fixture
    Write-Fixture (Join-Path $env:LOCALAPPDATA 'sbc\credentials.json') ('{"subscription_link":"' + $script:fixtureLink + '"}')
    Install-Sbc -Protocol trojan
    Assert-Test (($script:events -join ',') -eq ("install --archive " + $script:downloads[0] + " --protocol trojan")) 'Reinstall did not reuse credentials.json link'
    Assert-CleanDownload

    Reset-Fixture
    Write-Fixture (Join-Path $env:LOCALAPPDATA 'sbc\credentials.json') ('{"subscription_link":"' + $script:fixtureLink + '"}')
    Install-Sbc -Auth on -Route ai-only -Protocol snell
    Assert-Test (($script:events -join ',') -eq ("install --archive " + $script:downloads[0] + " --auth on --route ai-only --protocol snell")) 'Installer flags forwarding failed'
    Assert-CleanDownload

    Reset-Fixture
    $script:failedCommand = 'install'
    Assert-Throws { Install-Sbc } 'installation failed'
    Assert-CleanDownload

    Reset-Fixture
    $script:downloadFailure = $true
    Assert-Throws { Install-Sbc } 'fixture download failure'
    Assert-CleanDownload

    Write-Host "Passed $script:cases bootstrapper fixture scenarios, URI validation, help and native stdin handling."
}
finally {
    $env:LOCALAPPDATA = $oldLocal
    $env:SBC_LANG = $oldLanguage
    $env:SBC_ALLOW_ADMIN = $oldAllowAdmin
    if (Test-Path -LiteralPath $testRoot) { Remove-Item -LiteralPath $testRoot -Recurse -Force }
}
