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
function Write-Fixture {
    param([string] $Path, [string] $Content)
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    [IO.File]::WriteAllText($Path, $Content)
}

$engine = (Get-Process -Id $PID).Path
$source = '$value = [Console]::In.ReadToEnd(); [Console]::Out.Write($value); [Console]::Error.Write("child stderr"); exit 7'
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source))
$script:fixtureLink = 'https://vpn.example.com/sub/abcdefghijklmnopqrstuv'
$result = Invoke-SbcProgram $engine @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) $script:fixtureLink
Assert-Test ($result.Code -eq 7) 'Child exit status was lost'
Assert-Test ($result.Output.Contains('[subscription link]') -and $result.Output.Contains('child stderr')) 'Pipe output was lost'
Assert-Test (-not $result.Output.Contains('abcdefghijklmnopqrstuv')) 'Child output leaked a credential'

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
    Assert-Test ($Uri.AbsoluteUri -eq ($script:fixtureLink + '/files/sbc/windows-amd64/sbc')) 'Wrong binary URL'
    $script:downloads.Add($Destination)
    if ($script:downloadFailure) { throw 'fixture download failure' }
    Write-Fixture $Destination 'fixture executable'
}
function Invoke-SbcProgram {
    param([string] $Binary, [string[]] $Arguments, [string] $InputText = '')
    Assert-Test (-not (($Arguments -join ' ').Contains('abcdefghijklmnopqrstuv'))) 'Credential in command arguments'
    if ($Arguments[0] -eq 'install') { Assert-Test ($InputText -eq $script:fixtureLink) 'Install did not receive link on stdin' }
    else { Assert-Test (-not $InputText) 'Unexpected credential on another command' }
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
    Assert-Test (($script:events -join ',') -eq 'prompt,install') 'Fresh install failed'
    Assert-CleanDownload

    Reset-Fixture
    Write-Fixture (Join-Path $env:LOCALAPPDATA 'sbc\credentials.json') ('{"subscription_link":"' + $script:fixtureLink + '"}')
    Install-Sbc -Protocol trojan
    Assert-Test (($script:events -join ',') -eq 'install --protocol trojan') 'Reinstall did not reuse credentials.json link'
    Assert-CleanDownload

    Reset-Fixture
    Write-Fixture (Join-Path $env:LOCALAPPDATA 'sbc\credentials.json') ('{"subscription_link":"' + $script:fixtureLink + '"}')
    Install-Sbc -Auth on -Route ai-only -Protocol snell
    Assert-Test (($script:events -join ',') -eq 'install --auth on --route ai-only --protocol snell') 'Installer flags forwarding failed'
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
