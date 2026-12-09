#Requires -Version 5.1
# Install sbc 2.0 from a subscription link.
# Run as an in-memory script block so execution policy does not gate a file:
#   & ([scriptblock]::Create((irm 'https://<portal>/install.ps1')))
[CmdletBinding()]
param(
    [ValidateSet('', 'auto', 'on', 'off')]
    [string] $Auth = '',
    [ValidateSet('', 'direct', 'ai-only', 'gfw-proxy', 'china-direct', 'global', 'ai', 'gfw', 'china')]
    [string] $Route = '',
    [Alias('p')]
    [ValidateSet('', 'trojan', 'hysteria2', 'naive', 'snell')]
    [string] $Protocol = '',
    [switch] $Help
)

function Assert-SbcWindows {
    $architecture = $env:PROCESSOR_ARCHITEW6432
    if ([string]::IsNullOrEmpty($architecture)) { $architecture = $env:PROCESSOR_ARCHITECTURE }
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $architecture -notin @('AMD64', 'ARM64')) {
        throw 'Run this installer on 64-bit Windows, without administrator rights.'
    }
    if ($env:SBC_ALLOW_ADMIN -eq '1') { return }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'Run this installer on 64-bit Windows, without administrator rights.'
        }
    }
    finally { $identity.Dispose() }
}

function Get-SbcStoredLink {
    param([string] $Root)
    $credsPath = Join-Path $Root 'credentials.json'
    if (Test-Path -LiteralPath $credsPath -PathType Leaf) {
        try {
            $parsed = ConvertFrom-Json ([IO.File]::ReadAllText($credsPath))
            if ($parsed -and $parsed.subscription_link) {
                return ([string]$parsed.subscription_link).Trim()
            }
        }
        catch { }
    }
    $legacyPath = Join-Path $Root 'subscription'
    if (Test-Path -LiteralPath $legacyPath -PathType Leaf) {
        return ([IO.File]::ReadAllText($legacyPath)).Trim()
    }
    return ''
}

function Get-SbcUri {
    param([string] $Text)
    $trimmed = $Text.Trim()
    $uri = $null
    $valid = [Uri]::TryCreate($trimmed, [UriKind]::Absolute, [ref]$uri)
    if (-not $valid -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
        $trimmed -match '[\x00-\x20\\]' -or
        ($uri.Scheme -ne 'https' -and -not ($uri.Scheme -eq 'http' -and $uri.IsLoopback)) -or
        $uri.AbsolutePath -cnotmatch '^/sub/[A-Za-z0-9_-]{22}/?$') {
        throw 'That is not a subscription link. Use HTTPS, or HTTP on loopback for a local test.'
    }
    return $uri
}

function Invoke-SbcRequest {
    param([Uri] $Uri, [string] $Destination)
    $response = $null
    $stream = $null
    $file = $null
    try {
        $request = [Net.HttpWebRequest]::Create($Uri)
        $request.Proxy = $null
        $request.AllowAutoRedirect = $false
        $request.Timeout = 30000
        $request.ReadWriteTimeout = 30000
        $response = $request.GetResponse()
        if ([int]$response.StatusCode -ne 200) { throw 'HTTP request failed' }
        $stream = $response.GetResponseStream()
        $file = [IO.File]::Create($Destination)
        $stream.CopyTo($file)
    }
    catch {
        throw 'The request failed. Check the subscription link and network connection.'
    }
    finally {
        if ($null -ne $file) { $file.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
    }
}

function Read-SbcLink {
    $answer = Read-Host 'Subscription link' -AsSecureString
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($answer)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

function Invoke-SbcProgram {
    param([string] $Binary, [string[]] $Arguments, [string] $InputText = '')
    $process = New-Object Diagnostics.Process
    try {
        $process.StartInfo.FileName = $Binary
        $process.StartInfo.Arguments = $Arguments -join ' '
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        $process.StartInfo.RedirectStandardInput = $true
        $process.StartInfo.RedirectStandardOutput = $true
        $process.StartInfo.RedirectStandardError = $true
        [void]$process.Start()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if ($InputText) { $process.StandardInput.WriteLine($InputText) }
        $process.StandardInput.Close()
        $process.WaitForExit()
        $output = $stdout.Result + $stderr.Result
        if ($InputText) { $output = $output.Replace($InputText, '[subscription link]') }
        return @{ Code = $process.ExitCode; Output = $output.Trim() }
    }
    catch { throw 'The client command could not run.' }
    finally { $process.Dispose() }
}

function Show-SbcResult {
    param($Result)
    if ($Result.Output) { Write-Host $Result.Output }
    return ($Result.Code -eq 0)
}

function Install-Sbc {
    param([string] $Auth = '', [string] $Route = '', [string] $Protocol = '', [switch] $Help)
    if ($Help) {
        Write-Host 'Usage: & ([scriptblock]::Create((irm ''https://<portal>/install.ps1''))) [-Auth auto|on|off] [-Route ROUTE] [-Protocol trojan|hysteria2|naive|snell]'
        return
    }
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    Assert-SbcWindows
    $local = $env:LOCALAPPDATA
    if ([string]::IsNullOrEmpty($local)) {
        throw 'Run this installer on 64-bit Windows, without administrator rights.'
    }
    $sbcRoot = Join-Path $local 'sbc'
    $work = Join-Path ([IO.Path]::GetTempPath()) ('sbc-install-' + [Guid]::NewGuid().ToString('N'))
    $securityProtocol = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $securityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $link = ''
        if (Test-Path -LiteralPath $sbcRoot) { $link = Get-SbcStoredLink $sbcRoot }
        if (-not $link) { $link = Read-SbcLink }
        $uri = Get-SbcUri $link
        $link = $uri.AbsoluteUri.TrimEnd('/')
        [void][IO.Directory]::CreateDirectory($work)
        $binary = Join-Path $work 'sbc.exe'
        Write-Host 'Downloading sbc for Windows...'
        Invoke-SbcRequest -Uri ([Uri]($link + '/files/sbc/windows-amd64/sbc')) -Destination $binary
        $arguments = @('install')
        if ($Auth) { $arguments += @('--auth', $Auth) }
        if ($Route) { $arguments += @('--route', $Route) }
        if ($Protocol) { $arguments += @('--protocol', $Protocol) }
        $installed = $false
        try {
            $installed = Show-SbcResult (Invoke-SbcProgram $binary $arguments $link)
        }
        catch { $installed = $false }
        if (-not $installed) {
            throw 'sbc installation failed. Check the output above before retrying.'
        }
        Write-Host 'sbc is installed. Open a new terminal from Start to use its PATH and proxy variables.'
    }
    finally {
        [Net.ServicePointManager]::SecurityProtocol = $securityProtocol
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    }
}

Install-Sbc -Auth $Auth -Route $Route -Protocol $Protocol -Help:$Help
