#Requires -Version 5.1
# Install sbc from a subscription link.
# Run as an in-memory script block so execution policy does not gate a file:
#   & ([scriptblock]::Create((irm 'https://<portal>/install.ps1')))
[CmdletBinding()]
param(
    [Alias('p')]
    [ValidateSet('', 'trojan', 'hysteria2', 'naive', 'snell')]
    [string] $Protocol = '',
    [switch] $Help
)

function Get-SbcText {
    param([string] $Text)
    $language = $env:SBC_LANG
    if ([string]::IsNullOrEmpty($language)) {
        $language = [Globalization.CultureInfo]::CurrentUICulture.Name
        foreach ($locale in @($env:LC_ALL, $env:LC_MESSAGES, $env:LANG)) {
            if (-not [string]::IsNullOrEmpty($locale)) { $language = $locale; break }
        }
    }
    if ($language -notmatch '^(zh$|zh[-_](CN|SG))') { return $Text }
    $translations = @{
        'Subscription link' = '订阅链接'
        'Run this installer on 64-bit Windows, without administrator rights.' = '请在 64 位 Windows 上以普通用户身份运行安装程序。'
        'That is not a subscription link. Use HTTPS, or HTTP on loopback for a local test.' = '这不是订阅链接。请使用 HTTPS；本地测试可使用回环地址上的 HTTP。'
        'The request failed. Check the subscription link and network connection.' = '请求失败，请检查订阅链接和网络连接。'
        'Downloading sbc for Windows...' = '正在下载 Windows 版 sbc……'
        'sbc installation failed. Check the output above before retrying.' = 'sbc 安装失败，请查看上面的输出后重试。'
        'sbc is installed. Open a new terminal from Start to use its PATH and proxy variables.' = 'sbc 已安装。请从开始菜单打开新终端，以使用新的 PATH 和代理变量。'
        'The client command could not run.' = '客户端命令无法运行。'
    }
    if ($translations.ContainsKey($Text)) { return $translations[$Text] }
    return $Text
}

function Assert-SbcWindows {
    $architecture = $env:PROCESSOR_ARCHITEW6432
    if ([string]::IsNullOrEmpty($architecture)) { $architecture = $env:PROCESSOR_ARCHITECTURE }
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT -or $architecture -notin @('AMD64', 'ARM64')) {
        throw (Get-SbcText 'Run this installer on 64-bit Windows, without administrator rights.')
    }
    if ($env:SBC_ALLOW_ADMIN -eq '1') { return }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw (Get-SbcText 'Run this installer on 64-bit Windows, without administrator rights.')
        }
    }
    finally { $identity.Dispose() }
}

function Read-SbcLine {
    param([string] $Path)
    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        return ([IO.File]::ReadAllText($Path)).Trim()
    }
    return ''
}

function Get-SbcUri {
    param([string] $Text, [switch] $Subscription)
    $uri = $null
    $valid = [Uri]::TryCreate($Text.Trim(), [UriKind]::Absolute, [ref]$uri)
    if (-not $valid -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
        $Text.Trim() -match '[\x00-\x20\\]' -or
        ($uri.Scheme -ne 'https' -and -not ($uri.Scheme -eq 'http' -and $uri.IsLoopback))) {
        throw (Get-SbcText 'That is not a subscription link. Use HTTPS, or HTTP on loopback for a local test.')
    }
    if (($Subscription -and $uri.AbsolutePath -cnotmatch '^/sub/[A-Za-z0-9_-]{22}/?$') -or
        (-not $Subscription -and $uri.AbsolutePath -ne '/')) {
        throw (Get-SbcText 'That is not a subscription link. Use HTTPS, or HTTP on loopback for a local test.')
    }
    return $uri
}

function Invoke-SbcRequest {
    param([Uri] $Uri, [string] $Destination = '')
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
        if ($Destination) {
            $file = [IO.File]::Create($Destination)
            $stream.CopyTo($file)
            return
        }
        $reader = New-Object IO.StreamReader($stream, [Text.Encoding]::UTF8)
        try { return $reader.ReadToEnd() } finally { $reader.Dispose() }
    }
    catch {
        throw (Get-SbcText 'The request failed. Check the subscription link and network connection.')
    }
    finally {
        if ($null -ne $file) { $file.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
    }
}

function Read-SbcLink {
    $answer = Read-Host (Get-SbcText 'Subscription link') -AsSecureString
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
    catch { throw (Get-SbcText 'The client command could not run.') }
    finally { $process.Dispose() }
}

function Show-SbcResult {
    param($Result)
    if ($Result.Output) { Write-Host $Result.Output }
    return ($Result.Code -eq 0)
}

function Install-Sbc {
    param([string] $Protocol = '', [switch] $Help)
    if ($Help) {
        Write-Host 'Usage: & ([scriptblock]::Create((irm ''https://<portal>/install.ps1''))) [-Protocol trojan|hysteria2|naive|snell]'
        return
    }
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    Assert-SbcWindows
    $local = $env:LOCALAPPDATA
    if ([string]::IsNullOrEmpty($local)) { throw (Get-SbcText 'Run this installer on 64-bit Windows, without administrator rights.') }
    $sbcRoot = Join-Path $local 'sbc'
    $hadSbc = Test-Path -LiteralPath $sbcRoot
    $work = Join-Path ([IO.Path]::GetTempPath()) ('sbc-install-' + [Guid]::NewGuid().ToString('N'))
    $securityProtocol = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $securityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $link = ''
        if ($hadSbc) { $link = Read-SbcLine (Join-Path $sbcRoot 'subscription') }
        if (-not $link) { $link = Read-SbcLink }
        $uri = Get-SbcUri $link -Subscription
        $link = $uri.AbsoluteUri.TrimEnd('/')
        [void][IO.Directory]::CreateDirectory($work)
        $binary = Join-Path $work 'sbc.exe'
        Write-Host (Get-SbcText 'Downloading sbc for Windows...')
        Invoke-SbcRequest -Uri ([Uri]($link + '/files/sbc/windows-amd64/sbc')) -Destination $binary
        $arguments = @('install')
        if ($Protocol) { $arguments += @('--protocol', $Protocol) }
        $installed = $false
        try {
            $installed = Show-SbcResult (Invoke-SbcProgram $binary $arguments $link)
            if ($installed -and $Protocol) { $installed = Show-SbcResult (Invoke-SbcProgram $binary @('protocol', $Protocol)) }
        }
        catch { $installed = $false }
        if (-not $installed) {
            throw (Get-SbcText 'sbc installation failed. Check the output above before retrying.')
        }
        Write-Host (Get-SbcText 'sbc is installed. Open a new terminal from Start to use its PATH and proxy variables.')
    }
    finally {
        [Net.ServicePointManager]::SecurityProtocol = $securityProtocol
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    }
}

Install-Sbc -Protocol $Protocol -Help:$Help
