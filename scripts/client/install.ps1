#Requires -Version 5.1
# Install sbc from a subscription link.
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
            $pending = [string]$parsed.pending_link
            if ($pending.Length) {
                $statePath = Join-Path $Root 'state.json'
                $state = ConvertFrom-Json ([IO.File]::ReadAllText($statePath)) -ErrorAction Stop
                if ($null -eq $state) { return '' }
                $sha = [Security.Cryptography.SHA256]::Create()
                try {
                    $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($pending))
                    $digest = [BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant()
                }
                finally { $sha.Dispose() }
                if ($digest -eq $state.link_id) { return $pending }
            }
            if ($parsed -and $parsed.subscription_link) {
                return ([string]$parsed.subscription_link).Trim()
            }
        }
        catch { }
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

function Get-SbcConsoleWidth {
    if ($env:SBC_PROGRESS -eq '0' -or $env:CI -in @('true', '1')) { return 0 }
    try {
        if ($Host.Name -eq 'ConsoleHost' -and
            -not [Console]::IsOutputRedirected -and -not [Console]::IsErrorRedirected) {
            return [Math]::Max(0, [Console]::WindowWidth - 1)
        }
    }
    catch { }
    return 0
}

function Write-SbcLine {
    param($Display, [string] $Text, [switch] $Inline)
    if ($Inline) {
        if ($Display.Limit -and $Text.Length -gt $Display.Limit) {
            $Text = $Text.Substring(0, $Display.Limit)
        }
        Write-Host -NoNewline ($Text.PadRight($Display.Width) + "`r")
        $Display.Width = $Text.TrimEnd().Length
    }
    else {
        # An empty LF after CR commits the previous frame without erasing it.
        if ($Text) { $Text = $Text.PadRight($Display.Width) }
        Write-Host $Text
        $Display.Width = 0
    }
}

function Format-SbcDownload {
    param([long] $Bytes, [long] $Total, [long] $Milliseconds)
    $mib = $Bytes / 1MB
    $speed = $mib * 1000 / [Math]::Max(1L, $Milliseconds)
    if ($Total -gt 0) {
        $fraction = [Math]::Min(1.0, [double]$Bytes / $Total)
        $bar = ('=' * [Math]::Floor(14 * $fraction)).PadRight(14)
        return 'Downloading sbc for Windows [{0}] {1,3}% {2:F1}/{3:F1} MiB {4:F1} MiB/s' -f
            $bar, [Math]::Floor(100 * $fraction), $mib, ($Total / 1MB), $speed
    }
    $spinner = '-\|/'[[int]([Math]::Floor($Milliseconds / 100) % 4)]
    return 'Downloading sbc for Windows {0} {1:F1} MiB {2:F1} MiB/s' -f $spinner, $mib, $speed
}

function Invoke-SbcRequest {
    param([Uri] $Uri, [string] $Destination)
    $display = @{ Width = 0; Limit = Get-SbcConsoleWidth }
    if ($display.Limit) { Write-SbcLine $display 'Downloading sbc for Windows...' -Inline }
    else { Write-Host 'Downloading sbc for Windows...' }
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
        $buffer = New-Object byte[] 65536
        $total = $response.ContentLength
        $bytes = 0L
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $nextUpdate = 0L
        while (($count = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            $file.Write($buffer, 0, $count)
            $bytes += $count
            if ($display.Limit -and $timer.ElapsedMilliseconds -ge $nextUpdate) {
                Write-SbcLine $display (Format-SbcDownload $bytes $total $timer.ElapsedMilliseconds) -Inline
                $nextUpdate = $timer.ElapsedMilliseconds + 100
            }
        }
        if (-not $bytes -or ($total -gt 0 -and $bytes -ne $total)) { throw 'Incomplete download' }
        if ($display.Limit) {
            Write-SbcLine $display (Format-SbcDownload $bytes $total $timer.ElapsedMilliseconds) -Inline
            Write-SbcLine $display ('Downloaded sbc for Windows ({0:F1} MiB)' -f ($bytes / 1MB))
        }
    }
    catch {
        if ($display.Width) { Write-SbcLine $display 'Download failed.' }
        throw 'The request failed. Check the subscription link and network connection.'
    }
    finally {
        if ($null -ne $file) { $file.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
        if ($null -ne $response) { $response.Dispose() }
    }
}

function Expand-SbcCli {
    param([string] $Archive, [string] $Binary)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $entries = @($zip.Entries | Where-Object { $_.FullName -ceq 'sbc.exe' })
        if ($entries.Count -ne 1) { throw 'Expected exactly one sbc.exe' }
        $entry = $entries[0]
        if ($entry.Length -le 0 -or $entry.Length -gt 128MB) { throw 'Invalid sbc.exe size' }
        $source = $entry.Open()
        try {
            $target = [IO.File]::Open($Binary, [IO.FileMode]::CreateNew)
            try {
                $buffer = New-Object byte[] 65536
                while (($count = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    if ($target.Position + $count -gt $entry.Length) { throw 'Invalid sbc.exe size' }
                    $target.Write($buffer, 0, $count)
                }
                if ($target.Position -ne $entry.Length) { throw 'Incomplete sbc.exe' }
            }
            finally { $target.Dispose() }
        }
        finally { $source.Dispose() }
    }
    finally { $zip.Dispose() }
}

function Read-SbcLink {
    $answer = Read-Host 'Subscription link' -AsSecureString
    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($answer)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
}

function Receive-SbcOutput {
    param($Process, [string] $InputText, [switch] $Stream)
    $output = New-Object Text.StringBuilder
    $display = @{ Width = 0; Limit = Get-SbcConsoleWidth }
    $token = ''
    if ($InputText -cmatch '/sub/([A-Za-z0-9_-]{22})') { $token = $Matches[1] }

    # Publish each pipe read immediately, without StreamReader trying to fill
    # a character buffer. Keep partial UTF-8 sequences across reads per pipe.
    $pump = {
        param($Source, $Queue)
        $ErrorActionPreference = 'Stop'
        try {
            $utf8 = [Text.UTF8Encoding]::new($false)
            $decoder = $utf8.GetDecoder()
            $bytes = [byte[]]::new(4096)
            $chars = [char[]]::new($utf8.GetMaxCharCount($bytes.Length))
            $first = $true
            do {
                $read = $Source.Read($bytes, 0, $bytes.Length)
                $count = $decoder.GetChars($bytes, 0, $read, $chars, 0, ($read -eq 0))
                if ($count) {
                    $offset = 0
                    if ($first -and [int]$chars[0] -eq 0xfeff) { $offset = 1 }
                    $first = $false
                    if ($count -gt $offset) { $Queue.Add([string]::new($chars, $offset, $count - $offset)) }
                }
            } while ($read)
        }
        finally { $Queue.Add('') } # EOF also wakes the consumer on read failure.
    }
    $pipes = @(foreach ($reader in @($Process.StandardError, $Process.StandardOutput)) {
        [pscustomobject]@{
            Reader = $reader
            Queue = $null
            Worker = $null
            Invocation = $null
            Pending = ''
            Overflow = $false
        }
    })
    $remaining = $pipes.Count
    try {
        foreach ($pipe in $pipes) {
            if ($pipe.Reader -is [IO.StringReader]) {
                # In-memory reads cannot block. Prime both queues before draining.
                $pipe.Queue = [Collections.Concurrent.BlockingCollection[string]]::new()
                $text = $pipe.Reader.ReadToEnd()
                if ($text) { $pipe.Queue.Add($text) }
                $pipe.Queue.Add('')
                continue
            }
            # Bound the backlog if console writes are slower than the child.
            $pipe.Queue = [Collections.Concurrent.BlockingCollection[string]]::new(16)
            $pipe.Worker = [powershell]::Create()
            [void]$pipe.Worker.AddScript($pump.ToString()).AddArgument($pipe.Reader.BaseStream).AddArgument($pipe.Queue)
            $pipe.Invocation = $pipe.Worker.BeginInvoke()
        }

        # Drain ready stderr frames before the stdout summary. Otherwise sleep
        # until either producer supplies a chunk, including its EOF marker.
        $queues = $pipes[0].Queue, $pipes[1].Queue
        while ($remaining) {
            $chunk = ''
            $index = 0
            if (-not $queues[0].TryTake([ref]$chunk)) {
                $index = [Collections.Concurrent.BlockingCollection[string]]::TakeFromAny($queues, [ref]$chunk)
            }
            $pipe = $pipes[$index]
            if (-not $chunk) {
                if ($pipe.Worker) { [void]$pipe.Worker.EndInvoke($pipe.Invocation) }
                $remaining--
                if (-not $pipe.Pending -and -not $pipe.Overflow) { continue }
                $chunk = "`n"
            }

            # Redact complete CR frames and LF lines only. Discard oversized lines
            # through the next delimiter rather than exposing a split credential.
            $parts = [regex]::Split($pipe.Pending + $chunk, '([\r\n])')
            for ($i = 0; $i -lt $parts.Count - 1; $i += 2) {
                $line = $parts[$i]
                $end = $parts[$i + 1]
                if ($pipe.Overflow -or $line.Length -gt 64KB) {
                    $line = '[long line omitted]'
                    $pipe.Overflow = $false
                }
                else {
                    if ($InputText) { $line = $line.Replace($InputText, '[subscription link]') }
                    $line = $line -replace '(?:https?://[^/\s]+)?/sub/[A-Za-z0-9_-]{22}', '[subscription link]'
                    if ($token) { $line = $line.Replace($token, '[subscription token]') }
                }
                [void]$output.Append($line).Append($end)
                if ($Stream) { Write-SbcLine $display $line -Inline:($end -eq "`r") }
            }
            $pipe.Pending = $parts[-1]
            if ($pipe.Pending.Length -gt 64KB) {
                $pipe.Overflow = $true
                $pipe.Pending = ''
            }
        }
    }
    finally {
        # On interruption, unblock readers and producers before joining the workers.
        if ($remaining -and $Process -is [Diagnostics.Process]) {
            try { if (-not $Process.HasExited) { $Process.Kill() } } catch { }
        }
        foreach ($pipe in $pipes) {
            if ($null -eq $pipe.Queue) { continue }
            $pipe.Queue.CompleteAdding()
            if ($pipe.Worker) { $pipe.Worker.Dispose() }
            $pipe.Queue.Dispose()
        }
    }
    if ($display.Width) { Write-Host '' }
    return $output.ToString().Trim()
}

function Invoke-SbcProgram {
    param([string] $Binary, [string[]] $Arguments, [string] $InputText = '', [switch] $Stream)
    $process = New-Object Diagnostics.Process
    try {
        $process.StartInfo.FileName = $Binary
        # Double backslashes before literal quotes and the closing delimiter.
        $quoted = foreach ($argument in $Arguments) {
            $escaped = $argument -replace '(\\*)"', '$1$1\"' -replace '(\\+)$', '$1$1'
            '"' + $escaped + '"'
        }
        $process.StartInfo.Arguments = $quoted -join ' '
        $process.StartInfo.UseShellExecute = $false
        $process.StartInfo.CreateNoWindow = $true
        $process.StartInfo.RedirectStandardInput = $true
        $process.StartInfo.RedirectStandardOutput = $true
        $process.StartInfo.RedirectStandardError = $true
        $utf8 = New-Object Text.UTF8Encoding($false)
        $process.StartInfo.StandardOutputEncoding = $utf8
        $process.StartInfo.StandardErrorEncoding = $utf8
        $process.StartInfo.EnvironmentVariables['SBC_PROGRESS'] = '0'
        if ($Stream -and $env:SBC_PROGRESS -ne '0') {
            $process.StartInfo.EnvironmentVariables['SBC_PROGRESS'] = '1'
            $width = Get-SbcConsoleWidth
            if ($width -gt 0 -and -not $process.StartInfo.EnvironmentVariables['COLUMNS']) {
                $process.StartInfo.EnvironmentVariables['COLUMNS'] = [string]$width
            }
        }
        # Framework creates and auto-flushes the stdin writer during Start().
        # On CP65001 this can prefix the link with a BOM before WriteLine runs.
        $restoreEncoding = $null
        try {
            if ($process.StartInfo.PSObject.Properties['StandardInputEncoding']) {
                $process.StartInfo.StandardInputEncoding = $utf8
            }
            else {
                # A headless host may have no console handle to query or update.
                try {
                    $original = [Console]::InputEncoding
                    if ($original.GetPreamble().Length) {
                        [Console]::InputEncoding = $utf8
                        $restoreEncoding = $original
                    }
                }
                catch { }
            }
            [void]$process.Start()
        }
        finally {
            if ($null -ne $restoreEncoding) {
                try { [Console]::InputEncoding = $restoreEncoding } catch { }
            }
        }
        if ($InputText) { $process.StandardInput.WriteLine($InputText) }
        $process.StandardInput.Close()
        $output = Receive-SbcOutput $process $InputText -Stream:$Stream
        $process.WaitForExit()
        return @{ Code = $process.ExitCode; Output = $output; Streamed = $Stream.IsPresent }
    }
    catch { throw 'The client command could not run.' }
    finally { $process.Dispose() }
}

function Show-SbcResult {
    param($Result)
    if ($Result.Output -and -not $Result.Streamed) { Write-Host ($Result.Output -replace '\r\n?', "`n") }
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
        $archive = Join-Path $work 'sbc.zip'
        Invoke-SbcRequest -Uri ([Uri]($link + '/files/sbc/windows-amd64/sbc.zip')) -Destination $archive
        Expand-SbcCli $archive $binary
        $arguments = @('install', '--archive', $archive)
        if ($Auth) { $arguments += @('--auth', $Auth) }
        if ($Route) { $arguments += @('--route', $Route) }
        if ($Protocol) { $arguments += @('--protocol', $Protocol) }
        $installed = $false
        try {
            $stream = (Get-SbcConsoleWidth) -gt 0
            $installed = Show-SbcResult (Invoke-SbcProgram $binary $arguments $link -Stream:$stream)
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
