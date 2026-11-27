param(
    [Parameter(Mandatory = $true)][string]$File
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
    throw "$File is missing"
}

$certificate = $env:SNIFFER_SIGN_CERTIFICATE
if ([string]::IsNullOrWhiteSpace($certificate)) {
    Write-Output "Sniffer is not signed: set SNIFFER_SIGN_CERTIFICATE to a code-signing certificate's PFX file and SNIFFER_SIGN_PASSWORD to its password to sign a release."
    exit 0
}
if (-not (Test-Path -LiteralPath $certificate -PathType Leaf)) {
    throw "SNIFFER_SIGN_CERTIFICATE points to $certificate, which is missing"
}

$timestamp = if ([string]::IsNullOrWhiteSpace($env:SNIFFER_SIGN_TIMESTAMP)) {
    'http://timestamp.acs.microsoft.com'
} else {
    $env:SNIFFER_SIGN_TIMESTAMP
}

$signtool = if (-not [string]::IsNullOrWhiteSpace($env:SNIFFER_SIGNTOOL)) {
    if (-not (Test-Path -LiteralPath $env:SNIFFER_SIGNTOOL -PathType Leaf)) {
        throw "SNIFFER_SIGNTOOL points to $env:SNIFFER_SIGNTOOL, which is missing"
    }
    $env:SNIFFER_SIGNTOOL
} else {
    $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($command) {
        $command.Source
    } else {
        $roots = @()
        if ($env:WindowsSdkDir) { $roots += $env:WindowsSdkDir }
        try {
            $roots += (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -ErrorAction Stop).KitsRoot10
        } catch {
        }
        if (${env:ProgramFiles(x86)}) { $roots += (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10') }
        $architecture = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }
        $found = $null
        foreach ($root in $roots) {
            if ([string]::IsNullOrWhiteSpace($root)) { continue }
            $bin = Join-Path $root 'bin'
            if (-not (Test-Path -LiteralPath $bin)) { continue }
            $newest = Get-ChildItem -LiteralPath $bin -Directory |
                Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
                Sort-Object { [version]$_.Name } |
                Select-Object -Last 1
            if (-not $newest) { continue }
            $candidate = Join-Path $newest.FullName (Join-Path $architecture 'signtool.exe')
            if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                $found = $candidate
                break
            }
        }
        if (-not $found) {
            throw 'signtool.exe is missing: install the Windows SDK, or set SNIFFER_SIGNTOOL'
        }
        $found
    }
}

$arguments = @('sign', '/fd', 'SHA256', '/f', $certificate, '/d', 'Sniffer', '/tr', $timestamp, '/td', 'SHA256')
if (-not [string]::IsNullOrWhiteSpace($env:SNIFFER_SIGN_PASSWORD)) {
    $arguments += @('/p', $env:SNIFFER_SIGN_PASSWORD)
}
$arguments += $File
& $signtool @arguments
if ($LASTEXITCODE -ne 0) {
    throw "signtool sign failed with exit code $LASTEXITCODE"
}

& $signtool verify /pa /q $File
if ($LASTEXITCODE -ne 0) {
    throw "signtool verify failed with exit code $LASTEXITCODE"
}
Write-Output "Signed $File"
