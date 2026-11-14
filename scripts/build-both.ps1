param(
    [Parameter(Mandatory = $true)]
    [string] $NpcapSdk
)

$ErrorActionPreference = 'Stop'

$targets = @(
    @{ Triple = 'x86_64-pc-windows-msvc'; Library = 'x64' },
    @{ Triple = 'aarch64-pc-windows-msvc'; Library = 'ARM64' }
)

foreach ($target in $targets) {
    rustup target add $target.Triple
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $env:LIBPCAP_LIBDIR = Join-Path $NpcapSdk "Lib\$($target.Library)"
    cargo build --release --locked --target $target.Triple
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $executable = "target\$($target.Triple)\release\sniffer.exe"
    if (-not (Test-Path $executable)) { throw "$executable was not built" }
    Get-Item $executable | Select-Object FullName, Length | Format-List
}
