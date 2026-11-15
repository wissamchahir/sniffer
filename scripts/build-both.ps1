$ErrorActionPreference = 'Stop'

$targets = @(
    'x86_64-pc-windows-msvc',
    'aarch64-pc-windows-msvc'
)

foreach ($target in $targets) {
    rustup target add $target
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    cargo build --release --locked --target $target
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $executable = "target\$target\release\sniffer.exe"
    if (-not (Test-Path $executable)) { throw "$executable was not built" }
    Get-Item $executable | Select-Object FullName, Length | Format-List
    & "$PSScriptRoot\sign.ps1" -File $executable
}
