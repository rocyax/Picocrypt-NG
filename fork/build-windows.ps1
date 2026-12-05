#requires -Version 7.0
[CmdletBinding()]
param([string]$MinGWBin = 'C:\msys64\ucrt64\bin')
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = Split-Path -Parent $PSScriptRoot
$out = Join-Path $repo 'build/windows-amd64'
$resource = Join-Path $repo 'src/cmd/picocrypt/gui_windows_amd64.syso'
if (Test-Path -LiteralPath $resource) { throw "Resource file already exists: $resource" }
$oldPath = $env:Path
$oldCgo = $env:CGO_ENABLED
$gcc = Join-Path $MinGWBin 'gcc.exe'
$windres = Join-Path $MinGWBin 'windres.exe'
if (!(Test-Path -LiteralPath $gcc) -or !(Test-Path -LiteralPath $windres)) { throw 'Specify the x64 MinGW bin directory with -MinGWBin.' }
$ownedResource = $false
Push-Location (Join-Path $repo 'src')
try {
    $env:Path = "$MinGWBin;$oldPath"
    $env:CGO_ENABLED = '1'
    if ((go env GOOS) -ne 'windows' -or (go env GOARCH) -ne 'amd64') { throw 'This build needs a Windows x64 Go target.' }
    New-Item -ItemType Directory -Force $out | Out-Null
    $cli = Join-Path $out 'Picocrypt-NG-Paranoid-cli.exe'
    $gui = Join-Path $out 'Picocrypt-NG-Paranoid.exe'
    # Both binaries carry the fork name in Windows file properties.
    Push-Location (Join-Path $repo 'dist/windows')
    try {
        $ownedResource = $true
        & $windres --input gui_resources.rc --output $resource --output-format=coff --target=pe-x86-64 --preprocessor "$gcc -E -xc -DRC_INVOKED"
    } finally { Pop-Location }
    go build -trimpath -tags cli -ldflags '-s -w' -o $cli ./cmd/picocrypt
    go build -trimpath -tags migrated_fynedo -ldflags '-s -w -H=windowsgui -extldflags=-static' -o $gui ./cmd/picocrypt
    foreach ($binary in $cli, $gui) {
        if ([Diagnostics.FileVersionInfo]::GetVersionInfo($binary).ProductName -cne 'Picocrypt NG Paranoid') { throw "Unexpected Windows product name in $binary" }
    }
    Get-FileHash $cli,$gui | ForEach-Object { "$($_.Hash.ToLowerInvariant())  $([IO.Path]::GetFileName($_.Path))" } | Set-Content (Join-Path $out 'SHA256SUMS.txt') -Encoding ascii
    Get-Content (Join-Path $out 'SHA256SUMS.txt')
} finally {
    if ($ownedResource -and (Test-Path -LiteralPath $resource)) { Remove-Item -LiteralPath $resource }
    $env:Path = $oldPath
    $env:CGO_ENABLED = $oldCgo
    Pop-Location
}
