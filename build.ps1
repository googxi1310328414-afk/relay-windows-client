# SPDX-License-Identifier: GPL-3.0-only
# Build into a new directory, or check an already extracted package without running it.
[CmdletBinding()]
param(
    [string]$VerifyDirectory
)

$ErrorActionPreference = 'Stop'
$manifest = Join-Path $PSScriptRoot 'SHA256SUMS'
$targets = @('relay-client', 'relay-tray', 'relay-net-helper', 'rcodex', 'rclaude')
$expected = @{}
foreach ($line in Get-Content -LiteralPath $manifest -Encoding ASCII) {
    if ($line -cnotmatch '^([0-9a-f]{64})  ([a-z-]+)\.exe$') { throw 'Invalid manifest line' }
    if ($targets -cnotcontains $Matches[2] -or $expected.ContainsKey($Matches[2])) {
        throw 'Unexpected or duplicate file in SHA256SUMS'
    }
    $expected[$Matches[2]] = $Matches[1]
}
if ($expected.Count -ne $targets.Count) { throw 'Incomplete manifest' }

if ($PSBoundParameters.ContainsKey('VerifyDirectory')) {
    $dir = (Get-Item -LiteralPath $VerifyDirectory).FullName
} else {
    $dir = Join-Path $PSScriptRoot 'build'
    if (Test-Path -LiteralPath $dir) {
        throw 'The build directory already exists. Move it aside or use -VerifyDirectory .\build.'
    }
    # Keep the caller's Go environment intact.
    $settings = @{
        GOOS='windows'; GOARCH='amd64'; GOAMD64='v1'; CGO_ENABLED='0'
        GOWORK='off'; GOFLAGS=''; GOEXPERIMENT=''; GOTOOLCHAIN='go1.26.12'
    }
    $previous = @{}
    Push-Location -LiteralPath $PSScriptRoot
    try {
        foreach ($k in $settings.Keys) {
            $previous[$k] = [Environment]::GetEnvironmentVariable($k, 'Process')
            [Environment]::SetEnvironmentVariable($k, $settings[$k], 'Process')
        }
        $version = & go env GOVERSION
        if ($LASTEXITCODE -ne 0 -or $version -ne 'go1.26.12') { throw 'Go 1.26.12 is required' }
        Write-Output "Toolchain: $version, windows/amd64, CGO disabled"
        New-Item -ItemType Directory -Path $dir | Out-Null
        foreach ($name in $targets) {
            $flags = '-s -w'
            if ($name -eq 'relay-tray') { $flags += ' -H=windowsgui' }
            & go build -trimpath -buildvcs=false -mod=readonly -ldflags $flags -o (Join-Path $dir "$name.exe") "./cmd/$name"
            if ($LASTEXITCODE -ne 0) { throw "Build failed for $name" }
        }
        & go mod verify
        if ($LASTEXITCODE -ne 0) { throw 'Go module integrity check failed' }
    } finally {
        foreach ($k in $previous.Keys) {
            [Environment]::SetEnvironmentVariable($k, $previous[$k], 'Process')
        }
        Pop-Location
    }
}

$failed = 0
foreach ($name in $targets) {
    $file = Join-Path $dir "$name.exe"
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        Write-Warning "MISSING  $name.exe"
        $failed++
        continue
    }
    $digest = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($digest -ceq $expected[$name]) {
        Write-Output "OK  $digest  $name.exe"
    } else {
        Write-Warning "DIFFERENT  $digest  $name.exe"
        $failed++
    }
}
if ($failed) { throw "$failed file(s) did not match SHA256SUMS" }
Write-Output 'Verified all five Windows x64 executables. No executable was launched.'
