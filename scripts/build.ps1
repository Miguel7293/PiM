$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    $version = git describe --tags --always --dirty
    if ($LASTEXITCODE -ne 0) { throw 'git describe failed' }
    $commit = git rev-parse HEAD
    if ($LASTEXITCODE -ne 0) { throw 'git rev-parse failed' }
    $env:SOURCE_DATE_EPOCH = git show -s --format=%ct HEAD
    if ($LASTEXITCODE -ne 0) { throw 'git show failed' }
    $date = git show -s --format=%cI HEAD
    if ($LASTEXITCODE -ne 0) { throw 'git show failed' }
    Push-Location web
    try {
        npm ci
        if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw 'npm run build failed' }
    } finally { Pop-Location }
    New-Item -ItemType Directory -Force dist | Out-Null
    $env:CGO_ENABLED = '0'
    $files = @()
    foreach ($target in @(@('windows', 'amd64'), @('linux', 'amd64'), @('linux', 'arm64'), @('darwin', 'arm64'))) {
        $env:GOOS = $target[0]
        $env:GOARCH = $target[1]
        $name = "pim-$($target[0])-$($target[1])"
        if ($target[0] -eq 'windows') { $name += '.exe' }
        $flags = "-s -w -X github.com/Miguel7293/PiM/internal/version.Version=$version -X github.com/Miguel7293/PiM/internal/version.Commit=$commit -X github.com/Miguel7293/PiM/internal/version.Date=$date"
        go build -trimpath -buildvcs=false -ldflags $flags -o "dist/$name" ./cmd/pim
        if ($LASTEXITCODE -ne 0) { throw "go build failed for $name" }
        $files += $name
    }
    $sums = foreach ($name in $files) { "$( (Get-FileHash -Algorithm SHA256 "dist/$name").Hash.ToLowerInvariant() )  $name" }
    [IO.File]::WriteAllText((Join-Path $root 'dist/SHA256SUMS'), (($sums -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
} finally { Pop-Location }
