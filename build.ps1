param(
    [string]$OutputDir = "dist",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$ProjectDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectDir

if ($Clean -and (Test-Path -LiteralPath $OutputDir)) {
    Remove-Item -LiteralPath $OutputDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

$oldCGO = $env:CGO_ENABLED
$oldGOOS = $env:GOOS
$oldGOARCH = $env:GOARCH
$oldGOARM = $env:GOARM

function Build-Target($GOOS, $GOARCH, $Name, $GOARM = "") {
    $env:CGO_ENABLED = "0"
    $env:GOOS = $GOOS
    $env:GOARCH = $GOARCH
    if ($GOARM -ne "") {
        $env:GOARM = $GOARM
    } else {
        Remove-Item Env:\GOARM -ErrorAction SilentlyContinue
    }

    $out = Join-Path $OutputDir $Name
    Write-Host "Building $Name ..."
    go build -trimpath -ldflags="-s -w" -o $out .
}

try {
    Build-Target "windows" "amd64" "vlmcsd-go-windows-amd64.exe"
    Build-Target "windows" "386"   "vlmcsd-go-windows-386.exe"
    Build-Target "windows" "arm64" "vlmcsd-go-windows-arm64.exe"

    Build-Target "linux" "amd64" "vlmcsd-go-linux-amd64"
    Build-Target "linux" "386"   "vlmcsd-go-linux-386"
    Build-Target "linux" "arm64" "vlmcsd-go-linux-arm64"
    Build-Target "linux" "arm"   "vlmcsd-go-linux-armv7" "7"

    Build-Target "darwin" "amd64" "vlmcsd-go-darwin-amd64"
    Build-Target "darwin" "arm64" "vlmcsd-go-darwin-arm64"

    Build-Target "freebsd" "amd64" "vlmcsd-go-freebsd-amd64"
    Build-Target "freebsd" "arm64" "vlmcsd-go-freebsd-arm64"
    Build-Target "openbsd" "amd64" "vlmcsd-go-openbsd-amd64"
    Build-Target "netbsd"  "amd64" "vlmcsd-go-netbsd-amd64"

    Write-Host "Done. Artifacts are in $OutputDir"
} finally {
    $env:CGO_ENABLED = $oldCGO
    $env:GOOS = $oldGOOS
    $env:GOARCH = $oldGOARCH
    if ($null -eq $oldGOARM) {
        Remove-Item Env:\GOARM -ErrorAction SilentlyContinue
    } else {
        $env:GOARM = $oldGOARM
    }
}
