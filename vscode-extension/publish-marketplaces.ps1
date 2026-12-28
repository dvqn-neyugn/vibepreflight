<#
.SYNOPSIS
    One-command publisher for Open VSX Registry (Cursor/Windsurf/VSCodium) and VS Code Marketplace.
.DESCRIPTION
    Rebuilds the VSIX cleanly after running unit tests, optionally updates the publisher namespace
    if your registered Open VSX / Azure DevOps publisher differs from "vibepreflight", and publishes
    to Open VSX (`ovsx`) and/or Microsoft VS Code Marketplace (`vsce`).
.EXAMPLE
    .\publish-marketplaces.ps1 -OpenVsxToken "<OVSX_PAT>"
    .\publish-marketplaces.ps1 -OpenVsxToken "<OVSX_PAT>" -VsceToken "<AZURE_PAT>" -Publisher "dvqn-neyugn"
#>
[CmdletBinding()]
param(
    [string]$OpenVsxToken = $env:OVSX_PAT,
    [string]$VsceToken = $env:VSCE_PAT,
    [string]$Publisher = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Push-Location $Root
try {
    if ($Publisher -and $Publisher.Trim().Length -gt 0) {
        $pkgPath = Join-Path $Root "package.json"
        $pkgRaw = Get-Content $pkgPath -Raw -Encoding UTF8
        $pkgObj = $pkgRaw | ConvertFrom-Json
        if ($pkgObj.publisher -ne $Publisher.Trim()) {
            Write-Host "Updating publisher in package.json: $($pkgObj.publisher) -> $($Publisher.Trim())" -ForegroundColor Yellow
            $pkgRaw = $pkgRaw -replace '"publisher"\s*:\s*"[^"]+"', ('"publisher": "' + $Publisher.Trim() + '"')
            [System.IO.File]::WriteAllText($pkgPath, $pkgRaw, (New-Object System.Text.UTF8Encoding($false)))
        }
    }

    Write-Host "=== 1. Running unit tests & building .vsix ===" -ForegroundColor Cyan
    & (Join-Path $Root "build-vsix.ps1")

    $vsix = Get-ChildItem -Path $Root -Filter "vibepreflight-vscode-*.vsix" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $vsix) { throw "No packaged .vsix file found." }
    Write-Host "Packaged artifact: $($vsix.FullName) ($($vsix.Length) bytes)" -ForegroundColor Green

    if ($DryRun) {
        Write-Host "[DryRun] Skipping remote publish calls. Artifact is ready for ovsx & vsce." -ForegroundColor Yellow
        exit 0
    }

    if ($OpenVsxToken) {
        Write-Host "=== 2. Publishing to Open VSX Registry (Cursor / Windsurf / VSCodium) ===" -ForegroundColor Cyan
        & npx.cmd --yes ovsx publish $vsix.FullName -p $OpenVsxToken
        if ($LASTEXITCODE -ne 0) { throw "ovsx publish failed." }
        Write-Host "Published to Open VSX successfully!" -ForegroundColor Green
    } else {
        Write-Host "Skipping Open VSX (pass -OpenVsxToken or set OVSX_PAT)." -ForegroundColor DarkYellow
    }

    if ($VsceToken) {
        Write-Host "=== 3. Publishing to Microsoft VS Code Marketplace ===" -ForegroundColor Cyan
        & npx.cmd --yes @vscode/vsce publish --packagePath $vsix.FullName -p $VsceToken
        if ($LASTEXITCODE -ne 0) { throw "vsce publish failed." }
        Write-Host "Published to VS Code Marketplace successfully!" -ForegroundColor Green
    } else {
        Write-Host "Skipping VS Code Marketplace (pass -VsceToken or set VSCE_PAT)." -ForegroundColor DarkYellow
    }
} finally {
    Pop-Location
}
