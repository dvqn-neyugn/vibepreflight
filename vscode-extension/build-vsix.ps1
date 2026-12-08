<#
.SYNOPSIS
    Packages the VibePreflight VS Code extension into a .vsix artifact.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Push-Location $Root
try {
    node --test test\extension.test.js
    if ($LASTEXITCODE -ne 0) { throw "Extension tests failed." }
    Write-Host "Packaging VSIX via npx.cmd @vscode/vsce..." -ForegroundColor Cyan
    & npx.cmd --yes @vscode/vsce package --allow-missing-repository
    if ($LASTEXITCODE -ne 0) { throw "vsce package failed." }
    Write-Host "VSIX packaged successfully." -ForegroundColor Green
} finally {
    Pop-Location
}
