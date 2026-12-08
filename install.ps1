<#
  Installs the IDA MCP bridge:
    1. venv (.venv) on the same Python IDA uses, with mcp + httpx + idalib (idapro)
    2. points idalib at the IDA install
    3. copies the IDA plugin into %APPDATA%\Hex-Rays\IDA Pro\plugins
    4. registers the MCP server with Claude Code (user scope) as "ida"
  Re-runnable. Usage:  powershell -ExecutionPolicy Bypass -File install.ps1 [-IdaDir <path>] [-SkipClaude]
#>
param(
    [string]$IdaDir = "",
    [switch]$SkipClaude
)
$ErrorActionPreference = "Stop"
$Home_ = Split-Path -Parent $MyInvocation.MyCommand.Path

if (-not $IdaDir) {
    $cfg = Join-Path $env:APPDATA "Hex-Rays\IDA Pro\ida-config.json"
    if (Test-Path $cfg) { $IdaDir = (Get-Content $cfg -Raw | ConvertFrom-Json).Paths.'ida-install-dir' }
    if (-not $IdaDir) { $IdaDir = "C:\Program Files\IDA Professional 9.4" }
}
if (-not (Test-Path (Join-Path $IdaDir "idalib.dll"))) { throw "idalib.dll not found in $IdaDir" }
Write-Host "IDA: $IdaDir"

# Python that IDA is configured for (idapyswitch writes this)
$pyDll = (Get-ItemProperty "HKCU:\Software\Hex-Rays\IDA" -ErrorAction SilentlyContinue).Python3TargetDLL
$basePy = if ($pyDll) { Join-Path (Split-Path $pyDll) "python.exe" } else { (Get-Command python).Source }
Write-Host "Python: $basePy"

$venv = Join-Path $Home_ ".venv"
$py = Join-Path $venv "Scripts\python.exe"
if (-not (Test-Path $py)) { & $basePy -m venv $venv }
& $py -m pip install --upgrade pip --quiet
& $py -m pip install --quiet "mcp>=1.10" "httpx>=0.27"
$wheel = Get-ChildItem (Join-Path $IdaDir "idalib\python") -Filter "idapro-*.whl" | Select-Object -First 1
& $py -m pip install --quiet --force-reinstall $wheel.FullName
& $py (Join-Path $IdaDir "idalib\python\py-activate-idalib.py") -d $IdaDir

# IDA plugin with the absolute package path baked in
$plugDir = Join-Path $env:APPDATA "Hex-Rays\IDA Pro\plugins"
New-Item -ItemType Directory -Force $plugDir | Out-Null
$tpl = Get-Content (Join-Path $Home_ "plugin\ida_mcp_plugin.py") -Raw
$tpl = $tpl.Replace("__IDA_MCP_HOME__", $Home_)
[IO.File]::WriteAllText((Join-Path $plugDir "ida_mcp_plugin.py"), $tpl, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Plugin: $plugDir\ida_mcp_plugin.py"

if (-not $SkipClaude) {
    $server = Join-Path $Home_ "run_server.py"
    $existing = (claude mcp list 2>&1 | Out-String)
    if ($existing -match "(?m)^ida:") {
        $ErrorActionPreference = "Continue"; claude mcp remove ida -s user *> $null; $ErrorActionPreference = "Stop"
    }
    claude mcp add -s user ida -- $py $server
}
Write-Host "Done. Restart Claude Code and IDA to pick up changes."
