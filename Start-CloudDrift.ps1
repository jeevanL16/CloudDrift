[CmdletBinding()]
param(
    [switch]$Fixture,
    [switch]$Build,
    [switch]$Legacy,
    [ValidateRange(1024, 65535)][int]$Port = 8501,
    [string]$Config,
    [string]$DataDir = '.clouddrift'
)

$ErrorActionPreference = 'Stop'
$Repo = $PSScriptRoot
$Cli = Join-Path $Repo '.venv/Scripts/clouddrift.exe'
if (!(Test-Path -LiteralPath $Cli -PathType Leaf)) {
    throw 'Install the Python environment using the commands in README.md.'
}

Push-Location -LiteralPath $Repo
try {
    if (!$Legacy -and ($Build -or !(Test-Path -LiteralPath 'web/dist/index.html' -PathType Leaf))) {
        Push-Location -LiteralPath 'web'
        try {
            npm.cmd ci
            if ($LASTEXITCODE -ne 0) { throw 'npm ci failed.' }
            npm.cmd run build
            if ($LASTEXITCODE -ne 0) { throw 'Console build failed.' }
        } finally { Pop-Location }
    }
    $Options = @('--port', $Port.ToString(), '--data-dir', $DataDir)
    if ($Config) { $Options += @('--config', $Config) }
    if ($Legacy) { $Options += '--legacy' }
    $Mode = 'live'
    if ($Fixture) {
        $Mode = 'fixture'
        $FixtureDb = Join-Path $DataDir 'fixture/history.sqlite3'
        if (!(Test-Path -LiteralPath $FixtureDb -PathType Leaf)) {
            & $Cli demo --fixtures --data-dir $DataDir
            if ($LASTEXITCODE -ne 0) { throw 'Fixture preparation failed.' }
        }
    }
    & $Cli --mode $Mode dashboard @Options
    if ($LASTEXITCODE -notin 0,130) { throw 'CloudDrift could not start.' }
} finally { Pop-Location }
