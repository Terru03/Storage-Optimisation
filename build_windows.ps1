param(
    [string]$PythonExe = "",
    [switch]$SkipInstall
)

$ErrorActionPreference = "Stop"
$repoRoot = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$buildVenv = Join-Path $repoRoot ".build-venv"
$buildPython = Join-Path $buildVenv "Scripts\python.exe"
$distRoot = Join-Path $repoRoot "dist"
$artifactRoot = Join-Path $distRoot "StorageOptimisation"

function Remove-VerifiedBuildVenv {
    if (-not (Test-Path -LiteralPath $buildVenv)) {
        return
    }
    $resolvedVenv = [System.IO.Path]::GetFullPath($buildVenv)
    $expectedVenv = [System.IO.Path]::GetFullPath((Join-Path $repoRoot ".build-venv"))
    if ($resolvedVenv -ne $expectedVenv -or
        (Split-Path -Parent $resolvedVenv) -ne $repoRoot -or
        (Split-Path -Leaf $resolvedVenv) -ne ".build-venv") {
        throw "Refusing to remove unexpected build environment: $resolvedVenv"
    }
    Remove-Item -LiteralPath $resolvedVenv -Recurse -Force
}

if (-not $PythonExe) {
    $PythonExe = & py -3.13 -c "import sys; print(sys.executable)"
    if ($LASTEXITCODE -ne 0 -or -not $PythonExe) {
        throw "Python 3.13 not found. Install it or pass -PythonExe with a Python 3.13 path."
    }
}

$requestedVersion = & $PythonExe -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ($LASTEXITCODE -ne 0 -or $requestedVersion -ne "3.13") {
    throw "Build needs Python 3.13. Found $requestedVersion"
}

if (-not $SkipInstall) {
    Remove-VerifiedBuildVenv
    & $PythonExe -m venv $buildVenv
    if ($LASTEXITCODE -ne 0) {
        throw "Build environment creation failed with exit code $LASTEXITCODE"
    }
    & $buildPython -m pip install --disable-pip-version-check -r (Join-Path $repoRoot "requirements-build.lock.txt")
    if ($LASTEXITCODE -ne 0) {
        throw "Build dependency install failed with exit code $LASTEXITCODE"
    }
}

if (-not (Test-Path -LiteralPath $buildPython)) {
    throw "Build Python missing: $buildPython"
}

$version = & $buildPython -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
if ($version -ne "3.13") {
    throw "Build needs Python 3.13. Found $version"
}

& $buildPython -m pip check
if ($LASTEXITCODE -ne 0) {
    throw "Build dependency check failed with exit code $LASTEXITCODE"
}

& $buildPython -m PyInstaller --noconfirm --clean (Join-Path $repoRoot "StorageOptimisation.spec")
if ($LASTEXITCODE -ne 0) {
    throw "PyInstaller failed with exit code $LASTEXITCODE"
}

Copy-Item -LiteralPath (Join-Path $repoRoot "config.example.json") -Destination $artifactRoot -Force
Copy-Item -LiteralPath (Join-Path $repoRoot "README.md") -Destination $artifactRoot -Force

$forbiddenNames = @("config.json", "secrets.toml", ".venv", ".build-venv", "__pycache__")
$badItems = Get-ChildItem -LiteralPath $artifactRoot -Recurse -Force | Where-Object {
    ($forbiddenNames -contains $_.Name) -or $_.Extension -eq ".pyc"
}
$topLevelOutputs = @((Join-Path $artifactRoot "data"), (Join-Path $artifactRoot "reports"))
$badItems += $topLevelOutputs | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { Get-Item -LiteralPath $_ }
if ($badItems) {
    throw "Forbidden build item found: $($badItems.FullName -join ', ')"
}

& $buildPython (Join-Path $repoRoot "tools\verify_artifact.py") $artifactRoot $repoRoot
if ($LASTEXITCODE -ne 0) {
    throw "Artifact content check failed with exit code $LASTEXITCODE"
}

$exe = Join-Path $artifactRoot "StorageOptimisation.exe"
& $exe --smoke-test
if ($LASTEXITCODE -ne 0) {
    throw "Packaged smoke test failed with exit code $LASTEXITCODE"
}

$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$dashboardPort = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$listener.Stop()
$smokeHome = Join-Path ([System.IO.Path]::GetTempPath()) ("storage-optimisation-dashboard-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $smokeHome | Out-Null
$oldStorageHome = $env:STORAGE_OPTIMISER_HOME
$env:STORAGE_OPTIMISER_HOME = $smokeHome
$dashboardProcess = $null
try {
    $dashboardProcess = Start-Process -FilePath $exe -ArgumentList @(
        "--server.headless=true",
        "--server.address=127.0.0.1",
        "--server.port=$dashboardPort"
    ) -PassThru -WindowStyle Hidden
    $dashboardReady = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$dashboardPort" -TimeoutSec 2
            if ($response.StatusCode -eq 200) {
                $dashboardReady = $true
                break
            }
        }
        catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $dashboardReady) {
        throw "Packaged dashboard did not answer HTTP on port $dashboardPort"
    }
    Write-Host "PACKAGED_DASHBOARD_SMOKE_OK"
}
finally {
    if ($dashboardProcess -and -not $dashboardProcess.HasExited) {
        Stop-Process -Id $dashboardProcess.Id -Force
    }
    if ($null -eq $oldStorageHome) {
        Remove-Item Env:STORAGE_OPTIMISER_HOME -ErrorAction SilentlyContinue
    }
    else {
        $env:STORAGE_OPTIMISER_HOME = $oldStorageHome
    }
    $resolvedSmokeHome = [System.IO.Path]::GetFullPath($smokeHome)
    $tempRoot = [System.IO.Path]::GetFullPath([System.IO.Path]::GetTempPath())
    if ($resolvedSmokeHome.StartsWith($tempRoot, [System.StringComparison]::OrdinalIgnoreCase) -and
        (Split-Path -Leaf $resolvedSmokeHome).StartsWith("storage-optimisation-dashboard-")) {
        Remove-Item -LiteralPath $resolvedSmokeHome -Recurse -Force
    }
}

Write-Host "Build ready: $artifactRoot"
