$ErrorActionPreference = "Stop"

# 1. Activate MSVC environment using Enable-MSVC if loaded in profile, with direct BuildTools fallback
if (Get-Command Enable-MSVC -ErrorAction SilentlyContinue) {
    Write-Host "Activating MSVC environment via Enable-MSVC..."
    Enable-MSVC
}

if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    Write-Host "Resolving MSVC BuildTools and Windows SDK paths directly..."
    $vsRoots = @(
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\18\BuildTools",
        "${env:ProgramFiles}\Microsoft Visual Studio\18\BuildTools",
        "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools",
        "${env:ProgramFiles}\Microsoft Visual Studio\2022\Community"
    )
    $vsRoot = $vsRoots | Where-Object { Test-Path "$_\VC\Tools\MSVC" } | Select-Object -First 1
    if (-not $vsRoot) {
        throw "MSVC BuildTools installation not found."
    }

    $msvcDir = Get-ChildItem "$vsRoot\VC\Tools\MSVC" | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
    $sdkRoot = "${env:ProgramFiles(x86)}\Windows Kits\10"
    $sdkVer = Get-ChildItem "$sdkRoot\Include" | Where-Object { $_.Name -match '^10\.' } | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty Name
    $ninjaDir = "$vsRoot\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja"

    $env:PATH = "$msvcDir\bin\Hostx64\x64;$sdkRoot\bin\$sdkVer\x64;$ninjaDir;$env:PATH"
    $env:INCLUDE = "$msvcDir\include;$sdkRoot\Include\$sdkVer\ucrt;$sdkRoot\Include\$sdkVer\shared;$sdkRoot\Include\$sdkVer\um;$sdkRoot\Include\$sdkVer\winrt"
    $env:LIB = "$msvcDir\lib\x64;$sdkRoot\Lib\$sdkVer\ucrt\x64;$sdkRoot\Lib\$sdkVer\um\x64"
}

$repoRoot = $PSScriptRoot
$buildDir = Join-Path $repoRoot "build"
$distDir = Join-Path $repoRoot "dist"
$stageDir = Join-Path $distDir "SkyPrecisionFix\SKSE\Plugins"

# 2. Configure & build Release
cmake -S $repoRoot -B $buildDir -G Ninja -DCMAKE_BUILD_TYPE=Release
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed." }

cmake --build $buildDir --config Release
if ($LASTEXITCODE -ne 0) { throw "CMake build failed." }

# 3. Run unit & binary-patch execution tests
Push-Location $repoRoot
try {
    & (Join-Path $buildDir "SkyPrecisionFixTests.exe")
    if ($LASTEXITCODE -ne 0) { throw "Unit tests failed." }
} finally {
    Pop-Location
}

# 4. Stage & package Vortex-ready mod archive
if (Test-Path $distDir) {
    Remove-Item -Recurse -Force $distDir
}
New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

Copy-Item (Join-Path $buildDir "SkyPrecisionFix.dll") -Destination $stageDir
Copy-Item (Join-Path $buildDir "SkyPrecisionFix.pdb") -Destination $stageDir
Copy-Item (Join-Path $repoRoot "config\SkyPrecisionFix.ini") -Destination $stageDir

$gitSha = $null
if (Get-Command git -ErrorAction SilentlyContinue) {
    $shaOutput = & git -C $repoRoot rev-parse --short HEAD 2>$null
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($shaOutput)) {
        $gitSha = $shaOutput.Trim()
    }
}
$zipName = if ($gitSha) { "SkyPrecisionFix-1.0.0-SE1597-$gitSha.zip" } else { "SkyPrecisionFix-1.0.0-SE1597.zip" }
$zipPath = Join-Path $distDir $zipName
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory(
    (Join-Path $distDir "SkyPrecisionFix"),
    $zipPath,
    [System.IO.Compression.CompressionLevel]::Optimal,
    $false
)

Write-Host "`nBuild and packaging succeeded!"
Write-Host "Vortex mod archive: $zipPath"
