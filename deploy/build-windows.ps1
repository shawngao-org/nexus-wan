$ErrorActionPreference = "Stop"

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VersionFile = Join-Path $RootDir "VERSION"
$Version = if ($env:NEXUSWAN_VERSION) {
    $env:NEXUSWAN_VERSION.Trim()
} elseif (Test-Path $VersionFile) {
    (Get-Content $VersionFile -Raw).Trim()
} else {
    "0.1.6"
}

$RustTarget = "x86_64-pc-windows-msvc"
$OutDir = Join-Path $RootDir "releases\windows-x64"
$TauriDir = Join-Path $RootDir "client\src-tauri"
$ReleaseBinDir = Join-Path $TauriDir "target\$RustTarget\release"
$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nexuswan-win-" + [System.Guid]::NewGuid().ToString("N"))

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

try {
    Write-Host "==> [1/4] Building @nexuswan/client frontend bundle (v$Version)..."
    Push-Location $RootDir
    pnpm run build:client
    if ($LASTEXITCODE -ne 0) { throw "pnpm run build:client failed" }
    Pop-Location

    Write-Host "==> [2/4] Fetching official signed WinTun amd64 driver DLL..."
    $WintunZip = Join-Path $WorkDir "wintun.zip"
    $WintunExtract = Join-Path $WorkDir "wintun"
    $ExpectedWintunSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
    Invoke-WebRequest -Uri "https://www.wintun.net/builds/wintun-0.14.1.zip" -OutFile $WintunZip -UseBasicParsing
    $ActualWintunSha256 = (Get-FileHash -Algorithm SHA256 $WintunZip).Hash.ToLower()
    if ($ActualWintunSha256 -ne $ExpectedWintunSha256) {
        throw "wintun-0.14.1.zip SHA-256 verification failed! Expected $ExpectedWintunSha256, got $ActualWintunSha256"
    }
    Expand-Archive -Path $WintunZip -DestinationPath $WintunExtract -Force
    $WintunDll = Join-Path $WintunExtract "wintun\bin\amd64\wintun.dll"
    if (-not (Test-Path $WintunDll)) {
        throw "wintun.dll (amd64) not found in archive"
    }

    Write-Host "==> [3/4] Compiling nexuswan-daemon.exe & nexuswan.exe ($RustTarget)..."
    Push-Location $TauriDir
    rustup target add $RustTarget | Out-Null
    cargo build --release --target $RustTarget -p nexuswan-daemon -p nexuswan-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build daemon/cli failed" }

    Copy-Item -Force $WintunDll (Join-Path $ReleaseBinDir "wintun.dll")

    Write-Host "==> [4/4] Packaging Windows NSIS (.exe), WiX (.msi), and Portable (.zip)..."
    $ExtraConfig = @{
        bundle = @{
            resources = @{
                "target/$RustTarget/release/nexuswan-daemon.exe" = "nexuswan-daemon.exe"
                "target/$RustTarget/release/nexuswan.exe"        = "nexuswan.exe"
                "target/$RustTarget/release/wintun.dll"          = "wintun.dll"
            }
        }
    } | ConvertTo-Json -Depth 5

    $ExtraConfigPath = Join-Path $WorkDir "tauri.windows.override.json"
    [System.IO.File]::WriteAllText($ExtraConfigPath, $ExtraConfig, [System.Text.UTF8Encoding]::new($false))

    npx --yes @tauri-apps/cli@^2.2.0 build --target $RustTarget --bundles nsis,msi --config $ExtraConfigPath
    if ($LASTEXITCODE -ne 0) { throw "tauri build failed" }
    Pop-Location

    $JsBundle = Get-ChildItem -Path (Join-Path $RootDir "client\dist\assets") -Filter "index-*.js" | Select-Object -First 1
    if (-not $JsBundle) { throw "Compiled frontend bundle not found under client\dist\assets" }
    $ClientExeBytes = [System.IO.File]::ReadAllBytes((Join-Path $ReleaseBinDir "nexuswan-client.exe"))
    $ClientExeAscii = [System.Text.Encoding]::ASCII.GetString($ClientExeBytes)
    if (-not $ClientExeAscii.Contains($JsBundle.Name)) {
        throw "Embedded frontend bundle ($($JsBundle.Name)) not found in nexuswan-client.exe!"
    }

    $BundleRoot = Join-Path $ReleaseBinDir "bundle"
    $NsisExe = Get-ChildItem -Path (Join-Path $BundleRoot "nsis") -Filter "*.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    $MsiPkg = Get-ChildItem -Path (Join-Path $BundleRoot "msi") -Filter "*.msi" -ErrorAction SilentlyContinue | Select-Object -First 1

    $Artifacts = @()
    if ($NsisExe) {
        $DestExe = Join-Path $OutDir "NexusWAN-$Version-windows-x64-setup.exe"
        Copy-Item -Force $NsisExe.FullName $DestExe
        $Artifacts += (Split-Path $DestExe -Leaf)
    }
    if ($MsiPkg) {
        $DestMsi = Join-Path $OutDir "NexusWAN-$Version-windows-x64.msi"
        Copy-Item -Force $MsiPkg.FullName $DestMsi
        $Artifacts += (Split-Path $DestMsi -Leaf)
    }

    $PortableStage = Join-Path $WorkDir "NexusWAN-$Version-windows-x64"
    New-Item -ItemType Directory -Force -Path $PortableStage | Out-Null
    Copy-Item -Force (Join-Path $ReleaseBinDir "nexuswan-client.exe") (Join-Path $PortableStage "nexuswan-client.exe")
    Copy-Item -Force (Join-Path $ReleaseBinDir "nexuswan-daemon.exe") (Join-Path $PortableStage "nexuswan-daemon.exe")
    Copy-Item -Force (Join-Path $ReleaseBinDir "nexuswan.exe") (Join-Path $PortableStage "nexuswan.exe")
    Copy-Item -Force $WintunDll (Join-Path $PortableStage "wintun.dll")

    $DestZip = Join-Path $OutDir "NexusWAN-$Version-windows-x64-portable.zip"
    if (Test-Path $DestZip) { Remove-Item -Force $DestZip }
    Compress-Archive -Path "$PortableStage\*" -DestinationPath $DestZip
    $Artifacts += (Split-Path $DestZip -Leaf)

    $SumLines = foreach ($Name in $Artifacts) {
        $Hash = (Get-FileHash -Algorithm SHA256 (Join-Path $OutDir $Name)).Hash.ToLower()
        "$Hash  $Name"
    }
    Set-Content -Path (Join-Path $OutDir "SHA256SUMS") -Value ($SumLines -join "`n") -Encoding ascii

    Write-Host "==> Done! Windows x64 artifacts written to ${OutDir}:"
    Get-ChildItem $OutDir | Format-Table Name, Length
} finally {
    if (Test-Path $WorkDir) {
        Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
    }
}
