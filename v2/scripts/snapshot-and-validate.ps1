param(
    [Parameter(Mandatory = $true)]
    [string]$ReceiptDirectory,

    [string]$CargoTargetDirectory,

    [switch]$SnapshotOnly
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$v2Root = Join-Path $repoRoot 'v2'
$packageManifest = Join-Path $v2Root 'Cargo.toml'
$manifestText = Get-Content -Raw -LiteralPath $packageManifest
if ($manifestText -notmatch '(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"\s*$') {
    throw 'Could not read the v2 package version from Cargo.toml.'
}
$version = $Matches[1]

$repoPrefix = $repoRoot.TrimEnd('\') + '\'
$receiptFullPath = [IO.Path]::GetFullPath($ReceiptDirectory).TrimEnd('\')
if ($receiptFullPath.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The receipt directory must be outside the repository.'
}
if ($receiptFullPath -eq $repoRoot) {
    throw 'The receipt directory must be outside the repository.'
}
if (-not (Test-Path -LiteralPath $receiptFullPath -PathType Container)) {
    New-Item -ItemType Directory -Path $receiptFullPath | Out-Null
}
if ((Get-ChildItem -LiteralPath $receiptFullPath -Force | Measure-Object).Count -ne 0) {
    throw 'Use a new, empty receipt directory so an earlier snapshot cannot be overwritten.'
}

$snapshotRoot = Join-Path $receiptFullPath 'source'
$archivePath = Join-Path $receiptFullPath ("memorycore-v{0}-source.zip" -f $version)
$scratchRoot = Join-Path ([IO.Path]::GetTempPath()) ("memorycore-v2-release-" + [guid]::NewGuid().ToString('N'))
$extractedRoot = Join-Path $scratchRoot 'source'
$targetDirectory = if ($CargoTargetDirectory) { [IO.Path]::GetFullPath($CargoTargetDirectory) } else { Join-Path $scratchRoot 'target' }
$logsDirectory = Join-Path $receiptFullPath 'logs'

if ($targetDirectory.StartsWith($repoPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The Cargo target directory must be outside the repository.'
}

New-Item -ItemType Directory -Path $snapshotRoot, $scratchRoot, $logsDirectory, $targetDirectory -Force | Out-Null

$sourcePaths = @(
    'v2/Cargo.toml',
    'v2/Cargo.lock',
    'v2/build.rs',
    'v2/.gitignore',
    'v2/.env.example',
    'v2/src/review.css',
    'v2/README.md',
    'v2/ASSURANCE.md',
    'LICENSE',
    'THIRD_PARTY_NOTICES.md',
    '.github/workflows/memorycore-v2.yml',
    'v2/eval/README.md',
    'v2/eval/corpus.json',
    'v2/eval/pilot.mjs',
    'v2/eval/review.cjs',
    'v2/eval/stress.cjs',
    'v2/scripts/rollover.mjs',
    'v2/tests/rollover.mjs',
    'v2/scripts/snapshot-and-validate.ps1'
)

foreach ($sourceDirectory in @('v2/src', 'v2/tests')) {
    $directoryPath = Join-Path $repoRoot ($sourceDirectory.Replace('/', '\'))
    if (-not (Test-Path -LiteralPath $directoryPath -PathType Container)) {
        continue
    }
    $unexpectedFiles = @(
        Get-ChildItem -LiteralPath $directoryPath -File -Recurse -Force |
            Where-Object { $_.Extension -ne '.rs' -and $_.FullName.Substring($repoRoot.Length + 1).Replace('\', '/') -notin $sourcePaths }
    )
    if ($unexpectedFiles.Count -gt 0) {
        throw "Unexpected non-Rust file under $sourceDirectory. Review and extend the release allowlist first."
    }
    $sourcePaths += Get-ChildItem -LiteralPath $directoryPath -File -Filter '*.rs' -Recurse -Force |
        ForEach-Object { $_.FullName.Substring($repoRoot.Length + 1).Replace('\', '/') }
}

$vendorRoot = Join-Path $repoRoot 'rust-broker/vendor/turbovec'
if (-not (Test-Path -LiteralPath $vendorRoot -PathType Container)) {
    throw 'The vendored TurboVec source tree is missing.'
}
$vendorFiles = Get-ChildItem -LiteralPath $vendorRoot -File -Recurse -Force |
    Where-Object { $_.Name -notin @('.cargo-ok', '.cargo_vcs_info.json') }
$sourcePaths += $vendorFiles | ForEach-Object {
    $_.FullName.Substring($repoRoot.Length + 1).Replace('\', '/')
}
$sourcePaths = @($sourcePaths | Sort-Object -Unique)

$initialSourceHashes = @{}
foreach ($sourcePath in $sourcePaths) {
    $fullSourcePath = Join-Path $repoRoot ($sourcePath.Replace('/', '\'))
    if (-not (Test-Path -LiteralPath $fullSourcePath -PathType Leaf)) {
        throw "Required allowlisted source is missing: $sourcePath"
    }
    $sourceItem = Get-Item -LiteralPath $fullSourcePath
    if (($sourceItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Reparse points are excluded from release source: $sourcePath"
    }
    $initialSourceHashes[$sourcePath] = (Get-FileHash -LiteralPath $fullSourcePath -Algorithm SHA256).Hash.ToLowerInvariant()
}

foreach ($sourcePath in $sourcePaths) {
    $fullSourcePath = Join-Path $repoRoot ($sourcePath.Replace('/', '\'))
    if (-not (Test-Path -LiteralPath $fullSourcePath -PathType Leaf)) {
        throw "Required allowlisted source is missing: $sourcePath"
    }
    $destinationPath = Join-Path $snapshotRoot ($sourcePath.Replace('/', '\'))
    $destinationParent = Split-Path -Parent $destinationPath
    if (-not (Test-Path -LiteralPath $destinationParent -PathType Container)) {
        New-Item -ItemType Directory -Path $destinationParent -Force | Out-Null
    }
    Copy-Item -LiteralPath $fullSourcePath -Destination $destinationPath
}

$sourceEntries = @(
    foreach ($sourcePath in $sourcePaths) {
        $fullSourcePath = Join-Path $repoRoot ($sourcePath.Replace('/', '\'))
        $snapshotPath = Join-Path $snapshotRoot ($sourcePath.Replace('/', '\'))
        $sourceHash = (Get-FileHash -LiteralPath $fullSourcePath -Algorithm SHA256).Hash.ToLowerInvariant()
        $snapshotHash = (Get-FileHash -LiteralPath $snapshotPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($sourceHash -ne $snapshotHash -or $sourceHash -ne $initialSourceHashes[$sourcePath]) {
            throw "Source changed during snapshot creation: $sourcePath"
        }
        [pscustomobject]@{
            path = $sourcePath
            bytes = (Get-Item -LiteralPath $snapshotPath).Length
            sha256 = $snapshotHash
        }
    }
)

$fingerprintLines = @($sourceEntries | ForEach-Object { "{0}`t{1}`n" -f $_.path, $_.sha256 })
$fingerprintBytes = [Text.Encoding]::UTF8.GetBytes(($fingerprintLines -join ''))
$fingerprintStream = [IO.MemoryStream]::new($fingerprintBytes)
$sourceFingerprint = (Get-FileHash -InputStream $fingerprintStream -Algorithm SHA256).Hash.ToLowerInvariant()
$fingerprintStream.Dispose()
$sourceManifest = [ordered]@{
    format = 'memorycore-v2-source-v1'
    packageVersion = $version
    sourceFingerprint = $sourceFingerprint
    enclosingCheckoutHead = ((git -C $repoRoot rev-parse HEAD) -join '').Trim()
    includedFiles = $sourceEntries
    excluded = @('Cargo target directories', 'local MemoryCore home', 'models', 'vaults', 'user configuration', 'migration archives', 'runtime logs')
}
$sourceManifest | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $snapshotRoot 'SOURCE_MANIFEST.json') -Encoding utf8

Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory(
    $snapshotRoot,
    $archivePath,
    [IO.Compression.CompressionLevel]::Optimal,
    $false
)

$buildStatus = 'snapshot_only'
$validation = @()
$binaryHash = $null
if (-not $SnapshotOnly) {
    $perlPath = $env:MEMORYCORE_PERL_EXE
    if ($perlPath -and -not (Test-Path -LiteralPath $perlPath -PathType Leaf)) {
        throw 'MEMORYCORE_PERL_EXE does not identify a Perl executable.'
    }
    if (-not $perlPath) {
        $perlCommand = Get-Command perl -CommandType Application -ErrorAction SilentlyContinue
        if ($perlCommand) { $perlPath = $perlCommand.Source }
    }
    if (-not $perlPath) {
        $gitCommand = Get-Command git -CommandType Application -ErrorAction SilentlyContinue
        if ($gitCommand) {
            $gitRoot = Split-Path -Parent (Split-Path -Parent $gitCommand.Source)
            $gitPerl = Join-Path $gitRoot 'usr/bin/perl.exe'
            if (Test-Path -LiteralPath $gitPerl -PathType Leaf) {
                $perlPath = $gitPerl
            }
        }
    }

    if (-not $perlPath) {
        $buildStatus = 'blocked_missing_perl'
    }
    else {
            New-Item -ItemType Directory -Path $extractedRoot, $targetDirectory -Force | Out-Null
            [IO.Compression.ZipFile]::ExtractToDirectory($archivePath, $extractedRoot)
            $sourceRoot = Join-Path $extractedRoot 'v2'
            $vcvarsCandidates = @(
                'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat',
                'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat',
                'C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat',
                'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat'
            )
            $vcvars = $vcvarsCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
            if (-not $vcvars) {
                $buildStatus = 'blocked_missing_msvc'
            }
            else {
                $steps = @(
                    @{ name = 'fetch'; arguments = 'cargo +1.100.1 fetch --locked --manifest-path "{0}"' -f (Join-Path $sourceRoot 'Cargo.toml') },
                    @{ name = 'build'; arguments = 'cargo +1.100.1 build --verbose --locked --release --manifest-path "{0}" --target-dir "{1}"' -f (Join-Path $sourceRoot 'Cargo.toml'), $targetDirectory },
                    @{ name = 'test'; arguments = 'cargo +1.100.1 test --release --locked --all-targets --manifest-path "{0}" --target-dir "{1}"' -f (Join-Path $sourceRoot 'Cargo.toml'), $targetDirectory },
                    @{ name = 'rollover'; arguments = 'node --test "{0}"' -f (Join-Path $sourceRoot 'tests\rollover.mjs') },
                    @{ name = 'clippy'; arguments = 'cargo +1.100.1 clippy --release --locked --all-targets --manifest-path "{0}" --target-dir "{1}" -- -D warnings' -f (Join-Path $sourceRoot 'Cargo.toml'), $targetDirectory }
                )
                $env:TMP = $scratchRoot
                $env:TEMP = $scratchRoot
                foreach ($step in $steps) {
                    $batchPath = Join-Path $scratchRoot ("{0}.cmd" -f $step.name)
                    $logPath = Join-Path $logsDirectory ("{0}.log" -f $step.name)
                    @(
                        '@echo off',
                        ('call "{0}"' -f $vcvars),
                        'if errorlevel 1 exit /b 1',
                        ('set "CARGO_TARGET_DIR={0}"' -f $targetDirectory),
                        ('set "PATH={0};%PATH%"' -f (Split-Path -Parent $perlPath)),
                        ('set "MEMORYCORE_HOME={0}"' -f (Join-Path $scratchRoot 'synthetic-home')),
                        ('cd /d "{0}"' -f $sourceRoot),
                        $step.arguments,
                        'exit /b %errorlevel%'
                    ) | Set-Content -LiteralPath $batchPath -Encoding ascii
                    cmd.exe /d /c $batchPath *> $logPath
                    $stepPassed = $LASTEXITCODE -eq 0
                    $validation += [pscustomobject]@{ step = $step.name; passed = $stepPassed; log = (Split-Path -Leaf $logPath) }
                    if (-not $stepPassed) {
                        $buildStatus = "failed_$($step.name)"
                        break
                    }
                }
                if ($buildStatus -eq 'snapshot_only' -and $validation.Count -eq $steps.Count) {
                    $binaryPath = Join-Path $targetDirectory 'release\mc.exe'
                    $versionPath = Join-Path $logsDirectory 'version.log'
                    $versionProcess = Start-Process -FilePath $binaryPath -ArgumentList @('--version') -NoNewWindow -Wait -PassThru -RedirectStandardOutput $versionPath
                    if ($versionProcess.ExitCode -eq 0) {
                        $binaryHash = (Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
                        $buildStatus = 'passed'
                        $validation += [pscustomobject]@{ step = 'version'; passed = $true; log = 'version.log' }
                    }
                    else {
                        $buildStatus = 'failed_version'
                        $validation += [pscustomobject]@{ step = 'version'; passed = $false; log = 'version.log' }
                    }
                }
            }
    }
}

$receipt = [ordered]@{
    format = 'memorycore-v2-release-receipt-v1'
    packageVersion = $version
    sourceFingerprint = $sourceFingerprint
    sourceArchive = (Split-Path -Leaf $archivePath)
    sourceArchiveSha256 = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    enclosingCheckoutHead = $sourceManifest.enclosingCheckoutHead
    sourceFileCount = $sourceEntries.Count
    buildStatus = $buildStatus
    target = 'x86_64-pc-windows-msvc'
    rustToolchain = '1.100.1'
    cargoTargetDirectory = $targetDirectory
    cargoTargetReuse = if ($CargoTargetDirectory) { 'explicitly reused isolated target; source extracted from this receipt to a new scratch path and Cargo rebuilds by fingerprint' } else { 'fresh isolated target' }
    validation = $validation
    binarySha256 = $binaryHash
    sourceManifest = 'source/SOURCE_MANIFEST.json'
}
$receiptPath = Join-Path $receiptFullPath 'release-receipt.json'
$receipt | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $receiptPath -Encoding utf8

Write-Output ($receipt | ConvertTo-Json -Depth 5)
Write-Output ("Source snapshot: {0}" -f $archivePath)
Write-Output ("Release receipt: {0}" -f $receiptPath)
if ($buildStatus -notin @('passed', 'snapshot_only')) {
    exit 1
}
