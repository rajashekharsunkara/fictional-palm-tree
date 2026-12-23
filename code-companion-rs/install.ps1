param(
    [string]$Version = $env:CODE_COMPANION_VERSION,
    [string]$Repo = $env:CODE_COMPANION_REPO,
    [string]$InstallDir = $(if ($env:CODE_COMPANION_INSTALL_DIR) { $env:CODE_COMPANION_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\code-companion' })
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Invoke-HttpsDownload {
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$OutFile
    )
    if (-not $Uri.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing non-HTTPS download URL: $Uri"
    }
    $response = Invoke-WebRequest -Uri $Uri -OutFile $OutFile -UseBasicParsing -MaximumRedirection 5 -PassThru
    if ($response.BaseResponse -and $response.BaseResponse.ResponseUri -and $response.BaseResponse.ResponseUri.Scheme -ne 'https') {
        throw "Refusing redirected non-HTTPS URL: $($response.BaseResponse.ResponseUri)"
    }
}

if ([string]::IsNullOrWhiteSpace($Repo)) {
    throw "Set -Repo owner/repo or CODE_COMPANION_REPO=owner/repo to specify the GitHub repository hosting releases."
}
if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "Invalid Repo format '$Repo': expected owner/repo."
}

if ([string]::IsNullOrWhiteSpace($Version)) {
    $apiUrl = "https://api.github.com/repos/$Repo/releases/latest"
    $headers = @{ 'Accept' = 'application/vnd.github+json' }
    $release = Invoke-RestMethod -Uri $apiUrl -Headers $headers -UseBasicParsing -MaximumRedirection 5
    $Version = [string]$release.tag_name
    if ([string]::IsNullOrWhiteSpace($Version)) {
        throw "Could not determine latest release tag_name from $apiUrl."
    }
}

if ($Version.StartsWith('v')) {
    $Tag = $Version
    $Ver = $Version.Substring(1)
} else {
    $Tag = "v$Version"
    $Ver = $Version
}

if ([string]::IsNullOrWhiteSpace($Ver) -or $Ver.Contains('..') -or $Ver -notmatch '^[A-Za-z0-9._+-]+$') {
    throw "Invalid version '$Version'."
}

$Target = 'x86_64-pc-windows-msvc'
$Archive = "code-companion-$Ver-$Target.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("code-companion-install-" + [System.Guid]::NewGuid().ToString('N'))
$ExtractDir = Join-Path $TmpDir 'extract'
New-Item -ItemType Directory -Force -Path $ExtractDir | Out-Null

try {
    $SumsPath = Join-Path $TmpDir 'SHA256SUMS.txt'
    $ZipPath = Join-Path $TmpDir $Archive

    Write-Host "Downloading $Archive and SHA256SUMS.txt from $Repo@$Tag..."
    Invoke-HttpsDownload -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath
    Invoke-HttpsDownload -Uri "$BaseUrl/$Archive" -OutFile $ZipPath

    $matchesList = @()
    foreach ($line in Get-Content -Path $SumsPath) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^([0-9A-Fa-f]{64})\s+\*?(.+)$') {
            $hash = $Matches[1].ToLowerInvariant()
            $file = $Matches[2].Trim()
            if ($file -eq $Archive) {
                $matchesList += $hash
            }
        }
    }
    if ($matchesList.Count -ne 1) {
        throw "Expected exactly 1 checksum entry for $Archive in SHA256SUMS.txt (found $($matchesList.Count))."
    }
    $ExpectedSha = $matchesList[0]
    $ActualSha = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 verification failed for ${Archive}: expected $ExpectedSha, got $ActualSha."
    }
    Write-Host "Verified SHA-256: $ActualSha"

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $fullExtractRoot = [System.IO.Path]::GetFullPath($ExtractDir)
    if (-not $fullExtractRoot.EndsWith([System.IO.Path]::DirectorySeparatorChar)) {
        $fullExtractRoot += [System.IO.Path]::DirectorySeparatorChar
    }

    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $zip.Entries) {
            $name = $entry.FullName
            if ($name.Contains([char]0) -or $name.StartsWith('/') -or $name.StartsWith('\') -or $name.Contains(':')) {
                throw "Refusing to extract ${Archive}: unsafe zip entry '$name'."
            }
            $segments = $name -split '[/\\]'
            if ($segments -contains '..') {
                throw "Refusing to extract ${Archive}: path traversal entry '$name'."
            }
            $destPath = [System.IO.Path]::GetFullPath((Join-Path $fullExtractRoot $name))
            if (-not $destPath.StartsWith($fullExtractRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                throw "Refusing to extract ${Archive}: entry escapes target directory '$name'."
            }
            if ([string]::IsNullOrEmpty($entry.Name)) {
                New-Item -ItemType Directory -Force -Path $destPath | Out-Null
            } else {
                $parent = Split-Path -Parent $destPath
                if ($parent -and -not (Test-Path $parent)) {
                    New-Item -ItemType Directory -Force -Path $parent | Out-Null
                }
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $destPath, $true)
            }
        }
    } finally {
        $zip.Dispose()
    }

    $BinSrc = Join-Path $ExtractDir 'code-companion.exe'
    if (-not (Test-Path -Path $BinSrc -PathType Leaf)) {
        throw "Expected binary 'code-companion.exe' not found in $Archive."
    }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $BinDst = Join-Path $InstallDir 'code-companion.exe'
    Copy-Item -Path $BinSrc -Destination $BinDst -Force

    Write-Host "Installed code-companion $Tag to $BinDst"
    $pathParts = ($env:PATH -split ';') | ForEach-Object { $_.TrimEnd('\') }
    if ($pathParts -notcontains $InstallDir.TrimEnd('\')) {
        Write-Host "Note: $InstallDir is not in your PATH. Add it to your user PATH environment variable."
    }
    Write-Host "Note: clean-room sandboxing on Windows requires WSL2; run 'code-companion doctor' to check status."
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TmpDir
    }
}
