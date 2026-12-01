#Requires -Version 5.1
<#
.SYNOPSIS
Signs PowerShell scripts with a throwaway test certificate. Pilot tooling, non-prod only.

.DESCRIPTION
Creates a test code-signing certificate for this run, copies *.ps1, *.psm1, *.psd1 and *.ps1xml from
-SourcePath into <OutputPath>\signed, signs the copies, checks every signature, exports the public
certificate as <OutputPath>\signer.cer and writes <OutputPath>\signing-report.json. The source folder is
never changed, so a signature always matches a reviewed commit.

The certificate lives for two days, is not exportable, and is removed with its private key when the run
ends. If a removal fails, a warning names the thumbprint, and the run fails. There is no way to use any
other certificate with this tool.

The certificate is never trusted by this tool. CI therefore never sees a signature as Valid: a check
passes when the signer thumbprint is the certificate made for this run and the status is Valid,
UnknownError or NotTrusted. Valid is only seen on a test machine that trusts the exported signer.cer.

OutputPath must not exist, or must be an empty folder. Anything else is refused, and the tool never
deletes a file or folder. A failed run leaves its partial output where it is and exits non-zero. The
report is written last and only when everything succeeded, so a failed run has no report.

Use -WhatIf for a dry run: it lists the files that would be signed and changes nothing.

.PARAMETER SourcePath
Folder that holds the reviewed scripts. Read only. A symlink or junction anywhere inside it is refused,
and so is non-ASCII text saved without a byte order mark. A .git folder is skipped. A drive or share root
(such as C:\) is refused.

.PARAMETER OutputPath
Folder for the signed copies, the public certificate and the report. Must not exist or must be empty.
Must not be inside, equal to, or above SourcePath.

.EXAMPLE
.\Invoke-ScriptSigning.ps1 -SourcePath .\scripts -OutputPath .\out -WhatIf

Lists what would be signed. Nothing is created or changed.

.EXAMPLE
.\Invoke-ScriptSigning.ps1 -SourcePath .\scripts -OutputPath .\out

Signs the scripts with a throwaway certificate, writes the report, removes the certificate.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)]
    [string]$SourcePath,

    [Parameter(Mandatory)]
    [string]$OutputPath
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$TestSubject = 'CN=Pilot Test Signing - not for production'
$Patterns = @('*.ps1', '*.psm1', '*.psd1', '*.ps1xml')
$PlainRelPath = '\A[A-Za-z0-9._/ \[\]()-]+\z'
$AcceptedStatuses = @('Valid', 'UnknownError', 'NotTrusted')
$CertStore = 'Cert:\CurrentUser\My'

function Test-IsUnderPath {
    param([string]$Child, [string]$Parent)
    $c = [IO.Path]::GetFullPath($Child).TrimEnd('\', '/')
    $p = [IO.Path]::GetFullPath($Parent).TrimEnd('\', '/')
    if ($c.Equals($p, [StringComparison]::OrdinalIgnoreCase)) { return $true }
    return $c.StartsWith($p + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
}

function Test-HasReparsePoint {
    # True if the file, or any folder between it and the root, is a symlink or junction.
    param([IO.FileSystemInfo]$Item, [string]$Root)
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\', '/')
    $current = $Item
    while ($null -ne $current -and $current.FullName.TrimEnd('\', '/') -ne $rootFull) {
        if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true }
        if ($current -is [IO.FileInfo]) { $current = $current.Directory } else { $current = $current.Parent }
    }
    return $false
}

function Test-NeedsByteOrderMark {
    # Non-ASCII text without a BOM is read differently by Windows PowerShell 5.1 and 7, so a
    # signature made on one can fail on the other. Refuse it rather than sign something ambiguous.
    param([string]$Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { return $false }
    if ($bytes.Length -ge 2 -and (($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF))) { return $false }
    foreach ($b in $bytes) { if ($b -gt 127) { return $true } }
    return $false
}

# --- Resolve and check paths -------------------------------------------------------------------
$srcResolved = (Resolve-Path -LiteralPath $SourcePath).ProviderPath
# Trimming the separator off a root turns C:\ into C:, which Windows reads as the current folder on drive C.
# A whole drive or share is never a scripts folder, so a root is refused before anything is trimmed.
if ($srcResolved.TrimEnd('\', '/') -eq ([IO.Path]::GetPathRoot($srcResolved)).TrimEnd('\', '/')) {
    throw 'SourcePath must not be a drive or share root. Point it at the scripts folder.'
}
$src = $srcResolved.TrimEnd('\', '/')
if (-not (Test-Path -LiteralPath $src -PathType Container)) { throw "SourcePath is not a folder: $SourcePath" }

$out = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath))
$trimmed = $out.TrimEnd('\', '/')
if ($trimmed.Length -ge 3) { $out = $trimmed }
if (Test-IsUnderPath -Child $src -Parent $out) { throw 'OutputPath must not be equal to, or above, SourcePath.' }
if (Test-IsUnderPath -Child $out -Parent $src) { throw 'OutputPath must not be inside SourcePath.' }
if (Test-Path -LiteralPath $out) {
    if (-not (Test-Path -LiteralPath $out -PathType Container)) { throw 'OutputPath exists and is not a folder.' }
    if (@(Get-ChildItem -LiteralPath $out -Force).Count -gt 0) {
        throw 'OutputPath must not exist or must be an empty folder. This tool never deletes anything; use a new folder.'
    }
}
$signedDir = Join-Path $out 'signed'
$cerPath = Join-Path $out 'signer.cer'
$reportPath = Join-Path $out 'signing-report.json'

# --- Find the files to sign --------------------------------------------------------------------
# Get-ChildItem -Recurse skips directory junctions and symlinks without a word, so look for them first.
$gitFolder = '(^|[\\/])\.git([\\/]|$)'
$linkedFolders = @(Get-ChildItem -LiteralPath $src -Recurse -Directory -Force | Where-Object {
        ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        ($_.FullName.Substring($src.Length).TrimStart('\', '/') -notmatch $gitFolder)
    })
if ($linkedFolders.Count -gt 0) {
    throw "Refusing a symlink or junction in the source folder: $($linkedFolders[0].FullName.Substring($src.Length).TrimStart('\', '/'))"
}

$files = @(Get-ChildItem -LiteralPath $src -Recurse -File -Force | Where-Object {
        $name = $_.Name
        $rel = $_.FullName.Substring($src.Length).TrimStart('\', '/')
        ($rel -notmatch $gitFolder) -and (@($Patterns | Where-Object { $name -like $_ }).Count -gt 0)
    })
if ($files.Count -eq 0) { throw "No files matching $($Patterns -join ', ') under the source folder." }

foreach ($f in $files) {
    $rel = $f.FullName.Substring($src.Length).TrimStart('\', '/')
    $relNorm = ($rel -replace '\\', '/')
    if ($relNorm -cnotmatch $PlainRelPath -or $relNorm.Contains('..') -or $relNorm.StartsWith('/')) {
        throw "Refusing a file name that is not a plain relative path: $rel"
    }
    if (Test-HasReparsePoint -Item $f -Root $src) { throw "Refusing a symlink or junction in the source folder: $rel" }
    if (Test-NeedsByteOrderMark -Path $f.FullName) { throw "Non-ASCII text without a byte order mark: $rel. Save it as UTF-8 with BOM first." }
}

if (-not $PSCmdlet.ShouldProcess("$($files.Count) file(s) under the source folder", "Sign into $signedDir")) {
    foreach ($f in $files) { Write-Output ('Would sign: ' + $f.FullName.Substring($src.Length).TrimStart('\', '/')) }
    return
}

# --- Sign --------------------------------------------------------------------------------------
$cert = $null
$thumbprint = $null
$subject = $null
$entries = @()
$cleanupFailed = $false

try {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $TestSubject `
        -CertStoreLocation $CertStore -NotAfter (Get-Date).AddDays(2) -KeyExportPolicy NonExportable
    $thumbprint = $cert.Thumbprint
    $subject = $cert.Subject

    New-Item -ItemType Directory -Force -Path $out | Out-Null
    Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
    New-Item -ItemType Directory -Path $signedDir | Out-Null

    foreach ($f in $files) {
        $rel = $f.FullName.Substring($src.Length).TrimStart('\', '/')
        $dest = Join-Path $signedDir $rel
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null

        # Hash the source first, then check the copy against it, so the report cannot describe
        # bytes other than the ones that were signed.
        $sourceHash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
        Copy-Item -LiteralPath $f.FullName -Destination $dest -Force
        if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ne $sourceHash) {
            throw "The copy of $rel does not match the source; the file changed while it was being copied."
        }
        # Signing appends to the copy, so it must not stay read-only if the source was.
        Set-ItemProperty -LiteralPath $dest -Name IsReadOnly -Value $false

        [void](Set-AuthenticodeSignature -LiteralPath $dest -Certificate $cert -HashAlgorithm SHA256)

        $sig = Get-AuthenticodeSignature -LiteralPath $dest
        $ok = ($null -ne $sig.SignerCertificate) -and
            ($sig.SignerCertificate.Thumbprint -eq $thumbprint) -and
            ($AcceptedStatuses -contains [string]$sig.Status)
        if (-not $ok) { throw "Signature check failed for ${rel}: $($sig.Status). $($sig.StatusMessage)" }

        $entries += [pscustomobject][ordered]@{
            path            = ($rel -replace '\\', '/')
            sourceSha256    = $sourceHash
            signedSha256    = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash
            statusAtSigning = [string]$sig.Status
        }
    }
}
finally {
    if ($null -ne $cert) {
        $certPath = Join-Path $CertStore $cert.Thumbprint
        try {
            if (Test-Path -LiteralPath $certPath) { Remove-Item -LiteralPath $certPath -DeleteKey -Force }
        }
        catch {
            $cleanupFailed = $true
            Write-Warning "CLEANUP FAILED: could not remove certificate $($cert.Thumbprint) from $CertStore ($($_.Exception.Message)). Remove it and its private key by this thumbprint before anything else runs here."
        }
    }
}

if ($cleanupFailed) {
    throw "Certificate cleanup failed for $thumbprint. The signed copies are complete but no report was written; see the warning."
}

# Last step, success only: a failed run has no report. UTF8 without BOM keeps 5.1 and 7 identical.
$reportJson = [pscustomobject][ordered]@{
    tool             = 'Invoke-ScriptSigning'
    generatedUtc     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    sourceCommit     = $env:GITHUB_SHA
    sourceRef        = $env:GITHUB_REF
    signerThumbprint = $thumbprint
    signerSubject    = $subject
    files            = @($entries)
} | ConvertTo-Json -Depth 5
[IO.File]::WriteAllText($reportPath, $reportJson, (New-Object System.Text.UTF8Encoding($false)))

[pscustomobject]@{
    SignedCount      = $entries.Count
    SignedFolder     = $signedDir
    ReportPath       = $reportPath
    SignerThumbprint = $thumbprint
}
