#Requires -Version 5.1
<#
.SYNOPSIS
Integrity check for a folder of signed PowerShell scripts. It is not a proof of who signed them.

.DESCRIPTION
Reads each .ps1, .psm1, .psd1 and .ps1xml under -Path and fails unless the signature is Valid (or, with
-AllowUntrustedChain, untrusted but made by -ExpectedThumbprint) and the signer is the certificate
named by -ExpectedThumbprint. With -RequireTimestamp, every checked signature must also carry a
counter-signature timestamp. When you pass -ManifestPath it compares every file against the signing
report from Invoke-ScriptSigning: a mismatched report signerThumbprint, a duplicate report entry, an edit
after signing, a missing file, or ANY file the report does not list (whatever its extension) fails the
check. Without the report, only .ps1, .psm1, .psd1 and .ps1xml files are looked at. Symlinks and
junctions under -Path are refused, and a file name in the report that is not a plain relative path fails
the check.

What this proves: the files are the ones the report describes and carry a signature from the
certificate whose thumbprint you pass in. What it does not prove: who that certificate belongs to. If
the thumbprint and the report both come from the same untrusted place (for example the same artifact),
anyone who can change that place can pass the check. Take the thumbprint from somewhere the artifact
cannot change, such as the output of the step that signed.

Exit code is 0 when everything passes and 1 when anything fails (the failure is a terminating error,
which PowerShell turns into exit code 1 under -File), so it can gate a CI step. It changes nothing on disk.

.PARAMETER Path
Folder of signed scripts to check. A drive or share root (such as C:\) is refused.

.PARAMETER ManifestPath
signing-report.json written by Invoke-ScriptSigning. Optional. When given, every file under -Path must
be listed in it.

.PARAMETER ExpectedThumbprint
Signer certificate thumbprint the signatures must carry. Required, so that a signature from any
certificate the machine happens to trust cannot pass.

.PARAMETER AllowUntrustedChain
Accept a certificate this machine does not trust, as long as the thumbprint matches. Use it for a
CI integrity check; on a test machine, trust the certificate and run without it to see Valid.

.PARAMETER RequireTimestamp
Require every checked signature to include a timestamp certificate. Use once signing uses a real or
dev-CA certificate with an RFC 3161 timestamp server.

.EXAMPLE
.\Test-SignedScripts.ps1 -Path .\out\signed -ManifestPath .\out\signing-report.json -ExpectedThumbprint $thumb -AllowUntrustedChain
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Path,

    [string]$ManifestPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9A-Fa-f]{40}$')]
    [string]$ExpectedThumbprint,

    [switch]$AllowUntrustedChain,

    [switch]$RequireTimestamp
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

function Test-HasReparsePoint {
    param([IO.FileSystemInfo]$Item, [string]$RootPath)
    $rootFull = [IO.Path]::GetFullPath($RootPath).TrimEnd('\', '/')
    $current = $Item
    while ($null -ne $current -and $current.FullName.TrimEnd('\', '/') -ne $rootFull) {
        if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) { return $true }
        if ($current -is [IO.FileInfo]) { $current = $current.Directory } else { $current = $current.Parent }
    }
    return $false
}

$resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
# Trimming the separator off a root turns C:\ into C:, which Windows reads as the current folder on drive C.
# A whole drive or share is never a folder of signed scripts, so a root is refused before anything is trimmed.
if ($resolved.TrimEnd('\', '/') -eq ([IO.Path]::GetPathRoot($resolved)).TrimEnd('\', '/')) {
    throw 'Path must not be a drive or share root. Point it at the folder of signed scripts.'
}
$root = $resolved.TrimEnd('\', '/')
$rootItem = Get-Item -LiteralPath $root -Force
if (-not $rootItem.PSIsContainer) { throw "Path is not a folder: $Path" }
if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Refusing a symlink or junction as the target folder.'
}

$expected = $ExpectedThumbprint.ToUpperInvariant()
$untrustedStatuses = @('UnknownError', 'NotTrusted')
$scriptExtensions = @('.ps1', '.psm1', '.psd1', '.ps1xml')
$plainRelPath = '\A[A-Za-z0-9._/ \[\]()-]+\z'

$manifest = @{}
if ($ManifestPath) {
    $m = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    if ($null -eq $m -or $null -eq $m.PSObject.Properties['files'] -or $null -eq $m.files) {
        throw 'The signing report is not valid: missing files list.'
    }
    if ($null -ne $m.PSObject.Properties['signerThumbprint'] -and ([string]$m.signerThumbprint).Length -gt 0) {
        if (([string]$m.signerThumbprint).ToUpperInvariant() -ne $expected) {
            throw 'The signing report signerThumbprint does not match ExpectedThumbprint.'
        }
    }
    $index = 0
    foreach ($e in @($m.files)) {
        $index++
        $key = if ($null -ne $e -and $null -ne $e.PSObject.Properties['path']) { [string]$e.path } else { '' }
        # Every key must be a plain relative path. A bad key is never printed: it could carry a
        # workflow command (such as ::warning::) into the job log.
        if ($key -cnotmatch $plainRelPath -or $key.Contains('..') -or $key.StartsWith('/')) {
            throw "The signing report is not valid: file entry $index has a name that is not a plain relative path."
        }
        if ($manifest.ContainsKey($key)) {
            throw "The signing report is not valid: file entry $index duplicates an earlier path."
        }
        $sha = if ($null -ne $e.PSObject.Properties['signedSha256']) { [string]$e.signedSha256 } else { '' }
        if ($sha -notmatch '^[0-9A-Fa-f]{64}$') {
            throw "The signing report is not valid: file entry $index does not have a valid SHA-256 hash."
        }
        $manifest[$key] = $sha.ToUpperInvariant()
    }
}

# With a manifest, look at every file, so an extra .cmd, .exe or .bat cannot ride along.
function Test-NeedsSignature {
    # A file needs a signature when it is a script type or the report says the tool signed it.
    param([IO.FileInfo]$File, [string]$Rel)
    return [bool](($File.Extension -in $scriptExtensions) -or ($ManifestPath -and $manifest.ContainsKey($Rel)))
}

$linkedFolders = @(Get-ChildItem -LiteralPath $root -Recurse -Directory -Force | Where-Object {
        $_.Attributes -band [IO.FileAttributes]::ReparsePoint
    })
if ($linkedFolders.Count -gt 0) {
    throw 'Refusing a symlink or junction inside the target folder.'
}

$allFiles = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force)
foreach ($f in $allFiles) {
    if (Test-HasReparsePoint -Item $f -RootPath $root) {
        throw 'Refusing a symlink or junction inside the target folder.'
    }
}

$files = if ($ManifestPath) { $allFiles } else { @($allFiles | Where-Object { $_.Extension -in $scriptExtensions }) }
$signable = @($files | Where-Object { Test-NeedsSignature -File $_ -Rel (($_.FullName.Substring($root.Length).TrimStart('\', '/')) -replace '\\', '/') })
if ($signable.Count -eq 0) { throw 'No .ps1, .psm1, .psd1 or .ps1xml files found to check.' }

$rows = @()
foreach ($f in $files) {
    $rel = ($f.FullName.Substring($root.Length).TrimStart('\', '/')) -replace '\\', '/'
    $problem = $null
    $status = 'n/a'

    if (Test-NeedsSignature -File $f -Rel $rel) {
        $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
        $status = [string]$sig.Status
        if ($null -eq $sig.SignerCertificate) {
            $problem = "no signature ($($sig.Status))"
        }
        elseif ($sig.SignerCertificate.Thumbprint -ne $expected) {
            $problem = 'signed by a different certificate'
        }
        elseif ($sig.Status -ne 'Valid' -and -not ($AllowUntrustedChain -and ($untrustedStatuses -contains [string]$sig.Status))) {
            $problem = "status $($sig.Status)"
        }
        elseif ($RequireTimestamp -and $null -eq $sig.TimeStamperCertificate) {
            $problem = 'missing timestamp'
        }
    }

    if (-not $problem -and $ManifestPath) {
        if (-not $manifest.ContainsKey($rel)) { $problem = 'not listed in the signing report' }
        elseif ($manifest[$rel] -ne (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash) { $problem = 'changed since signing' }
    }

    $rows += [pscustomobject]@{ File = $rel; Status = $status; Result = $(if ($problem) { "FAIL: $problem" } else { 'ok' }) }
}

if ($ManifestPath) {
    $present = @($rows | ForEach-Object { $_.File })
    foreach ($listed in $manifest.Keys) {
        if ($present -notcontains $listed) {
            $rows += [pscustomobject]@{ File = $listed; Status = 'Missing'; Result = 'FAIL: listed in the signing report but not found' }
        }
    }
}

Write-Output ($rows | Format-Table -AutoSize | Out-String)
$failed = @($rows | Where-Object { $_.Result -ne 'ok' })
if ($failed.Count -gt 0) {
    # A terminating error: under -File this ends the process with exit code 1, and in-process the caller sees an exception.
    throw "$($failed.Count) of $($rows.Count) file(s) failed the signature check."
}
Write-Output "All $($rows.Count) file(s) passed."
