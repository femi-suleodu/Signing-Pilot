#Requires -Version 5.1
<#
.SYNOPSIS
Integrity check for a folder of signed PowerShell scripts. It is not a proof of who signed them.

.DESCRIPTION
Reads each .ps1, .psm1 and .psd1 under -Path and fails unless the signature is Valid (or, with
-AllowUntrustedChain, untrusted but made by -ExpectedThumbprint) and the signer is the certificate
named by -ExpectedThumbprint. When you pass -ManifestPath it also compares every file against the
signing report from Invoke-ScriptSigning: an edit after signing, a missing file, or ANY file the report
does not list (whatever its extension) fails the check. Without the report, only .ps1, .psm1 and .psd1
files are looked at. A file name in the report that is not a plain relative path fails the check.

What this proves: the files are the ones the report describes and carry a signature from the
certificate whose thumbprint you pass in. What it does not prove: who that certificate belongs to. If
the thumbprint and the report both come from the same untrusted place (for example the same artifact),
anyone who can change that place can pass the check. Take the thumbprint from somewhere the artifact
cannot change, such as the output of the step that signed.

Exit code is 0 when everything passes and 1 when anything fails (the failure is a terminating error,
which PowerShell turns into exit code 1 under -File), so it can gate a CI step. It changes nothing on disk.

.PARAMETER Path
Folder of signed scripts to check.

.PARAMETER ManifestPath
signing-report.json written by Invoke-ScriptSigning. Optional. When given, every file under -Path must
be listed in it.

.PARAMETER ExpectedThumbprint
Signer certificate thumbprint the signatures must carry. Required, so that a signature from any
certificate the machine happens to trust cannot pass.

.PARAMETER AllowUntrustedChain
Accept a certificate this machine does not trust, as long as the thumbprint matches. Use it for a
CI integrity check; on a test machine, trust the certificate and run without it to see Valid.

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

    [switch]$AllowUntrustedChain
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$root = (Resolve-Path -LiteralPath $Path).ProviderPath.TrimEnd('\', '/')
$expected = $ExpectedThumbprint.ToUpperInvariant()
$untrustedStatuses = @('UnknownError', 'NotTrusted')
$scriptExtensions = @('.ps1', '.psm1', '.psd1')

$manifest = @{}
if ($ManifestPath) {
    $m = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
    $index = 0
    foreach ($e in @($m.files)) {
        $index++
        $key = [string]$e.path
        # Every key must be a plain relative path. A bad key is never printed: it could carry a
        # workflow command (such as ::warning::) into the job log.
        if ($key -cnotmatch '\A[A-Za-z0-9._/ -]+\z' -or $key.Contains('..') -or $key.StartsWith('/')) {
            throw "The signing report is not valid: file entry $index has a name that is not a plain relative path."
        }
        $manifest[$key] = [string]$e.signedSha256
    }
}

# With a manifest, look at every file, so an extra .cmd, .exe or .ps1xml cannot ride along.
function Test-NeedsSignature {
    # A file needs a signature when it is a script type or the report says the tool signed it.
    param([IO.FileInfo]$File, [string]$Rel)
    return [bool](($File.Extension -in $scriptExtensions) -or ($ManifestPath -and $manifest.ContainsKey($Rel)))
}

$allFiles = @(Get-ChildItem -LiteralPath $root -Recurse -File -Force)
$files = if ($ManifestPath) { $allFiles } else { @($allFiles | Where-Object { $_.Extension -in $scriptExtensions }) }
$signable = @($files | Where-Object { Test-NeedsSignature -File $_ -Rel (($_.FullName.Substring($root.Length).TrimStart('\', '/')) -replace '\\', '/') })
if ($signable.Count -eq 0) { throw 'No .ps1, .psm1 or .psd1 files found to check.' }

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
