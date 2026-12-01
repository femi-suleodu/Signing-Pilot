#Requires -Version 5.1
<#
.SYNOPSIS
Reads scripts\catalog.json and checks that the signing tools can use it. Reads only; changes nothing.

.DESCRIPTION
The one place where catalog.json is read, so the pull request check (Invoke-PullRequestIntake.ps1) and the
staging tool (Submit-SigningRequest.ps1) apply the same rules. The file is read as UTF-8 (a byte order mark is
still honoured), because Windows PowerShell 5.1 would otherwise read it in the ANSI code page and garble any
non-ASCII owner or purpose.

The rules: the file is valid JSON; the top level is an object with a scripts list (an empty list is fine);
and every entry in the list is an object with every field the staging tool reads from it: a non-empty text
path, a revision that is a whole number of 0 or more, an origin of Internal or Vendor, and owner, requestId
and purpose as text. vendorApp is required, as non-empty text, only when the origin is Vendor. owner,
requestId, purpose and vendorApp must be one line with no pipe character, the same rule the staging tool
applies when it writes them. On any failure it throws a fixed message that never quotes the file, because a
JSON parser message can quote the text it stopped at. On success it returns the parsed catalog.

.PARAMETER Path
Full path of catalog.json.

.EXAMPLE
$catalog = & .\tools\Read-SigningCatalog.ps1 -Path .\scripts\catalog.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Path
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$fix = 'Restore or fix it first.'

try { $text = [IO.File]::ReadAllText($Path, (New-Object System.Text.UTF8Encoding($false))) }
catch { throw "catalog.json could not be read as a file. $fix" }

try { $catalog = $text | ConvertFrom-Json }
catch { throw "catalog.json is not valid JSON. $fix" }

if ($null -eq $catalog -or $catalog -isnot [System.Management.Automation.PSCustomObject] -or
    $null -eq $catalog.PSObject.Properties['scripts'] -or $null -eq $catalog.scripts -or
    ($catalog.scripts -isnot [array] -and $catalog.scripts -isnot [System.Management.Automation.PSCustomObject])) {
    throw "catalog.json has no scripts list, so the existing entries cannot be kept. $fix"
}

# Every field Submit-SigningRequest.ps1 reads from an existing entry when it stages another script, with the
# type it writes. It reads them under strict mode, so a missing one would stop staging halfway. sourceSha256 and
# updatedUtc are only carried over, never read, so they are not checked.
$textFields = @('owner', 'requestId', 'purpose')
$n = 0
foreach ($item in @($catalog.scripts)) {
    $n++
    if ($item -isnot [System.Management.Automation.PSCustomObject]) { throw "catalog.json entry $n is not an object. $fix" }
    $pathProp = $item.PSObject.Properties['path']
    if ($null -eq $pathProp -or $pathProp.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($pathProp.Value)) {
        throw "catalog.json entry $n has no path. $fix"
    }
    $revProp = $item.PSObject.Properties['revision']
    if ($null -eq $revProp) { throw "catalog.json entry $n has no revision. $fix" }
    $rev = $revProp.Value
    if (-not ($rev -is [int] -or $rev -is [long]) -or $rev -lt 0 -or $rev -gt [int]::MaxValue) {
        throw "catalog.json entry $n has a revision that is not a whole number of 0 or more. $fix"
    }
    $originProp = $item.PSObject.Properties['origin']
    if ($null -eq $originProp -or $originProp.Value -isnot [string] -or @('Internal', 'Vendor') -notcontains $originProp.Value) {
        throw "catalog.json entry $n has no origin of Internal or Vendor. $fix"
    }
    # The same rule Submit-SigningRequest.ps1 applies to these fields when it writes them: one line of text with
    # no pipe, so the INVENTORY.md table stays intact.
    $fields = @($textFields)
    $vendorProp = $item.PSObject.Properties['vendorApp']
    if ($originProp.Value -eq 'Vendor') {
        if ($null -eq $vendorProp -or $vendorProp.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($vendorProp.Value)) {
            throw "catalog.json entry $n is a Vendor script with no vendorApp. $fix"
        }
    }
    if ($null -ne $vendorProp) { $fields += 'vendorApp' }
    foreach ($name in $fields) {
        $prop = $item.PSObject.Properties[$name]
        if ($null -eq $prop -or $prop.Value -isnot [string]) { throw "catalog.json entry $n has no $name, or it is not text. $fix" }
        if ($prop.Value -match '[\r\n|]') { throw "catalog.json entry $n has a line break or a pipe character in $name. $fix" }
    }
}

$catalog
