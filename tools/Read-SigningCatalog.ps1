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
every entry in the list is an object with a non-empty text path; and a revision, when present, is a whole
number of 0 or more. On any failure it throws a fixed message that never quotes the file, because a JSON
parser message can quote the text it stopped at. On success it returns the parsed catalog.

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

$n = 0
foreach ($item in @($catalog.scripts)) {
    $n++
    if ($item -isnot [System.Management.Automation.PSCustomObject]) { throw "catalog.json entry $n is not an object. $fix" }
    $pathProp = $item.PSObject.Properties['path']
    if ($null -eq $pathProp -or $pathProp.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($pathProp.Value)) {
        throw "catalog.json entry $n has no path. $fix"
    }
    $revProp = $item.PSObject.Properties['revision']
    if ($null -ne $revProp) {
        $rev = $revProp.Value
        if (-not ($rev -is [int] -or $rev -is [long]) -or $rev -lt 0 -or $rev -gt [int]::MaxValue) {
            throw "catalog.json entry $n has a revision that is not a whole number of 0 or more. $fix"
        }
    }
}

$catalog
