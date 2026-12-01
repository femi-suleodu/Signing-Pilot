#Requires -Version 5.1
<#
.SYNOPSIS
Runs the intake checks on a PowerShell script and, when used by hand, stages it into scripts/, tracks
revisions and updates the script inventory.

.DESCRIPTION
Two ways to use it.

By hand: a reviewer stages a file that an owner sent outside Git. Reads -InputFile, strips any trailing
Authenticode signature block so re-submitted scripts start clean, normalizes line endings to CRLF, writes
UTF-8 (with BOM when non-ASCII bytes are present so Windows PowerShell 5.1 and PowerShell 7 read the same
text), checks syntax, obvious credential patterns and dangerous web requests, copies the clean file into
-ScriptsRoot, and updates both <ScriptsRoot>\catalog.json and <ScriptsRoot>\INVENTORY.md with owner,
origin (Internal or Vendor/COTS), revision count, request ID and purpose.

In a pull request: with -InPlace the file is already in the repository under -ScriptsRoot (the owner added
or edited it in the pull request), so nothing is copied, stripped or rewritten, and nothing is written
anywhere. The same checks run, plus two that the hand route does by rewriting the file: the file must not
carry an old signature block, and non-ASCII text must already have a byte order mark. Line endings are
not compared, because .gitattributes makes them CRLF on checkout. The result carries the record (owner,
origin, revision, request ID, purpose) for the pull request check to show. The revision is the one in the
committed catalog.json plus one.

The web request check is advisory: it only ever warns, never fails the file. It reads the parsed script
(commands, method calls and parameters; never comments or the text of strings) for .ps1 and .psm1 files and
warns when a script both fetches web content and runs dynamic code (Invoke-Expression, a script block built
from text, an encoded command), on each of those on its own, on a download saved to disk, on a plain http
address and on turned-off TLS checks. The short lists it uses are near the top of the script. It is a hint
for the reviewer, not a security control, and a determined author can get around it.

A .ps1xml must be UTF-8 in both routes: one whose XML declaration names another encoding (utf-16, for
example) is refused, and the file must read as XML from its bytes, the way a loader reads it from disk. When
staging, the staged copy is read back from disk before catalog.json and INVENTORY.md are updated.

catalog.json is read with tools\Read-SigningCatalog.ps1, the same reader the pull request check uses. It reads
the file as UTF-8, so a non-ASCII owner or purpose survives the next staging on Windows PowerShell 5.1, and it
refuses an entry that lacks a field this tool reads. The staged file, the new catalog.json and INVENTORY.md
are all built before the first write, so a failure while building them leaves nothing changed. Then the
script is written and read back, and only after that are catalog.json and INVENTORY.md written.

Use -WhatIf to validate a submitted file without writing anything on disk. Existing staged files are
never overwritten unless -AllowOverwrite is given, which increments the script's revision counter.

.PARAMETER InputFile
Submitted .ps1, .psm1, .psd1 or .ps1xml file to validate and stage.

.PARAMETER ScriptsRoot
Repository scripts folder. Defaults to .\scripts.

.PARAMETER Subfolder
Optional plain relative folder under -ScriptsRoot, such as a team or vendor name (for example TechServices).

.PARAMETER Owner
Person or team that owns and maintains the script (or owns the COTS application).

.PARAMETER RequestId
ServiceNow or intake request identifier tying the submission to an audit trail. For a pull request this
is the pull request number (for example PR-12).

.PARAMETER Purpose
One-line summary of what the script does and where it runs.

.PARAMETER Origin
Whether the script is written internally ('Internal', default) or packaged by a third-party/COTS
application ('Vendor').

.PARAMETER VendorApp
Optional COTS application name and version when -Origin is 'Vendor' (for example 'VendorTool 4.2').

.PARAMETER AllowOverwrite
Permit updating a script path that already exists under -ScriptsRoot and increment its revision number.

.PARAMETER InPlace
Check a file that is already inside -ScriptsRoot (a pull request). Writes nothing and changes nothing.
Cannot be combined with -Subfolder or -AllowOverwrite.

.EXAMPLE
.\tools\Submit-SigningRequest.ps1 -InputFile C:\Intake\Reset-Spooler.ps1 -Subfolder TechServices -Owner 'Tech Services' -RequestId 'REQ0000000' -Purpose 'Restarts print spooler on store workstations'

.EXAMPLE
.\tools\Submit-SigningRequest.ps1 -InPlace -InputFile .\scripts\TechServices\Reset-Spooler.ps1 -Owner 'Tech Services' -RequestId 'PR-12' -Purpose 'Restarts print spooler on store workstations'
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)]
    [string]$InputFile,

    [string]$ScriptsRoot = 'scripts',

    [string]$Subfolder = '',

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$Owner,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$RequestId,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$Purpose,

    [ValidateSet('Internal', 'Vendor')]
    [string]$Origin = 'Internal',

    [string]$VendorApp = '',

    [switch]$AllowOverwrite,

    [switch]$InPlace
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$AllowedExtensions = @('.ps1', '.psm1', '.psd1', '.ps1xml')
$PlainRelPath = '\A[A-Za-z0-9._/ \[\]()-]+\z'
$SecretPatterns = @(
    @{ Name = 'private key block'; Pattern = '-----BEGIN [A-Z ]*PRIVATE KEY-----' },
    @{ Name = 'GitHub token'; Pattern = '\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b' },
    @{ Name = 'AWS access key'; Pattern = '\bAKIA[0-9A-Z]{16}\b' },
    @{ Name = 'Azure key or SAS'; Pattern = '(AccountKey\s*=|SharedAccessSignature\s*=|\bclient_secret\s*[:=]\s*\S{8,})' },
    @{ Name = 'hardcoded credential assignment'; Pattern = '(?i)(\$[A-Za-z0-9_]*(password|passwd|pwd|secret|apikey|api_key|accesstoken|access_token)\b\s*=\s*[''"][^''"\r\n]{8,}[''"])' }
)

# Advisory check for risky web requests, for .ps1 and .psm1 files. It never fails a file; it only adds
# warnings, and it is a hint for the reviewer, not a security control. It reads the parsed script, so comments
# and the text inside strings and here-strings are ignored. Command names are compared in lower case with any
# path or .exe removed; the parser has already resolved backticks in a name.
$FetchCommands = @('invoke-webrequest', 'invoke-restmethod', 'iwr', 'irm', 'curl', 'wget')   # fetch web content
$FetchMembers = @('downloadstring', 'downloaddata', 'getstringasync', 'getbytearrayasync')   # .NET calls that fetch
$FetchTypes = @('webclient', 'httpclient')                                                    # .NET types that fetch
$RunsTextCommands = @('invoke-expression', 'iex')                                             # run text as code
$ScriptBlockMembers = @('invokescript', 'newscriptblock')                                     # [scriptblock]::Create is handled in the code
$ShellCommands = @('powershell', 'pwsh')                                                      # checked for -EncodedCommand

function Get-NameLeaf {
    param([string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return '' }
    ($Name -replace '^.*[\\/]', '' -replace '(?i)\.exe$', '').ToLowerInvariant()
}

function Test-EncodedFlag {
    # powershell.exe accepts -e, -ec and any start of -EncodedCommand.
    param([string]$Flag)
    $f = $Flag.TrimStart('-', '/').ToLowerInvariant()
    ($f.Length -gt 0) -and (('encodedcommand'.StartsWith($f)) -or ($f -eq 'ec'))
}

function Test-XmlBytesLoad {
    # Reads XML from bytes the way a loader reading the file from disk does: the byte order mark and the
    # encoding in the XML declaration decide how the bytes are decoded. True when the whole document reads.
    param([byte[]]$Bytes)
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
    $settings.XmlResolver = $null
    $stream = New-Object System.IO.MemoryStream -ArgumentList (, $Bytes)
    try {
        $reader = [System.Xml.XmlReader]::Create($stream, $settings)
        try { while ($reader.Read()) { } } finally { $reader.Close() }
        $true
    }
    catch { $false }
    finally { $stream.Dispose() }
}

function Get-WebAdvice {
    # One pass over the parsed script. Returns warning texts; never throws for what it finds.
    param([System.Management.Automation.Language.Ast]$Root)

    $tCommand = [System.Management.Automation.Language.CommandAst]
    $tParameter = [System.Management.Automation.Language.CommandParameterAst]
    $tMember = [System.Management.Automation.Language.InvokeMemberExpressionAst]
    $tString = [System.Management.Automation.Language.StringConstantExpressionAst]
    $tExpandable = [System.Management.Automation.Language.ExpandableStringExpressionAst]
    $tTypeExpr = [System.Management.Automation.Language.TypeExpressionAst]
    $tAssign = [System.Management.Automation.Language.AssignmentStatementAst]
    $anyNode = [Func[System.Management.Automation.Language.Ast, bool]] { $true }

    $line = @{}   # kind -> first line seen
    $all = $Root.FindAll($anyNode, $true)

    foreach ($n in $all) {
        if ($n -is $tCommand) {
            $name = Get-NameLeaf $n.GetCommandName()
            $elems = $n.CommandElements
            foreach ($e in $elems) {
                if ($e -is $tParameter -and $e.ParameterName -ieq 'SkipCertificateCheck' -and -not $line.ContainsKey('tls')) { $line['tls'] = $n.Extent.StartLineNumber }
            }
            if ($name -eq '') { continue }
            $at = $n.Extent.StartLineNumber
            if ($FetchCommands -contains $name) {
                if (-not $line.ContainsKey('fetch')) { $line['fetch'] = $at }
                if (-not $line.ContainsKey('disk')) {
                    foreach ($e in $elems) {
                        if ($e -is $tParameter -and $e.ParameterName.StartsWith('outf', [StringComparison]::OrdinalIgnoreCase)) { $line['disk'] = $at; break }
                    }
                }
            }
            elseif ($RunsTextCommands -contains $name) { if (-not $line.ContainsKey('iex')) { $line['iex'] = $at } }
            elseif ($name -eq 'start-bitstransfer') { if (-not $line.ContainsKey('disk')) { $line['disk'] = $at } }
            elseif ($ShellCommands -contains $name) {
                if (-not $line.ContainsKey('enc')) {
                    foreach ($e in $elems) {
                        if ($e -is $tParameter -and (Test-EncodedFlag $e.ParameterName)) { $line['enc'] = $at; break }
                    }
                }
            }
            elseif ($name -eq 'new-object') {
                foreach ($e in $elems) {
                    if ($e -is $tString -and $FetchTypes -contains (([string]$e.Value) -replace '^.*\.', '').ToLowerInvariant() -and -not $line.ContainsKey('fetch')) { $line['fetch'] = $at }
                }
            }
        }
        elseif ($n -is $tMember) {
            if (-not ($n.Member -is $tString)) { continue }
            $m = ([string]$n.Member.Value).ToLowerInvariant()
            $at = $n.Extent.StartLineNumber
            if ($FetchMembers -contains $m -and -not $line.ContainsKey('fetch')) { $line['fetch'] = $at }
            if ($m -eq 'downloadfile') {
                if (-not $line.ContainsKey('fetch')) { $line['fetch'] = $at }
                if (-not $line.ContainsKey('disk')) { $line['disk'] = $at }
            }
            if ($ScriptBlockMembers -contains $m -and -not $line.ContainsKey('sb')) { $line['sb'] = $at }
            if ($m -eq 'create' -and $n.Static -and ($n.Expression -is $tTypeExpr) -and -not $line.ContainsKey('sb')) {
                if (($n.Expression.TypeName.FullName -replace '^.*\.', '').ToLowerInvariant() -eq 'scriptblock') { $line['sb'] = $at }
            }
        }
        elseif ($n -is $tTypeExpr) {
            if ($FetchTypes -contains ($n.TypeName.FullName -replace '^.*\.', '').ToLowerInvariant() -and -not $line.ContainsKey('fetch')) { $line['fetch'] = $n.Extent.StartLineNumber }
        }
        elseif ($n -is $tAssign) {
            if (-not $line.ContainsKey('tls') -and $n.Left.Extent.Text.IndexOf('ServerCertificateValidationCallback', [StringComparison]::OrdinalIgnoreCase) -ge 0) { $line['tls'] = $n.Extent.StartLineNumber }
        }
        elseif ($n -is $tString -or $n -is $tExpandable) {
            # Only a plain http address matters in a string; the text is never read as code.
            if ($line.ContainsKey('http')) { continue }
            $v = [string]$n.Value
            if ($v.IndexOf('http://', [StringComparison]::OrdinalIgnoreCase) -ge 0 -and $v -match '(?i)\bhttp://(?!(localhost|127\.0\.0\.1|\[::1\])(?![\w.-]))') { $line['http'] = $n.Extent.StartLineNumber }
        }
    }

    $out = @()
    $dynamic = @('iex', 'sb', 'enc') | Where-Object { $line.ContainsKey($_) }
    if ($line.ContainsKey('fetch') -and @($dynamic).Count -gt 0) {
        $first = ($dynamic | ForEach-Object { $line[$_] } | Measure-Object -Minimum).Minimum
        $out += "web content is fetched and dynamic code is run in the same script (line $first)"
    }
    else {
        if ($line.ContainsKey('iex')) { $out += "Invoke-Expression used (line $($line['iex']))" }
        if ($line.ContainsKey('sb')) { $out += "script block built from text (line $($line['sb']))" }
        if ($line.ContainsKey('enc')) { $out += "encoded command run (line $($line['enc']))" }
    }
    if ($line.ContainsKey('disk')) { $out += "file downloaded to disk (line $($line['disk']))" }
    if ($line.ContainsKey('fetch') -and $line.ContainsKey('http')) { $out += "web request over plain http (line $($line['http']))" }
    if ($line.ContainsKey('tls')) { $out += "TLS certificate checks turned off (line $($line['tls']))" }
    $out
}

if ($InPlace -and -not [string]::IsNullOrWhiteSpace($Subfolder)) { throw '-Subfolder does not apply with -InPlace; the file stays where it is.' }
if ($InPlace -and $AllowOverwrite) { throw '-AllowOverwrite does not apply with -InPlace; nothing is written.' }

# Messages show the file name only, never a full path from the machine that ran the check.
$inputLeaf = ($InputFile -replace '^.*[\\/]', '')
if (-not (Test-Path -LiteralPath $InputFile -PathType Leaf)) {
    throw "InputFile does not exist or is not a file: $inputLeaf"
}
$srcItem = Get-Item -LiteralPath $InputFile -Force
if ($srcItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "Refusing a symlink or junction as InputFile: $inputLeaf"
}
$ext = $srcItem.Extension.ToLowerInvariant()
if ($AllowedExtensions -notcontains $ext) {
    throw "Unsupported file type '$ext'. Allowed: $($AllowedExtensions -join ', ')."
}

$leaf = $srcItem.Name
$rootFull = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ScriptsRoot)).TrimEnd('\', '/')
if ($InPlace) {
    $rootPrefix = $rootFull + [IO.Path]::DirectorySeparatorChar
    if (-not $srcItem.FullName.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "With -InPlace the file must be inside ScriptsRoot: $inputLeaf"
    }
    $relNorm = $srcItem.FullName.Substring($rootPrefix.Length) -replace '\\', '/'
}
elseif ([string]::IsNullOrWhiteSpace($Subfolder)) {
    $relNorm = $leaf
}
else {
    $relNorm = (($Subfolder.Trim('\', '/') -replace '\\', '/') + '/' + $leaf)
}
if ($relNorm -cnotmatch $PlainRelPath -or $relNorm.Contains('..') -or $relNorm.StartsWith('/')) {
    throw "Destination path is not a plain relative path: $relNorm"
}

foreach ($field in @($Owner, $RequestId, $Purpose, $VendorApp)) {
    if ($field -match '[\r\n|]') { throw 'Metadata fields must be single-line values without pipe characters.' }
}
if ($Origin -eq 'Vendor' -and [string]::IsNullOrWhiteSpace($VendorApp)) {
    throw 'Pass -VendorApp (application name and version) when -Origin is Vendor.'
}

$rawText = [IO.File]::ReadAllText($srcItem.FullName)
$psSigBlock = '(?s)(\r?\n)?# SIG # Begin signature block\r?\n.*?# SIG # End signature block\r?\n?\z'
$xmlSigBlock = '(?s)(\r?\n)?<!-- SIG # Begin signature block -->\r?\n.*?<!-- SIG # End signature block -->\r?\n?\z'
$stripped = $false
if ($ext -eq '.ps1xml' -and $rawText -match $xmlSigBlock) {
    $rawText = $rawText -replace $xmlSigBlock, ''
    $stripped = $true
}
elseif ($rawText -match $psSigBlock) {
    $rawText = $rawText -replace $psSigBlock, ''
    $stripped = $true
}
if ($InPlace -and $stripped) {
    throw "$leaf still carries a signature block. Remove everything from the '# SIG # Begin signature block' line to the end, so the file in the pull request is the source that gets signed."
}

# Normalize every line ending to CRLF so the staged bytes match .gitattributes on checkout.
$normalized = ($rawText -replace '\r\n', "`n" -replace '\r', "`n") -replace "`n", "`r`n"
if ($normalized.Length -eq 0 -or [string]::IsNullOrWhiteSpace($normalized)) {
    throw 'InputFile is empty after removing any signature block.'
}

# Secrets first: a parser or XML message can quote the text it stopped at, so nothing is parsed until the
# text has passed the secret check.
foreach ($rule in $SecretPatterns) {
    if ($normalized -match $rule.Pattern) {
        throw "Refusing $leaf because it matched the $($rule.Name) check. Use a vault or parameter instead of an inline secret."
    }
}

$ast = $null
if ($ext -eq '.ps1xml') {
    # The file is checked and staged as UTF-8, and .gitattributes converts its line endings as text, which only
    # works for UTF-8. A declaration naming another encoding (utf-16, for example) would no longer match the
    # bytes, and a loader reading the file from disk would fail. So it is refused, in both routes.
    $decl = [regex]::Match($normalized, '\A<\?xml[^>]*?\bencoding\s*=\s*["''](?<e>[^"'']*)["'']')
    if ($decl.Success -and $decl.Groups['e'].Value -notmatch '\A(?i:utf-?8)\z') {
        throw "$leaf declares an XML encoding other than UTF-8. Save it as UTF-8 (with a byte order mark if it has non-ASCII text) and set encoding=`"utf-8`" in its first line, or remove the encoding attribute."
    }
    # The secret check above only knows a few patterns. An XML or parser message can quote the whole file or the
    # token it stopped at, and these messages reach the job log and the pull request summary, so only the file
    # name and the position are shown.
    try { [void]([xml]$normalized) }
    catch {
        $xe = $_.Exception
        while ($null -ne $xe -and $xe -isnot [System.Xml.XmlException]) { $xe = $xe.InnerException }
        $where = if ($null -ne $xe) { " at line $($xe.LineNumber), position $($xe.LinePosition)" } else { '' }
        throw "XML parse failed for ${leaf}${where}. The parser message is not shown because it can quote the file; open the file to see it."
    }
}
else {
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($normalized, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count -gt 0) {
        $first = $parseErrors[0]
        throw "PowerShell syntax error in $leaf at line $($first.Extent.StartLineNumber), column $($first.Extent.StartColumnNumber). The parser message is not shown because it can quote the file; parse the file locally to see it."
    }
}

$needsBom = $false
foreach ($ch in $normalized.ToCharArray()) {
    if ([int][char]$ch -gt 127) { $needsBom = $true; break }
}
if ($InPlace -and $needsBom) {
    # Windows PowerShell 5.1 reads non-ASCII text without a BOM in the ANSI code page and 7 reads it as UTF-8,
    # so the same file would sign and verify differently. Invoke-ScriptSigning refuses it too.
    $head = [IO.File]::ReadAllBytes($srcItem.FullName)
    $hasBom = ($head.Length -ge 3 -and $head[0] -eq 0xEF -and $head[1] -eq 0xBB -and $head[2] -eq 0xBF) -or
        ($head.Length -ge 2 -and (($head[0] -eq 0xFF -and $head[1] -eq 0xFE) -or ($head[0] -eq 0xFE -and $head[1] -eq 0xFF)))
    if (-not $hasBom) {
        throw "$leaf has non-ASCII text but no byte order mark. Save it as UTF-8 with BOM (in VS Code: Save with Encoding, then UTF-8 with BOM) and commit it again."
    }
}

# The exact bytes a staging run writes. They are built once, so the XML check, the hash in the catalog and the
# file on disk all come from the same bytes, and the hash is known before anything is written.
$stagedBytes = $null
if (-not $InPlace) {
    $stageEncoding = New-Object System.Text.UTF8Encoding($needsBom)
    $preamble = $stageEncoding.GetPreamble()
    $content = $stageEncoding.GetBytes($normalized)
    $stagedBytes = New-Object byte[] ($preamble.Length + $content.Length)
    [Array]::Copy($preamble, 0, $stagedBytes, 0, $preamble.Length)
    [Array]::Copy($content, 0, $stagedBytes, $preamble.Length, $content.Length)
}

# A .ps1xml is also read the way a loader reads it from disk: in a pull request the file itself, otherwise the
# exact bytes that staging is about to write. Parsing the decoded text above does not catch a mismatch between
# the bytes and the encoding they declare.
if ($ext -eq '.ps1xml') {
    $xmlBytes = if ($InPlace) { [IO.File]::ReadAllBytes($srcItem.FullName) } else { $stagedBytes }
    if (-not (Test-XmlBytesLoad $xmlBytes)) {
        throw "$leaf does not read as XML from its bytes. Check that the encoding named in its first line matches how the file is saved (UTF-8)."
    }
}

$warnings = @()
if (($ext -eq '.ps1' -or $ext -eq '.psm1') -and $null -ne $ast) {
    $warnings = @(Get-WebAdvice -Root $ast)
}
foreach ($w in $warnings) { Write-Warning "${leaf}: $w" }

$destPath = Join-Path $rootFull ($relNorm -replace '/', [IO.Path]::DirectorySeparatorChar)
$catalogPath = Join-Path $rootFull 'catalog.json'
$inventoryMdPath = Join-Path $rootFull 'INVENTORY.md'

if ((-not $InPlace) -and (Test-Path -LiteralPath $destPath) -and (-not $AllowOverwrite)) {
    throw "Destination script already exists: $relNorm. Pass -AllowOverwrite when staging a reviewed revision."
}

# Read the catalog before anything is written, so a bad catalog stops the run with nothing changed.
$existing = @()
$priorRevision = 0
if (Test-Path -LiteralPath $catalogPath) {
    # The same reader as the pull request check: it reads the file as UTF-8 and throws on a catalog this tool
    # cannot use (not JSON, no scripts list, an entry missing a field this tool reads), without quoting the file.
    $catObj = & (Join-Path $PSScriptRoot 'Read-SigningCatalog.ps1') -Path $catalogPath
    foreach ($item in @($catObj.scripts)) {
        if (([string]$item.path) -eq $relNorm) {
            $priorRevision = [int]$item.revision
        }
        else {
            $existing += $item
        }
    }
}
$nextRevision = $priorRevision + 1

if ($InPlace) {
    return [pscustomobject]@{
        RelativePath = $relNorm
        Origin       = $Origin
        VendorApp    = $VendorApp.Trim()
        Owner        = $Owner.Trim()
        Revision     = $nextRevision
        RequestId    = $RequestId.Trim()
        Purpose      = $Purpose.Trim()
        SourceSha256 = (Get-FileHash -LiteralPath $srcItem.FullName -Algorithm SHA256).Hash
        Warnings     = @($warnings)
        Staged       = $false
        InPlace      = $true
    }
}

# Build everything that will be written before the first write, so a failure here leaves nothing changed.
# The hash is of the exact bytes written below.
$hasher = [System.Security.Cryptography.SHA256]::Create()
try { $sha = ([BitConverter]::ToString($hasher.ComputeHash($stagedBytes))) -replace '-', '' }
finally { $hasher.Dispose() }

$nowUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')

$updatedEntries = @($existing + [pscustomobject][ordered]@{
        path         = $relNorm
        origin       = $Origin
        vendorApp    = $VendorApp.Trim()
        owner        = $Owner.Trim()
        revision     = $nextRevision
        requestId    = $RequestId.Trim()
        purpose      = $Purpose.Trim()
        sourceSha256 = $sha
        updatedUtc   = $nowUtc
    } | Sort-Object path)

$catalogJson = [pscustomobject][ordered]@{
    schemaVersion = 1
    scripts       = @($updatedEntries)
} | ConvertTo-Json -Depth 5

$mdLines = @(
    '# Signed Script Inventory',
    '',
    'Generated by `tools/Submit-SigningRequest.ps1`. Do not edit by hand; stage new scripts or revisions with the tool.',
    '',
    '| Script | Origin | Owner | Rev | Request | Purpose |',
    '|---|---|---|---|---|---|'
)
foreach ($entry in $updatedEntries) {
    $origLabel = if ($entry.origin -eq 'Vendor' -and ([string]$entry.vendorApp).Length -gt 0) { "Vendor ($($entry.vendorApp))" } else { [string]$entry.origin }
    $mdLines += "| ``$($entry.path)`` | $origLabel | $($entry.owner) | $($entry.revision) | $($entry.requestId) | $($entry.purpose) |"
}
$inventoryText = ($mdLines -join "`r`n") + "`r`n"

if (-not $PSCmdlet.ShouldProcess($relNorm, "Stage into $rootFull and update catalog.json and INVENTORY.md")) {
    return [pscustomobject]@{
        RelativePath         = $relNorm
        DestinationPath      = $destPath
        CatalogPath          = $catalogPath
        InventoryPath        = $inventoryMdPath
        Origin               = $Origin
        NeedsUtf8Bom         = $needsBom
        StrippedOldSignature = $stripped
        Warnings             = @($warnings)
        Staged               = $false
    }
}

New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destPath) | Out-Null
[IO.File]::WriteAllBytes($destPath, $stagedBytes)
# Read the staged file back from disk before anything is recorded as staged.
if ((Get-FileHash -LiteralPath $destPath -Algorithm SHA256).Hash -ne $sha) {
    throw "The staged copy of $relNorm does not match the bytes that were written, so catalog.json and INVENTORY.md were not updated. Stage it again."
}
if ($ext -eq '.ps1xml' -and -not (Test-XmlBytesLoad ([IO.File]::ReadAllBytes($destPath)))) {
    throw "The staged copy of $relNorm does not read as XML from disk, so catalog.json and INVENTORY.md were not updated. Remove the staged file and check its encoding."
}
[IO.File]::WriteAllText($catalogPath, $catalogJson, (New-Object System.Text.UTF8Encoding($false)))
[IO.File]::WriteAllText($inventoryMdPath, $inventoryText, (New-Object System.Text.UTF8Encoding($false)))

[pscustomobject]@{
    RelativePath         = $relNorm
    DestinationPath      = $destPath
    CatalogPath          = $catalogPath
    InventoryPath        = $inventoryMdPath
    Origin               = $Origin
    Revision             = $nextRevision
    SourceSha256         = $sha
    NeedsUtf8Bom         = $needsBom
    StrippedOldSignature = $stripped
    Warnings             = @($warnings)
    Staged               = $true
}
