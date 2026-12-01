#Requires -Version 5.1
<#
.SYNOPSIS
Runs the intake checks on the scripts a pull request adds or changes. Signs nothing and writes nothing to the repository.

.DESCRIPTION
Meant for the pull request check. Takes the list of changed files and the pull request text, picks out the
signable scripts under -ScriptsRoot, and runs tools\Submit-SigningRequest.ps1 -InPlace on each one: obvious
secrets, syntax, no old signature block, and a byte order mark on non-ASCII text. The same tool adds advisory
warnings about risky web requests; those never fail the check.

The owner details come from the pull request description (see .github\pull_request_template.md): owning
team, an optional vendor product and version, one line on what the script does, and the owner's tick in the
confirmation box. All of them are required when a script, scripts\catalog.json or scripts\INVENTORY.md changed,
and when anything under the scripts folder is deleted. A changed catalog.json is read with
tools\Read-SigningCatalog.ps1, the same reader Submit-SigningRequest.ps1 uses, and fails the check when that
tool could not use it after the merge (not JSON, no scripts list, or an entry missing a field the staging
tool reads; tools\Read-SigningCatalog.ps1 lists them). The message never quotes the file.
The request ID is the pull request number (PR-12 for pull request 12). Before the description is read, HTML
comments, HTML tags (including attributes that run over several lines), code blocks, indented lines and
<details> sections are removed, because GitHub does not show them as text, and only the first 16 KB is read.
The confirmation box must appear exactly once, and a placeholder such as N/A, None or TBD does not count as an
answer.

The check also fails, on purpose, when the pull request does any of these, because they change what is checked
or what is signed: adds, changes or deletes anything under tools/, tests/ or .github/, or any .gitattributes
file; adds a symlink (or any entry that is not a regular file) anywhere; adds a file under the scripts folder
that is not a script (scripts\catalog.json and scripts\INVENTORY.md are the only exceptions); deletes
scripts\catalog.json; adds, changes or deletes a file or folder at the top of the repository that is not
expected there (only README.md, the scripts folder and the signing setup belong there); or lists a path that
is not a plain path relative to the repository. A signing owner reviews and merges those changes.

A deleted script has nothing left to check. It is listed in the summary as Deleted and needs the owner details
above; its entry in catalog.json stays until SecOps updates the catalog, because a check that only reads cannot
edit it.

Every script is checked even when an earlier one fails, so the owner sees every problem in one run. The
result is written as a Markdown summary to -SummaryPath when given (the job summary in GitHub Actions). If
anything failed, the tool throws after writing the summary. A pull request with no signable script changes
passes. Messages and the summary show paths relative to the repository only.

This checks the script text only. It never runs a script, and it does not judge what a script does for the
business; that stays with the owner and the approver.

.PARAMETER ChangedFile
Paths of the files the pull request adds or changes, relative to -RepoRoot, with / or \ separators. Each is
treated as a regular file that is still there. Use -GitRawDiff when the file modes or deletes are known.

.PARAMETER GitRawDiff
Output of: git diff --raw --no-abbrev --no-renames <base> <head>, with no --diff-filter, so deletes are listed.
One line per file; the new file mode is read from it so that a symlink is refused, and a line with status D is
a delete. Used together with -ChangedFile when both are given.

.PARAMETER PullRequestNumber
The pull request number. Becomes the request ID.

.PARAMETER PullRequestBody
The text of the pull request description.

.PARAMETER PullRequestAuthor
Login of the pull request author. Shown in the summary. Optional.

.PARAMETER RepoRoot
Root of the checked-out repository. Defaults to the current folder.

.PARAMETER ScriptsRoot
Scripts folder, relative to -RepoRoot. Defaults to scripts.

.PARAMETER SummaryPath
File to append the Markdown summary to. Optional.

.EXAMPLE
.\tools\Invoke-PullRequestIntake.ps1 -ChangedFile scripts/TechServices/Reset-Spooler.ps1 -PullRequestNumber 12 -PullRequestBody $body
#>
[CmdletBinding()]
param(
    [AllowEmptyCollection()]
    [string[]]$ChangedFile = @(),

    [AllowEmptyCollection()]
    [string[]]$GitRawDiff = @(),

    [Parameter(Mandatory)]
    [ValidateRange(1, 2147483647)]
    [int]$PullRequestNumber,

    [AllowEmptyString()]
    [string]$PullRequestBody = '',

    [AllowEmptyString()]
    [string]$PullRequestAuthor = '',

    [string]$RepoRoot = '.',

    [string]$ScriptsRoot = 'scripts',

    [string]$SummaryPath = ''
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

$intakeTool = Join-Path $PSScriptRoot 'Submit-SigningRequest.ps1'
$ScriptExtensions = @('.ps1', '.psm1', '.psd1', '.ps1xml')
$ScriptsFolderFiles = @('catalog.json', 'inventory.md')   # the only non-script files allowed in the scripts folder
$RootFiles = @('readme.md')                               # the only file outside scripts and the signing setup that a pull request may change
$MaxBodyChars = 16384
$sep = [IO.Path]::DirectorySeparatorChar

function Get-SafeName {
    # File names come from the pull request. Show only plain characters in messages and the summary.
    param([string]$Name)
    [regex]::Replace($Name, '[^A-Za-z0-9._/ \[\]()-]', '?')
}

function Get-SafeText {
    # Messages end up in the job log and in a table. Keep them on one line, with no pipe, and with no "::" at
    # the start of a line that the runner could read as a workflow command.
    param([string]$Text)
    $t = [regex]::Replace($Text, '[\x00-\x1f]+', ' ')
    ($t -replace '\|', '/' -replace '::', ': :')
}

function Get-CodeSpan {
    # Text typed by a person goes into the summary inside a code span, so it cannot add links, images or bold.
    param([string]$Text)
    $t = ($Text -replace '[\r\n]+', ' ') -replace '`', "'"
    if ($t.Trim().Length -eq 0) { return '(none)' }
    '`' + $t + '`'
}

function Get-ReadableBody {
    # What a reader sees as text on the pull request page. Removed: HTML comments, <details> sections, HTML
    # tags with their attributes, fenced code and indented code. Removing text can only make the check
    # stricter. Only the first 16 KB is read, which keeps every pattern below fast.
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if ($Text.Length -gt $MaxBodyChars) { $Text = $Text.Substring(0, $MaxBodyChars) }
    $s = $Text -replace "`r`n?", "`n"
    # A comment that never closes hides the rest of the text.
    $s = [regex]::Replace($s, '(?s)<!--.*?(?:-->|\z)', '')
    # From the first <details to the last </details>, or to the end when there is no closing tag.
    $s = [regex]::Replace($s, '(?is)<details.*</details>|<details.*', '')
    # A tag, including quoted attributes that run over several lines. GitHub does not show any of it.
    $s = [regex]::Replace($s, '</?[A-Za-z](?:"[^"]*"|''[^'']*''|[^<>"''])*>', '')
    # A fence stays open to the end of the text when it is never closed. The closing fence is at least as long.
    $s = [regex]::Replace($s, '(?ms)^ {0,3}(?<f>`{3,}).*?(?:^ {0,3}\k<f>`*[ \t]*$|\z)', '')
    $s = [regex]::Replace($s, '(?ms)^ {0,3}(?<f>~{3,}).*?(?:^ {0,3}\k<f>~*[ \t]*$|\z)', '')
    [regex]::Replace($s, '(?m)^(?: {4}|\t).*$', '')
}

function Get-TemplateField {
    param([string]$Text, [string]$Label)
    $m = [regex]::Match($Text, '(?mi)^ {0,3}\*\*' + [regex]::Escape($Label) + '\*\*[ \t]*(?<v>[^\r\n]*)')
    if ($m.Success) { return $m.Groups['v'].Value.Trim() }
    return ''
}

function Test-Placeholder {
    # True for an answer that says nothing: empty, only marks, N/A, None, TBD, "_No response_" and the like.
    param([string]$Value)
    $t = ([regex]::Replace($Value, '[^A-Za-z0-9]', '')).ToLowerInvariant()
    @('', 'na', 'none', 'no', 'nil', 'null', 'tbd', 'tba', 'tbc', 'todo', 'noresponse', 'unknown', 'notapplicable', 'nothing') -contains $t
}

function Test-ThroughLink {
    # True when any folder or the file on the way from the repository root is a symlink or junction.
    param([string]$Root, [string]$Rel)
    $cur = $Root
    foreach ($seg in ($Rel -split '/')) {
        $cur = Join-Path $cur $seg
        if (-not (Test-Path -LiteralPath $cur)) { return $false }
        if (([IO.File]::GetAttributes($cur) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $true }
    }
    $false
}

$repoFull = [IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RepoRoot)).TrimEnd('\', '/')
$rootRel = ($ScriptsRoot.Trim('\', '/') -replace '\\', '/')
$scriptsFull = Join-Path $repoFull ($rootRel -replace '/', $sep)
$requestId = 'PR-' + $PullRequestNumber

function Get-RepoSafeMessage {
    # Last line of defence: no path from the machine that ran the check in a message.
    param([string]$Text)
    $t = Get-SafeText ($Text -replace '[\r\n]+', ' ')
    $t = [regex]::Replace($t, [regex]::Escape($repoFull), '<repo>', 'IgnoreCase')
    $slashed = $repoFull -replace '\\', '/'
    [regex]::Replace($t, [regex]::Escape($slashed), '<repo>', 'IgnoreCase')
}

# Collect every changed file with its new mode. -ChangedFile entries are regular files.
$entries = @()
$structural = @()
$badForms = 0
foreach ($raw in @($ChangedFile)) {
    if ([string]::IsNullOrWhiteSpace($raw)) { continue }
    $entries += [pscustomobject]@{ Path = $raw.Trim(); Mode = '100644'; Deleted = $false }
}
foreach ($rawLine in @($GitRawDiff)) {
    if ([string]::IsNullOrWhiteSpace($rawLine)) { continue }
    $m = [regex]::Match($rawLine, '^:(?<old>\d{6}) (?<new>\d{6}) [0-9a-f]+ [0-9a-f]+ (?<st>[A-Z])\d*\t(?<path>.+)$')
    if (-not $m.Success) { $badForms++; continue }
    # A delete is kept: removing a file from the signing setup changes it as much as editing the file does.
    $entries += [pscustomobject]@{ Path = $m.Groups['path'].Value; Mode = $m.Groups['new'].Value; Deleted = ($m.Groups['st'].Value -eq 'D') }
}
if ($badForms -gt 0) { $structural += "$badForms line(s) of the change list could not be read, so the change cannot be checked." }

$targets = @()
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$protectedHits = @()
$strayHits = @()
$deletedHits = @()
$catalogTouched = $false
$catalogChanged = $false
$formHits = 0
foreach ($entry in $entries) {
    $p = ($entry.Path -replace '\\', '/')
    # Only a plain path relative to the repository is accepted. Anything else could mean the file is not
    # the one that gets checked, so it fails instead of being ignored.
    if ($p -cnotmatch '\A[^/\x00-\x1f"*:<>?|][^\x00-\x1f"*:<>?|]*\z' -or $p -match '//' -or $p.EndsWith('/') -or $p -match '(^|/)\.{1,2}(/|$)') {
        $formHits++
        continue
    }
    if (-not $seen.Add($p)) { continue }
    $lp = $p.ToLowerInvariant()
    if ($lp.StartsWith('tools/') -or $lp.StartsWith('tests/') -or $lp.StartsWith('.github/') -or $lp -eq '.gitattributes' -or $lp.EndsWith('/.gitattributes')) {
        $protectedHits += (Get-SafeName $p)
        continue
    }
    # A symlink, a submodule or any other entry that is not a regular file is refused wherever it is. A delete
    # leaves no entry behind, so only where it was matters.
    if (-not $entry.Deleted -and $entry.Mode -ne '100644' -and $entry.Mode -ne '100755') {
        $structural += "$(Get-SafeName $p) is a symlink or another entry that is not a regular file. Only regular files are accepted."
        continue
    }
    if (-not $lp.StartsWith($rootRel.ToLowerInvariant() + '/')) {
        if ($RootFiles -notcontains $lp) { $strayHits += (Get-SafeName $p) }
        continue
    }
    $under = $lp.Substring($rootRel.Length + 1)
    if ($entry.Deleted) {
        # catalog.json holds every revision and owner; without it the next staging starts again from revision 1.
        if ($under -eq 'catalog.json') {
            $structural += "This pull request deletes $(Get-SafeName $p), which holds the revision and owner record of every script. A signing owner has to look at this."
            continue
        }
        # Nothing is left to check in a deleted file, but the delete changes what is signed, so it is listed and
        # needs the same owner details as any other change under the scripts folder. The catalog keeps its entry.
        $deletedHits += $p
        continue
    }
    $ext = [IO.Path]::GetExtension($p).ToLowerInvariant()
    if ($ScriptExtensions -contains $ext) { $targets += $p; continue }
    if ($ScriptsFolderFiles -contains $under) {
        $catalogTouched = $true
        if ($under -eq 'catalog.json') { $catalogChanged = $true }
        continue
    }
    $structural += "$(Get-SafeName $p) is not a script. Only scripts, catalog.json and INVENTORY.md belong in the scripts folder."
}
# A changed catalog.json must still be one that Submit-SigningRequest can read after the merge. The same reader
# checks it here, and its messages never quote the file.
if ($catalogChanged) {
    $catRel = $rootRel + '/catalog.json'
    $catFull = Join-Path $scriptsFull 'catalog.json'
    try {
        if (-not (Test-Path -LiteralPath $catFull -PathType Leaf)) { throw 'The file does not exist in the checkout, or is not a file.' }
        if (Test-ThroughLink -Root $repoFull -Rel $catRel) { throw 'The path goes through a symlink or junction.' }
        [void](& (Join-Path $PSScriptRoot 'Read-SigningCatalog.ps1') -Path $catFull)
    }
    catch { $structural += "$(Get-SafeName $catRel): $(Get-RepoSafeMessage $_.Exception.Message)" }
}
if ($formHits -gt 0) { $structural += "$formHits changed path(s) are not plain paths relative to the repository (for example a leading ./, an absolute path, quotes or ..), so they cannot be checked." }
if ($strayHits.Count -gt 0) {
    $shownStray = @($strayHits | Select-Object -First 10)
    $moreStray = if ($strayHits.Count -gt 10) { " and $($strayHits.Count - 10) more" } else { '' }
    $structural += "This pull request adds, changes or deletes files that are not expected in this repository: $($shownStray -join ', ')$moreStray. Only README.md, the scripts folder and the signing setup belong here, so a signing owner has to look at these."
}
if ($protectedHits.Count -gt 0) {
    $shownHits = @($protectedHits | Select-Object -First 10)
    $more = if ($protectedHits.Count -gt 10) { " and $($protectedHits.Count - 10) more" } else { '' }
    $structural += "This pull request changes the signing setup (tools, tests, .github or .gitattributes; a delete counts too): $($shownHits -join ', ')$more. A signing owner has to review and merge these changes; they change what is checked or signed."
}

$problems = @()
$fieldProblems = @()
$rows = @()
$records = @()
$warningCount = 0
$vendorShown = ''

# A change to the catalog or the inventory, or a delete under the scripts folder, needs the same owner details
# as a change to a script.
$needsFields = ($targets.Count -gt 0) -or $catalogTouched -or ($deletedHits.Count -gt 0)

if ($needsFields) {
    # The description is typed by a person: read only what GitHub shows as text, then the labelled lines.
    $body = Get-ReadableBody $PullRequestBody
    $owner = Get-TemplateField -Text $body -Label 'Owning team:'
    $vendor = Get-TemplateField -Text $body -Label 'Vendor product and version:'
    $purpose = Get-TemplateField -Text $body -Label 'What it does, in one line:'
    $boxes = @([regex]::Matches($body, '(?mi)^ {0,3}[-*][ \t]+\[(?<t>[ xX])\][ \t]+I own this script'))

    if ($owner.Length -eq 0) { $fieldProblems += 'The pull request description has no owning team. Fill in "Owning team" on the same line as the label.' }
    elseif (Test-Placeholder $owner) { $fieldProblems += 'The owning team says nothing (N/A, None, TBD or only marks). Name the team that owns the script.' }
    if ($purpose.Length -eq 0) { $fieldProblems += 'The pull request description does not say what the script does. Fill in "What it does, in one line" on the same line as the label.' }
    elseif (Test-Placeholder $purpose) { $fieldProblems += 'The line about what the script does says nothing (N/A, None, TBD or only marks). Say what the script does.' }
    if ($vendor.Length -gt 0 -and (Test-Placeholder $vendor)) { $fieldProblems += 'The vendor line holds a placeholder such as N/A or None. Leave it empty if your team wrote the script, or give the product and version.' }
    if ($boxes.Count -eq 0) { $fieldProblems += 'The owner confirmation box is not ticked, or it is not visible in the description. The owner needs to tick it in the pull request description.' }
    elseif ($boxes.Count -gt 1) { $fieldProblems += 'The owner confirmation box appears more than once in the description. Keep exactly one.' }
    elseif ($boxes[0].Groups['t'].Value -eq ' ') { $fieldProblems += 'The owner confirmation box is not ticked. The owner needs to tick it in the pull request description.' }
    foreach ($f in @($owner, $vendor, $purpose)) {
        if ($f -match '\|') { $fieldProblems += 'Remove any pipe characters from the owner fields in the description.'; break }
    }

    $vendorUsable = ($vendor.Length -gt 0) -and (-not (Test-Placeholder $vendor)) -and ($vendor -notmatch '\|')
    $origin = if ($vendorUsable) { 'Vendor' } else { 'Internal' }
    $ownerForTool = if ($owner.Length -gt 0 -and -not (Test-Placeholder $owner) -and $owner -notmatch '\|') { $owner } else { '(not filled in)' }
    $purposeForTool = if ($purpose.Length -gt 0 -and -not (Test-Placeholder $purpose) -and $purpose -notmatch '\|') { $purpose } else { '(not filled in)' }
    $vendorForTool = if ($vendorUsable) { $vendor } else { '' }

    foreach ($rel in $targets) {
        $shown = Get-SafeName $rel
        $full = Join-Path $repoFull ($rel -replace '/', $sep)
        try {
            if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { throw 'The file does not exist in the checkout, or is not a file.' }
            if (Test-ThroughLink -Root $repoFull -Rel $rel) { throw 'The path goes through a symlink or junction, which the signing step refuses.' }
            $result = @(& $intakeTool -InPlace -InputFile $full -ScriptsRoot $scriptsFull -Owner $ownerForTool `
                    -RequestId $requestId -Purpose $purposeForTool -Origin $origin -VendorApp $vendorForTool `
                    -WarningAction SilentlyContinue) | Select-Object -Last 1
            $warns = @($result.Warnings)
            $warningCount += $warns.Count
            $note = if ($warns.Count -gt 0) { 'Warning: ' + ($warns -join '; ') } else { '' }
            $rows += "| ``$shown`` | Passed | $note |"
            $records += $result
        }
        catch {
            $msg = Get-RepoSafeMessage $_.Exception.Message
            $problems += "${shown}: $msg"
            $rows += "| ``$shown`` | Failed | $(Get-CodeSpan $msg) |"
        }
    }
    foreach ($rel in $deletedHits) {
        $note = if ($ScriptExtensions -contains [IO.Path]::GetExtension($rel).ToLowerInvariant()) { 'No longer signed after the merge. Its catalog entry stays until SecOps updates the catalog.' } else { 'Nothing to check in a deleted file.' }
        $rows += "| ``$(Get-SafeName $rel)`` | Deleted | $note |"
    }
}

$problems = @($structural) + @($fieldProblems) + @($problems)
$passed = ($problems.Count -eq 0)
$lines = @('### Script Intake Checks', '')
if (-not $needsFields -and $passed) {
    $lines += 'No signable script changed in this pull request, so there was nothing to check.'
}
else {
    $deletedNote = if ($deletedHits.Count -gt 0) { " and $($deletedHits.Count) deleted file(s)" } else { '' }
    $lines += $(if ($passed) { "Result: passed for $($targets.Count) script(s)$deletedNote, request ID $requestId." } else { "Result: failed. Request ID $requestId." })
    if ($PullRequestAuthor.Length -gt 0 -and $needsFields) {
        $author = [regex]::Replace($PullRequestAuthor.Trim(), '[^A-Za-z0-9\[\]-]', '?')
        if ($author.Length -gt 60) { $author = $author.Substring(0, 60) }
        $lines += ''
        $lines += "Pull request author: ``$author``. GitHub does not record who ticked the confirmation box, so the approver checks that the owner knows about this pull request."
    }
    if ($rows.Count -gt 0) {
        $lines += ''
        $lines += '| Script | Result | Notes |'
        $lines += '|---|---|---|'
        $lines += $rows
    }
    if ($structural.Count -gt 0 -or $fieldProblems.Count -gt 0) {
        $lines += ''
        $lines += 'What needs fixing:'
        $lines += ''
        foreach ($p in (@($structural) + @($fieldProblems))) { $lines += "- $p" }
    }
    if ($passed -and $records.Count -gt 0) {
        $lines += ''
        $lines += 'What the description says about each script (this check does not update the catalog or the inventory):'
        $lines += ''
        $lines += '| Script | Origin | Owner | Request | Purpose |'
        $lines += '|---|---|---|---|---|'
        foreach ($r in $records) {
            $label = if ($r.Origin -eq 'Vendor') { "Vendor ($($r.VendorApp))" } else { [string]$r.Origin }
            $lines += "| ``$(Get-SafeName ($rootRel + '/' + $r.RelativePath))`` | $(Get-CodeSpan $label) | $(Get-CodeSpan $r.Owner) | $($r.RequestId) | $(Get-CodeSpan $r.Purpose) |"
        }
    }
    $lines += ''
    $lines += 'This is a light check. It fails on secrets in clear text, syntax errors and changes to the signing setup. The notes about risky web requests are hints for the reviewer, not a security control. It does not review what the script does for the business. Nothing was signed and no file in the repository was changed.'
}
if ($SummaryPath.Length -gt 0) {
    try {
        $summaryFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($SummaryPath)
        [IO.File]::AppendAllText($summaryFull, (($lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
    }
    catch {
        Write-Warning 'The summary file could not be written. The result is still reported below.'
    }
}

if (-not $passed) {
    throw ("Intake checks failed:`n" + (($problems | ForEach-Object { "- $_" }) -join "`n"))
}

[pscustomobject]@{
    Passed       = $true
    Checked      = $targets.Count
    Deleted      = $deletedHits.Count
    WarningCount = $warningCount
    RequestId    = if ($targets.Count -gt 0) { $requestId } else { '' }
    Records      = @($records)
}
