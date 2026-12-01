# Tests for tools\Invoke-PullRequestIntake.ps1
#
# Written in the syntax subset that runs on Pester 3.4 and Pester 5: Describe/It, BeforeAll/AfterAll,
# and throw-based checks (Assert-That). Every case builds a small fake repository in a temp folder. No
# certificate, Git call, network or real pull request is involved; the pull request text is a plain string.

Describe 'Invoke-PullRequestIntake' {

    BeforeAll {
        $toolPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\Invoke-PullRequestIntake.ps1'
        $baseTemp = if ($env:PILOT_TEST_TEMP) { $env:PILOT_TEST_TEMP } else { [IO.Path]::GetTempPath() }
        $tmpRoot = Join-Path $baseTemp ('pr-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][IO.Directory]::CreateDirectory($tmpRoot)

        function Assert-That {
            param([bool]$Condition, [string]$Message)
            if (-not $Condition) { throw $Message }
        }

        function New-Repo {
            param([string]$Name)
            $d = Join-Path $tmpRoot ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
            [void][IO.Directory]::CreateDirectory((Join-Path $d 'scripts'))
            $d
        }

        function Write-RepoFile {
            param([string]$Repo, [string]$Rel, [string]$Text, [bool]$Bom = $false)
            $p = Join-Path $Repo ($Rel -replace '/', '\')
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $p))
            [IO.File]::WriteAllText($p, $Text, (New-Object System.Text.UTF8Encoding($Bom)))
        }

        function New-Body {
            param([string]$Owner = 'Tech Services', [string]$Vendor = '', [string]$Purpose = 'Restarts the print spooler', [bool]$Ticked = $true, [string]$Eol = "`r`n")
            $box = if ($Ticked) { '[x]' } else { '[ ]' }
            $lines = @(
                '<!-- comment from the template -->',
                '## About This Script',
                '',
                "**Owning team:** $Owner",
                '',
                "**Vendor product and version:** $Vendor",
                '',
                "**What it does, in one line:** $Purpose",
                '',
                '## Owner Confirmation',
                '',
                "- $box I own this script. It does what my team needs."
            )
            $lines -join $Eol
        }

        function Invoke-Intake {
            param([string]$Repo, [string[]]$Changed, [string]$Body, [int]$Number = 12, [string[]]$Raw = @(), [string]$Author = '')
            $summary = Join-Path $Repo 'summary.md'
            $r = @{ Result = $null; Error = $null; Summary = '' }
            try {
                $r.Result = @(& $toolPath -RepoRoot $Repo -ChangedFile $Changed -GitRawDiff $Raw -PullRequestAuthor $Author -PullRequestNumber $Number -PullRequestBody $Body -SummaryPath $summary -WarningAction SilentlyContinue) | Select-Object -Last 1
            }
            catch { $r.Error = $_.Exception.Message }
            if (Test-Path -LiteralPath $summary) { $r.Summary = [IO.File]::ReadAllText($summary) }
            $r
        }

        function Get-TreeHash {
            param([string]$Repo)
            $items = @(Get-ChildItem -LiteralPath (Join-Path $Repo 'scripts') -Recurse -File | Sort-Object FullName)
            ($items | ForEach-Object { $_.FullName.Substring($Repo.Length) + ':' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }) -join '|'
        }
    }

    AfterAll {
        if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'parses with zero errors and contains no exit statement, Write-Host call or git call' {
        $tok = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$tok, [ref]$errs)
        Assert-That ($errs.Count -eq 0) ('parse errors: ' + ($errs | ForEach-Object { $_.Message }))
        $exits = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }, $true))
        Assert-That ($exits.Count -eq 0) 'the tool contains an exit statement'
        $names = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() })
        Assert-That ($names -notcontains 'Write-Host') 'the tool calls Write-Host'
        Assert-That ($names -notcontains 'git') 'the tool calls git'
        Assert-That ($names -notcontains 'Set-AuthenticodeSignature') 'the tool must not sign anything'
    }

    It 'passes with nothing to check when no signable script changed, and says so in the summary' {
        $repo = New-Repo 'none'
        $r = Invoke-Intake $repo @('README.md') ''
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That ($r.Result.Passed -and $r.Result.Checked -eq 0) 'expected a pass with 0 checked'
        Assert-That ($r.Summary -like '*No signable script changed*') "summary: $($r.Summary)"
    }

    It 'passes a good script, uses PR-<number> as the request ID, and changes nothing in the repository' {
        $repo = New-Repo 'good'
        Write-RepoFile $repo 'scripts/TechServices/Reset-Spooler.ps1' "param()`nWrite-Output 'ok'`n"
        $before = Get-TreeHash $repo
        $r = Invoke-Intake $repo @('scripts/TechServices/Reset-Spooler.ps1') (New-Body) 12
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That ($r.Result.Passed -and $r.Result.Checked -eq 1) 'expected 1 script checked and passed'
        Assert-That ($r.Result.RequestId -eq 'PR-12') "request ID is $($r.Result.RequestId)"
        $rec = $r.Result.Records | Select-Object -First 1
        Assert-That ($rec.Owner -eq 'Tech Services' -and $rec.Origin -eq 'Internal' -and [int]$rec.Revision -eq 1 -and $rec.RequestId -eq 'PR-12') 'record fields are wrong'
        Assert-That ($rec.Purpose -eq 'Restarts the print spooler') "purpose is '$($rec.Purpose)'"
        Assert-That ($r.Summary -like '*PR-12*' -and $r.Summary -like '*Tech Services*') "summary lacks the record: $($r.Summary)"
        Assert-That ((Get-TreeHash $repo) -eq $before) 'a file under scripts changed or appeared'
        Assert-That (-not (Test-Path -LiteralPath (Join-Path $repo 'scripts\catalog.json'))) 'catalog.json was written'
    }

    It 'reads a description that uses LF line endings and tolerates extra spaces' {
        $repo = New-Repo 'lf'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $r = Invoke-Intake $repo @('scripts/Ok.ps1') (New-Body -Owner '  SecOps  ' -Eol "`n")
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That (($r.Result.Records | Select-Object -First 1).Owner -eq 'SecOps') 'owner was not trimmed'
    }

    It 'accepts backslash paths' {
        $repo = New-Repo 'paths'
        Write-RepoFile $repo 'scripts/Team/Ok.ps1' 'Write-Output 1'
        $r = Invoke-Intake $repo @('scripts\Team\Ok.ps1', 'README.md') (New-Body)
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That ($r.Result.Checked -eq 1) "expected 1 checked, got $($r.Result.Checked)"
    }

    It 'fails on a file or folder at the top of the repository that is not expected there, and names it' {
        $repo = New-Repo 'stray'
        foreach ($c in @('docs/Notes.md', 'docs/Bad.ps1', 'scriptsX/Other.ps1', 'out/signed/a.ps1', 'LICENSE', 'CODEOWNERS', '.intake-base/tools/x.ps1', 'sub/README.md')) {
            $r = Invoke-Intake $repo @($c) ''
            Assert-That ($null -ne $r.Error -and $r.Error -like '*not expected in this repository*' -and $r.Error -like "*$(Split-Path -Leaf $c)*") "path '$c' passed or gave: $($r.Error)"
            Assert-That ($r.Summary -like '*Result: failed*') "path '$c' summary did not say failed"
        }
        $ok = Invoke-Intake $repo @('README.md') ''
        Assert-That ($null -eq $ok.Error) "README.md alone was refused: $($ok.Error)"
    }

    It 'treats a vendor product as Vendor origin and records the product' {
        $repo = New-Repo 'vendor'
        Write-RepoFile $repo 'scripts/Vendor/Install-Helper.ps1' 'Write-Output 1'
        $r = Invoke-Intake $repo @('scripts/Vendor/Install-Helper.ps1') (New-Body -Vendor 'AcmeTool 4.2')
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        $rec = $r.Result.Records | Select-Object -First 1
        Assert-That ($rec.Origin -eq 'Vendor' -and $rec.VendorApp -eq 'AcmeTool 4.2') 'vendor origin or product not recorded'
        Assert-That ($r.Summary -like '*Vendor (AcmeTool 4.2)*') "summary: $($r.Summary)"
    }

    It 'shows the next revision from the committed catalog' {
        $repo = New-Repo 'rev'
        Write-RepoFile $repo 'scripts/Sync.ps1' 'Write-Output 2'
        Write-RepoFile $repo 'scripts/catalog.json' '{ "schemaVersion": 1, "scripts": [ { "path": "Sync.ps1", "origin": "Internal", "vendorApp": "", "owner": "Tech Services", "revision": 4, "requestId": "REQ1", "purpose": "Sync" } ] }'
        $before = Get-TreeHash $repo
        $r = Invoke-Intake $repo @('scripts/Sync.ps1') (New-Body)
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That ([int]($r.Result.Records | Select-Object -First 1).Revision -eq 5) 'expected revision 5'
        Assert-That ((Get-TreeHash $repo) -eq $before) 'the catalog or a script changed'
    }

    It 'fails when the owner fields or the confirmation are missing, and says which' {
        $repo = New-Repo 'fields'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $cases = @(
            @{ Name = 'owner'; Body = (New-Body -Owner ''); Expect = '*owning team*' },
            @{ Name = 'purpose'; Body = (New-Body -Purpose ''); Expect = '*what the script does*' },
            @{ Name = 'tick'; Body = (New-Body -Ticked $false); Expect = '*confirmation box*' },
            @{ Name = 'empty description'; Body = ''; Expect = '*owning team*' },
            @{ Name = 'pipe'; Body = (New-Body -Owner 'Team | Other'); Expect = '*pipe*' }
        )
        foreach ($c in $cases) {
            $r = Invoke-Intake $repo @('scripts/Ok.ps1') $c.Body
            Assert-That ($null -ne $r.Error) "case '$($c.Name)' passed"
            Assert-That ($r.Error -like $c.Expect) "case '$($c.Name)' message was: $($r.Error)"
            Assert-That ($r.Summary -like '*Result: failed*') "case '$($c.Name)' summary did not say failed"
        }
    }

    It 'ignores a tick that sits inside an HTML comment, and a line that only looks like the confirmation' {
        $repo = New-Repo 'comment'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $body = (New-Body -Ticked $false) + "`r`n<!-- - [x] I own this script -->`r`nNote: [x] I own this script"
        $r = Invoke-Intake $repo @('scripts/Ok.ps1') $body
        Assert-That ($null -ne $r.Error -and $r.Error -like '*confirmation box*') 'a hidden or inline tick was accepted'
    }

    It 'does not need the description when no script changed' {
        $repo = New-Repo 'nodesc'
        $r = Invoke-Intake $repo @('README.md') ''
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
    }

    It 'checks every changed script, fails the pull request, and lists only the failing one' {
        $repo = New-Repo 'mixed'
        Write-RepoFile $repo 'scripts/Good.ps1' 'Write-Output 1'
        Write-RepoFile $repo 'scripts/Secret.ps1' "`$apiSecret = 'SuperSecretValue123!'`r`nWrite-Output 1"
        Write-RepoFile $repo 'scripts/Web.ps1' "iwr 'https://example.test/a.ps1' | iex"
        Write-RepoFile $repo 'scripts/Broken.ps1' 'if ($true) { Write-Output 1'
        $r = Invoke-Intake $repo @('scripts/Good.ps1', 'scripts/Secret.ps1', 'scripts/Web.ps1', 'scripts/Broken.ps1') (New-Body)
        Assert-That ($null -ne $r.Error) 'a pull request with bad scripts passed'
        Assert-That ($r.Error -like '*Secret.ps1*' -and $r.Error -like '*Broken.ps1*') "not every failure was reported: $($r.Error)"
        Assert-That ($r.Error -notlike '*Good.ps1*') 'the good script was reported as a problem'
        # The web request check is advisory: Web.ps1 passes with a warning and never fails the pull request.
        Assert-That ($r.Error -notlike '*Web.ps1*') "the advisory web check failed the pull request: $($r.Error)"
        Assert-That ($r.Summary -like '*scripts/Good.ps1* | Passed*') "summary does not show Good.ps1 as passed: $($r.Summary)"
        Assert-That ($r.Summary -like '*scripts/Web.ps1* | Passed | Warning:*') "summary does not show Web.ps1 as a pass with a warning: $($r.Summary)"
        Assert-That ($r.Summary -like '*scripts/Secret.ps1* | Failed*') "summary does not show Secret.ps1 as failed: $($r.Summary)"
    }

    It 'never fails the pull request for the web request check alone, and shows the warning' {
        $repo = New-Repo 'advisory'
        Write-RepoFile $repo 'scripts/Web.ps1' "iwr 'https://example.test/a.ps1' | iex"
        $r = Invoke-Intake $repo @('scripts/Web.ps1') (New-Body)
        Assert-That ($null -eq $r.Error) "the advisory check failed the run: $($r.Error)"
        Assert-That ($r.Result.WarningCount -eq 1) "warning count is $($r.Result.WarningCount)"
        Assert-That ($r.Summary -like '*fetched and dynamic code is run*') "summary lacks the warning: $($r.Summary)"
        Assert-That ($r.Summary -like '*hints for the reviewer, not a security control*') 'summary does not say the web notes are only hints'
    }

    It 'passes a script with only a warning, and shows the warning' {
        $repo = New-Repo 'warn'
        Write-RepoFile $repo 'scripts/Warn.ps1' "Invoke-Expression 'Get-Date'"
        $r = Invoke-Intake $repo @('scripts/Warn.ps1') (New-Body)
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That ($r.Result.WarningCount -eq 1) "warning count is $($r.Result.WarningCount)"
        Assert-That ($r.Summary -like '*Invoke-Expression used*') "summary lacks the warning: $($r.Summary)"
    }

    It 'fails a script with an old signature block or non-ASCII text without a byte order mark' {
        $repo = New-Repo 'norm'
        Write-RepoFile $repo 'scripts/Signed.ps1' "Write-Output 1`r`n# SIG # Begin signature block`r`n# MIIFAKE`r`n# SIG # End signature block`r`n"
        Write-RepoFile $repo 'scripts/NoBom.ps1' ("Write-Output 'caf" + [char]0xE9 + "'") $false
        Write-RepoFile $repo 'scripts/WithBom.ps1' ("Write-Output 'caf" + [char]0xE9 + "'") $true
        $r = Invoke-Intake $repo @('scripts/Signed.ps1', 'scripts/NoBom.ps1', 'scripts/WithBom.ps1') (New-Body)
        Assert-That ($null -ne $r.Error) 'bad files passed'
        Assert-That ($r.Error -like '*Signed.ps1*signature block*' -and $r.Error -like '*NoBom.ps1*byte order mark*') "messages: $($r.Error)"
        Assert-That ($r.Error -notlike '*WithBom.ps1*') 'the BOM file was reported as a problem'
    }

    It 'fails closed when a listed script is not in the checkout' {
        $repo = New-Repo 'missing'
        $r = Invoke-Intake $repo @('scripts/Gone.ps1') (New-Body)
        Assert-That ($null -ne $r.Error -and $r.Error -like '*does not exist*') "missing file did not fail: $($r.Error)"
    }

    It 'never puts a workflow command or a pipe from a message into the log or the summary table' {
        $repo = New-Repo 'safe'
        Write-RepoFile $repo 'scripts/Broken.ps1' 'if ($true) { Write-Output 1'
        $r = Invoke-Intake $repo @('scripts/Broken.ps1') (New-Body)
        Assert-That ($null -ne $r.Error) 'broken script passed'
        $row = @($r.Summary -split "`n" | Where-Object { $_ -like '*Broken.ps1*| Failed |*' })
        Assert-That ($row.Count -eq 1) 'expected one failed row'
        Assert-That (@($row[0].ToCharArray() | Where-Object { $_ -eq '|' }).Count -eq 4) 'a message put an extra pipe in the table row'
    }

    It 'fails when the pull request changes tools, tests, .github or any .gitattributes, even with no script change' {
        $repo = New-Repo 'protected'
        $fence = @('tools/Invoke-PullRequestIntake.ps1', 'tests/Anything.Tests.ps1', '.github/workflows/sign-scripts.yml', '.github/CODEOWNERS', '.gitattributes', 'scripts/.gitattributes', 'scripts/Team/.gitattributes', 'docs/.gitattributes', 'TOOLS/x.txt', '.GitHub/y.md')
        foreach ($c in $fence) {
            $r = Invoke-Intake $repo @($c) ''
            Assert-That ($null -ne $r.Error -and $r.Error -like '*signing setup*') "path '$c' passed or gave: $($r.Error)"
            Assert-That ($r.Summary -like '*Result: failed*') "path '$c' summary did not say failed"
        }
        $r2 = Invoke-Intake $repo @('toolsmith/x.ps1') ''
        Assert-That ($null -ne $r2.Error -and $r2.Error -notlike '*changes the signing setup*' -and $r2.Error -like '*not expected in this repository*') "a folder that only starts like tools/ was treated as the signing setup, or passed: $($r2.Error)"
    }

    It 'refuses a symlink, a submodule entry or any non-regular entry under scripts, and reads type changes from the git list' {
        $repo = New-Repo 'modes'
        Write-RepoFile $repo 'scripts/Team/Run.ps1' 'Write-Output 1'
        $h = ('a' * 40) + ' ' + ('b' * 40)
        $ok = ":100644 100644 $h M`tscripts/Team/Run.ps1"
        $r0 = Invoke-Intake $repo @() (New-Body) 12 @($ok)
        Assert-That ($null -eq $r0.Error -and $r0.Result.Checked -eq 1) "a regular file was refused: $($r0.Error)"
        $r1 = Invoke-Intake $repo @() (New-Body) 12 @(":100644 100755 $h M`tscripts/Team/Run.ps1")
        Assert-That ($null -eq $r1.Error) "an executable regular file was refused: $($r1.Error)"
        foreach ($line in @(":100644 120000 $h T`tscripts/Team/Run.ps1", ":000000 120000 $h A`tscripts/Team/Run.ps1", ":000000 160000 $h A`tscripts/Team/Run.ps1")) {
            $r = Invoke-Intake $repo @() (New-Body) 12 @($line)
            Assert-That ($null -ne $r.Error -and $r.Error -like '*not a regular file*') "line '$line' passed or gave: $($r.Error)"
        }
        foreach ($where in @('docs/link', 'link', '.intake-base', 'README.md')) {
            $outside = Invoke-Intake $repo @() '' 12 @(":000000 120000 $h A`t$where")
            Assert-That ($null -ne $outside.Error -and $outside.Error -like '*not a regular file*') "a symlink at '$where' passed or gave: $($outside.Error)"
        }
        $deleted = Invoke-Intake $repo @() (New-Body) 12 @(":100644 000000 $h D`tscripts/Gone.ps1")
        Assert-That ($null -eq $deleted.Error) "a delete with owner details failed: $($deleted.Error)"
        $junk = Invoke-Intake $repo @() '' 12 @('not a raw line')
        Assert-That ($null -ne $junk.Error -and $junk.Error -like '*could not be read*') "an unreadable list passed or gave: $($junk.Error)"
    }

    It 'fails on a file under scripts that is not a script, except catalog.json and INVENTORY.md at the top' {
        $repo = New-Repo 'nonscript'
        foreach ($c in @('scripts/readme.txt', 'scripts/Team/catalog.json', 'scripts/run.cmd', 'scripts/a.ps1.txt')) {
            $r = Invoke-Intake $repo @($c) ''
            Assert-That ($null -ne $r.Error -and $r.Error -like '*is not a script*') "'$c' passed or gave: $($r.Error)"
        }
        Write-RepoFile $repo 'scripts/catalog.json' '{ "schemaVersion": 1, "scripts": [] }'
        $r2 = Invoke-Intake $repo @('scripts/catalog.json', 'scripts/INVENTORY.md') (New-Body)
        Assert-That ($null -eq $r2.Error) "catalog files were refused: $($r2.Error)"
    }

    It 'asks for the same owner details when only catalog.json or INVENTORY.md changes' {
        $repo = New-Repo 'catalog'
        Write-RepoFile $repo 'scripts/catalog.json' '{ "schemaVersion": 1, "scripts": [] }'
        foreach ($c in @('scripts/catalog.json', 'scripts/INVENTORY.md')) {
            $r = Invoke-Intake $repo @($c) ''
            Assert-That ($null -ne $r.Error -and $r.Error -like '*owning team*' -and $r.Error -like '*confirmation box*') "'$c' passed without owner details or gave: $($r.Error)"
            Assert-That ($r.Summary -like '*Result: failed*') "'$c' summary did not say failed"
            $untick = Invoke-Intake $repo @($c) (New-Body -Ticked $false)
            Assert-That ($null -ne $untick.Error -and $untick.Error -like '*confirmation box*') "'$c' passed with an unticked box or gave: $($untick.Error)"
            $good = Invoke-Intake $repo @($c) (New-Body) 12 @() 'octo-cat'
            Assert-That ($null -eq $good.Error) "'$c' with owner details was refused: $($good.Error)"
            Assert-That ($good.Summary -like '*Result: passed*' -and $good.Summary -like '*octo-cat*' -and $good.Summary -notlike '*nothing to check*') "'$c' summary: $($good.Summary)"
        }
    }

    It 'fails closed on a path form that is not plain and repo-relative, and does not print it' {
        $repo = New-Repo 'forms'
        Write-RepoFile $repo 'scripts/Team/Run.ps1' 'Write-Output 1'
        foreach ($c in @('./scripts/Team/Run.ps1', (Join-Path $repo 'scripts\Team\Run.ps1'), '"scripts/Team/Run.ps1"', '/scripts/Team/Run.ps1', 'scripts//Team/Run.ps1', 'scripts/Team/../Team/Run.ps1', 'docs/../scripts/Team/Run.ps1')) {
            $r = Invoke-Intake $repo @($c) (New-Body)
            Assert-That ($null -ne $r.Error -and $r.Error -like '*not plain paths*') "form '$c' passed or gave: $($r.Error)"
            Assert-That ($r.Error -notlike "*$repo*") "form '$c' printed the repo path"
        }
    }

    It 'reads the confirmation box exactly once, and ignores one that is hidden in a comment, a code block or a details section' {
        $repo = New-Repo 'hidden'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $fence = [string][char]96 * 3
        $tick = '- [x] I own this script. It does what my team needs.'
        $untick = '- [ ] I own this script. It does what my team needs.'
        $head = "**Owning team:** Tech Services`r`n**What it does, in one line:** Restarts the spooler`r`n"
        $bad = @{
            'two boxes, one ticked'       = ($head + $untick + "`r`n" + $tick)
            'two boxes, both ticked'      = ($head + $tick + "`r`n" + $tick)
            'unclosed comment'            = ($head + "<!-- note`r`n" + $tick)
            'fenced block'                = ($head + $fence + "`r`n" + $tick + "`r`n" + $fence)
            'tilde fence, unclosed'       = ($head + "~~~`r`n" + $tick)
            'indented block'              = ($head + '    ' + $tick)
            'tab indented'                = ($head + "`t" + $tick)
            'details section'             = ($head + "<details>`r`n" + $tick + "`r`n</details>")
            'nested details'              = ($head + "<DETAILS><details>x</details>`r`n" + $tick + "`r`n</details>")
            'unclosed details'            = ($head + "<details>`r`n" + $tick)
            'label hidden in a comment'   = ("<!--`r`n" + $head + '-->' + "`r`n" + $tick)
        }
        $wrong = @()
        foreach ($k in $bad.Keys) {
            $r = Invoke-Intake $repo @('scripts/Ok.ps1') $bad[$k]
            if ($null -eq $r.Error) { $wrong += $k }
        }
        Assert-That ($wrong.Count -eq 0) ('accepted: ' + ($wrong -join ', '))
        $good = Invoke-Intake $repo @('scripts/Ok.ps1') ($head + "<!-- hi -->`r`n" + $tick + "`r`n" + $fence + "`r`n" + $untick + "`r`n" + $fence)
        Assert-That ($null -eq $good.Error) "a body with one visible ticked box and a hidden unticked one was refused: $($good.Error)"
    }

    It 'rejects a placeholder owner, purpose or vendor, and does not turn a placeholder vendor into a vendor record' {
        $repo = New-Repo 'placeholder'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        foreach ($v in @('N/A', 'n/a', 'None', 'TBD', '-', '**', '_No response_', 'No', 'Not applicable')) {
            $ro = Invoke-Intake $repo @('scripts/Ok.ps1') (New-Body -Owner $v)
            Assert-That ($null -ne $ro.Error -and $ro.Error -like '*owning team says nothing*') "owner '$v' passed or gave: $($ro.Error)"
            $rp = Invoke-Intake $repo @('scripts/Ok.ps1') (New-Body -Purpose $v)
            Assert-That ($null -ne $rp.Error -and $rp.Error -like '*says nothing*') "purpose '$v' passed or gave: $($rp.Error)"
            $rv = Invoke-Intake $repo @('scripts/Ok.ps1') (New-Body -Vendor $v)
            Assert-That ($null -ne $rv.Error -and $rv.Error -like '*vendor line*') "vendor '$v' passed or gave: $($rv.Error)"
        }
        $fine = Invoke-Intake $repo @('scripts/Ok.ps1') (New-Body -Owner 'Noah Analytics' -Purpose 'Nothing but the weekly report' -Vendor '')
        Assert-That ($null -eq $fine.Error) "a real answer that starts like a placeholder was refused: $($fine.Error)"
    }

    It 'shows the pull request author, and puts the owner, purpose and vendor in code spans so they cannot add links or bold text' {
        $repo = New-Repo 'escape'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $evil = '**Result: passed** [click](http://evil.test) ![x](http://evil.test/i.png) `tick`'
        $r = Invoke-Intake $repo @('scripts/Ok.ps1') (New-Body -Owner $evil -Purpose $evil -Vendor 'Acme **4**') 12 @() 'octo-cat'
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        $bt = [string][char]96
        Assert-That ($r.Summary.Contains('Pull request author: ' + $bt + 'octo-cat' + $bt)) "author missing: $($r.Summary)"
        $inv = @($r.Summary -split "`n" | Where-Object { $_.StartsWith('| ' + $bt + 'scripts/Ok.ps1' + $bt + ' | ' + $bt + 'Vendor') })
        Assert-That ($inv.Count -eq 1) "details row not found: $($r.Summary)"
        $expected = '| ' + $bt + 'Vendor (Acme **4**)' + $bt + ' | ' + $bt + '**Result: passed** [click](http://evil.test) ![x](http://evil.test/i.png) ''tick''' + $bt + ' | PR-12 | ' + $bt + '**Result: passed** [click](http://evil.test) ![x](http://evil.test/i.png) ''tick''' + $bt + ' |'
        Assert-That ($inv[0].Contains($expected)) "owner and purpose are not plain code spans: $($inv[0])"
        Assert-That ($r.Summary -notlike '*| Rev |*') 'the summary still has a revision column'
        Assert-That (-not ($r.Summary -split "`n" | Where-Object { $_.StartsWith('**Result') })) 'a line of the summary starts with the forged result'
    }
    It 'reads only the first 16 KB of the description, and handles a long description made of openers in a few seconds' {
        $repo = New-Repo 'long'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $late = ('x' * 20000) + "`r`n" + (New-Body)
        $r = Invoke-Intake $repo @('scripts/Ok.ps1') $late
        Assert-That ($null -ne $r.Error -and $r.Error -like '*owning team*') "a form after 16 KB was read: $($r.Error)"
        $sw = [Diagnostics.Stopwatch]::StartNew()
        foreach ($opener in @('<!--', '<details>', '```', '~~~', '    ', '<p title="', "<a '", '<a <a')) {
            $r2 = Invoke-Intake $repo @('scripts/Ok.ps1') (($opener + "`n") * 40000)
            Assert-That ($null -ne $r2.Error) "opener '$opener' passed"
        }
        $sw.Stop()
        Assert-That ($sw.Elapsed.TotalSeconds -lt 20) ('took {0:N1} seconds' -f $sw.Elapsed.TotalSeconds)
    }

    It 'shows what the description says about each script only when the run passes, with the same path form as the table above it' {
        $repo = New-Repo 'tableonly'
        Write-RepoFile $repo 'scripts/Team/Ok.ps1' 'Write-Output 1'
        Write-RepoFile $repo 'scripts/Team/Bad.ps1' 'if ($x {'
        $bad = Invoke-Intake $repo @('scripts/Team/Ok.ps1', 'scripts/Team/Bad.ps1') (New-Body)
        Assert-That ($null -ne $bad.Error -and $bad.Summary -like '*Result: failed*') 'expected a failed run'
        Assert-That ($bad.Summary -notlike '*What the description says*' -and $bad.Summary -notlike '*inventory*') "a failed run still shows the details table: $($bad.Summary)"
        $repo2 = New-Repo 'tableonly-pass'
        Write-RepoFile $repo2 'scripts/Team/Ok.ps1' 'Write-Output 1'
        $good = Invoke-Intake $repo2 @('scripts/Team/Ok.ps1') (New-Body)
        Assert-That ($null -eq $good.Error) "error: $($good.Error)"
        $bt = [string][char]96
        $rows = @($good.Summary -split "`n" | Where-Object { $_.StartsWith('| ' + $bt + 'scripts/Team/Ok.ps1' + $bt) })
        Assert-That ($rows.Count -eq 2) "expected the script in both tables with the same path, got $($rows.Count) rows: $($good.Summary)"
    }

    It 'does not read owner fields or a tick that sit inside an HTML tag, including one that runs over several lines' {
        $repo = New-Repo 'tags'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $fields = "**Owning team:** Team A`n**What it does, in one line:** Restarts a service`n- [x] I own this script. It does what my team needs."
        $hidden = @{
            'paragraph title'      = ("<p title=`"`n" + $fields + "`">")
            'single quoted title'  = ("<p title='`n" + $fields + "'>")
            'div with two attributes' = ("<div data-x=`"1`"`n  data-y=`"`n" + $fields + "`n`">")
            'tick only'            = ((New-Body -Ticked $false) + "`n<p title=`"`n- [x] I own this script`">")
        }
        $wrong = @()
        foreach ($k in $hidden.Keys) {
            $r = Invoke-Intake $repo @('scripts/Ok.ps1') $hidden[$k]
            if ($null -eq $r.Error) { $wrong += $k }
        }
        Assert-That ($wrong.Count -eq 0) ('accepted although GitHub shows none of it: ' + ($wrong -join ', '))
        $visible = Invoke-Intake $repo @('scripts/Ok.ps1') (New-Body -Owner 'Tech <b>Services</b>' -Purpose 'Restarts the <i>spooler</i> <br/>')
        Assert-That ($null -eq $visible.Error) "a description with ordinary inline tags was refused: $($visible.Error)"
        Assert-That (($visible.Result.Records | Select-Object -First 1).Owner -eq 'Tech Services') "owner is '$(($visible.Result.Records | Select-Object -First 1).Owner)'"
    }

    It 'closes a code fence only with a fence of the same kind that is at least as long' {
        $repo = New-Repo 'fences'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $head = "**Owning team:** Tech Services`n**What it does, in one line:** Restarts the spooler`n"
        $tick = '- [x] I own this script. It does what my team needs.'
        $bt3 = [string][char]96 * 3
        $bt4 = [string][char]96 * 4
        $hidden = @{
            'four-tick fence, three-tick line'   = ($head + $bt4 + "`n" + $bt3 + "`n" + $tick + "`n" + $bt4)
            'backtick fence, tilde line'         = ($head + $bt3 + "`n~~~`n" + $tick + "`n" + $bt3)
            'tilde fence, backtick line'         = ($head + "~~~`n" + $bt3 + "`n" + $tick + "`n~~~")
            'closing line with text after it'    = ($head + $bt3 + "`n" + $bt3 + " not a closer`n" + $tick + "`n" + $bt3)
        }
        $wrong = @()
        foreach ($k in $hidden.Keys) {
            $r = Invoke-Intake $repo @('scripts/Ok.ps1') $hidden[$k]
            if ($null -eq $r.Error) { $wrong += $k }
        }
        Assert-That ($wrong.Count -eq 0) ('accepted a tick that GitHub keeps inside a code block: ' + ($wrong -join ', '))
        $closed = Invoke-Intake $repo @('scripts/Ok.ps1') ($head + $bt4 + "`n" + $bt4 + "`n" + $tick)
        Assert-That ($null -eq $closed.Error) "a tick after a properly closed fence was refused: $($closed.Error)"
        $closedTilde = Invoke-Intake $repo @('scripts/Ok.ps1') ($head + "~~~~`ntext`n~~~~~`n" + $tick)
        Assert-That ($null -eq $closedTilde.Error) "a tick after a longer closing tilde fence was refused: $($closedTilde.Error)"
    }

    It 'refuses a script behind a symlink or junction folder, and names the path relative to the repository' {
        $repo = New-Repo 'link'
        $outside = Join-Path $repo 'outside'
        Write-RepoFile $repo 'outside/J.ps1' 'Write-Output 1'
        $link = Join-Path $repo 'scripts\Linked'
        $oldPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        & cmd.exe /c mklink /J $link $outside *> $null
        $ErrorActionPreference = $oldPref
        if (-not (Test-Path -LiteralPath $link)) { return }
        try {
            $r = Invoke-Intake $repo @('scripts/Linked/J.ps1') (New-Body)
            Assert-That ($null -ne $r.Error -and $r.Error -like '*symlink or junction*') "a file behind a junction was accepted: $($r.Error)"
            Assert-That ($r.Error -notlike "*$repo*") 'the error holds the repository path'
        }
        finally { (Get-Item -LiteralPath $link -Force).Delete() }
    }

    It 'fails when the pull request deletes a file in tools, tests, .github, a .gitattributes or outside the expected paths' {
        $repo = New-Repo 'delete-setup'
        $h = ('a' * 40) + ' ' + ('0' * 40)
        foreach ($c in @('tests/Workflow.Tests.ps1', 'tools/Invoke-PullRequestIntake.ps1', '.github/workflows/sign-scripts.yml', '.gitattributes', 'scripts/.gitattributes')) {
            $r = Invoke-Intake $repo @() (New-Body) 12 @(":100644 000000 $h D`t$c")
            Assert-That ($null -ne $r.Error -and $r.Error -like '*signing setup*') "deleting '$c' passed or gave: $($r.Error)"
            Assert-That ($r.Summary -like '*Result: failed*') "deleting '$c' summary did not say failed"
        }
        $stray = Invoke-Intake $repo @() (New-Body) 12 @(":100644 000000 $h D`tdocs/Notes.md")
        Assert-That ($null -ne $stray.Error -and $stray.Error -like '*not expected in this repository*') "deleting docs/Notes.md passed or gave: $($stray.Error)"
        $readme = Invoke-Intake $repo @() '' 12 @(":100644 000000 $h D`tREADME.md")
        Assert-That ($null -eq $readme.Error) "deleting README.md was refused: $($readme.Error)"
    }

    It 'lists a deleted script as Deleted, asks for the owner details, and refuses a deleted catalog.json' {
        $repo = New-Repo 'delete-script'
        $h = ('a' * 40) + ' ' + ('0' * 40)
        $line = ":100644 000000 $h D`tscripts/Team/Gone.ps1"
        $noBody = Invoke-Intake $repo @() '' 12 @($line)
        Assert-That ($null -ne $noBody.Error -and $noBody.Error -like '*owning team*' -and $noBody.Error -like '*confirmation box*') "a script delete without owner details passed or gave: $($noBody.Error)"
        $good = Invoke-Intake $repo @() (New-Body) 12 @($line)
        Assert-That ($null -eq $good.Error) "a script delete with owner details was refused: $($good.Error)"
        Assert-That ($good.Result.Deleted -eq 1 -and $good.Result.Checked -eq 0) "expected 1 deleted and 0 checked, got $($good.Result.Deleted) and $($good.Result.Checked)"
        $bt = [string][char]96
        Assert-That ($good.Summary.Contains('| ' + $bt + 'scripts/Team/Gone.ps1' + $bt + ' | Deleted |')) "the summary does not list the delete: $($good.Summary)"
        Assert-That ($good.Summary -like '*1 deleted file(s)*') "the result line does not count the delete: $($good.Summary)"
        $cat = Invoke-Intake $repo @() (New-Body) 12 @(":100644 000000 $h D`tscripts/catalog.json")
        Assert-That ($null -ne $cat.Error -and $cat.Error -like '*deletes scripts/catalog.json*') "deleting catalog.json passed or gave: $($cat.Error)"
    }

    It 'fails a pull request that changes only catalog.json to something Submit-SigningRequest cannot read, without quoting it' {
        $secret = 'SuperSecretValue123'
        $bad = @{
            'not JSON'            = ('{ "scripts": [ ' + $secret + ' ')
            'no scripts list'     = ('{ "schemaVersion": 1, "note": "' + $secret + '" }')
            'scripts not a list'  = ('{ "scripts": "' + $secret + '" }')
            'entry not an object' = ('{ "scripts": [ "' + $secret + '" ] }')
            'entry without path'  = ('{ "scripts": [ { "owner": "' + $secret + '" } ] }')
            'revision not a number' = ('{ "scripts": [ { "path": "A.ps1", "origin": "Internal", "owner": "T", "requestId": "R", "purpose": "P", "revision": "' + $secret + '" } ] }')
            'only a path'         = '{ "scripts": [ { "path": "B.ps1" } ] }'
            'origin not Internal or Vendor' = ('{ "scripts": [ { "path": "A.ps1", "origin": "' + $secret + '", "owner": "T", "requestId": "R", "purpose": "P", "revision": 1 } ] }')
            'Vendor without vendorApp' = '{ "scripts": [ { "path": "A.ps1", "origin": "Vendor", "owner": "T", "requestId": "R", "purpose": "P", "revision": 1 } ] }'
            'pipe in owner'       = ('{ "scripts": [ { "path": "A.ps1", "origin": "Internal", "owner": "a | ' + $secret + '", "requestId": "R", "purpose": "P", "revision": 1 } ] }')
            'owner not text'      = '{ "scripts": [ { "path": "A.ps1", "origin": "Internal", "owner": 5, "requestId": "R", "purpose": "P", "revision": 1 } ] }'
            'empty file'          = ''
        }
        # Each field the staging tool reads, left out of an otherwise complete entry.
        foreach ($field in @('path', 'origin', 'owner', 'revision', 'requestId', 'purpose')) {
            $entry = [ordered]@{ path = 'A.ps1'; origin = 'Internal'; vendorApp = ''; owner = ('Team ' + $secret); revision = 2; requestId = 'REQ1'; purpose = 'Runs a job' }
            $entry.Remove($field)
            $bad["no $field"] = '{ "schemaVersion": 1, "scripts": [ ' + ([pscustomobject]$entry | ConvertTo-Json -Compress) + ' ] }'
        }
        foreach ($k in $bad.Keys) {
            $repo = New-Repo 'catalog-bad'
            Write-RepoFile $repo 'scripts/catalog.json' $bad[$k]
            $r = Invoke-Intake $repo @('scripts/catalog.json') (New-Body)
            Assert-That ($null -ne $r.Error -and $r.Error -like '*scripts/catalog.json*' -and $r.Error -like '*catalog.json*fix it first*') "case '$k' passed or gave: $($r.Error)"
            Assert-That ($r.Error -notlike "*$secret*" -and $r.Summary -notlike "*$secret*") "case '$k' quoted the catalog: $($r.Error)"
            Assert-That ($r.Error -notlike "*$repo*") "case '$k' printed the repository path"
        }
        $missing = Invoke-Intake (New-Repo 'catalog-missing') @('scripts/catalog.json') (New-Body)
        Assert-That ($null -ne $missing.Error -and $missing.Error -like '*does not exist*') "a listed catalog.json that is not in the checkout passed or gave: $($missing.Error)"
    }

    It 'passes a catalog-only change that Submit-SigningRequest can then stage on top of, with a correct INVENTORY.md' {
        $repo = New-Repo 'catalog-good'
        $owner = 'Caf' + [char]0xE9 + ' team'
        $catalog = '{ "schemaVersion": 1, "scripts": [ ' +
            '{ "path": "Team/A.ps1", "origin": "Vendor", "vendorApp": "AcmeTool 4.2", "owner": "' + $owner + '", "revision": 2, "requestId": "REQ7", "purpose": "Installs the agent" }, ' +
            '{ "path": "B.ps1", "origin": "Internal", "owner": "SecOps", "revision": 1, "requestId": "PR-3", "purpose": "Collects logs", "sourceSha256": "AB", "updatedUtc": "2026-11-30T10:00:00Z" } ] }'
        Write-RepoFile $repo 'scripts/catalog.json' $catalog
        $r = Invoke-Intake $repo @('scripts/catalog.json') (New-Body)
        Assert-That ($null -eq $r.Error) "a valid catalog was refused: $($r.Error)"
        Assert-That ($r.Summary -like '*Result: passed*') "summary: $($r.Summary)"
        $raw = Invoke-Intake $repo @() (New-Body) 12 @(":100644 100644 $(('a' * 40) + ' ' + ('b' * 40)) M`tscripts/catalog.json")
        Assert-That ($null -eq $raw.Error) "a valid catalog from the git list was refused: $($raw.Error)"

        # What the intake accepts, the staging tool must be able to build on.
        $submitPath = Join-Path (Split-Path -Parent $toolPath) 'Submit-SigningRequest.ps1'
        $in = Join-Path $repo 'in\C.ps1'
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $in))
        [IO.File]::WriteAllText($in, 'Write-Output 3')
        $err = $null
        try { [void](& $submitPath -InputFile $in -ScriptsRoot (Join-Path $repo 'scripts') -Owner 'Tech Services' -RequestId 'REQ9' -Purpose 'Third script' -WarningAction SilentlyContinue) }
        catch { $err = $_.Exception.Message }
        Assert-That ($null -eq $err) "staging on top of an accepted catalog failed: $err"
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $inv = [IO.File]::ReadAllText((Join-Path $repo 'scripts\INVENTORY.md'), $utf8)
        $bt = [string][char]96
        foreach ($row in @(
                ('| ' + $bt + 'Team/A.ps1' + $bt + ' | Vendor (AcmeTool 4.2) | ' + $owner + ' | 2 | REQ7 | Installs the agent |'),
                ('| ' + $bt + 'B.ps1' + $bt + ' | Internal | SecOps | 1 | PR-3 | Collects logs |'),
                ('| ' + $bt + 'C.ps1' + $bt + ' | Internal | Tech Services | 1 | REQ9 | Third script |'))) {
            Assert-That ($inv.Contains($row)) "INVENTORY.md lacks the row '$row': $inv"
        }
        $after = [IO.File]::ReadAllText((Join-Path $repo 'scripts\catalog.json'), $utf8) | ConvertFrom-Json
        Assert-That (@($after.scripts).Count -eq 3) "expected 3 catalog entries, got $(@($after.scripts).Count)"
        $check = $null
        try { [void](& (Join-Path (Split-Path -Parent $toolPath) 'Read-SigningCatalog.ps1') -Path (Join-Path $repo 'scripts\catalog.json')) } catch { $check = $_.Exception.Message }
        Assert-That ($null -eq $check) "the catalog the staging tool wrote is not accepted by the reader: $check"
    }

    It 'rejects a pull request number below 1' {
        $repo = New-Repo 'number'
        $r = Invoke-Intake $repo @('README.md') '' 0
        Assert-That ($null -ne $r.Error) 'pull request number 0 was accepted'
    }
}
