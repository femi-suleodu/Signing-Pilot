# Tests for .github\workflows\sign-scripts.yml
#
# Written in the syntax subset that runs on Pester 3.4 and Pester 5: Describe/It, BeforeAll, and throw-based
# checks (Assert-That). These read the workflow as text and no runner is involved. They guard the settings
# that the intake check depends on, so that a later edit cannot drop one without a test failing. One test also
# runs the script text of the validation step against a throwaway folder (no tool, certificate or network is
# touched there). They do not prove the workflow works on a runner; that needs a real run.

Describe 'sign-scripts workflow' {

    BeforeAll {
        $root = Split-Path -Parent $PSScriptRoot
        $wf = [IO.File]::ReadAllText((Join-Path $root '.github\workflows\sign-scripts.yml'))

        function Assert-That {
            param([bool]$Condition, [string]$Message)
            if (-not $Condition) { throw $Message }
        }

        # The text of one top-level job: from "  name:" to the next job or the end.
        function Get-JobText {
            param([string]$Name)
            $m = [regex]::Match($wf, '(?ms)^  ' + [regex]::Escape($Name) + ':\r?\n(?<body>.*?)(?=^  [A-Za-z0-9_-]+:\r?\n|\z)')
            if (-not $m.Success) { throw "job $Name not found" }
            $m.Groups['body'].Value
        }

        # The script text of one step's "run: |" block, with the YAML indent removed.
        function Get-StepRun {
            param([string]$Name)
            $lines = $wf -split '\r?\n'
            $at = [array]::IndexOf($lines, "      - name: $Name")
            if ($at -lt 0) { throw "step $Name not found" }
            $i = $at + 1
            while ($i -lt $lines.Count -and $lines[$i] -ne '        run: |') { $i++ }
            $body = @()
            for ($j = $i + 1; $j -lt $lines.Count; $j++) {
                if ($lines[$j].Trim().Length -eq 0) { $body += ''; continue }
                if (-not $lines[$j].StartsWith('          ')) { break }
                $body += $lines[$j].Substring(10)
            }
            $body -join "`n"
        }

        $baseTemp = if ($env:PILOT_TEST_TEMP) { $env:PILOT_TEST_TEMP } else { [IO.Path]::GetTempPath() }
        $tmpRoot = Join-Path $baseTemp ('wf-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][IO.Directory]::CreateDirectory($tmpRoot)
    }

    AfterAll {
        if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'fails the validation step on a syntax error or bad XML without printing the file text or an absolute path' {
        $step = Get-StepRun 'Validate repository scripts and signing dry run'
        Assert-That ($step -match 'ParseFile') 'the validation step no longer parses the scripts'
        $secret = 'SuperSecretValue123'
        $cases = @(
            @{ File = 'scripts/Team/S.ps1'; Text = ('$x = 1 ' + $secret + '!'); Expect = '*Syntax error in scripts/Team/S.ps1 at line 1, column*' },
            @{ File = 'scripts/Team/T.ps1xml'; Text = ('<Types><' + $secret + '></Types>'); Expect = '*XML error in scripts/Team/T.ps1xml at line 1, position*' }
        )
        foreach ($c in $cases) {
            $fake = Join-Path $tmpRoot ('step-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
            $p = Join-Path $fake ($c.File -replace '/', '\')
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $p))
            [IO.File]::WriteAllText($p, $c.Text, (New-Object System.Text.UTF8Encoding($false)))
            $err = $null
            Push-Location -LiteralPath $fake
            try { & ([scriptblock]::Create($step)) | Out-Null } catch { $err = $_.Exception.Message } finally { Pop-Location }
            Assert-That ($null -ne $err) "the step passed $($c.File)"
            Assert-That ($err -like $c.Expect) "unexpected message for $($c.File): $err"
            Assert-That ($err -notlike "*$secret*") "the message for $($c.File) quotes the file text: $err"
            Assert-That ($err -notlike "*$fake*") "the message for $($c.File) holds an absolute path: $err"
        }
    }

    It 'runs the intake job from a second checkout of the base commit, not from the pull request copy' {
        $job = Get-JobText 'intake'
        Assert-That ($job -match 'ref: \$\{\{ github\.event\.pull_request\.base\.sha \}\}') 'the base commit is not checked out'
        Assert-That ($job -match 'path: \.intake-base') 'the base checkout is not in its own folder'
        Assert-That ($job -match '\.intake-base\\tools\\Invoke-PullRequestIntake\.ps1') 'the intake tool is not taken from the base checkout'
        Assert-That ($job -notmatch '(?m)^\s*\.\\tools\\') 'the intake job runs a tool from the pull request copy'
    }

    It 'lists changed files with their modes, keeps type changes and deletes, and turns renames off' {
        $job = Get-JobText 'intake'
        $gitLine = [regex]::Match($job, '(?m)^.*\$raw = @\(git .*$').Value
        Assert-That ($gitLine -match 'diff --raw') "the git call that lists the changed files is gone: $gitLine"
        Assert-That ($job -notmatch '--diff-filter') 'a diff filter drops some changes; deletes must stay in the list so a delete under tools, tests or .github is caught'
        Assert-That ($job -notmatch '--diff-filter=ACMR') 'the old filter that drops type changes is back'
        Assert-That ($job -match '--raw') 'file modes are not read, so a symlink would not be seen'
        Assert-That ($job -match '--no-renames') 'renames are not turned off'
        Assert-That ($job -match '-GitRawDiff') 'the raw list is not passed to the intake tool'
        Assert-That ($job -match '-PullRequestAuthor') 'the author is not passed to the intake tool'
    }

    It 'keeps the base checkout in a folder that the intake tool refuses as a changed path' {
        $job = Get-JobText 'intake'
        $folder = [regex]::Match($job, 'path: (?<p>\S+)').Groups['p'].Value
        Assert-That ($folder.Length -gt 0) 'no checkout folder found'
        $tool = Join-Path $root 'tools\Invoke-PullRequestIntake.ps1'
        $err = $null
        try { & $tool -RepoRoot $root -ChangedFile @("$folder/tools/Invoke-PullRequestIntake.ps1") -PullRequestNumber 1 -PullRequestBody '' | Out-Null } catch { $err = $_.Exception.Message }
        Assert-That ($null -ne $err -and $err -like '*not expected in this repository*') "a change under '$folder' was not refused: $err"
    }

    It 'reads the changed files with git under a stop-proof error setting, so output on stderr does not end the step' {
        $job = Get-JobText 'intake'
        $gitLine = [regex]::Match($job, '(?m)^.*\$raw = @\(git .*$').Value
        Assert-That ($gitLine.Length -gt 0) 'the git call that lists the changed files is gone'
        Assert-That ($gitLine -notmatch '2>') 'the git call redirects stderr, which Windows PowerShell 5.1 can turn into an error'
        Assert-That ($job -match "(?m)^\s*\`$ErrorActionPreference = 'Continue'\s*$") 'the git call does not run under ErrorActionPreference Continue'
        Assert-That ($job -match '\$gitExit = \$LASTEXITCODE') 'the exit code of git is not captured'
        Assert-That ($job -match "if \(\`$gitExit -ne 0\) \{ throw") 'a failing git call no longer fails the job'
    }

    It 'has one intake run per pull request, and a newer run cancels an older one' {
        $job = Get-JobText 'intake'
        Assert-That ($job -match 'group: intake-\$\{\{ github\.event\.pull_request\.number \}\}') 'no concurrency group per pull request'
        Assert-That ($job -match 'cancel-in-progress: true') 'an older run is not cancelled'
    }

    It 'passes the description and the author through the environment, never inside the command text' {
        $job = Get-JobText 'intake'
        $runBlock = [regex]::Match($job, '(?s)run: \|(?<r>.*)$').Groups['r'].Value
        Assert-That ($runBlock -notmatch '\$\{\{') 'a workflow expression sits inside a run block'
        Assert-That ($job -match 'PR_BODY: \$\{\{ github\.event\.pull_request\.body \}\}') 'the description is not passed through the environment'
    }

    It 'never uses the pull_request_target trigger and keeps tokens out of every checkout' {
        Assert-That ($wf -notmatch 'pull_request_target') 'pull_request_target is used'
        $checkouts = [regex]::Matches($wf, 'uses: actions/checkout@')
        $persist = [regex]::Matches($wf, 'persist-credentials: false')
        Assert-That ($checkouts.Count -eq $persist.Count) "$($checkouts.Count) checkouts but $($persist.Count) persist-credentials: false"
    }

    It 'checks every script under scripts before it signs, and signs only from main' {
        $job = Get-JobText 'sign'
        $checkAt = $job.IndexOf('Check every script under scripts before signing')
        $signAt = $job.IndexOf('Sign scripts with the throwaway certificate')
        Assert-That ($checkAt -ge 0 -and $signAt -ge 0 -and $checkAt -lt $signAt) 'the content check does not run before signing'
        Assert-That ($job -match 'Submit-SigningRequest\.ps1 -InPlace') 'the content check does not use the intake checks'
        Assert-That ($job -match "github\.ref == 'refs/heads/main'") 'signing is not limited to main'
        Assert-That ($job -notmatch "pull_request'") 'the sign job runs on pull requests'
    }

    It 'says in the file what closes the branch-copy gap, and does not claim the if alone does' {
        Assert-That ($wf -match 'Nothing inside a workflow file can prevent that') 'the comment on the branch-copy gap is gone'
        Assert-That ($wf -match 'environment limited to the main branch') 'the comment does not name the environment that closes the gap'
    }
}
