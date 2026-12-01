# Edge-case tests for tools\Invoke-PullRequestIntake.ps1, next to the main tests in
# Invoke-PullRequestIntake.Tests.ps1: odd confirmation-box forms, odd paths, many scripts, a run in a separate
# process (exit codes), secrets and absolute paths staying out of the log and the summary, and a few limits on
# time and on where the summary is written.
#
# Written in the syntax subset that runs on Pester 3.4 and Pester 5: Describe/It, BeforeAll/AfterAll,
# throw-based checks (Assert-That). No certificate, store, Git call or network is involved; every case builds
# a throwaway folder under $env:PILOT_TEST_TEMP (or the user temp folder) and removes it in AfterAll.

Describe 'Pull request intake: edge cases' {

    BeforeAll {
        $toolPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\Invoke-PullRequestIntake.ps1'
        $baseTemp = if ($env:PILOT_TEST_TEMP) { $env:PILOT_TEST_TEMP } else { [IO.Path]::GetTempPath() }
        $tmpRoot = Join-Path $baseTemp ('pr-edge-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][IO.Directory]::CreateDirectory($tmpRoot)
        $hostExe = (Get-Process -Id $PID).Path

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
            param([string]$Repo, [string]$Rel, [string]$Text)
            $p = Join-Path $Repo ($Rel -replace '/', '\')
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $p))
            [IO.File]::WriteAllText($p, $Text, (New-Object System.Text.UTF8Encoding($false)))
        }

        function New-Body {
            param([string]$Owner = 'Tech Services', [string]$Vendor = '', [string]$Purpose = 'Restarts the print spooler', [string]$Box = '- [x] I own this script. It does what my team needs.')
            @("**Owning team:** $Owner", '', "**Vendor product and version:** $Vendor", '', "**What it does, in one line:** $Purpose", '', $Box) -join "`r`n"
        }

        function Invoke-Intake {
            param([string]$Repo, [string[]]$Changed, [string]$Body, [int]$Number = 12, [string]$SummaryName = 'summary.md')
            $summary = Join-Path $Repo $SummaryName
            $r = @{ Result = $null; Error = $null; Summary = '' }
            try {
                $r.Result = @(& $toolPath -RepoRoot $Repo -ChangedFile $Changed -PullRequestNumber $Number -PullRequestBody $Body -SummaryPath $summary -WarningAction SilentlyContinue) | Select-Object -Last 1
            }
            catch { $r.Error = $_.Exception.Message }
            if (Test-Path -LiteralPath $summary) { $r.Summary = [IO.File]::ReadAllText($summary) }
            $r
        }
    }

    AfterAll {
        if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'reads the owner confirmation in the forms GitHub produces, and fails closed on forms it does not read' {
        $repo = New-Repo 'tick'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $accept = @('- [x] I own this script', '- [X] I own this script', '* [x] I own this script', '-   [x]   I OWN THIS SCRIPT')
        foreach ($b in $accept) {
            $r = Invoke-Intake $repo @('scripts/Ok.ps1') (New-Body -Box $b)
            Assert-That ($null -eq $r.Error) "tick form '$b' was refused: $($r.Error)"
        }
        $reject = @('- [ ] I own this script', '- [ x ] I own this script', '- [x]I own this script', '> - [x] I own this script', '+ [x] I own this script', ('- [x]' + [char]0xA0 + 'I own this script'), '')
        foreach ($b in $reject) {
            $r = Invoke-Intake $repo @('scripts/Ok.ps1') (New-Body -Box $b)
            Assert-That ($null -ne $r.Error -and $r.Error -like '*confirmation box*') "tick form '$b' was accepted or gave the wrong message: $($r.Error)"
        }
    }

    It 'fails with a clear message when the description is missing, empty or null' {
        $repo = New-Repo 'nobody'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        foreach ($b in @($null, '', '   ', "`r`n`r`n")) {
            $r = Invoke-Intake $repo @('scripts/Ok.ps1') $b
            Assert-That ($null -ne $r.Error -and $r.Error -like '*owning team*' -and $r.Error -like '*confirmation box*') "body '$b' gave: $($r.Error)"
        }
    }

    It 'reports a label whose answer is on the next line, a label without bold, or a bulleted label, as missing' {
        $repo = New-Repo 'labels'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $tail = "`r`n**What it does, in one line:** x`r`n- [x] I own this script"
        $bodies = @("**Owning team:**`r`nTechSvc$tail", "**Owning team**: TechSvc$tail", "- **Owning team:** TechSvc$tail", "> **Owning team:** TechSvc$tail", "**Owning team:** <!-- fill in -->$tail")
        foreach ($b in $bodies) {
            $r = Invoke-Intake $repo @('scripts/Ok.ps1') $b
            Assert-That ($null -ne $r.Error -and $r.Error -like '*owning team*') "body '$($b.Substring(0, 30))' gave: $($r.Error)"
        }
    }

    It 'handles spaces, brackets and upper case extensions in paths, and lists a script once whatever the case' {
        $repo = New-Repo 'Repo [x] with space (1)'
        Write-RepoFile $repo 'scripts/Team A/Run [1] (x).ps1' 'Write-Output 1'
        Write-RepoFile $repo 'scripts/Team/Run it.PS1' 'Write-Output 1'
        Write-RepoFile $repo 'scripts/Team/Mod.psm1' 'function f { 1 }'
        Write-RepoFile $repo 'scripts/Team/Data.psd1' '@{ A = 1 }'
        $list = @('scripts/Team A/Run [1] (x).ps1', 'scripts/Team/Run it.PS1', 'scripts/Team/Mod.psm1', 'scripts/Team/Data.psd1', 'SCRIPTS/Team/Mod.psm1')
        $r = Invoke-Intake $repo $list (New-Body)
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That ($r.Result.Checked -eq 4) "expected 4 checked, got $($r.Result.Checked)"
    }

    It 'refuses a path that climbs out of scripts, a name with characters outside the plain set, a missing file and a folder named like a script' {
        $repo = New-Repo 'odd'
        Write-RepoFile $repo 'docs/Evil.ps1' 'Write-Output 1'
        Write-RepoFile $repo 'scripts/Fix&Go,v2.ps1' 'Write-Output 1'
        Write-RepoFile $repo ('scripts/caf' + [char]0xE9 + '.ps1') 'Write-Output 1'
        [void][IO.Directory]::CreateDirectory((Join-Path $repo 'scripts\Weird.ps1'))
        foreach ($c in @('scripts/../docs/Evil.ps1', 'scripts/Fix&Go,v2.ps1', ('scripts/caf' + [char]0xE9 + '.ps1'), 'scripts/Weird.ps1', 'scripts/Gone.ps1')) {
            $r = Invoke-Intake $repo @($c) (New-Body)
            Assert-That ($null -ne $r.Error) "path '$c' passed"
            Assert-That ($r.Summary -like '*Result: failed*') "path '$c' summary did not say failed"
        }
    }

    It 'gives the same result and the same summary text when run twice, and appends rather than overwrites' {
        $repo = New-Repo 'idem'
        Write-RepoFile $repo 'scripts/Ok.ps1' "Invoke-Expression 'Get-Date'"
        Write-RepoFile $repo 'scripts/Bad.ps1' 'if ($x {'
        $a = Invoke-Intake $repo @('scripts/Ok.ps1', 'scripts/Bad.ps1') (New-Body)
        $b = Invoke-Intake $repo @('scripts/Ok.ps1', 'scripts/Bad.ps1') (New-Body)
        Assert-That ($a.Error -eq $b.Error) 'the error text changed between runs'
        Assert-That ($a.Summary.Length -gt 0 -and $a.Summary -ne ($a.Summary + $b.Summary)) 'summary missing'
        # The second run appended to the same summary.md, so it holds the first run's text twice.
        Assert-That ($b.Summary -eq ($a.Summary + $a.Summary)) 'second run did not append the same text'
    }

    It 'exits 0 on a pass and 1 on a failure when run as a separate process with the description in an environment variable' {
        $repo = New-Repo 'exit'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        Write-RepoFile $repo 'scripts/Bad.ps1' 'if ($x {'
        $q = { param($s) $s -replace "'", "''" }
        $env:PR_TEST_BODY = (New-Body)
        # GitHub Actions runs powershell steps with ErrorActionPreference set to Stop. Windows PowerShell 5.1
        # then turns the child's error text on stderr into a terminating error here, before the exit code can
        # be read, so the child runs under Continue and only its exit code decides.
        $oldPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $okCmd = "& '$(& $q $toolPath)' -RepoRoot '$(& $q $repo)' -ChangedFile 'scripts/Ok.ps1' -PullRequestNumber 5 -PullRequestBody `$env:PR_TEST_BODY"
            $badCmd = "& '$(& $q $toolPath)' -RepoRoot '$(& $q $repo)' -ChangedFile 'scripts/Ok.ps1','scripts/Bad.ps1' -PullRequestNumber 5 -PullRequestBody `$env:PR_TEST_BODY"
            $zeroCmd = "& '$(& $q $toolPath)' -RepoRoot '$(& $q $repo)' -ChangedFile 'scripts/Ok.ps1' -PullRequestNumber 0 -PullRequestBody `$env:PR_TEST_BODY"
            & $hostExe -NoProfile -NonInteractive -Command $okCmd *> $null
            $ok = $LASTEXITCODE
            & $hostExe -NoProfile -NonInteractive -Command $badCmd *> $null
            $bad = $LASTEXITCODE
            & $hostExe -NoProfile -NonInteractive -Command $zeroCmd *> $null
            $zero = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $oldPref
            Remove-Item Env:\PR_TEST_BODY -ErrorAction SilentlyContinue
        }
        Assert-That ($ok -eq 0) "pass exit code was $ok"
        Assert-That ($bad -eq 1) "failure exit code was $bad"
        Assert-That ($zero -ne 0) "pull request number 0 exit code was $zero"
    }

    It 'checks 60 changed scripts, lists each once in order, and still reports the one that fails' {
        $repo = New-Repo 'many'
        $list = @()
        1..60 | ForEach-Object { Write-RepoFile $repo "scripts/T/S$_.ps1" "Write-Output $_"; $list += "scripts/T/S$_.ps1" }
        Write-RepoFile $repo 'scripts/T/S30.ps1' 'if ($x {'
        $r = Invoke-Intake $repo $list (New-Body)
        Assert-That ($null -ne $r.Error -and $r.Error -like '*S30.ps1*' -and $r.Error -notlike '*S31.ps1*') "error: $($r.Error)"
        $passedRows = @($r.Summary -split "`n" | Where-Object { $_ -like '*| Passed |*' })
        Assert-That ($passedRows.Count -eq 59) "expected 59 passed rows, got $($passedRows.Count)"
    }

    It 'does not echo a secret that sits next to a syntax error into the log or the summary' {
        $repo = New-Repo 'secret'
        $token = 'ghp_' + ('A' * 36)
        Write-RepoFile $repo 'scripts/S.ps1' ('$x = 1 ' + $token)
        $r = Invoke-Intake $repo @('scripts/S.ps1') (New-Body)
        Assert-That ($null -ne $r.Error) 'script passed'
        Assert-That ($r.Error -notlike "*$token*") 'the token is in the thrown error (job log)'
        Assert-That ($r.Summary -notlike "*$token*") 'the token is in the job summary'
    }

    It 'does not quote a value the secret patterns miss from a syntax or XML error into the log or the summary' {
        $repo = New-Repo 'quote'
        $value = 'NotCaughtValue987'
        Write-RepoFile $repo 'scripts/S.ps1' ('$x = 1 ' + $value)
        Write-RepoFile $repo 'scripts/T.ps1xml' ('<Types><' + $value + '></Types>')
        $summary = Join-Path $repo 'summary.md'
        $err = $null; $out = @()
        try { $out = @(& $toolPath -RepoRoot $repo -ChangedFile @('scripts/S.ps1', 'scripts/T.ps1xml') -PullRequestNumber 12 -PullRequestBody (New-Body) -SummaryPath $summary 3>&1 4>&1 5>&1 6>&1) }
        catch { $err = $_.Exception.Message }
        $sum = if (Test-Path -LiteralPath $summary) { [IO.File]::ReadAllText($summary) } else { '' }
        Assert-That ($null -ne $err -and $err -like '*S.ps1*syntax error*line 1, column*' -and $err -like '*T.ps1xml*XML parse failed*line 1, position*') "both files were not reported with a position: $err"
        Assert-That ($err -notlike "*$value*") "the value is in the thrown error (job log): $err"
        Assert-That ($sum -notlike "*$value*") 'the value is in the job summary'
        Assert-That ((($out | ForEach-Object { [string]$_ }) -join "`n") -notlike "*$value*") 'the value is in the output streams'
    }

    It 'does not put an absolute path from the runner in the log or the summary' {
        $repo = New-Repo 'abs'
        [void][IO.Directory]::CreateDirectory((Join-Path $repo 'scripts\Weird.ps1'))
        $r = Invoke-Intake $repo @('scripts/Gone.ps1', 'scripts/Weird.ps1', 'scripts/../docs/Evil.ps1') (New-Body)
        Assert-That ($null -ne $r.Error) 'expected a failure'
        Assert-That ($r.Error -notlike "*$repo*") 'the thrown error holds the absolute repository path'
        Assert-That ($r.Summary -notlike "*$repo*") 'the summary holds the absolute repository path'
        Assert-That ($r.Error -notlike "*$($env:USERNAME)*" -or [string]::IsNullOrEmpty($env:USERNAME)) 'the error names the user'
    }

    It 'counts one script once when it is listed with different upper and lower case or separators' {
        $repo = New-Repo 'case'
        Write-RepoFile $repo 'scripts/A.ps1' 'Write-Output 1'
        $r = Invoke-Intake $repo @('scripts/A.ps1', 'scripts/a.ps1', 'scripts\A.ps1') (New-Body)
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That ($r.Result.Checked -eq 1) "checked $($r.Result.Checked) times, expected 1"
    }

    It 'finishes within 30 seconds on a 32 KB description made of unterminated HTML comment openers' {
        $repo = New-Repo 'openers'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $body = ('<!--' * 8000) + (New-Body)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-Intake $repo @('scripts/Ok.ps1') $body
        $sw.Stop()
        Assert-That ($null -ne $r.Error) 'a description that is only an unterminated comment was accepted'
        Assert-That ($sw.Elapsed.TotalSeconds -lt 30) ('took {0:N1} seconds (the time should grow with the length of the text, not with its square)' -f $sw.Elapsed.TotalSeconds)
    }

    It 'writes a relative -SummaryPath next to the current PowerShell location, not the process folder' {
        $repo = New-Repo 'rel'
        Write-RepoFile $repo 'scripts/Ok.ps1' 'Write-Output 1'
        $sub = Join-Path $repo 'sub'
        [void][IO.Directory]::CreateDirectory($sub)
        $procDir = [Environment]::CurrentDirectory
        $stray = Join-Path $procDir 'edge-rel-summary.md'
        $existedBefore = Test-Path -LiteralPath $stray
        Push-Location -LiteralPath $sub
        try { & $toolPath -RepoRoot $repo -ChangedFile @('scripts/Ok.ps1') -PullRequestNumber 3 -PullRequestBody (New-Body) -SummaryPath 'edge-rel-summary.md' | Out-Null }
        finally { Pop-Location }
        $inSub = Test-Path -LiteralPath (Join-Path $sub 'edge-rel-summary.md')
        $strayNow = (Test-Path -LiteralPath $stray) -and -not $existedBefore
        if ($strayNow) { Remove-Item -LiteralPath $stray -Force }
        Assert-That ($inSub -and -not $strayNow) "summary landed in the process folder ($procDir) instead of the PowerShell location"
    }

    It 'still reports why the check failed when the summary file cannot be written' {
        $repo = New-Repo 'nosum'
        Write-RepoFile $repo 'scripts/Bad.ps1' 'if ($x {'
        $r = Invoke-Intake $repo @('scripts/Bad.ps1') (New-Body) 12 'nodir\summary.md'
        Assert-That ($null -ne $r.Error) 'expected a failure'
        Assert-That ($r.Error -like '*Bad.ps1*') "the real failure is hidden behind: $($r.Error)"
    }
}
