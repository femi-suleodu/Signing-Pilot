# Tests for tools\Test-SignedScripts.ps1
#
# Same rules as Invoke-ScriptSigning.Tests.ps1: Pester 3.4 and Pester 5 syntax subset, throw-based checks,
# fixtures under $env:PILOT_TEST_TEMP (or the user temp folder) removed in AfterAll, no real certificate,
# no certificate store. Two Describe blocks:
#   1. real Get-AuthenticodeSignature against unsigned fixture files (reads files only, needs no certificate)
#   2. mocked Get-AuthenticodeSignature for signed outcomes, plus a round trip with Invoke-ScriptSigning
#      (also fully mocked). A real signed file can only be checked on the CI runner.

Describe 'Test-SignedScripts with real unsigned files' {

    BeforeAll {
        $toolPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\Test-SignedScripts.ps1'
        $hostExe = (Get-Process -Id $PID).Path
        $baseTemp = if ($env:PILOT_TEST_TEMP) { $env:PILOT_TEST_TEMP } else { [IO.Path]::GetTempPath() }
        $tmpRoot = Join-Path $baseTemp ('check-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][IO.Directory]::CreateDirectory($tmpRoot)

        function Assert-That {
            param([bool]$Condition, [string]$Message)
            if (-not $Condition) { throw $Message }
        }

        function New-Case {
            param([string]$Name)
            $d = Join-Path $tmpRoot ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
            [void][IO.Directory]::CreateDirectory($d)
            $d
        }

        function Write-Fixture {
            param([string]$Root, [string]$Rel, [string]$Text = 'Write-Output 1')
            $p = Join-Path $Root $Rel
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $p))
            [IO.File]::WriteAllText($p, $Text, (New-Object System.Text.UTF8Encoding($false)))
            $p
        }

        function Invoke-Tool {
            param([hashtable]$Params)
            # -ExpectedThumbprint is mandatory; no file here is signed, so any well-formed value will do.
            if (-not $Params.ContainsKey('ExpectedThumbprint')) { $Params.ExpectedThumbprint = ('A' * 40) }
            $r = @{ Output = @(); Error = $null }
            try { $r.Output = @(& $toolPath @Params) } catch { $r.Error = $_.Exception.Message }
            $r
        }

        function Invoke-Child {
            param([string[]]$ToolArgs)
            $old = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $text = (& $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $toolPath @ToolArgs 2>&1 | Out-String)
            $code = $LASTEXITCODE
            $ErrorActionPreference = $old
            @{ Exit = $code; Text = $text }
        }
    }

    AfterAll {
        if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'parses with zero errors in this PowerShell edition' {
        $errs = $null; $tok = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$tok, [ref]$errs)
        Assert-That ($errs.Count -eq 0) ("parse errors: " + ($errs | ForEach-Object { $_.Message }))
    }

    It 'requires -ExpectedThumbprint: without it the script refuses to run, with or without -AllowUntrustedChain' {
        # Run in a child process: in-process, a missing mandatory parameter would prompt.
        $case = New-Case 'u-allow'
        [void](Write-Fixture $case 'a.ps1')
        $c1 = Invoke-Child @('-Path', $case)
        Assert-That ($c1.Exit -ne 0) "ran without -ExpectedThumbprint, exit $($c1.Exit): $($c1.Text)"
        Assert-That ($c1.Text -like '*ExpectedThumbprint*') "error does not name the parameter: $($c1.Text)"
        $c2 = Invoke-Child @('-Path', $case, '-AllowUntrustedChain')
        Assert-That ($c2.Exit -ne 0) "ran without -ExpectedThumbprint (with -AllowUntrustedChain), exit $($c2.Exit)"
        Assert-That ($c2.Text -notlike '*passed*') "claimed a pass: $($c2.Text)"
    }

    It 'describes the check as an integrity check, not proof of who signed' {
        $text = Get-Content -LiteralPath $toolPath -Raw
        Assert-That ($text -match 'Integrity check') 'help does not call it an integrity check'
        Assert-That ($text -match 'not a proof of who signed|not proof of who signed|does not prove: who') 'help does not say what the check does not prove'
    }

    It 'has no exit statement at all and does not use Write-Host' {
        $tok = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$tok, [ref]$errs)
        $exits = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }, $true))
        Assert-That ($exits.Count -eq 0) 'the script has an exit statement; a failure must be a terminating error and a pass must just end'
        $hostCalls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-Host' }, $true))
        Assert-That ($hostCalls.Count -eq 0) 'Write-Host is used'
    }

    It 'rejects a malformed -ExpectedThumbprint' {
        $case = New-Case 'u-thumb'
        [void](Write-Fixture $case 'a.ps1')
        $r = Invoke-Tool @{ Path = $case; ExpectedThumbprint = 'nothex' }
        Assert-That ($r.Error -like '*does not match*') "unexpected: $($r.Error)"
    }

    It 'fails for a missing folder, and for a folder with no .ps1, .psm1, .psd1 or .ps1xml files' {
        $case = New-Case 'u-none'
        [void](Write-Fixture $case 'readme.txt')
        $r1 = Invoke-Tool @{ Path = (Join-Path $case 'missing') }
        Assert-That ($null -ne $r1.Error) 'missing folder accepted'
        $r2 = Invoke-Tool @{ Path = $case }
        Assert-That ($r2.Error -like '*No .ps1, .psm1, .psd1 or .ps1xml*') "unexpected: $($r2.Error)"
    }

    It 'fails closed on an unsigned .psd1 as well' {
        $case = New-Case 'u-psd1'
        [void](Write-Fixture $case 'mod.psd1' '@{ ModuleVersion = ''1.0'' }')
        $c = Invoke-Child @('-Path', $case, '-ExpectedThumbprint', ('A' * 40))
        Assert-That ($c.Exit -eq 1) "exit $($c.Exit): $($c.Text)"
        Assert-That ($c.Text -like '*mod.psd1*no signature*') "psd1 not checked: $($c.Text)"
    }

    It 'fails closed on an unsigned file: in-process it throws, in a child process the exit code is 1' {
        $case = New-Case 'u-unsigned'
        [void](Write-Fixture $case 'a.ps1')
        $r = Invoke-Tool @{ Path = $case }
        Assert-That ($r.Error -like '*1 of 1 file(s) failed the signature check*') "in-process: $($r.Error)"
        $c = Invoke-Child @('-Path', $case, '-ExpectedThumbprint', ('A' * 40))
        Assert-That ($c.Exit -eq 1) "child exit code was $($c.Exit)"
        Assert-That ($c.Text -like '*no signature (NotSigned)*') "child output: $($c.Text)"
        Assert-That ($c.Text -like '*1 of 1 file(s) failed the signature check*') "child gave no clear failure message: $($c.Text)"
        Assert-That ($c.Text -notlike '*All 1 file(s) passed*') 'claimed a pass'
    }

    It 'returns exit code 1 under -File for every kind of failure, not only the signature check' {
        $case = New-Case 'u-exit'
        [void](Write-Fixture $case 'a.ps1')
        $manifest = Join-Path $case '..\no-such-manifest.json'
        $c = Invoke-Child @('-Path', $case, '-ExpectedThumbprint', ('A' * 40), '-ManifestPath', $manifest)
        Assert-That ($c.Exit -eq 1) "bad manifest: exit code was $($c.Exit)"
        $c2 = Invoke-Child @('-Path', (Join-Path $case 'missing'), '-ExpectedThumbprint', ('A' * 40))
        Assert-That ($c2.Exit -eq 1) "missing folder: exit code was $($c2.Exit)"
    }

    It 'reports every unsigned file, nested ones included, with forward-slash names' {
        $case = New-Case 'u-nested'
        [void](Write-Fixture $case 'a.ps1')
        [void](Write-Fixture $case 'sub\deep\b.psm1')
        [void](Write-Fixture $case 'UPPER.PS1')
        [void](Write-Fixture $case 'notes.txt')
        $c = Invoke-Child @('-Path', $case, '-ExpectedThumbprint', ('A' * 40))
        Assert-That ($c.Exit -eq 1) "exit $($c.Exit)"
        Assert-That ($c.Text -like '*sub/deep/b.psm1*') 'nested file not listed with forward slashes'
        Assert-That ($c.Text -like '*UPPER.PS1*') 'upper-case extension skipped'
        Assert-That ($c.Text -like '*3 of 3*') ('count wrong: ' + $c.Text)
    }

    It 'changes nothing on disk' {
        $case = New-Case 'u-ro'
        [void](Write-Fixture $case 'a.ps1')
        [void](Write-Fixture $case 'sub\b.ps1')
        # Files only: DirectoryInfo.Length is not stable in PowerShell 7, so directories are compared by name.
        $snap = { (Get-ChildItem -LiteralPath $case -Recurse -Force | ForEach-Object { if ($_.PSIsContainer) { $_.FullName } else { $_.FullName + '|' + $_.Length + '|' + $_.LastWriteTimeUtc.Ticks } }) -join ';' }
        $before = & $snap
        [void](Invoke-Tool @{ Path = $case })
        Assert-That ((& $snap) -eq $before) 'folder changed'
    }

    It 'gives a clean failure, not a raw error, for a folder or file name containing brackets' {
        # Get-AuthenticodeSignature -FilePath treats [ ] as wildcard characters, so the script must use -LiteralPath.
        $case = New-Case 'u-brackets'
        [void](Write-Fixture $case 'dir [1]\a[1].ps1')
        $r = Invoke-Tool @{ Path = $case }
        Assert-That ($r.Error -like '*failed the signature check*') "raw error instead of a clean result: $($r.Error)"
    }
}

Describe 'Test-SignedScripts with mocked signatures' {

    BeforeAll {
        $toolPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\Test-SignedScripts.ps1'
        $signPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\Invoke-ScriptSigning.ps1'
        $baseTemp = if ($env:PILOT_TEST_TEMP) { $env:PILOT_TEST_TEMP } else { [IO.Path]::GetTempPath() }
        $tmpRoot = Join-Path $baseTemp ('check-test2-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][IO.Directory]::CreateDirectory($tmpRoot)

        function Assert-That {
            param([bool]$Condition, [string]$Message)
            if (-not $Condition) { throw $Message }
        }

        function New-Case {
            param([string]$Name)
            $d = Join-Path $tmpRoot ($Name + '-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
            [void][IO.Directory]::CreateDirectory($d)
            $d
        }

        function Write-Fixture {
            param([string]$Root, [string]$Rel, [string]$Text = 'Write-Output 1')
            $p = Join-Path $Root $Rel
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $p))
            [IO.File]::WriteAllText($p, $Text, (New-Object System.Text.UTF8Encoding($false)))
            $p
        }

        function New-TestCert {
            param([string]$Subject)
            $rsa = [System.Security.Cryptography.RSA]::Create(2048)
            $req = New-Object System.Security.Cryptography.X509Certificates.CertificateRequest($Subject, $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $oids = New-Object System.Security.Cryptography.OidCollection
            [void]$oids.Add((New-Object System.Security.Cryptography.Oid('1.3.6.1.5.5.7.3.3')))
            $req.CertificateExtensions.Add((New-Object System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension($oids, $false)))
            $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-10), [DateTimeOffset]::UtcNow.AddDays(30))
        }

        function Invoke-Tool {
            param([hashtable]$Params)
            # -ExpectedThumbprint is mandatory; default to the mock signer unless the test gives one.
            if (-not $Params.ContainsKey('ExpectedThumbprint')) { $Params.ExpectedThumbprint = $global:TestCert.Thumbprint }
            $r = @{ Output = @(); Error = $null }
            $global:TestHostCalls = 0
            $global:LASTEXITCODE = 99
            # Collect output as it streams, so the table printed before a failure is kept.
            $lines = New-Object System.Collections.ArrayList
            try { & $toolPath @Params | ForEach-Object { [void]$lines.Add($_) } } catch { $r.Error = $_.Exception.Message }
            $r.Output = @($lines)
            $r.Exit = $global:LASTEXITCODE
            $r.Host = ($lines | ForEach-Object { [string]$_ }) -join "`n"
            $r
        }

        function Write-Manifest {
            param([string]$Path, $Entries)
            $obj = [pscustomobject]@{ files = @($Entries | ForEach-Object { [pscustomobject]@{ path = $_.path; signedSha256 = $_.hash } }) }
            [IO.File]::WriteAllText($Path, ($obj | ConvertTo-Json -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
        }

        function Get-Sha {
            param([string]$Path)
            (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        }
    }

    AfterAll {
        if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
        Remove-Variable -Scope Global -Name TestHostCalls, TestSigs, TestDefault, TestCert, TestCalls, TestListed -ErrorAction SilentlyContinue
    }

    BeforeEach {
        $global:TestCert = New-TestCert 'CN=Mock Signer'
        $global:TestDefault = @{ Cert = $global:TestCert; Status = 'Valid'; TimeStamper = $null }
        $global:TestSigs = @{}
        $global:TestCalls = New-Object System.Collections.ArrayList
        $global:TestHostCalls = 0
        Mock Write-Host { $global:TestHostCalls++ }
        Mock Get-AuthenticodeSignature {
            [void]$global:TestCalls.Add('verify:' + (Split-Path -Leaf $LiteralPath))
            if ($FilePath) { [void]$global:TestCalls.Add('wildcard-path:verify') }
            $e = $global:TestSigs[(Split-Path -Leaf $LiteralPath)]
            if (-not $e) { $e = $global:TestDefault }
            $ts = if ($e.ContainsKey('TimeStamper')) { $e['TimeStamper'] } else { $null }
            [pscustomobject]@{ SignerCertificate = $e.Cert; TimeStamperCertificate = $ts; Status = $e.Status; StatusMessage = 'mock' }
        }
        # Used only by the round-trip test; nothing real is created, imported or removed.
        Mock New-SelfSignedCertificate { $global:TestCert }
        Mock Export-Certificate { }
        Mock Set-AuthenticodeSignature { }
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like 'Cert:*' }
        Mock Remove-Item { } -ParameterFilter { $LiteralPath -like 'Cert:*' }
    }

    Context 'Signature outcomes' {
        It 'passes when every file is Valid, and does not end the test host' {
            $case = New-Case 'm-ok'
            [void](Write-Fixture $case 'a.ps1')
            [void](Write-Fixture $case 'sub\b.psm1')
            $r = Invoke-Tool @{ Path = $case }
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            Assert-That ($r.Host -like '*All 2 file(s) passed.*') "output: $($r.Host)"
        }

        It 'fails and says which file when one of two is not signed' {
            $case = New-Case 'm-one'
            [void](Write-Fixture $case 'a.ps1')
            [void](Write-Fixture $case 'b.ps1')
            $global:TestSigs['b.ps1'] = @{ Cert = $null; Status = 'NotSigned' }
            $r = Invoke-Tool @{ Path = $case }
            Assert-That ($r.Error -like '*1 of 2*') "unexpected: $($r.Error)"
            Assert-That ($r.Host -like '*FAIL: no signature (NotSigned)*') "output: $($r.Host)"
            Assert-That ($r.Host -notlike '*All 2*') 'claimed a pass'
        }

        It 'fails when a different certificate signed the file' {
            $case = New-Case 'm-other'
            [void](Write-Fixture $case 'a.ps1')
            $global:TestSigs['a.ps1'] = @{ Cert = (New-TestCert 'CN=Someone Else'); Status = 'Valid' }
            $r = Invoke-Tool @{ Path = $case; ExpectedThumbprint = $global:TestCert.Thumbprint }
            Assert-That ($r.Error -like '*1 of 1*') "unexpected: $($r.Error)"
            Assert-That ($r.Host -like '*signed by a different certificate*') "output: $($r.Host)"
        }

        It 'accepts a lower-case expected thumbprint' {
            $case = New-Case 'm-lower'
            [void](Write-Fixture $case 'a.ps1')
            $r = Invoke-Tool @{ Path = $case; ExpectedThumbprint = $global:TestCert.Thumbprint.ToLower() }
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        }

        It 'fails on UnknownError and NotTrusted unless -AllowUntrustedChain and a thumbprint are given' {
            $case = New-Case 'm-untrusted'
            [void](Write-Fixture $case 'a.ps1')
            foreach ($st in @('UnknownError', 'NotTrusted')) {
                $global:TestDefault = @{ Cert = $global:TestCert; Status = $st }
                $r1 = Invoke-Tool @{ Path = $case; ExpectedThumbprint = $global:TestCert.Thumbprint }
                Assert-That ($r1.Error -like '*1 of 1*') "$st accepted without -AllowUntrustedChain"
                $r2 = Invoke-Tool @{ Path = $case; ExpectedThumbprint = $global:TestCert.Thumbprint; AllowUntrustedChain = $true }
                Assert-That ($null -eq $r2.Error) "$st rejected with -AllowUntrustedChain: $($r2.Error)"
            }
        }

        It 'never accepts HashMismatch or Incompatible, even with -AllowUntrustedChain' {
            $case = New-Case 'm-bad'
            [void](Write-Fixture $case 'a.ps1')
            foreach ($st in @('HashMismatch', 'Incompatible', 'NotSupportedFileFormat')) {
                $global:TestDefault = @{ Cert = $global:TestCert; Status = $st }
                $r = Invoke-Tool @{ Path = $case; ExpectedThumbprint = $global:TestCert.Thumbprint; AllowUntrustedChain = $true }
                Assert-That ($r.Error -like '*1 of 1*') "$st was accepted"
            }
        }

        It 'checks .psd1 files: an unsigned module manifest fails the gate' {
            $case = New-Case 'm-psd1'
            [void](Write-Fixture $case 'a.ps1')
            [void](Write-Fixture $case 'mod.psd1')
            $global:TestSigs['mod.psd1'] = @{ Cert = $null; Status = 'NotSigned' }
            $r = Invoke-Tool @{ Path = $case }
            Assert-That ($r.Error -like '*1 of 2*') "an unsigned .psd1 passed: $($r.Error)"
            Assert-That (@($global:TestCalls | Where-Object { $_ -like 'verify:mod.psd1' }).Count -eq 1) 'psd1 was not verified'
        }

        It 'never calls Write-Host, and reads each file by literal path (brackets in names)' {
            $case = New-Case 'm-literal'
            [void](Write-Fixture $case 'dir [1]\a[1].ps1')
            $r = Invoke-Tool @{ Path = $case }
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            Assert-That ($global:TestHostCalls -eq 0) 'Write-Host was called'
            Assert-That (@($global:TestCalls | Where-Object { $_ -like 'wildcard-path:*' }).Count -eq 0) 'a wildcard -FilePath was used'
            Assert-That (@($global:TestCalls | Where-Object { $_ -like 'verify:a[[]1].ps1' }).Count -eq 1) ('literal path not passed: ' + ($global:TestCalls -join ','))
        }

        It 'enforces -RequireTimestamp when set and ignores missing timestamps when omitted' {
            $case = New-Case 'm-ts'
            [void](Write-Fixture $case 'a.ps1')
            $r1 = Invoke-Tool @{ Path = $case; RequireTimestamp = $true }
            Assert-That ($r1.Error -like '*1 of 1*') "missing timestamp accepted: $($r1.Error)"
            Assert-That ($r1.Host -like '*missing timestamp*') "output: $($r1.Host)"
            $global:TestDefault = @{ Cert = $global:TestCert; Status = 'Valid'; TimeStamper = (New-TestCert 'CN=Mock TSA') }
            $r2 = Invoke-Tool @{ Path = $case; RequireTimestamp = $true }
            Assert-That ($null -eq $r2.Error) "valid timestamp rejected: $($r2.Error)"
        }

        It 'refuses a directory junction inside the target folder' {
            $case = New-Case 'm-jct'
            $outside = New-Case 'm-jct-out'
            [void](Write-Fixture $case 'a.ps1')
            [void](Write-Fixture $outside 'hidden.cmd' 'calc')
            $jct = Join-Path $case 'link'
            [void](New-Item -ItemType Junction -Path $jct -Target $outside)
            try {
                $r = Invoke-Tool @{ Path = $case }
                Assert-That ($r.Error -like '*symlink or junction*') "junction was not refused: $($r.Error)"
            }
            finally {
                if (Test-Path -LiteralPath $jct) { [IO.Directory]::Delete($jct) }
            }
        }
    }

    Context 'Target folder' {
        It 'refuses a drive root before listing anything, instead of reading it as the current folder on that drive' {
            # Safety net: without the guard the tool would list C: (the current folder on drive C). The mock
            # answers any listing of a bare drive or root with nothing and records it, so no drive is ever read.
            $global:TestListed = New-Object System.Collections.ArrayList
            Mock Get-ChildItem { [void]$global:TestListed.Add([string]@($LiteralPath)[0]) } -ParameterFilter { ([string]@($LiteralPath)[0]).TrimEnd('\', '/').Length -le 2 }
            $drive = [IO.Path]::GetPathRoot($tmpRoot)
            foreach ($p in @($drive, ($drive.TrimEnd('\') + '/'))) {
                $r = Invoke-Tool @{ Path = $p }
                Assert-That ($r.Error -like '*must not be a drive or share root*') "drive root '$p' gave: $($r.Error)"
                Assert-That ($r.Host -notlike '*passed*') "claimed a pass for '$p'"
            }
            Assert-That ($global:TestListed.Count -eq 0) ('a drive was listed: ' + ($global:TestListed -join ','))
            Assert-That ($global:TestCalls.Count -eq 0) ('signatures were read: ' + ($global:TestCalls -join ','))
        }

        It 'accepts a normal folder given with a trailing slash or backslash, and matches report paths exactly' {
            $case = New-Case 't-slash'
            $f1 = Write-Fixture $case 'a.ps1'
            $f2 = Write-Fixture $case 'sub\b.psm1' 'Write-Output 2'
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            Write-Manifest $m @(@{ path = 'a.ps1'; hash = (Get-Sha $f1) }, @{ path = 'sub/b.psm1'; hash = (Get-Sha $f2) })
            foreach ($p in @(($case + '\'), ($case + '/'))) {
                $r = Invoke-Tool @{ Path = $p; ManifestPath = $m }
                Assert-That ($null -eq $r.Error) "folder '$p' failed: $($r.Error) / $($r.Host)"
                Assert-That ($r.Host -like '*All 2 file(s) passed.*') "output for '$p': $($r.Host)"
            }
        }
    }

    Context 'Manifest comparison' {
        It 'passes when files match the manifest hashes' {
            $case = New-Case 'g-ok'
            [void](Write-Fixture $case 'a.ps1')
            $f2 = Write-Fixture $case 'sub\b.ps1' 'Write-Output 2'
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            Write-Manifest $m @(@{ path = 'a.ps1'; hash = (Get-Sha (Join-Path $case 'a.ps1')) }, @{ path = 'sub/b.ps1'; hash = (Get-Sha $f2) })
            $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
            Assert-That ($null -eq $r.Error) "error: $($r.Error) / $($r.Host)"
        }

        It 'passes with a single-entry manifest (ConvertFrom-Json returns a scalar)' {
            $case = New-Case 'g-single'
            $f = Write-Fixture $case 'a.ps1'
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            Write-Manifest $m @(@{ path = 'a.ps1'; hash = (Get-Sha $f) })
            $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
            Assert-That ($null -eq $r.Error) "error: $($r.Error) / $($r.Host)"
        }

        It 'catches a file edited after signing' {
            $case = New-Case 'g-edit'
            $f = Write-Fixture $case 'a.ps1'
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            Write-Manifest $m @(@{ path = 'a.ps1'; hash = (Get-Sha $f) })
            [IO.File]::AppendAllText($f, "`r`nWrite-Output 'tampered'")
            $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
            Assert-That ($r.Error -like '*1 of 1*') "not caught: $($r.Error)"
            Assert-That ($r.Host -like '*changed since signing*') "output: $($r.Host)"
        }

        It 'catches an extra file that is not in the manifest' {
            $case = New-Case 'g-extra'
            $f = Write-Fixture $case 'a.ps1'
            [void](Write-Fixture $case 'extra.ps1')
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            Write-Manifest $m @(@{ path = 'a.ps1'; hash = (Get-Sha $f) })
            $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
            Assert-That ($r.Error -like '*1 of 2*') "not caught: $($r.Error)"
            Assert-That ($r.Host -like '*not listed in the signing report*') "output: $($r.Host)"
        }

        It 'fails on ANY extra file when a manifest is given, whatever its extension' {
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            foreach ($extra in @('extra.psd1', 'extra.ps1xml', 'extra.cmd', 'extra.exe', 'extra.dll', 'noextension', 'sub\deep\extra.bat', 'EXTRA.TXT')) {
                $case = New-Case 'g-anyext'
                $f = Write-Fixture $case 'a.ps1'
                [void](Write-Fixture $case $extra 'MZ not a script')
                Write-Manifest $m @(@{ path = 'a.ps1'; hash = (Get-Sha $f) })
                $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
                Assert-That ($r.Error -like '*1 of 2*') "extra file '$extra' was not caught: $($r.Error)"
                Assert-That ($r.Host -like '*not listed in the signing report*') "output for '$extra': $($r.Host)"
            }
        }

        It 'ignores non-script files when no manifest is given (the manifest is what defines the full file list)' {
            $case = New-Case 'g-nomanifest'
            [void](Write-Fixture $case 'a.ps1')
            [void](Write-Fixture $case 'notes.txt')
            $r = Invoke-Tool @{ Path = $case }
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        }

        It 'checks the signature of a listed file even when its extension is not a script type' {
            $case = New-Case 'g-listedother'
            $f = Write-Fixture $case 'a.ps1'
            $g = Write-Fixture $case 'format.ps1xml' '<Configuration/>'
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            Write-Manifest $m @(@{ path = 'a.ps1'; hash = (Get-Sha $f) }, @{ path = 'format.ps1xml'; hash = (Get-Sha $g) })
            $global:TestSigs['format.ps1xml'] = @{ Cert = $null; Status = 'NotSigned' }
            $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
            Assert-That ($r.Error -like '*1 of 2*') "an unsigned listed file passed: $($r.Error)"
            Assert-That ($r.Host -like '*no signature*') "output: $($r.Host)"
        }

        It 'catches a file listed in the manifest but missing on disk' {
            $case = New-Case 'g-missing'
            $f = Write-Fixture $case 'a.ps1'
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            Write-Manifest $m @(@{ path = 'a.ps1'; hash = (Get-Sha $f) }, @{ path = 'gone.ps1'; hash = ('0' * 64) })
            $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
            Assert-That ($r.Error -like '*1 of 2*') "not caught: $($r.Error)"
            Assert-That ($r.Host -like '*listed in the signing report but not found*') "output: $($r.Host)"
        }

        It 'fails closed on a missing, invalid or empty manifest' {
            $case = New-Case 'g-badmanifest'
            [void](Write-Fixture $case 'a.ps1')
            $r1 = Invoke-Tool @{ Path = $case; ManifestPath = (Join-Path $tmpRoot 'does-not-exist.json') }
            Assert-That ($null -ne $r1.Error) 'missing manifest accepted'
            $bad = Join-Path $tmpRoot ('bad-' + [guid]::NewGuid().ToString('N') + '.json')
            [IO.File]::WriteAllText($bad, 'not json {')
            $r2 = Invoke-Tool @{ Path = $case; ManifestPath = $bad }
            Assert-That ($null -ne $r2.Error) 'invalid manifest accepted'
            $empty = Join-Path $tmpRoot ('empty-' + [guid]::NewGuid().ToString('N') + '.json')
            [IO.File]::WriteAllText($empty, '{}')
            $r3 = Invoke-Tool @{ Path = $case; ManifestPath = $empty }
            Assert-That ($null -ne $r3.Error) 'a manifest with no files list was accepted'
        }

        It 'fails on a report key that is not a plain relative path, and never prints that key' {
            $bad = @('::warning::spoofed annotation', '../evil.ps1', '/abs.ps1', 'a\b.ps1', 'C:/x.ps1', 'a..b.ps1', 'sub/../x.ps1', 'x;y.ps1', 'x$y.ps1', ("a.ps1`nb.ps1"), ("x.ps1`n"), '')
            foreach ($key in $bad) {
                $case = New-Case 'g-badkey'
                $f = Write-Fixture $case 'a.ps1'
                $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
                Write-Manifest $m @(@{ path = 'a.ps1'; hash = (Get-Sha $f) }, @{ path = $key; hash = ('0' * 64) })
                $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
                Assert-That ($null -ne $r.Error) "bad key '$($key -replace '[^\x20-\x7E]', '?')' was accepted"
                Assert-That ($r.Error -like '*not a plain relative path*') "unexpected error: $($r.Error)"
                if ($key.Length -gt 0) {
                    Assert-That ($r.Error -notlike "*$($key.Split("`n")[0])*") 'the error repeats the bad key'
                    Assert-That ($r.Host -notlike "*$($key.Split("`n")[0])*") 'the output repeats the bad key'
                }
                Assert-That ($r.Host -notlike '*All * passed*') 'claimed a pass'
            }
        }

        It 'fails on a report entry with no path at all' {
            $case = New-Case 'g-nokey'
            [void](Write-Fixture $case 'a.ps1')
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            [IO.File]::WriteAllText($m, '{"files":[{"signedSha256":"00"}]}')
            $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
            Assert-That ($null -ne $r.Error) 'an entry with no path was accepted'
        }

        It 'still accepts plain relative keys with spaces, dots, hyphens, underscores, brackets and parentheses' {
            $case = New-Case 'g-goodkeys'
            $f1 = Write-Fixture $case 'sub dir [1]/b-1_x (v2).ps1'
            $f2 = Write-Fixture $case 'A.ps1'
            $m = Join-Path $tmpRoot ('m-' + [guid]::NewGuid().ToString('N') + '.json')
            Write-Manifest $m @(@{ path = 'sub dir [1]/b-1_x (v2).ps1'; hash = (Get-Sha $f1) }, @{ path = 'A.ps1'; hash = (Get-Sha $f2) })
            $r = Invoke-Tool @{ Path = $case; ManifestPath = $m }
            Assert-That ($null -eq $r.Error) "error: $($r.Error) / $($r.Host)"
        }

        It 'fails on a mismatched signerThumbprint header, a duplicate path, or a malformed signedSha256' {
            $case = New-Case 'g-header'
            $f = Write-Fixture $case 'a.ps1'
            $sha = Get-Sha $f
            $m1 = Join-Path $tmpRoot ('m1-' + [guid]::NewGuid().ToString('N') + '.json')
            [IO.File]::WriteAllText($m1, (@{ signerThumbprint = ('F' * 40); files = @(@{ path = 'a.ps1'; signedSha256 = $sha }) } | ConvertTo-Json -Depth 4))
            $r1 = Invoke-Tool @{ Path = $case; ManifestPath = $m1; ExpectedThumbprint = $global:TestCert.Thumbprint }
            Assert-That ($r1.Error -like '*signerThumbprint does not match*') "mismatched header accepted: $($r1.Error)"

            $m2 = Join-Path $tmpRoot ('m2-' + [guid]::NewGuid().ToString('N') + '.json')
            [IO.File]::WriteAllText($m2, (@{ files = @(@{ path = 'a.ps1'; signedSha256 = $sha }, @{ path = 'A.ps1'; signedSha256 = $sha }) } | ConvertTo-Json -Depth 4))
            $r2 = Invoke-Tool @{ Path = $case; ManifestPath = $m2 }
            Assert-That ($r2.Error -like '*duplicates an earlier path*') "duplicate path accepted: $($r2.Error)"

            $m3 = Join-Path $tmpRoot ('m3-' + [guid]::NewGuid().ToString('N') + '.json')
            [IO.File]::WriteAllText($m3, (@{ files = @(@{ path = 'a.ps1'; signedSha256 = 'not-a-sha256' }) } | ConvertTo-Json -Depth 4))
            $r3 = Invoke-Tool @{ Path = $case; ManifestPath = $m3 }
            Assert-That ($r3.Error -like '*valid SHA-256 hash*') "malformed SHA-256 accepted: $($r3.Error)"
        }
    }

    Context 'Round trip with Invoke-ScriptSigning (both mocked)' {
        It 'a report written by Invoke-ScriptSigning verifies cleanly (including .ps1xml, brackets and parentheses) and a later edit is caught' {
            $case = New-Case 'rt'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $src 'sub dir [1]\b (v2).psm1' 'Write-Output 2')
            [void](Write-Fixture $src 'mod.psd1' '@{ ModuleVersion = ''1.0'' }')
            [void](Write-Fixture $src 'types.ps1xml' '<Types/>')
            $out = Join-Path $case 'out'
            $null = & $signPath -SourcePath $src -OutputPath $out
            $report = Get-Content -LiteralPath (Join-Path $out 'signing-report.json') -Raw | ConvertFrom-Json
            $r = Invoke-Tool @{ Path = (Join-Path $out 'signed'); ManifestPath = (Join-Path $out 'signing-report.json'); ExpectedThumbprint = $report.signerThumbprint; AllowUntrustedChain = $true }
            Assert-That ($null -eq $r.Error) "round trip failed: $($r.Error) / $($r.Host)"
            [IO.File]::AppendAllText((Join-Path $out 'signed\a.ps1'), "`r`n# edit")
            $r2 = Invoke-Tool @{ Path = (Join-Path $out 'signed'); ManifestPath = (Join-Path $out 'signing-report.json'); ExpectedThumbprint = $report.signerThumbprint; AllowUntrustedChain = $true }
            Assert-That ($r2.Error -like '*1 of 4*') "edit not caught: $($r2.Error)"
            [void](Write-Fixture (Join-Path $out 'signed') 'smuggled.cmd' 'calc')
            $r3 = Invoke-Tool @{ Path = (Join-Path $out 'signed'); ManifestPath = (Join-Path $out 'signing-report.json'); ExpectedThumbprint = $report.signerThumbprint; AllowUntrustedChain = $true }
            Assert-That ($r3.Host -like '*smuggled.cmd*not listed in the signing report*') "a smuggled .cmd was not flagged: $($r3.Host)"
        }
    }
}
