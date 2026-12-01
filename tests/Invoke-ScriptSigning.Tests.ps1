# Tests for tools\Invoke-ScriptSigning.ps1
#
# Written in the syntax subset that runs on Pester 3.4 and Pester 5: Describe/It, BeforeAll/BeforeEach/
# AfterAll, mocks declared in BeforeEach, and plain throw-based checks (Assert-That) instead of
# "Should -Be" (Pester 3.4 rejects the dash form) or "Should Be" (removed in newer Pester). Pester 6 is not
# supported.
#
# Nothing here touches a real certificate or certificate store. New-SelfSignedCertificate,
# Export-Certificate, Set-AuthenticodeSignature, Get-AuthenticodeSignature and every Cert: access are
# mocked. The "certificates" are in-memory objects (never stored, never trusted). Not tested here: a real
# signing round trip, a real key deletion, and the real subject string accepted by
# New-SelfSignedCertificate. Those can only be seen on a runner.
#
# Fixtures go under $env:PILOT_TEST_TEMP when set, otherwise the user temp folder, and are removed in AfterAll.

Describe 'Invoke-ScriptSigning' {

    BeforeAll {
        $toolPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\Invoke-ScriptSigning.ps1'
        $hostExe = (Get-Process -Id $PID).Path
        $baseTemp = if ($env:PILOT_TEST_TEMP) { $env:PILOT_TEST_TEMP } else { [IO.Path]::GetTempPath() }
        $tmpRoot = Join-Path $baseTemp ('sign-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][IO.Directory]::CreateDirectory($tmpRoot)
        $junctions = New-Object System.Collections.ArrayList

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
            param([string]$Root, [string]$Rel, [string]$Text = 'Write-Output 1', [bool]$Bom = $false)
            $p = Join-Path $Root $Rel
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $p))
            [IO.File]::WriteAllText($p, $Text, (New-Object System.Text.UTF8Encoding($Bom)))
            $p
        }

        function New-TestCert {
            # In-memory only. Never added to any store.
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
            $r = @{ Output = @(); Error = $null }
            try { $r.Output = @(& $toolPath @Params) } catch { $r.Error = $_.Exception.Message }
            $r
        }

        function Invoke-Child {
            # Runs the tool in a child process of the same PowerShell edition. Used where a mock is not possible.
            param([string[]]$ToolArgs)
            $old = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            $text = (& $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $toolPath @ToolArgs 2>&1 | Out-String)
            $code = $LASTEXITCODE
            $ErrorActionPreference = $old
            @{ Exit = $code; Text = $text }
        }

        function Test-Called {
            param([string]$Pattern)
            @($global:TestCalls | Where-Object { $_ -like $Pattern }).Count
        }

        function Get-Tree {
            param([string]$Root)
            if (-not (Test-Path -LiteralPath $Root)) { return @() }
            @(Get-ChildItem -LiteralPath $Root -Recurse -Force | ForEach-Object { if ($_.PSIsContainer) { $_.FullName.Substring($Root.Length) } else { $_.FullName.Substring($Root.Length) + '|' + $_.Length } })
        }

        function Read-Report {
            param([string]$Case)
            Get-Content -LiteralPath (Join-Path $Case 'out\signing-report.json') -Raw | ConvertFrom-Json
        }

        $okParams = {
            param($case, [hashtable]$extra)
            $h = @{ SourcePath = (Join-Path $case 'src'); OutputPath = (Join-Path $case 'out') }
            if ($extra) { foreach ($k in $extra.Keys) { $h[$k] = $extra[$k] } }
            $h
        }
    }

    AfterAll {
        foreach ($j in $junctions) { if (Test-Path -LiteralPath $j) { try { [IO.Directory]::Delete($j) } catch { } } }
        if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
        Remove-Item Env:GITHUB_REF -ErrorAction SilentlyContinue
        Remove-Item Env:GITHUB_SHA -ErrorAction SilentlyContinue
        Remove-Variable -Scope Global -Name TestCalls, TestCert, TestSigner, TestStatus, TestSignThrows, TestRemoveThrows, TestNewCertArgs, TestWarnings, TestListed -ErrorAction SilentlyContinue
    }

    BeforeEach {
        Remove-Item Env:GITHUB_REF -ErrorAction SilentlyContinue
        Remove-Item Env:GITHUB_SHA -ErrorAction SilentlyContinue
        $global:TestCalls = New-Object System.Collections.ArrayList
        $global:TestStatus = 'NotTrusted'
        $global:TestCert = New-TestCert 'CN=Mock Signer'
        $global:TestSigner = $global:TestCert
        $global:TestSignThrows = $false
        $global:TestRemoveThrows = $false
        $global:TestNewCertArgs = $null
        $global:TestWarnings = New-Object System.Collections.ArrayList

        Mock Write-Warning { [void]$global:TestWarnings.Add([string]$Message) }
        Mock New-SelfSignedCertificate {
            [void]$global:TestCalls.Add('newcert')
            $global:TestNewCertArgs = @{ Subject = $Subject; NotAfter = $NotAfter; Store = $CertStoreLocation; Export = $KeyExportPolicy }
            $global:TestCert
        }
        Mock Export-Certificate { [void]$global:TestCalls.Add('export') }
        Mock Import-Certificate { [void]$global:TestCalls.Add("import:$CertStoreLocation") }
        Mock Set-AuthenticodeSignature {
            [void]$global:TestCalls.Add('sign:' + (Split-Path -Leaf $LiteralPath))
            if ($FilePath) { [void]$global:TestCalls.Add('wildcard-path:sign') }
            if ($global:TestSignThrows) { throw 'mock sign failure' }
        }
        Mock Get-AuthenticodeSignature {
            [void]$global:TestCalls.Add('verify')
            if ($FilePath) { [void]$global:TestCalls.Add('wildcard-path:verify') }
            [pscustomobject]@{ SignerCertificate = $global:TestSigner; Status = $global:TestStatus; StatusMessage = 'mock' }
        }
        Mock Test-Path { $true } -ParameterFilter { $LiteralPath -like 'Cert:*' }
        Mock Remove-Item {
            [void]$global:TestCalls.Add("remove:$LiteralPath")
            if ($DeleteKey) { [void]$global:TestCalls.Add("deletekey:$LiteralPath") }
            if ($global:TestRemoveThrows) { throw 'mock remove failure' }
        } -ParameterFilter { $LiteralPath -like 'Cert:*' }
    }

    Context 'Parse, parameters and what the tool can do' {
        It 'parses with zero errors in this PowerShell edition' {
            $errs = $null; $tok = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$tok, [ref]$errs)
            Assert-That ($errs.Count -eq 0) ("parse errors: " + ($errs | ForEach-Object { $_.Message }))
        }

        It 'fails in a non-interactive child when SourcePath is missing' {
            $r = Invoke-Child @('-OutputPath', 'x')
            Assert-That ($r.Exit -ne 0) "expected non-zero exit, got $($r.Exit)"
        }

        It 'has only -SourcePath and -OutputPath: no way to choose a certificate, trust it, or change what is signed' {
            $tok = $null; $errs = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$tok, [ref]$errs)
            $names = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath }) -join ','
            Assert-That ($names -eq 'SourcePath,OutputPath') "unexpected parameters: $names"
        }

        It 'removes nothing but the throwaway certificate, and never imports or trusts a certificate' {
            $tok = $null; $errs = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$tok, [ref]$errs)
            $cmds = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
            $removes = @($cmds | Where-Object { $_.GetCommandName() -eq 'Remove-Item' })
            Assert-That ($removes.Count -eq 1) "expected one Remove-Item (the certificate), found $($removes.Count)"
            Assert-That ($removes[0].Extent.Text -like '*-DeleteKey*') 'the only Remove-Item is not the certificate removal with -DeleteKey'
            foreach ($bad in @('Import-Certificate', 'Import-PfxCertificate', 'Invoke-Expression', 'Clear-Content')) {
                $hits = @($cmds | Where-Object { $_.GetCommandName() -eq $bad })
                Assert-That ($hits.Count -eq 0) "the tool calls $bad"
            }
        }

        It 'says in its help that CI never trusts the certificate and when Valid is seen' {
            $text = Get-Content -LiteralPath $toolPath -Raw
            Assert-That ($text -match 'never trusted by this tool') 'help does not say the certificate is never trusted'
            Assert-That ($text -match 'Valid is only seen on a test machine') 'help does not say where Valid is seen'
        }
    }

    Context 'Subject string' {
        It 'uses a test subject that is a valid X.500 name and reads back unchanged' {
            # The script hard-codes the subject it passes to New-SelfSignedCertificate. If the string is not a
            # valid distinguished name, certificate creation fails. Pull the literal out without running it.
            $tok = $null; $errs = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$tok, [ref]$errs)
            $assign = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$TestSubject' }, $true)
            Assert-That ($null -ne $assign) 'could not find the $TestSubject assignment'
            $subject = $assign.Right.Expression.Value
            $dn = $null
            try { $dn = New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName($subject) } catch { }
            Assert-That ($null -ne $dn) "'$subject' is not a valid X.500 name (unescaped comma?)"
            Assert-That ($dn.Name -eq $subject) "subject reads back as '$($dn.Name)'"
            Assert-That ($subject -eq 'CN=Pilot Test Signing - not for production') "unexpected subject '$subject'"
        }

        It 'requests the throwaway certificate with that subject' {
            $case = New-Case 'subject-run'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            Assert-That ($global:TestNewCertArgs.Subject -eq 'CN=Pilot Test Signing - not for production') "subject passed: $($global:TestNewCertArgs.Subject)"
        }
    }

    Context 'Output folder rule: must not exist, or must be empty; nothing is ever deleted' {
        It 'accepts an output folder that does not exist, and one that exists and is empty' {
            $case = New-Case 'o-ok'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r1 = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -eq $r1.Error) "missing output folder refused: $($r1.Error)"
            $case2 = New-Case 'o-empty'
            [void](Write-Fixture (Join-Path $case2 'src') 'a.ps1')
            [void][IO.Directory]::CreateDirectory((Join-Path $case2 'out'))
            $r2 = Invoke-Tool (& $okParams $case2 @{})
            Assert-That ($null -eq $r2.Error) "empty output folder refused: $($r2.Error)"
            Assert-That (Test-Path -LiteralPath (Join-Path $case2 'out\signing-report.json')) 'no report in the empty folder'
        }

        It 'refuses an output folder that already holds anything, leaves it exactly as it was, and creates no certificate' {
            $case = New-Case 'o-full'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            [void](Write-Fixture (Join-Path $case 'out') 'keep.txt' 'mine')
            $before = (Get-Tree (Join-Path $case 'out')) -join ';'
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like '*empty folder*') "unexpected: $($r.Error)"
            Assert-That (((Get-Tree (Join-Path $case 'out')) -join ';') -eq $before) 'the output folder was changed'
            Assert-That ((Test-Called 'newcert') -eq 0) 'a certificate was created before the refusal'
            $r2 = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            Assert-That ($r2.Error -like '*empty folder*') "dry run did not refuse: $($r2.Error)"
        }

        It 'refuses a pre-existing signed folder, even one an earlier run made, and removes nothing' {
            $case = New-Case 'o-signed'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $mine = Write-Fixture (Join-Path $case 'out') 'signed\old\a.ps1' 'from an earlier run'
            [void](Write-Fixture (Join-Path $case 'out') 'signing-report.json' '{"old":true}')
            $before = (Get-Tree (Join-Path $case 'out')) -join ';'
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like '*empty folder*') "unexpected: $($r.Error)"
            Assert-That (Test-Path -LiteralPath $mine) 'a file in the existing signed folder was removed'
            Assert-That (((Get-Tree (Join-Path $case 'out')) -join ';') -eq $before) 'the output folder changed'
            Assert-That ((Test-Called 'remove:*') -eq 0) 'something was removed'
        }

        It 'refuses an output path that is a file' {
            $case = New-Case 'o-file'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $f = Write-Fixture $case 'out' 'i am a file'
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like '*not a folder*') "unexpected: $($r.Error)"
            Assert-That ([IO.File]::ReadAllText($f) -eq 'i am a file') 'the file was changed'
        }

        It 'refuses an output folder equal to the source, also with different case, a trailing slash or dot segments' {
            $case = New-Case 'p-equal'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $src = Join-Path $case 'src'
            $r = Invoke-Tool @{ SourcePath = $src; OutputPath = $src; WhatIf = $true }
            Assert-That ($r.Error -like '*equal to, or above*') "unexpected error: $($r.Error)"
            foreach ($o in @($src.ToUpper(), ($src + '\'), (Join-Path $src '..\src'))) {
                $r2 = Invoke-Tool @{ SourcePath = $src; OutputPath = $o; WhatIf = $true }
                Assert-That ($null -ne $r2.Error) "accepted output '$o'"
            }
        }

        It 'refuses an output folder above the source' {
            $case = New-Case 'p-above'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r = Invoke-Tool @{ SourcePath = (Join-Path $case 'src'); OutputPath = $case; WhatIf = $true }
            Assert-That ($r.Error -like '*equal to, or above*') "unexpected error: $($r.Error)"
        }

        It 'refuses an output folder inside the source' {
            $case = New-Case 'p-inside'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r = Invoke-Tool @{ SourcePath = (Join-Path $case 'src'); OutputPath = (Join-Path $case 'src\out'); WhatIf = $true }
            Assert-That ($r.Error -like '*inside SourcePath*') "unexpected error: $($r.Error)"
        }

        It 'refuses a drive root as the output folder' {
            $case = New-Case 'p-root'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $drive = [IO.Path]::GetPathRoot($case)
            foreach ($o in @($drive, ($drive.TrimEnd('\') + '/'))) {
                $r = Invoke-Tool @{ SourcePath = (Join-Path $case 'src'); OutputPath = $o; WhatIf = $true }
                Assert-That ($null -ne $r.Error) "accepted drive root '$o'"
            }
        }

        It 'refuses a drive root as the source folder before listing anything, instead of reading it as the current folder on that drive' {
            # Safety net: without the guard the tool would list C: (the current folder on drive C). The mock
            # answers any listing of a bare drive or root with nothing and records it, so no drive is ever read.
            $global:TestListed = New-Object System.Collections.ArrayList
            Mock Get-ChildItem { [void]$global:TestListed.Add([string]@($LiteralPath)[0]) } -ParameterFilter { ([string]@($LiteralPath)[0]).TrimEnd('\', '/').Length -le 2 }
            $case = New-Case 'p-srcroot'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $drive = [IO.Path]::GetPathRoot($case)
            foreach ($s in @($drive, ($drive.TrimEnd('\') + '/'))) {
                $r = Invoke-Tool @{ SourcePath = $s; OutputPath = (Join-Path $case 'out'); WhatIf = $true }
                Assert-That ($r.Error -like '*must not be a drive or share root*') "drive root '$s' as the source gave: $($r.Error)"
            }
            Assert-That ($global:TestListed.Count -eq 0) ('a drive was listed: ' + ($global:TestListed -join ','))
            Assert-That ($global:TestCalls.Count -eq 0) ('commands called: ' + ($global:TestCalls -join ','))
        }

        It 'accepts a normal source folder given with a trailing slash or backslash, with correct relative paths' {
            $case = New-Case 'p-srcslash'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $src 'sub\b.ps1')
            foreach ($s in @(($src + '\'), ($src + '/'))) {
                $r = Invoke-Tool @{ SourcePath = $s; OutputPath = (Join-Path $case 'out'); WhatIf = $true }
                Assert-That ($null -eq $r.Error) "source '$s' refused: $($r.Error)"
                $lines = @($r.Output) -join '|'
                Assert-That ($lines -eq 'Would sign: a.ps1|Would sign: sub\b.ps1') "unexpected listing for '$s': $lines"
            }
        }

        It 'allows a sibling folder whose name starts with the source name' {
            $case = New-Case 'p-sibling'
            [void](Write-Fixture (Join-Path $case 'scripts') 'a.ps1')
            $r = Invoke-Tool @{ SourcePath = (Join-Path $case 'scripts'); OutputPath = (Join-Path $case 'scripts-out'); WhatIf = $true }
            Assert-That ($null -eq $r.Error) "rejected a legitimate sibling: $($r.Error)"
        }

        It 'refuses a source that does not exist or is a file' {
            $case = New-Case 'p-nosrc'
            $f = Write-Fixture $case 'file.ps1'
            $r1 = Invoke-Tool @{ SourcePath = (Join-Path $case 'missing'); OutputPath = (Join-Path $case 'out'); WhatIf = $true }
            Assert-That ($null -ne $r1.Error) 'missing source accepted'
            $r2 = Invoke-Tool @{ SourcePath = $f; OutputPath = (Join-Path $case 'out'); WhatIf = $true }
            Assert-That ($r2.Error -like '*not a folder*') "unexpected error: $($r2.Error)"
        }

        It 'handles spaces and brackets in source and output paths, in a dry run and in a full (mocked-signing) run' {
            $case = New-Case 'p-chars'
            $src = Join-Path $case 'my scripts [v1]'
            [void](Write-Fixture $src 'sub dir [x]\a b[1].ps1')
            $out = Join-Path $case 'out [v1]'
            $r = Invoke-Tool @{ SourcePath = $src; OutputPath = $out; WhatIf = $true }
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            Assert-That ((@($r.Output) -join '|').Contains('Would sign: sub dir [x]\a b[1].ps1')) "output: $(@($r.Output) -join '|')"
            $r2 = Invoke-Tool @{ SourcePath = $src; OutputPath = $out }
            Assert-That ($null -eq $r2.Error) "error: $($r2.Error)"
            Assert-That (Test-Path -LiteralPath (Join-Path $out 'signed\sub dir [x]\a b[1].ps1')) 'signed copy missing'
            Assert-That (Test-Path -LiteralPath (Join-Path $out 'signing-report.json')) 'report missing'
        }

        It 'passes a literal (non-wildcard) path to the signing and verify calls' {
            # Set-AuthenticodeSignature and Get-AuthenticodeSignature treat -FilePath as a wildcard pattern, so a
            # path containing [ ] is not found unless -LiteralPath is used. The mocks record which parameter was bound.
            $case = New-Case 'p-literal'
            [void](Write-Fixture (Join-Path $case 'src') 'dir [1]\a[1].ps1')
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            Assert-That ((Test-Called 'wildcard-path:*') -eq 0) ('a wildcard -FilePath was used: ' + ($global:TestCalls -join ','))
            Assert-That ((Test-Called 'sign:a[[]1].ps1') -eq 1) ('signing did not get the literal path: ' + ($global:TestCalls -join ','))
        }
    }

    Context 'File handling' {
        It 'fails clearly when no file matches' {
            $case = New-Case 'f-none'
            [void](Write-Fixture (Join-Path $case 'src') 'readme.txt')
            $r = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            Assert-That ($r.Error -like 'No files matching*') "unexpected error: $($r.Error)"
        }

        It 'finds nested .ps1, .psm1, .psd1 and .ps1xml files, skips other types and skips .git' {
            $case = New-Case 'f-nested'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $src 'sub\deep\b.psm1')
            [void](Write-Fixture $src 'notes.txt')
            [void](Write-Fixture $src 'helper.cmd')
            [void](Write-Fixture $src 'data.psd1')
            [void](Write-Fixture $src 'x.ps1xml' '<Configuration/>')
            [void](Write-Fixture $src '.git\hooks\x.ps1')
            $r = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            $lines = @($r.Output) -join '|'
            Assert-That ($lines -like '*Would sign: a.ps1*') "a.ps1 missing: $lines"
            Assert-That ($lines -like '*Would sign: sub\deep\b.psm1*') "nested file missing: $lines"
            Assert-That ($lines -like '*Would sign: data.psd1*') "a .psd1 is not signed: $lines"
            Assert-That ($lines -like '*Would sign: x.ps1xml*') "a .ps1xml is not signed: $lines"
            Assert-That ($lines -notlike '*notes.txt*') "unexpected file listed: $lines"
            Assert-That ($lines -notlike '*helper.cmd*') "unexpected file listed: $lines"
            Assert-That ($lines -notlike '*.git*') ".git content listed: $lines"
        }

        It 'refuses source file names that Test-SignedScripts manifest validation would reject, while allowing brackets and parentheses' {
            $case1 = New-Case 'f-badname'
            [void](Write-Fixture (Join-Path $case1 'src') 'a..b.ps1')
            $r1 = Invoke-Tool (& $okParams $case1 @{ WhatIf = $true })
            Assert-That ($r1.Error -like '*not a plain relative path*') "double-dot name accepted: $($r1.Error)"
            $case2 = New-Case 'f-badname2'
            [void](Write-Fixture (Join-Path $case2 'src') 'x$y.ps1')
            $r2 = Invoke-Tool (& $okParams $case2 @{ WhatIf = $true })
            Assert-That ($r2.Error -like '*not a plain relative path*') "dollar sign name accepted: $($r2.Error)"
            $case3 = New-Case 'f-parens'
            [void](Write-Fixture (Join-Path $case3 'src') 'Get-Report (v2).ps1')
            $r3 = Invoke-Tool (& $okParams $case3 @{ WhatIf = $true })
            Assert-That ($null -eq $r3.Error) "parentheses rejected: $($r3.Error)"
        }

        It 'refuses non-ASCII text saved without a byte order mark' {
            $case = New-Case 'f-nobom'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1' ("Write-Output 'caf" + [char]0xE9 + "'") $false)
            $r = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            Assert-That ($r.Error -like '*byte order mark*') "unexpected error: $($r.Error)"
        }

        It 'accepts non-ASCII text with a UTF-8 BOM, with a UTF-16 BOM, and plain ASCII' {
            $case = New-Case 'f-bom'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'u8.ps1' ("Write-Output 'caf" + [char]0xE9 + "'") $true)
            [IO.File]::WriteAllText((Join-Path $src 'u16.ps1'), ("Write-Output 'caf" + [char]0xE9 + "'"), [System.Text.Encoding]::Unicode)
            [void](Write-Fixture $src 'ascii.ps1')
            $r = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            Assert-That (@($r.Output).Count -eq 3) "expected 3 files, got $(@($r.Output).Count)"
        }

        It 'refuses a junction in the source folder, even when nothing under it would be signed' {
            $case = New-Case 'f-junction'
            $src = Join-Path $case 'src'
            $outside = Join-Path $case 'outside'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $outside 'evil.ps1')
            [void](Write-Fixture $outside 'notes.txt')
            $jct = Join-Path $src 'link'
            [void](New-Item -ItemType Junction -Path $jct -Target $outside)
            [void]$junctions.Add($jct)
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like '*symlink or junction*link*') "junction not refused: err=$($r.Error)"
            Assert-That ((Test-Called 'sign:*') -eq 0) 'something was signed after the refusal'
            Assert-That ((Test-Called 'newcert') -eq 0) 'a certificate was created before the refusal'
            $r2 = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            Assert-That ($r2.Error -like '*symlink or junction*') "dry run did not refuse: $($r2.Error)"
        }

        It 'refuses a junction to an empty folder nested in the source' {
            $case = New-Case 'f-junction2'
            $src = Join-Path $case 'src'
            $outside = Join-Path $case 'empty-target'
            [void](Write-Fixture $src 'sub\a.ps1')
            [void][IO.Directory]::CreateDirectory($outside)
            $jct = Join-Path $src 'sub\deep-link'
            [void](New-Item -ItemType Junction -Path $jct -Target $outside)
            [void]$junctions.Add($jct)
            $r = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            Assert-That ($r.Error -like '*symlink or junction*deep-link*') "nested junction not refused: err=$($r.Error)"
        }

        It 'refuses a file symlink inside the source folder (skipped if symlinks cannot be created here)' {
            $case = New-Case 'f-symlink'
            $src = Join-Path $case 'src'
            $outside = Write-Fixture $case 'outside.ps1'
            [void](Write-Fixture $src 'a.ps1')
            $link = Join-Path $src 'link.ps1'
            $made = $true
            try { [void](New-Item -ItemType SymbolicLink -Path $link -Target $outside -ErrorAction Stop) } catch { $made = $false }
            if (-not $made) { Write-Host '    NOT RUN: this account cannot create symbolic links.'; return }
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like '*symlink or junction*') "unexpected error: $($r.Error)"
            Assert-That ((Test-Called 'sign:*') -eq 0) 'something was signed after the refusal'
        }

        It 'copies an already-signed source file and records its own hash' {
            $case = New-Case 'f-signed'
            $src = Join-Path $case 'src'
            $body = "Write-Output 1`r`n# SIG # Begin signature block`r`n# MIIFAKE`r`n# SIG # End signature block`r`n"
            [void](Write-Fixture $src 'a.ps1' $body)
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            $h = (Get-FileHash -LiteralPath (Join-Path $src 'a.ps1') -Algorithm SHA256).Hash
            Assert-That (@((Read-Report $case).files)[0].sourceSha256 -eq $h) 'sourceSha256 does not match the source file'
        }

        It 'leaves a read-only source file untouched and gives signing a writable copy' {
            $case = New-Case 'f-readonly'
            $src = Join-Path $case 'src'
            $f = Write-Fixture $src 'a.ps1'
            Set-ItemProperty -LiteralPath $f -Name IsReadOnly -Value $true
            try {
                $r = Invoke-Tool (& $okParams $case @{})
                Assert-That ($null -eq $r.Error) "error: $($r.Error)"
                $copy = Get-Item -LiteralPath (Join-Path $case 'out\signed\a.ps1')
                # Set-AuthenticodeSignature must append a signature block to the copy, so a read-only copy would fail on the runner.
                Assert-That (-not $copy.IsReadOnly) 'the signed copy is read-only; real signing would fail with access denied (inferred, cannot be proven without a certificate)'
            }
            finally { Set-ItemProperty -LiteralPath $f -Name IsReadOnly -Value $false }
        }
    }

    Context 'Dry run (-WhatIf)' {
        It 'changes nothing on disk and calls no certificate or signing command' {
            $case = New-Case 'w-dry'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $src 'sub\b.ps1')
            $before = (Get-Tree $case) -join ';'
            $r = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            $after = (Get-Tree $case) -join ';'
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            Assert-That ($before -eq $after) 'folder tree changed during -WhatIf'
            Assert-That (-not (Test-Path -LiteralPath (Join-Path $case 'out'))) 'output folder was created'
            Assert-That ($global:TestCalls.Count -eq 0) ("commands called during -WhatIf: " + ($global:TestCalls -join ','))
            Assert-That (@($r.Output).Count -eq 2) "expected 2 'Would sign' lines, got $(@($r.Output).Count)"
        }

        It 'leaves an existing empty output folder empty' {
            $case = New-Case 'w-dry-empty'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            [void][IO.Directory]::CreateDirectory((Join-Path $case 'out'))
            $r = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            Assert-That (@(Get-ChildItem -LiteralPath (Join-Path $case 'out') -Force).Count -eq 0) 'the dry run wrote into the output folder'
        }

        It 'still enforces the byte order mark check' {
            $case = New-Case 'w-dry3'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1' ("Write-Output '" + [char]0xE9 + "'") $false)
            $r = Invoke-Tool (& $okParams $case @{ WhatIf = $true })
            Assert-That ($null -ne $r.Error) 'dry run hid a problem the real run would hit'
        }
    }

    Context 'Throwaway certificate run (mocked)' {
        It 'creates a short-lived, non-exportable code signing certificate, signs, verifies, exports the public part and reports' {
            $case = New-Case 'r-basic'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $src 'sub\b.psm1')
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            Assert-That ($global:TestNewCertArgs.Store -eq 'Cert:\CurrentUser\My') 'wrong store for the throwaway certificate'
            Assert-That ([string]$global:TestNewCertArgs.Export -eq 'NonExportable') 'throwaway key is exportable'
            $days = ($global:TestNewCertArgs.NotAfter - (Get-Date)).TotalDays
            Assert-That ($days -gt 1.9 -and $days -lt 2.1) "unexpected lifetime: $days days"
            Assert-That ((Test-Called 'sign:*') -eq 2) 'expected two files signed'
            Assert-That ((Test-Called 'verify') -eq 2) 'expected two verifications'
            Assert-That ((Test-Called 'export') -eq 1) 'the public certificate was not exported once'
            Assert-That ((Test-Called 'import:*') -eq 0) 'a certificate was imported (trusted)'
            $summary = $r.Output | Where-Object { $_ -is [pscustomobject] -or $_.GetType().Name -eq 'PSCustomObject' } | Select-Object -Last 1
            Assert-That ($summary.SignedCount -eq 2) 'summary SignedCount wrong'
            Assert-That ($summary.SignerThumbprint -eq $global:TestCert.Thumbprint) 'summary thumbprint wrong'
        }

        It 'writes a JSON report with exactly the agreed fields, relative forward-slash paths and no absolute paths or names' {
            $env:GITHUB_SHA = '0123456789abcdef0123456789abcdef01234567'
            $env:GITHUB_REF = 'refs/heads/main'
            $case = New-Case 'r-report'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $src 'sub\b.psm1')
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            $raw = Get-Content -LiteralPath (Join-Path $case 'out\signing-report.json') -Raw
            $rep = $raw | ConvertFrom-Json
            $props = @($rep.PSObject.Properties.Name)
            foreach ($k in 'generatedUtc', 'sourceCommit', 'sourceRef', 'signerThumbprint', 'signerSubject', 'files') {
                Assert-That ($props -contains $k) "report is missing '$k'"
            }
            foreach ($k in 'toolVersion', 'runId', 'timestampServer', 'testCertificate') {
                Assert-That ($props -notcontains $k) "report still has '$k'"
            }
            Assert-That ($rep.sourceCommit -eq '0123456789abcdef0123456789abcdef01234567') 'sourceCommit not recorded'
            Assert-That ($rep.sourceRef -eq 'refs/heads/main') "sourceRef was '$($rep.sourceRef)'"
            Assert-That ($rep.signerThumbprint -eq $global:TestCert.Thumbprint) 'signerThumbprint wrong'
            $paths = @($rep.files | ForEach-Object { $_.path })
            Assert-That (($paths -contains 'a.ps1') -and ($paths -contains 'sub/b.psm1')) "paths: $($paths -join ',')"
            Assert-That ($raw -notmatch '[A-Za-z]:\\\\|[A-Za-z]:/') 'report holds a drive-letter path'
            Assert-That ($raw -notlike "*$($env:USERNAME)*") 'report holds the user name'
            Assert-That ($raw -notlike "*$($env:COMPUTERNAME)*") 'report holds the computer name'
            Assert-That ($raw -notlike "*$case*") 'report holds the fixture path'
            $reportBytes = [IO.File]::ReadAllBytes((Join-Path $case 'out\signing-report.json'))
            $hasBom = ($reportBytes.Length -ge 3 -and $reportBytes[0] -eq 0xEF -and $reportBytes[1] -eq 0xBB -and $reportBytes[2] -eq 0xBF)
            Assert-That (-not $hasBom) 'signing-report.json should be UTF-8 without a byte order mark'
            foreach ($e in $rep.files) { Assert-That ($e.sourceSha256 -match '^[0-9A-F]{64}$' -and $e.signedSha256 -match '^[0-9A-F]{64}$') 'bad hash format' }
        }

        It 'records each file as statusAtSigning, and not as a bare status that reads like a lasting verdict' {
            $global:TestStatus = 'NotTrusted'
            $case = New-Case 'r-status'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            $e = @((Read-Report $case).files)[0]
            $names = @($e.PSObject.Properties.Name)
            Assert-That ($names -contains 'statusAtSigning') 'statusAtSigning is missing'
            Assert-That ($names -notcontains 'status') "the old 'status' field is still there"
            Assert-That ($e.statusAtSigning -eq 'NotTrusted') "statusAtSigning was '$($e.statusAtSigning)'"
        }

        It 'writes files as an array even when there is a single file' {
            $case = New-Case 'r-single'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            [void](Invoke-Tool (& $okParams $case @{}))
            $raw = Get-Content -LiteralPath (Join-Path $case 'out\signing-report.json') -Raw
            Assert-That ($raw -match '"files"\s*:\s*\[') 'files is not a JSON array'
        }

        It 'gives the same report apart from the timestamp when run twice into fresh folders' {
            $case = New-Case 'r-idem'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $src 'sub\b.ps1')
            [void](Invoke-Tool @{ SourcePath = $src; OutputPath = (Join-Path $case 'out1') })
            [void](Invoke-Tool @{ SourcePath = $src; OutputPath = (Join-Path $case 'out2') })
            $first = (Get-Content -LiteralPath (Join-Path $case 'out1\signing-report.json') -Raw) -replace '"generatedUtc":\s*"[^"]*"', ''
            $second = (Get-Content -LiteralPath (Join-Path $case 'out2\signing-report.json') -Raw) -replace '"generatedUtc":\s*"[^"]*"', ''
            Assert-That ($first -eq $second) 'report differs between identical runs'
        }

        It 'refuses to run a second time into the same output folder' {
            $case = New-Case 'r-rerun'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r1 = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -eq $r1.Error) "first run: $($r1.Error)"
            $before = (Get-Tree (Join-Path $case 'out')) -join ';'
            $r2 = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r2.Error -like '*empty folder*') "second run: $($r2.Error)"
            Assert-That (((Get-Tree (Join-Path $case 'out')) -join ';') -eq $before) 'the second run changed the output'
        }

        It 'never changes the source folder' {
            $case = New-Case 'r-src'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $src 'sub\b.ps1')
            $before = (Get-Tree $src) -join ';'
            $hashes = (Get-ChildItem -LiteralPath $src -Recurse -File | Get-FileHash | ForEach-Object { $_.Hash }) -join ';'
            [void](Invoke-Tool (& $okParams $case @{}))
            Assert-That ((Get-Tree $src) -join ';' -eq $before) 'source tree changed'
            Assert-That (((Get-ChildItem -LiteralPath $src -Recurse -File | Get-FileHash | ForEach-Object { $_.Hash }) -join ';') -eq $hashes) 'source content changed'
        }

        It 'records the source hash from before the copy, equal to the source file hash' {
            $case = New-Case 'r-hashorder'
            $src = Join-Path $case 'src'
            $f = Write-Fixture $src 'a.ps1' 'Write-Output ''v1'''
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -eq $r.Error) "error: $($r.Error)"
            $e = @((Read-Report $case).files)[0]
            Assert-That ($e.sourceSha256 -eq (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash) 'sourceSha256 differs from the source file'
            Assert-That ($e.signedSha256 -eq (Get-FileHash -LiteralPath (Join-Path $case 'out\signed\a.ps1') -Algorithm SHA256).Hash) 'signedSha256 differs from the signed copy'
        }
    }

    Context 'Copy integrity (mocked Copy-Item, kept in its own Context so the mock does not leak)' {
        BeforeEach {
            # Simulates the source changing between the hash and the copy: the copy comes out different.
            Mock Copy-Item { [IO.File]::WriteAllText($Destination, 'Write-Output ''something else''') }
        }

        It 'fails when the copy does not match the hash taken from the source before copying, signs nothing and writes no report' {
            $case = New-Case 'r-toctou'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like '*does not match the source*') "unexpected: $($r.Error)"
            Assert-That ((Test-Called 'sign:*') -eq 0) 'a mismatching copy was signed'
            Assert-That (-not (Test-Path -LiteralPath (Join-Path $case 'out\signing-report.json'))) 'a report exists for a mismatching copy'
        }
    }

    Context 'Signature checks (mocked)' {
        It 'accepts Valid, UnknownError and NotTrusted when the signer is the certificate that was made' {
            foreach ($st in @('Valid', 'UnknownError', 'NotTrusted')) {
                $global:TestStatus = $st
                $case = New-Case 's-ok'
                [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
                $r = Invoke-Tool (& $okParams $case @{})
                Assert-That ($null -eq $r.Error) "$st rejected: $($r.Error)"
            }
        }

        It 'throws on any other status, such as HashMismatch, NotSigned or Incompatible' {
            foreach ($st in @('HashMismatch', 'NotSigned', 'Incompatible', 'NotSupportedFileFormat')) {
                $global:TestStatus = $st
                $case = New-Case 's-hash'
                [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
                $r = Invoke-Tool (& $okParams $case @{})
                Assert-That ($r.Error -like 'Signature check failed*') "$st : $($r.Error)"
                Assert-That (-not (Test-Path -LiteralPath (Join-Path $case 'out\signing-report.json'))) "a report exists after $st"
            }
        }

        It 'throws when the signer on the file is not the certificate that was made, even with an accepted status' {
            $case = New-Case 's-other'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $global:TestStatus = 'Valid'
            $global:TestSigner = New-TestCert 'CN=Someone Else'
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like 'Signature check failed*') "unexpected: $($r.Error)"
        }

        It 'throws when the file has no signer certificate' {
            $case = New-Case 's-null'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $global:TestSigner = $null
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like 'Signature check failed*') "unexpected: $($r.Error)"
        }

        It 'throws when signing throws' {
            $case = New-Case 's-throw'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $global:TestSignThrows = $true
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like '*mock sign failure*') "unexpected: $($r.Error)"
        }
    }

    Context 'A failed run: partial output stays, nothing is deleted, there is no report' {
        It 'leaves the partial signed output in place, writes no report and still fails' {
            $case = New-Case 'x-partial'
            $src = Join-Path $case 'src'
            [void](Write-Fixture $src 'a.ps1')
            [void](Write-Fixture $src 'b.ps1')
            $global:TestSignThrows = $true
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($null -ne $r.Error) 'the run should have failed'
            Assert-That (-not (Test-Path -LiteralPath (Join-Path $case 'out\signing-report.json'))) 'a failed run wrote a report'
            Assert-That (Test-Path -LiteralPath (Join-Path $case 'out\signed')) 'the partial signed folder was deleted'
            Assert-That (@(Get-ChildItem -LiteralPath (Join-Path $case 'out\signed') -Recurse -File).Count -ge 1) 'the partial copies were deleted'
            Assert-That ((Test-Called 'remove:*') -eq 1) ('more than the certificate was removed: ' + ($global:TestCalls -join ','))
        }

        It 'does not write the report when certificate cleanup fails after good signing' {
            $global:TestRemoveThrows = $true
            $case = New-Case 'x-cleanupreport'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like '*cleanup failed*') "unexpected: $($r.Error)"
            Assert-That (-not (Test-Path -LiteralPath (Join-Path $case 'out\signing-report.json'))) 'a report was written although cleanup failed'
        }
    }

    Context 'Cleanup in finally (mocked)' {
        It 'removes the throwaway certificate, with its private key, after a successful run' {
            $case = New-Case 'c-ok'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            [void](Invoke-Tool (& $okParams $case @{}))
            $t = $global:TestCert.Thumbprint
            Assert-That ((Test-Called "remove:Cert:\CurrentUser\My\$t") -eq 1) ('calls: ' + ($global:TestCalls -join ','))
            Assert-That ((Test-Called "deletekey:Cert:\CurrentUser\My\$t") -eq 1) ('-DeleteKey missing: ' + ($global:TestCalls -join ','))
            Assert-That ((Test-Called 'remove:*') -eq 1) ('something else was removed: ' + ($global:TestCalls -join ','))
        }

        It 'removes the throwaway certificate when signing fails' {
            $case = New-Case 'c-fail'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $global:TestSignThrows = $true
            [void](Invoke-Tool (& $okParams $case @{}))
            $t = $global:TestCert.Thumbprint
            Assert-That ((Test-Called "deletekey:Cert:\CurrentUser\My\$t") -eq 1) ('calls: ' + ($global:TestCalls -join ','))
        }

        It 'removes the throwaway certificate when verification fails' {
            $case = New-Case 'c-verify'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $global:TestStatus = 'HashMismatch'
            [void](Invoke-Tool (& $okParams $case @{}))
            $t = $global:TestCert.Thumbprint
            Assert-That ((Test-Called "deletekey:Cert:\CurrentUser\My\$t") -eq 1) ('calls: ' + ($global:TestCalls -join ','))
        }

        It 'does nothing in finally when certificate creation itself fails' {
            $case = New-Case 'c-nocert'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $global:TestCert = $null
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ((Test-Called 'remove:*') -eq 0) 'removal attempted with no certificate'
        }

        It 'reports a cleanup failure loudly: warns with the thumbprint and fails an otherwise good run' {
            $global:TestRemoveThrows = $true
            $case = New-Case 'c-loud'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r = Invoke-Tool (& $okParams $case @{})
            $t = $global:TestCert.Thumbprint
            Assert-That ($null -ne $r.Error -and $r.Error -like '*cleanup failed*') "a failed removal did not fail the run: error=$($r.Error)"
            Assert-That ($r.Error -like "*$t*") 'the error does not name the thumbprint'
            $w = @($global:TestWarnings) -join '|'
            Assert-That ($w -like "*$t*" -and $w -like '*CLEANUP FAILED*') "warning does not name the thumbprint: $w"
        }

        It 'keeps the original error when signing fails and cleanup fails too' {
            $global:TestRemoveThrows = $true
            $global:TestSignThrows = $true
            $case = New-Case 'c-both'
            [void](Write-Fixture (Join-Path $case 'src') 'a.ps1')
            $r = Invoke-Tool (& $okParams $case @{})
            Assert-That ($r.Error -like '*mock sign failure*') "the original error was replaced: $($r.Error)"
            Assert-That (@($global:TestWarnings | Where-Object { $_ -like '*CLEANUP FAILED*' }).Count -eq 1) 'the failed cleanup was not warned about'
        }
    }
}
