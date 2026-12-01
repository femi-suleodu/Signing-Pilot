# Tests for tools\Submit-SigningRequest.ps1
#
# Written in the syntax subset that runs on Pester 3.4 and Pester 5: Describe/It, BeforeAll/AfterAll,
# and throw-based checks (Assert-That). No real certificates or Git calls are made.

Describe 'Submit-SigningRequest' {

    BeforeAll {
        $toolPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\Submit-SigningRequest.ps1'
        $signPath = Join-Path (Split-Path -Parent $PSScriptRoot) 'tools\Invoke-ScriptSigning.ps1'
        $baseTemp = if ($env:PILOT_TEST_TEMP) { $env:PILOT_TEST_TEMP } else { [IO.Path]::GetTempPath() }
        $tmpRoot = Join-Path $baseTemp ('submit-test-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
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

        function Write-RawFile {
            param([string]$Path, [string]$Text, [bool]$Bom = $false)
            [void][IO.Directory]::CreateDirectory((Split-Path -Parent $Path))
            [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($Bom)))
            $Path
        }

        function Invoke-Submit {
            param([hashtable]$Params)
            $r = @{ Output = @(); Error = $null }
            try { $r.Output = @(& $toolPath @Params) } catch { $r.Error = $_.Exception.Message }
            $r
        }
    }

    AfterAll {
        if (Test-Path -LiteralPath $tmpRoot) { Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'parses with zero errors and contains no exit statement or Write-Host call' {
        $tok = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$tok, [ref]$errs)
        Assert-That ($errs.Count -eq 0) ("parse errors: " + ($errs | ForEach-Object { $_.Message }))
        $exits = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.ExitStatementAst] }, $true))
        Assert-That ($exits.Count -eq 0) 'Submit-SigningRequest contains an exit statement'
        $hosts = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Write-Host' }, $true))
        Assert-That ($hosts.Count -eq 0) 'Submit-SigningRequest calls Write-Host'
    }

    It 'stages an LF script with CRLF endings, creates catalog.json, and passes Invoke-ScriptSigning -WhatIf' {
        $case = New-Case 's-basic'
        $inFile = Write-RawFile (Join-Path $case 'in\Reset-Spooler.ps1') "param()`nWrite-Output 'ok'`n"
        $scriptsDir = Join-Path $case 'scripts'
        $r = Invoke-Submit @{
            InputFile   = $inFile
            ScriptsRoot = $scriptsDir
            Subfolder   = 'TechServices'
            Owner       = 'Tech Services'
            RequestId   = 'REQ001001'
            Purpose     = 'Restarts print spooler on test workstations'
        }
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        $dest = Join-Path $scriptsDir 'TechServices\Reset-Spooler.ps1'
        Assert-That (Test-Path -LiteralPath $dest) 'staged script missing'
        $bytes = [IO.File]::ReadAllBytes($dest)
        $text = [IO.File]::ReadAllText($dest)
        Assert-That ($text -eq "param()`r`nWrite-Output 'ok'`r`n") 'line endings were not normalized to CRLF'
        Assert-That (-not ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)) 'ASCII script received an unnecessary BOM'

        $cat = Get-Content -LiteralPath (Join-Path $scriptsDir 'catalog.json') -Raw | ConvertFrom-Json
        Assert-That (@($cat.scripts).Count -eq 1) 'catalog should hold 1 entry'
        Assert-That ($cat.scripts[0].path -eq 'TechServices/Reset-Spooler.ps1') "unexpected path: $($cat.scripts[0].path)"
        Assert-That ($cat.scripts[0].requestId -eq 'REQ001001') 'requestId mismatch'

        $dry = @(& $signPath -SourcePath $scriptsDir -OutputPath (Join-Path $case 'out') -WhatIf) -join '|'
        Assert-That ($dry -like '*Would sign: TechServices\Reset-Spooler.ps1*') "signing dry run did not pick up staged script: $dry"
    }

    It 'adds a UTF-8 BOM when the submitted script has non-ASCII text so Invoke-ScriptSigning accepts it' {
        $case = New-Case 's-bom'
        $inFile = Write-RawFile (Join-Path $case 'in\Get-Cafe.ps1') ("Write-Output 'caf" + [char]0xE9 + "'`n") $false
        $scriptsDir = Join-Path $case 'scripts'
        $r = Invoke-Submit @{
            InputFile   = $inFile
            ScriptsRoot = $scriptsDir
            Owner       = 'SecOps'
            RequestId   = 'REQ001002'
            Purpose     = 'Non-ASCII output test'
        }
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        $bytes = [IO.File]::ReadAllBytes((Join-Path $scriptsDir 'Get-Cafe.ps1'))
        Assert-That ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) 'expected UTF-8 BOM on non-ASCII file'
        $dry = @(& $signPath -SourcePath $scriptsDir -OutputPath (Join-Path $case 'out') -WhatIf) -join '|'
        Assert-That ($dry -like '*Would sign: Get-Cafe.ps1*') "signing dry run refused BOM-normalized file: $dry"
    }

    It 'strips a trailing Authenticode signature block from a re-submitted script' {
        $case = New-Case 's-strip'
        $signedBody = "Write-Output 'v2'`r`n# SIG # Begin signature block`r`n# MIIFAKE`r`n# SIG # End signature block`r`n"
        $inFile = Write-RawFile (Join-Path $case 'in\Update-Helper.ps1') $signedBody
        $scriptsDir = Join-Path $case 'scripts'
        $r = Invoke-Submit @{
            InputFile   = $inFile
            ScriptsRoot = $scriptsDir
            Owner       = 'SecOps'
            RequestId   = 'REQ001003'
            Purpose     = 'Re-submitted edited script'
        }
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        $res = $r.Output | Select-Object -Last 1
        Assert-That ([bool]$res.StrippedOldSignature) 'StrippedOldSignature should be true'
        $stagedText = [IO.File]::ReadAllText((Join-Path $scriptsDir 'Update-Helper.ps1'))
        Assert-That ($stagedText -notlike '*SIG # Begin signature block*') 'old signature block remained in staged file'
    }

    It 'refuses syntax errors in PowerShell and malformed XML in .ps1xml before touching disk' {
        $case = New-Case 's-syntax'
        $badPs = Write-RawFile (Join-Path $case 'in\Broken.ps1') 'if ($true) { Write-Output 1'
        $badXml = Write-RawFile (Join-Path $case 'in\Broken.ps1xml') '<Types><Type></Types>'
        $scriptsDir = Join-Path $case 'scripts'
        $r1 = Invoke-Submit @{ InputFile = $badPs; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ1'; Purpose = 'Test' }
        Assert-That ($r1.Error -like '*syntax error*') "broken .ps1 accepted: $($r1.Error)"
        $r2 = Invoke-Submit @{ InputFile = $badXml; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ2'; Purpose = 'Test' }
        Assert-That ($r2.Error -like '*XML parse failed*') "broken .ps1xml accepted: $($r2.Error)"
        Assert-That (-not (Test-Path -LiteralPath $scriptsDir)) 'scripts folder created despite validation failure'
    }

    It 'refuses obvious hardcoded credentials or tokens' {
        $case = New-Case 's-secret'
        $secretPs = Write-RawFile (Join-Path $case 'in\Connect-Bad.ps1') "`$apiSecret = 'SuperSecretValue123!'`r`nWrite-Output 1"
        $scriptsDir = Join-Path $case 'scripts'
        $r = Invoke-Submit @{ InputFile = $secretPs; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ3'; Purpose = 'Test' }
        Assert-That ($r.Error -like '*credential*' -or $r.Error -like '*secret*') "inline secret accepted: $($r.Error)"
        Assert-That (-not (Test-Path -LiteralPath $scriptsDir)) 'scripts folder created despite secret check failure'
    }

    It 'refuses overwriting an existing staged script unless -AllowOverwrite is passed, and updates catalog.json cleanly' {
        $case = New-Case 's-overwrite'
        $in1 = Write-RawFile (Join-Path $case 'in\Sync.ps1') 'Write-Output 1'
        $scriptsDir = Join-Path $case 'scripts'
        $r1 = Invoke-Submit @{ InputFile = $in1; ScriptsRoot = $scriptsDir; Owner = 'Owner A'; RequestId = 'REQ10'; Purpose = 'Initial' }
        Assert-That ($null -eq $r1.Error) "initial stage failed: $($r1.Error)"

        [void](Write-RawFile $in1 'Write-Output 2')
        $r2 = Invoke-Submit @{ InputFile = $in1; ScriptsRoot = $scriptsDir; Owner = 'Owner A'; RequestId = 'REQ11'; Purpose = 'Update' }
        Assert-That ($r2.Error -like '*AllowOverwrite*') "overwrite succeeded without -AllowOverwrite: $($r2.Error)"

        $r3 = Invoke-Submit @{ InputFile = $in1; ScriptsRoot = $scriptsDir; Owner = 'Owner B'; RequestId = 'REQ11'; Purpose = 'Update'; AllowOverwrite = $true }
        Assert-That ($null -eq $r3.Error) "overwrite with -AllowOverwrite failed: $($r3.Error)"
        $cat = Get-Content -LiteralPath (Join-Path $scriptsDir 'catalog.json') -Raw | ConvertFrom-Json
        Assert-That (@($cat.scripts).Count -eq 1) "expected 1 catalog entry after update, got $(@($cat.scripts).Count)"
        Assert-That ($cat.scripts[0].requestId -eq 'REQ11' -and $cat.scripts[0].owner -eq 'Owner B') 'catalog entry was not updated'
        Assert-That ([int]$cat.scripts[0].revision -eq 2) "expected revision 2 after overwrite, got $($cat.scripts[0].revision)"
        $invMd = Get-Content -LiteralPath (Join-Path $scriptsDir 'INVENTORY.md') -Raw
        Assert-That ($invMd.Contains('| `Sync.ps1` | Internal | Owner B | 2 | REQ11 | Update |')) "INVENTORY.md did not record revision 2: $invMd"
    }

    It 'tracks Vendor (COTS) scripts in catalog.json and INVENTORY.md and requires -VendorApp when -Origin is Vendor' {
        $case = New-Case 's-vendor'
        $inFile = Write-RawFile (Join-Path $case 'in\Install-Helper.ps1') 'Write-Output 1'
        $scriptsDir = Join-Path $case 'scripts'
        $rMissing = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Origin = 'Vendor'; Owner = 'App Team'; RequestId = 'REQ20'; Purpose = 'Bundled installer helper' }
        Assert-That ($rMissing.Error -like '*VendorApp*') "Vendor script without -VendorApp accepted: $($rMissing.Error)"

        $rOk = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Subfolder = 'Vendor'; Origin = 'Vendor'; VendorApp = 'AcmeHelper 4.2'; Owner = 'App Team'; RequestId = 'REQ20'; Purpose = 'Bundled installer helper' }
        Assert-That ($null -eq $rOk.Error) "Vendor stage failed: $($rOk.Error)"
        $invMd = Get-Content -LiteralPath (Join-Path $scriptsDir 'INVENTORY.md') -Raw
        Assert-That ($invMd -like '*Vendor (AcmeHelper 4.2)*') "INVENTORY.md missing vendor label: $invMd"
    }

    It 'changes nothing on disk under -WhatIf' {
        $case = New-Case 's-whatif'
        $inFile = Write-RawFile (Join-Path $case 'in\Dry.ps1') 'Write-Output 1'
        $scriptsDir = Join-Path $case 'scripts'
        $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ99'; Purpose = 'Dry run'; WhatIf = $true }
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That (-not (Test-Path -LiteralPath $scriptsDir)) '-WhatIf created the destination folder'
    }

    # ---- -InPlace: the pull request route -------------------------------------------------------------

    It 'with -InPlace checks the file where it is, writes and changes nothing, and returns the record' {
        $case = New-Case 'p-basic'
        $scriptsDir = Join-Path $case 'scripts'
        $file = Write-RawFile (Join-Path $scriptsDir 'TechServices\Reset-Spooler.ps1') "param()`nWrite-Output 'ok'`n"
        $before = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        $r = Invoke-Submit @{
            InPlace     = $true
            InputFile   = $file
            ScriptsRoot = $scriptsDir
            Owner       = 'Tech Services'
            RequestId   = 'PR-12'
            Purpose     = 'Restarts print spooler on test workstations'
        }
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        $res = $r.Output | Select-Object -Last 1
        Assert-That ($res.RelativePath -eq 'TechServices/Reset-Spooler.ps1') "unexpected path: $($res.RelativePath)"
        Assert-That ([int]$res.Revision -eq 1 -and $res.RequestId -eq 'PR-12' -and $res.Owner -eq 'Tech Services' -and $res.Origin -eq 'Internal') 'record fields are wrong'
        Assert-That ((-not [bool]$res.Staged) -and [bool]$res.InPlace) 'result should say nothing was staged'
        Assert-That ($res.SourceSha256 -eq $before) 'record hash does not match the file'
        Assert-That ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -eq $before) 'the file was changed'
        Assert-That (-not (Test-Path -LiteralPath (Join-Path $scriptsDir 'catalog.json'))) 'catalog.json was written'
        Assert-That (-not (Test-Path -LiteralPath (Join-Path $scriptsDir 'INVENTORY.md'))) 'INVENTORY.md was written'
        Assert-That (@(Get-ChildItem -LiteralPath $scriptsDir -Recurse -File).Count -eq 1) 'extra files appeared under scripts'
    }

    It 'with -InPlace reports the next revision from the committed catalog and does not touch the catalog' {
        $case = New-Case 'p-rev'
        $scriptsDir = Join-Path $case 'scripts'
        $in = Write-RawFile (Join-Path $case 'in\Sync.ps1') 'Write-Output 1'
        [void](Invoke-Submit @{ InputFile = $in; ScriptsRoot = $scriptsDir; Owner = 'Owner A'; RequestId = 'REQ1'; Purpose = 'Initial' })
        [void](Invoke-Submit @{ InputFile = $in; ScriptsRoot = $scriptsDir; Owner = 'Owner A'; RequestId = 'REQ2'; Purpose = 'Update'; AllowOverwrite = $true })
        $catPath = Join-Path $scriptsDir 'catalog.json'
        $catBefore = (Get-FileHash -LiteralPath $catPath -Algorithm SHA256).Hash
        $invBefore = (Get-FileHash -LiteralPath (Join-Path $scriptsDir 'INVENTORY.md') -Algorithm SHA256).Hash
        $r = Invoke-Submit @{ InPlace = $true; InputFile = (Join-Path $scriptsDir 'Sync.ps1'); ScriptsRoot = $scriptsDir; Owner = 'Owner A'; RequestId = 'PR-7'; Purpose = 'Third change' }
        Assert-That ($null -eq $r.Error) "error: $($r.Error)"
        Assert-That ([int]($r.Output | Select-Object -Last 1).Revision -eq 3) 'expected revision 3'
        Assert-That ((Get-FileHash -LiteralPath $catPath -Algorithm SHA256).Hash -eq $catBefore) 'catalog.json changed'
        Assert-That ((Get-FileHash -LiteralPath (Join-Path $scriptsDir 'INVENTORY.md') -Algorithm SHA256).Hash -eq $invBefore) 'INVENTORY.md changed'
    }

    It 'with -InPlace refuses a file outside ScriptsRoot, and refuses -Subfolder and -AllowOverwrite' {
        $case = New-Case 'p-outside'
        $scriptsDir = Join-Path $case 'scripts'
        [void][IO.Directory]::CreateDirectory($scriptsDir)
        $outside = Write-RawFile (Join-Path $case 'elsewhere\Out.ps1') 'Write-Output 1'
        $sibling = Write-RawFile (Join-Path $case 'scripts-old\Near.ps1') 'Write-Output 1'
        $inside = Write-RawFile (Join-Path $scriptsDir 'In.ps1') 'Write-Output 1'
        $base = @{ InPlace = $true; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'PR-1'; Purpose = 'Test' }
        $r1 = Invoke-Submit ($base + @{ InputFile = $outside })
        Assert-That ($r1.Error -like '*must be inside ScriptsRoot*') "outside file accepted: $($r1.Error)"
        $r2 = Invoke-Submit ($base + @{ InputFile = $sibling })
        Assert-That ($r2.Error -like '*must be inside ScriptsRoot*') "sibling folder with the same prefix accepted: $($r2.Error)"
        $r3 = Invoke-Submit ($base + @{ InputFile = $inside; Subfolder = 'Team' })
        Assert-That ($r3.Error -like '*Subfolder*') "-Subfolder accepted: $($r3.Error)"
        $r4 = Invoke-Submit ($base + @{ InputFile = $inside; AllowOverwrite = $true })
        Assert-That ($r4.Error -like '*AllowOverwrite*') "-AllowOverwrite accepted: $($r4.Error)"
    }

    It 'with -InPlace refuses a leftover signature block instead of stripping it, and leaves the file alone' {
        $case = New-Case 'p-sig'
        $scriptsDir = Join-Path $case 'scripts'
        $file = Write-RawFile (Join-Path $scriptsDir 'Signed.ps1') "Write-Output 'v2'`r`n# SIG # Begin signature block`r`n# MIIFAKE`r`n# SIG # End signature block`r`n"
        $before = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
        $r = Invoke-Submit @{ InPlace = $true; InputFile = $file; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'PR-2'; Purpose = 'Test' }
        Assert-That ($r.Error -like '*signature block*') "signature block accepted: $($r.Error)"
        Assert-That ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -eq $before) 'the file was changed'
    }

    It 'with -InPlace refuses non-ASCII text that has no byte order mark, and accepts it with one' {
        $case = New-Case 'p-bom'
        $scriptsDir = Join-Path $case 'scripts'
        $text = "Write-Output 'caf" + [char]0xE9 + "'`r`n"
        $noBom = Write-RawFile (Join-Path $scriptsDir 'NoBom.ps1') $text $false
        $withBom = Write-RawFile (Join-Path $scriptsDir 'WithBom.ps1') $text $true
        $base = @{ InPlace = $true; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'PR-3'; Purpose = 'Test' }
        $r1 = Invoke-Submit ($base + @{ InputFile = $noBom })
        Assert-That ($r1.Error -like '*byte order mark*') "no-BOM file accepted: $($r1.Error)"
        $r2 = Invoke-Submit ($base + @{ InputFile = $withBom })
        Assert-That ($null -eq $r2.Error) "BOM file refused: $($r2.Error)"
    }

    It 'with -InPlace still refuses syntax errors and obvious secrets' {
        $case = New-Case 'p-checks'
        $scriptsDir = Join-Path $case 'scripts'
        $bad = Write-RawFile (Join-Path $scriptsDir 'Broken.ps1') 'if ($true) { Write-Output 1'
        $secret = Write-RawFile (Join-Path $scriptsDir 'Secret.ps1') "`$apiSecret = 'SuperSecretValue123!'`r`nWrite-Output 1"
        $base = @{ InPlace = $true; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'PR-4'; Purpose = 'Test' }
        $r1 = Invoke-Submit ($base + @{ InputFile = $bad })
        Assert-That ($r1.Error -like '*syntax error*') "broken script accepted: $($r1.Error)"
        $r2 = Invoke-Submit ($base + @{ InputFile = $secret })
        Assert-That ($r2.Error -like '*credential*' -or $r2.Error -like '*secret*') "inline secret accepted: $($r2.Error)"
    }

    It 'refuses a catalog.json that has no scripts list, in both modes, before writing anything' {
        $case = New-Case 'p-catalog'
        $scriptsDir = Join-Path $case 'scripts'
        [void](Write-RawFile (Join-Path $scriptsDir 'catalog.json') '{ "schemaVersion": 1 }')
        $inFile = Write-RawFile (Join-Path $case 'in\New.ps1') 'Write-Output 1'
        $r1 = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ5'; Purpose = 'Test' }
        Assert-That ($r1.Error -like '*no scripts list*') "bad catalog accepted by hand mode: $($r1.Error)"
        Assert-That (-not (Test-Path -LiteralPath (Join-Path $scriptsDir 'New.ps1'))) 'a script was staged despite the bad catalog'
        $placed = Write-RawFile (Join-Path $scriptsDir 'Placed.ps1') 'Write-Output 1'
        $r2 = Invoke-Submit @{ InPlace = $true; InputFile = $placed; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'PR-5'; Purpose = 'Test' }
        Assert-That ($r2.Error -like '*no scripts list*') "bad catalog accepted by -InPlace: $($r2.Error)"
    }

    It 'refuses a catalog.json that is not JSON, or has an entry without a path, without quoting the file' {
        $secret = 'SuperSecretValue123'
        foreach ($text in @(('{ "scripts": [ ' + $secret), ('{ "scripts": [ { "owner": "' + $secret + '" } ] }'))) {
            $case = New-Case 'p-catalog-bad'
            $scriptsDir = Join-Path $case 'scripts'
            [void](Write-RawFile (Join-Path $scriptsDir 'catalog.json') $text)
            $inFile = Write-RawFile (Join-Path $case 'in\New.ps1') 'Write-Output 1'
            $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ5'; Purpose = 'Test' }
            Assert-That ($r.Error -like '*catalog.json*fix it first*') "bad catalog accepted or wrong message: $($r.Error)"
            Assert-That ($r.Error -notlike "*$secret*") "the message quotes the catalog: $($r.Error)"
            Assert-That (-not (Test-Path -LiteralPath (Join-Path $scriptsDir 'New.ps1'))) 'a script was staged despite the bad catalog'
        }
    }

    It 'refuses a catalog entry that has no origin before anything is written, so the scripts folder is unchanged' {
        $case = New-Case 's-noorigin'
        $scriptsDir = Join-Path $case 'scripts'
        [void](Write-RawFile (Join-Path $scriptsDir 'Old.ps1') 'Write-Output 0')
        [void](Write-RawFile (Join-Path $scriptsDir 'catalog.json') '{ "schemaVersion": 1, "scripts": [ { "path": "Old.ps1", "owner": "SecOps", "revision": 1, "requestId": "REQ1", "purpose": "Old" } ] }')
        [void](Write-RawFile (Join-Path $scriptsDir 'INVENTORY.md') "# Signed Script Inventory`r`n")
        $snap = { @(Get-ChildItem -LiteralPath $scriptsDir -Recurse -File | Sort-Object FullName | ForEach-Object { $_.Name + ':' + (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }) -join '|' }
        $before = & $snap
        $inFile = Write-RawFile (Join-Path $case 'in\New.ps1') 'Write-Output 1'
        $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ2'; Purpose = 'New' }
        Assert-That ($r.Error -like '*entry 1*origin*fix it first*') "a catalog entry without origin was accepted or gave: $($r.Error)"
        Assert-That ((& $snap) -eq $before) 'the scripts folder changed: a script, catalog.json or INVENTORY.md was written'
    }

    It 'builds catalog.json and INVENTORY.md before it writes anything, and writes the script, the catalog and the inventory in that order' {
        $tok = $null; $errs = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($toolPath, [ref]$tok, [ref]$errs)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and $n.Static -and ([string]$n.Member.Value) -match '^Write(AllText|AllBytes)$' }, $true))
        $firstWrite = ($calls | ForEach-Object { $_.Extent.StartOffset } | Measure-Object -Minimum).Minimum
        $text = [IO.File]::ReadAllText($toolPath)
        $jsonAt = $text.IndexOf('ConvertTo-Json -Depth 5')
        $mdAt = $text.LastIndexOf('$mdLines += ')
        Assert-That ($calls.Count -ge 3 -and $jsonAt -gt 0 -and $mdAt -gt 0) 'the writes or the build steps could not be found'
        Assert-That ($jsonAt -lt $firstWrite -and $mdAt -lt $firstWrite) 'catalog.json or INVENTORY.md is built after the first write, so a failure there can leave staging half done'
        $order = @($calls | Sort-Object { $_.Extent.StartOffset } | ForEach-Object { $_.Extent.Text })
        Assert-That ($order[0] -like '*$destPath*' -and $order[1] -like '*$catalogPath*' -and $order[2] -like '*$inventoryMdPath*') "the write order changed: $($order -join ' / ')"
    }

    It 'keeps a non-ASCII owner unchanged in catalog.json and INVENTORY.md when a second script is staged' {
        $case = New-Case 's-utf8'
        $scriptsDir = Join-Path $case 'scripts'
        $owner = 'Caf' + [char]0xE9 + ' team'
        $purpose = 'R' + [char]0xE9 + 'sum' + [char]0xE9 + ' report'
        $in1 = Write-RawFile (Join-Path $case 'in\First.ps1') 'Write-Output 1'
        $in2 = Write-RawFile (Join-Path $case 'in\Second.ps1') 'Write-Output 2'
        $r1 = Invoke-Submit @{ InputFile = $in1; ScriptsRoot = $scriptsDir; Owner = $owner; RequestId = 'REQ30'; Purpose = $purpose }
        Assert-That ($null -eq $r1.Error) "first stage failed: $($r1.Error)"
        $r2 = Invoke-Submit @{ InputFile = $in2; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ31'; Purpose = 'Second' }
        Assert-That ($null -eq $r2.Error) "second stage failed: $($r2.Error)"
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $cat = [IO.File]::ReadAllText((Join-Path $scriptsDir 'catalog.json'), $utf8) | ConvertFrom-Json
        $first = @($cat.scripts | Where-Object { $_.path -eq 'First.ps1' })
        Assert-That ($first.Count -eq 1) 'the first entry is missing from catalog.json'
        Assert-That ($first[0].owner -ceq $owner -and $first[0].purpose -ceq $purpose) "catalog.json changed the first entry to owner '$($first[0].owner)', purpose '$($first[0].purpose)'"
        $inv = [IO.File]::ReadAllText((Join-Path $scriptsDir 'INVENTORY.md'), $utf8)
        Assert-That ($inv.Contains("| ``First.ps1`` | Internal | $owner | 1 | REQ30 | $purpose |")) "INVENTORY.md changed the first entry: $inv"
    }

    It 'refuses a UTF-16 .ps1xml that declares utf-16, in both routes, and writes nothing' {
        $case = New-Case 's-utf16'
        $xml = "<?xml version=`"1.0`" encoding=`"utf-16`"?>`r`n<Types>`r`n  <Type><Name>System.String</Name></Type>`r`n</Types>`r`n"
        $inFile = Join-Path $case 'in\Types.ps1xml'
        [void][IO.Directory]::CreateDirectory((Split-Path -Parent $inFile))
        [IO.File]::WriteAllText($inFile, $xml, (New-Object System.Text.UnicodeEncoding($false, $true)))
        $scriptsDir = Join-Path $case 'scripts'
        $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ40'; Purpose = 'Type data' }
        Assert-That ($r.Error -like '*encoding other than UTF-8*') "the UTF-16 .ps1xml was staged or gave: $($r.Error)"
        Assert-That (-not (Test-Path -LiteralPath $scriptsDir)) 'something was written for a refused .ps1xml'
        $placedDir = Join-Path $case 'repo\scripts'
        $placed = Join-Path $placedDir 'Types.ps1xml'
        [void][IO.Directory]::CreateDirectory($placedDir)
        [IO.File]::WriteAllText($placed, $xml, (New-Object System.Text.UnicodeEncoding($false, $true)))
        $rp = Invoke-Submit @{ InPlace = $true; InputFile = $placed; ScriptsRoot = $placedDir; Owner = 'SecOps'; RequestId = 'PR-40'; Purpose = 'Type data' }
        Assert-That ($rp.Error -like '*encoding other than UTF-8*') "the UTF-16 .ps1xml passed -InPlace or gave: $($rp.Error)"
        $mismatch = Write-RawFile (Join-Path $placedDir 'Saved8.ps1xml') $xml
        $rm = Invoke-Submit @{ InPlace = $true; InputFile = $mismatch; ScriptsRoot = $placedDir; Owner = 'SecOps'; RequestId = 'PR-41'; Purpose = 'Type data' }
        Assert-That ($rm.Error -like '*encoding other than UTF-8*') "a UTF-8 file that declares utf-16 passed -InPlace or gave: $($rm.Error)"
    }

    It 'stages a UTF-8 .ps1xml that reads as XML from disk, with or without a declaration' {
        $withDecl = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`n<Types>`n  <Type><Name>Caf" + [char]0xE9 + "</Name></Type>`n</Types>`n"
        foreach ($xml in @($withDecl, '<Types><Type><Name>A</Name></Type></Types>')) {
            $case = New-Case 's-xml-ok'
            $inFile = Write-RawFile (Join-Path $case 'in\Types.ps1xml') $xml
            $scriptsDir = Join-Path $case 'scripts'
            $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ41'; Purpose = 'Type data' }
            Assert-That ($null -eq $r.Error) "a UTF-8 .ps1xml was refused: $($r.Error)"
            $doc = New-Object System.Xml.XmlDocument
            $doc.Load((Join-Path $scriptsDir 'Types.ps1xml'))
            Assert-That ($doc.DocumentElement.Name -eq 'Types') 'the staged .ps1xml does not load from disk'
            Assert-That (Test-Path -LiteralPath (Join-Path $scriptsDir 'catalog.json')) 'catalog.json was not written'
        }
    }

    # ---- Web request check (advisory: warns, never fails) ------------------------------------------------

    It 'warns, and still stages the file, on download-and-run patterns on one line or split over several' {
        # The web check is advisory: it warns and never refuses a file.
        $cases = @(
            @{ Name = 'pipe to iex'; Text = "Invoke-WebRequest -Uri 'https://example.test/a.ps1' -UseBasicParsing | Invoke-Expression" },
            @{ Name = 'iex of irm'; Text = "iex (irm 'https://example.test/a.ps1')" },
            @{ Name = 'Invoke-Expression of a response'; Text = "Invoke-Expression (Invoke-RestMethod -Uri `$u)" },
            @{ Name = 'WebClient string'; Text = "iex ((New-Object Net.WebClient).DownloadString(`$u))" },
            @{ Name = 'content property'; Text = "(iwr `$u).Content | iex" },
            @{ Name = 'pipe at end of line'; Text = "Invoke-WebRequest -Uri `$u |`r`n    Invoke-Expression" },
            @{ Name = 'backtick continuation'; Text = "iwr `$u ```r`n    | iex" },
            @{ Name = 'script block from web'; Text = "`$sb = [scriptblock]::Create((irm `$u))" },
            @{ Name = 'fetch and run on separate statements'; Text = "`$c = irm `$u`r`nInvoke-Expression `$c" }
        )
        foreach ($c in $cases) {
            $case = New-Case 'w-warn-combined'
            $inFile = Write-RawFile (Join-Path $case 'in\Web.ps1') ($c.Text + "`r`n")
            $scriptsDir = Join-Path $case 'scripts'
            $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ6'; Purpose = 'Test'; WarningAction = 'SilentlyContinue' }
            Assert-That ($null -eq $r.Error) "case '$($c.Name)' was refused: $($r.Error)"
            $res = $r.Output | Select-Object -Last 1
            Assert-That ((@($res.Warnings) -join '|') -like '*fetched and dynamic code is run*') "case '$($c.Name)' gave no combined warning: $(@($res.Warnings) -join '|')"
            Assert-That (Test-Path -LiteralPath (Join-Path $scriptsDir 'Web.ps1')) "case '$($c.Name)' was not staged"
        }
    }

    It 'names the line of the dynamic call in the warning' {
        $case = New-Case 'w-line'
        $inFile = Write-RawFile (Join-Path $case 'in\Web.ps1') "Write-Output 1`r`nWrite-Output 2`r`nInvoke-WebRequest -Uri `$u |`r`n    iex`r`n"
        $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = (Join-Path $case 'scripts'); Owner = 'SecOps'; RequestId = 'REQ7'; Purpose = 'Test'; WarningAction = 'SilentlyContinue' }
        Assert-That ($null -eq $r.Error) "refused: $($r.Error)"
        $res = $r.Output | Select-Object -Last 1
        Assert-That ((@($res.Warnings) -join '|') -like '*(line 4)*') "wrong or missing line number: $(@($res.Warnings) -join '|')"
    }

    It 'warns on the lone cases, and still stages the file' {
        $cases = @(
            @{ Expect = 'Invoke-Expression used'; Text = "Invoke-Expression 'Get-Date'" },
            @{ Expect = 'script block built from text'; Text = "`$s = [scriptblock]::Create(`$t)" },
            @{ Expect = 'script block built from text'; Text = '$ExecutionContext.InvokeCommand.InvokeScript($t)' },
            @{ Expect = 'encoded command run'; Text = 'powershell.exe -NoProfile -EncodedCommand SQBFAFgA' },
            @{ Expect = 'encoded command run'; Text = 'pwsh -enc SQBFAFgA' },
            @{ Expect = 'file downloaded to disk'; Text = "Invoke-WebRequest -Uri 'https://example.test/a.zip' -OutFile 'C:\Temp\a.zip'" },
            @{ Expect = 'file downloaded to disk'; Text = "(New-Object Net.WebClient).DownloadFile(`$u, `$p)" },
            @{ Expect = 'web request over plain http'; Text = "Invoke-RestMethod -Uri 'http://example.test/api'" },
            @{ Expect = 'web request over plain http'; Text = "irm http://localhost.evil.test/a" },
            @{ Expect = 'TLS certificate checks turned off'; Text = "[Net.ServicePointManager]::ServerCertificateValidationCallback = { `$true }" }
        )
        foreach ($c in $cases) {
            $case = New-Case 'w-warn'
            $inFile = Write-RawFile (Join-Path $case 'in\Web.ps1') ($c.Text + "`r`n")
            $scriptsDir = Join-Path $case 'scripts'
            $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ8'; Purpose = 'Test'; WarningAction = 'SilentlyContinue' }
            Assert-That ($null -eq $r.Error) "case '$($c.Expect)' was refused: $($r.Error)"
            $res = $r.Output | Select-Object -Last 1
            $joined = @($res.Warnings) -join '|'
            Assert-That ($joined -like "*$($c.Expect)*") "case '$($c.Expect)' gave no matching warning: $joined"
            Assert-That (Test-Path -LiteralPath (Join-Path $scriptsDir 'Web.ps1')) "case '$($c.Expect)' was not staged"
        }
    }

    It 'gives no warning for comments, strings, here-strings, data, ordinary web calls, localhost or data files' {
        $cases = @(
            @{ Name = 'comments'; File = 'Quiet.ps1'; Text = "# iwr `$u | iex`r`n<#`r`n.EXAMPLE`r`niex (irm 'https://example.test/a.ps1')`r`n#>`r`nWrite-Output 1`r`n" },
            @{ Name = 'plain https call'; File = 'Quiet.ps1'; Text = "Invoke-RestMethod -Uri 'https://example.test/api' -Headers @{ Accept = 'application/json' }`r`n" },
            @{ Name = 'localhost over http'; File = 'Quiet.ps1'; Text = "Invoke-RestMethod -Uri 'http://localhost:8080/health'`r`n" },
            @{ Name = 'fetch and no run'; File = 'Quiet.ps1'; Text = "`$r = Invoke-RestMethod -Uri 'https://example.test/api'`r`nWrite-Output `$r`r`n" },
            @{ Name = 'pattern list in a string'; File = 'Quiet.ps1'; Text = "Get-ChildItem *.ps1 | Select-String -Pattern 'Invoke-WebRequest|Invoke-Expression|iex'`r`n" },
            @{ Name = 'message text'; File = 'Quiet.ps1'; Text = "Write-Verbose 'Using Invoke-WebRequest, never Invoke-Expression'`r`n" },
            @{ Name = 'array of names'; File = 'Quiet.ps1'; Text = "`$banned = @('Invoke-Expression','iwr','iex','curl')`r`n" },
            @{ Name = 'here-string'; File = 'Quiet.ps1'; Text = "`$d = @`"`r`nDo not run curl | iex`r`n`"@`r`nWrite-Output `$d`r`n" },
            @{ Name = 'data file'; File = 'Quiet.psd1'; Text = "@{ Description = 'iwr x | iex' }`r`n" }
        )
        foreach ($c in $cases) {
            $case = New-Case 'w-quiet'
            $inFile = Write-RawFile (Join-Path $case ('in\' + $c.File)) $c.Text
            $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = (Join-Path $case 'scripts'); Owner = 'SecOps'; RequestId = 'REQ9'; Purpose = 'Test'; WarningAction = 'SilentlyContinue' }
            Assert-That ($null -eq $r.Error) "case '$($c.Name)' was refused: $($r.Error)"
            $res = $r.Output | Select-Object -Last 1
            Assert-That (@($res.Warnings).Count -eq 0) "case '$($c.Name)' warned: $(@($res.Warnings) -join '|')"
        }
    }

    It 'reads a command name the way the parser resolves it: an escaped name and a full type name' {
        $bt = [string][char]96
        $cases = @(
            @{ Name = 'escaped letter in the name'; Text = ('irm https://x.test/a | ie' + $bt + 'x') },
            @{ Name = 'full type name for the script block'; Text = '[System.Management.Automation.ScriptBlock]::Create((irm https://x.test/a))' }
        )
        foreach ($c in $cases) {
            $case = New-Case 'w-names'
            $inFile = Write-RawFile (Join-Path $case 'in\Web.ps1') ($c.Text + "`r`n")
            $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = (Join-Path $case 'scripts'); Owner = 'SecOps'; RequestId = 'REQ9'; Purpose = 'Test'; WarningAction = 'SilentlyContinue' }
            Assert-That ($null -eq $r.Error) "case '$($c.Name)' was refused: $($r.Error)"
            $res = $r.Output | Select-Object -Last 1
            Assert-That ((@($res.Warnings) -join '|') -like '*fetched and dynamic code is run*') "case '$($c.Name)' gave: $(@($res.Warnings) -join '|')"
        }
    }

    It 'keeps the web check advisory: no rule can refuse a file, and the lists stay short and near the top' {
        $text = [IO.File]::ReadAllText($toolPath)
        Assert-That ($text -notmatch "Action = 'Fail'") 'a web rule can still fail a file'
        Assert-That ($text -notmatch 'failed the web request check') 'the web check still refuses a file'
        foreach ($name in @('FetchCommands', 'FetchMembers', 'FetchTypes', 'RunsTextCommands', 'ScriptBlockMembers', 'ShellCommands')) {
            $m = [regex]::Match($text, '\$' + $name + ' = @\((?<v>[^)]*)\)')
            Assert-That $m.Success "could not find the `$$name list"
            $count = @($m.Groups['v'].Value -split ',').Count
            Assert-That ($count -le 8) "`$$name has $count entries; keep the list short"
        }
        Assert-That ($text.IndexOf('$FetchCommands') -lt 8000) 'the lists are no longer near the top of the script'
    }

    It 'finishes a 300 KB single line and a 20000-line pipeline within a minute each' {
        $case = New-Case 'w-big'
        $f1 = Write-RawFile (Join-Path $case 'in\Big1.ps1') (('irm ' * 75000) + "`r`n")
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $r1 = Invoke-Submit @{ InPlace = $true; InputFile = $f1; ScriptsRoot = (Join-Path $case 'in'); Owner = 'SecOps'; RequestId = 'PR-9'; Purpose = 'Test'; WarningAction = 'SilentlyContinue' }
        $sw.Stop()
        Assert-That ($null -eq $r1.Error) "refused: $($r1.Error)"
        Assert-That ($sw.Elapsed.TotalSeconds -lt 60) ('the long line took {0:N0} seconds' -f $sw.Elapsed.TotalSeconds)
        $f2 = Write-RawFile (Join-Path $case 'in\Big2.ps1') (("irm `$u |`r`n" * 20000) + "Out-Null`r`n")
        $sw.Restart()
        $r2 = Invoke-Submit @{ InPlace = $true; InputFile = $f2; ScriptsRoot = (Join-Path $case 'in'); Owner = 'SecOps'; RequestId = 'PR-9'; Purpose = 'Test'; WarningAction = 'SilentlyContinue' }
        $sw.Stop()
        Assert-That ($null -eq $r2.Error) "refused: $($r2.Error)"
        Assert-That ($sw.Elapsed.TotalSeconds -lt 60) ('the long pipeline took {0:N0} seconds' -f $sw.Elapsed.TotalSeconds)
    }

    It 'checks for secrets before the script is parsed, so a syntax error next to a token does not print the token' {
        $case = New-Case 's-order'
        $token = 'ghp_' + ('A' * 36)
        $inFile = Write-RawFile (Join-Path $case 'in\S.ps1') ('$x = 1 ' + $token + "`r`n")
        $r = Invoke-Submit @{ InputFile = $inFile; ScriptsRoot = (Join-Path $case 'scripts'); Owner = 'SecOps'; RequestId = 'REQ11'; Purpose = 'Test' }
        Assert-That ($r.Error -like '*GitHub token*') "expected the secret check to refuse first: $($r.Error)"
        Assert-That ($r.Error -notlike "*$token*") 'the token is in the error'
    }

    It 'does not quote the file in a syntax or XML error when the secret patterns miss the value, in either route' {
        # A value none of the secret patterns match, so the file reaches the parser.
        $value = 'NotCaughtValue987'
        $files = @(
            @{ Name = 'S.ps1'; Text = ('$x = 1 ' + $value + "`r`n"); Expect = '*syntax error in S.ps1 at line 1, column*' },
            @{ Name = 'T.ps1xml'; Text = ('<Types><' + $value + '></Types>'); Expect = '*XML parse failed for T.ps1xml at line 1, position*' }
        )
        foreach ($f in $files) {
            foreach ($inPlace in @($false, $true)) {
                $case = New-Case 's-quote'
                $scriptsDir = Join-Path $case 'scripts'
                if ($inPlace) {
                    $file = Write-RawFile (Join-Path $scriptsDir $f.Name) $f.Text
                    $p = @{ InPlace = $true; InputFile = $file; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'PR-50'; Purpose = 'Test' }
                }
                else {
                    $file = Write-RawFile (Join-Path $case ('in\' + $f.Name)) $f.Text
                    $p = @{ InputFile = $file; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'REQ50'; Purpose = 'Test' }
                }
                $err = $null; $out = @()
                try { $out = @(& $toolPath @p 3>&1 4>&1 5>&1 6>&1) } catch { $err = $_.Exception.Message }
                $route = if ($inPlace) { '-InPlace' } else { 'staging' }
                Assert-That ($null -ne $err -and $err -like $f.Expect) "$($f.Name) by $route was accepted or gave: $err"
                Assert-That ($err -notlike "*$value*") "$($f.Name) by $route quoted the file in the error: $err"
                Assert-That ((($out | ForEach-Object { [string]$_ }) -join "`n") -notlike "*$value*") "$($f.Name) by $route quoted the file in its output streams"
                Assert-That ($err -notlike "*$case*") "$($f.Name) by $route printed a full path"
            }
        }
    }

    It 'shows only the file name, not the full path, when the input file is missing or is a folder' {
        $case = New-Case 's-path'
        $missing = Join-Path $case 'in\Gone.ps1'
        $r1 = Invoke-Submit @{ InputFile = $missing; ScriptsRoot = (Join-Path $case 'scripts'); Owner = 'SecOps'; RequestId = 'REQ12'; Purpose = 'Test' }
        Assert-That ($r1.Error -like '*Gone.ps1*' -and $r1.Error -notlike "*$case*") "message: $($r1.Error)"
        $scriptsDir = Join-Path $case 'scripts'
        $outside = Write-RawFile (Join-Path $case 'elsewhere\Out.ps1') 'Write-Output 1'
        [void][IO.Directory]::CreateDirectory($scriptsDir)
        $r2 = Invoke-Submit @{ InPlace = $true; InputFile = $outside; ScriptsRoot = $scriptsDir; Owner = 'SecOps'; RequestId = 'PR-1'; Purpose = 'Test' }
        Assert-That ($r2.Error -like '*Out.ps1*' -and $r2.Error -notlike "*$case*") "message: $($r2.Error)"
    }
}
