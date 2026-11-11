# PowerShell Signing Pilot

Draft tooling for the non-prod PowerShell signing pilot (CSOE-418). Nothing here is enforced on any endpoint. It only ever uses a throwaway test certificate, made for each run and deleted at the end. This tests the mechanism only. The signing proposal itself has not been approved.

## Layout

- `tools/Invoke-ScriptSigning.ps1`: copies `*.ps1`, `*.psm1` and `*.psd1` from `scripts/`, signs the copies, writes `signer.cer` and `signing-report.json`. `-WhatIf` is the dry run. `OutputPath` must not exist or must be empty, and the tool never deletes anything.
- `tools/Test-SignedScripts.ps1`: integrity check of the signed copies against the report and a signer thumbprint (required).
- `tests/`: Pester tests, mocks only, no real certificate. They run on Pester 3.4 and 5; Pester 6 is not supported.
- `.github/workflows/sign-scripts.yml`: tests on pull requests; signing on a merge to `main` (or a manual run started from `main`).
- `.github/CODEOWNERS.example`: placeholder code owners. Copy to `.github/CODEOWNERS` and replace the handles.
- `scripts/Get-SigningDemo.ps1` (something harmless to sign) and `.gitattributes` (CRLF, so signed bytes are the same on every checkout).

## How It Works

After review and merge to `main`, the sign job creates the certificate on the runner, signs copies of the scripts, removes the certificate and its key, then re-checks the copies against the report and uploads them. The report holds each file's hash before and after signing, the status when it was signed, the signer thumbprint, the commit and the ref. A failed run leaves its partial output where it is and writes no report.

## What The Check Proves, And What It Does Not

Integrity only. The files are the ones the report describes (when you pass the report: no edit, no missing file, no extra file of any type) and carry a signature from the thumbprint the signing step handed over. It does not prove who that certificate belongs to. The same job signs and checks, so this is not independent trust. The report's source fields (`sourceCommit`, `sourceRef`, `sourceSha256`) are recorded, not checked, and the report itself is not signed. CI never trusts the certificate, so signatures show as UnknownError or NotTrusted there; Valid appears only on a test machine that trusts the exported `signer.cer`.

## What The Pilot Assumes About The Repo

Branch protection on `main` with one required code owner approval, and code owners for `/scripts/`, `/tools/`, `/tests/`, `/.github/` and `/.gitattributes`, plus a default owner. The signing is only as trustworthy as the review of those paths. A branch can carry its own copy of the workflow file, so the `main`-only condition is a repo setting to enforce, not something the file guarantees. One known gap: on a persistent local machine, another process could swap a file between the hash check and signing. Hosted runners are not exposed. Two smaller local-run limits: an OutputPath reached through a `subst` drive or a junction in its parent could land inside the source folder, and the check prints file names it finds on disk into its log. Neither affects a hosted runner.

## Run The Tests Locally

From the repo root, in Windows PowerShell 5.1 or PowerShell 7 with Pester 3.4 or 5 installed (not 6). If 5.1 refuses to load the test files, your execution policy is Restricted; add the process-only bypass for the test run.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module Pester -RequiredVersion 3.4.0; Invoke-Pester -Path tests"
```

## Not Covered Yet

A real certificate, Key Vault, a GitHub environment limited to `main` with a named approver, timestamping, SHA-pinned actions, and static analysis (PSScriptAnalyzer was removed because a step that can silently skip is worse than none).
