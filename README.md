# PowerShell Signing Pilot

Draft tooling for the non-prod PowerShell signing pilot (CSOE-418). Nothing here is enforced on any endpoint. It only ever uses a throwaway test certificate, made for each run and deleted at the end. This tests the mechanism only. The signing proposal itself has not been approved.

## Start Here

This is a large change and most of the lines are tests. Read in this order:

1. `.github/workflows/sign-scripts.yml`: everything that runs, and what each job may do.
2. `tools/Invoke-PullRequestIntake.ps1`: the pull request check, the part that takes input from other people. Its help lists every rule.
3. `tools/Invoke-ScriptSigning.ps1`: the signing step, with the throwaway certificate.
4. Then `tools/Submit-SigningRequest.ps1` (content checks), `tools/Test-SignedScripts.ps1` (integrity check), `.github/pull_request_template.md` and `.github/CODEOWNERS.example`.
5. The tests last. Each file is named after the tool it tests and the test names read as plain sentences, so skim the names first.

The checks are scripts and a workflow. They are a gate only when the settings under "Repository Settings" are in place; until then they are advice.

## Layout

- `tools/Invoke-PullRequestIntake.ps1`: checks the files a pull request changes and its description. Signs nothing, writes nothing to the repo; the result goes to the job summary. The request ID is the pull request number (`PR-12`).
- `tools/Submit-SigningRequest.ps1`: the content checks (syntax, obvious inline secrets, old signature block, byte order mark, a `.ps1xml` that must be UTF-8 and read as XML from disk, and an advisory web request hint). With `-InPlace` it checks a file where it sits. Without it, a member of SecOps can stage a file that arrives outside Git for its owner: it strips any old signature block, normalizes CRLF and BOM, copies the file into `scripts/` and updates `scripts/catalog.json` and `scripts/INVENTORY.md`. `-WhatIf` validates without writing.
- `tools/Read-SigningCatalog.ps1`: reads `scripts/catalog.json` as UTF-8 and checks the staging tool can use it: valid JSON, a scripts list, and on every entry each field the staging tool reads (path, revision, origin of Internal or Vendor, owner, requestId and purpose as one line of text without a pipe, and vendorApp when the origin is Vendor). Both the intake and `Submit-SigningRequest.ps1` use it, so they apply the same rules.
- `tools/Invoke-ScriptSigning.ps1`: signs copies of the scripts and writes `signer.cer` and `signing-report.json`. `-WhatIf` is the dry run. `OutputPath` must not exist or must be empty, and nothing is ever deleted.
- `tools/Test-SignedScripts.ps1`: integrity check of the signed copies against the report and a signer thumbprint (required). `-RequireTimestamp` is for a real or dev-CA certificate later.
- `tests/`: Pester tests, mocks only, no real certificate; Pester 3.4 and 5, not 6. `Workflow.Tests.ps1` reads the workflow as text to guard the settings the intake depends on; it does not prove the workflow works on a runner.
- `.github/workflows/sign-scripts.yml`: Pester on Windows PowerShell 5.1 and PowerShell 7, a syntax and `-WhatIf` gate, the `intake` job, and signing on a merge to `main` (or a manual run from `main`).
- `.github/pull_request_template.md`: owning team, vendor product and version if any, one line on what the script does, and the owner's confirmation box.
- `.github/CODEOWNERS.example`: placeholder code owners. Copy to `.github/CODEOWNERS` and replace the handles.
- `scripts/Get-SigningDemo.ps1` (harmless to sign) and `.gitattributes` (CRLF for the four script types, so signed bytes are the same on every checkout).

## How It Works

The owner adds or edits a script in a pull request and fills in the template. The `intake` job checks every changed script under `scripts/`. It reads text only and never runs a script. A second person approves, and the merge to `main` releases the signing job. The signed copy is the `signed-scripts-pilot` download on the run for that merge on `main`; never take a copy from a pull request run. The owner's confirmation says the script does what their team needs and has been through their own risk review; Security looks only for obvious problems.

`intake` fails a pull request that adds, changes or deletes anything in `tools/`, `tests/`, `.github/` or any `.gitattributes`; that contains a symlink or any entry that is not a regular file, anywhere; that adds a file under `scripts/` that is not a script (only `catalog.json` and `INVENTORY.md` are allowed), deletes `catalog.json`, or touches a path at the top of the repository other than `README.md`; that changes `catalog.json` into something `Submit-SigningRequest.ps1` could not read (the message never quotes the file); or that includes a script with an old signature block, non-ASCII text without a byte order mark, a syntax error or an obvious secret, or a `.ps1xml` that is not UTF-8. It also fails when a change to a script, `catalog.json` or `INVENTORY.md`, or a delete under `scripts/`, has a description without an owning team, a one-line purpose or a single ticked confirmation box. A deleted script is listed as Deleted in the summary; its catalog entry stays until SecOps updates the catalog. Before the description is read, comments, HTML tags (also over several lines), `<details>`, fenced code and indented code are removed, because GitHub does not show them, and only the first 16 KB is read. GitHub does not record who ticked the box, so the summary names the pull request author for the approver to check.

The tools run from a checkout of the base commit (`.intake-base`), so a pull request that edits `tools/` is not judged by its own edited tools. That does not mean a pull request cannot change the check that judges it. Under the `pull_request` trigger the pull request's own copy of the workflow file still decides whether the base copy runs at all, so a pull request that edits `.github/workflows/` can weaken or remove the `intake` job. A green `intake` on a pull request that touches `.github/` means nothing; the code owners must read that change. A lasting fix is an organization rule that requires a workflow to pass, or a separate intake workflow on the `pull_request_target` trigger that only reads pull request files as data. Neither is built; both are later options.

Before it signs, the `sign` job runs the same content checks over every script under `scripts/`, not only those one pull request changed, which covers a combination of two pull requests.

## The Web Request Check Is A Hint

The web request check is advisory. It never fails a file or blocks a merge, and no exception owner exists for it, which is why it only warns. It reads the parsed script, so comments, strings and here-strings are ignored (a hunting script that lists `iex` in a pattern gets no warning), for `.ps1` and `.psm1` files. It warns when a script both fetches web content (`Invoke-WebRequest`, `Invoke-RestMethod`, `iwr`, `irm`, `curl`, `wget`, `WebClient`, `HttpClient`) and runs dynamic code (`Invoke-Expression`, `iex`, `[scriptblock]::Create`, `-EncodedCommand`) anywhere in the same script; on each dynamic case alone; and on a file saved to disk, a plain `http` address that is not localhost, or TLS checks turned off. The lists are near the top of `tools/Submit-SigningRequest.ps1`.

It does not follow a command name that is built or looked up at run time (an alias, `Get-Command`, `Start-Process`, strings joined together), and a determined author can get around it. Do not describe it as blocking download-and-run.

## Repository Settings

Nothing above is a gate until these settings are in place. They are repository and organization settings, not files, and a pull request cannot change them. The repository admin sets 1 to 3; the organization owners and the Key Vault owner set 4 later.

1. **Ruleset `protect-main`** on the default branch: require a pull request, one approval, review from code owners, dismiss stale approvals, approval of the most recent push, and block force pushes and deletions. The bypass list is empty. This ruleset is never paused.
2. **Ruleset `required-checks`** on the default branch: only the required status checks `test` and `intake`, each with GitHub Actions as the source (integration ID 15368 in the API), and "require branches to be up to date before merging". Without it a failed `intake` is advisory; without "up to date", two pull requests that pass alone can merge into a combination nobody checked. Create it after the first pull request has merged, because a required check that has never reported blocks every merge.
3. **`.github/CODEOWNERS`**, where the signing owners cover `/scripts/`, `/tools/`, `/tests/`, `/.github/`, `**/.gitattributes` and the root `.gitattributes`, plus a default owner (start from `.github/CODEOWNERS.example`).
4. **Before any real key:** a GitHub environment limited to `main` with a required reviewer, and a key reachable only through it (an OIDC federated credential whose subject names the environment). A pull request or a branch can carry a copy of the workflow with the `if` on the `sign` job removed and sign with the throwaway certificate; only the environment prevents that. Until then use only the copy from the run on `main`.

Changing the trigger (for example to `pull_request_target`) changes what the checks mean.

## Merging A Change To The Tooling

A change to the tools, tests, workflow or a `.gitattributes` file fails `intake` on purpose, so it cannot merge while `required-checks` is active. When the code owners have approved it, a repository admin sets `required-checks` to Disabled, merges that one pull request, sets it back to Active straight away, and records the pull request number, the reason and the time in the thread. Only `required-checks` is paused: `protect-main` stays active, so the approval and the code owner review still apply, and nobody holds a standing bypass. Other open pull requests could merge unchecked while it is off, so do it when nothing else is waiting.

## First Pull Request

The first pull request adds this tooling. Three things go wrong on it, by design or by policy:

1. `intake` goes red on purpose: the base branch has no intake tool yet, and the job says so. The required checks are added after this merges.
2. The push can be refused with a message that a token cannot create or update workflow files. Use SSH or a token with a scope that allows workflow files.
3. The organization Actions policy may block `actions/checkout@v4` and `actions/upload-artifact@v4`, or require each action to be pinned to a full commit SHA. If a job stops at "Set up job" with a message that an action is not allowed, ask the admin to allow actions created by GitHub, or look up the full SHA of each release and pin it. Do not guess a SHA.

Pull request text: "Adds the signing pilot tooling: signing and verify tools, the intake check, tests and the workflow. It uses a throwaway test certificate and nothing is enforced on any endpoint; the signing proposal is not approved. `intake` is red on purpose, because the base branch has no intake tool yet. Required checks and the code owners file are set after this merges. Please read the workflow first, then the intake tool."

## What The Check Proves, And What It Does Not

Integrity only. The signed files are the ones the report describes (matching `signerThumbprint`, no duplicate, edited, missing or extra file, no symlink or junction) and carry a signature from the thumbprint the signing step handed over. It does not prove who that certificate belongs to, and the same job signs and checks, so this is not independent trust. The report's source fields are recorded, not checked, and the report is not signed. CI never trusts the certificate, so signatures show as UnknownError or NotTrusted there; Valid appears only on a test machine that trusts the exported `signer.cer`.

## Known Limits

- A script that already carries a vendor signature cannot go through the pull request route; a member of SecOps stages it for the owner with `Submit-SigningRequest.ps1`, which strips it.
- Two quick edits of a description can be queued out of order, so the check may reflect the older text. Edit again to re-run it.
- Left for later, by decision: every description edit re-runs the whole `test` job; the signing report does not record the pull request number or the approver; two files that differ only by letter case collide on a Windows checkout; and the actions are pinned to a version tag, not a full commit SHA, which must be fixed before any real certificate is used.
- The pull request check cannot update `catalog.json` or `INVENTORY.md` (a check that only reads cannot commit); a member of SecOps keeps them current with `Submit-SigningRequest.ps1`. That tool has no way to remove an entry, so a deleted script keeps its catalog entry until someone edits the catalog by hand in a pull request.
- On a persistent local machine another process could swap a file between the hash check and signing; hosted runners are not exposed.

## Run The Tests Locally

From the repo root, in Windows PowerShell 5.1 or PowerShell 7 with Pester 3.4 or 5 (not 6). If 5.1 refuses to load the test files, add the process-only bypass:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Import-Module Pester -RequiredVersion 3.4.0; Invoke-Pester -Path tests"
```

## What Has Been Run, And What Has Not

The suite passes on Windows PowerShell 5.1 and on PowerShell 7 under Pester 3.4.0. An earlier version also passed under Pester 5.7.1; the tests added with the delete, catalog and `.ps1xml` encoding checks have not been run under Pester 5 yet. The symlink tests are skipped on a machine whose account cannot create symlinks.

The workflow itself has never run on a hosted runner, so none of its steps is tested there. In particular: the second checkout of the base commit into `.intake-base` and running the intake from it; `git diff --raw` against `HEAD^1` on a two-commit checkout, including how git prints non-ASCII names and deletes, and that git call under the stderr setting in the Windows PowerShell 5.1 step; the concurrency cancel, and whether a cancelled `intake` run counts as not passing for a required check; the Pester steps (they need Pester 5 on the runner image); the syntax and `-WhatIf` step; the content check over all of `scripts/` in the `sign` job; the real certificate creation, signing and removal; the signed-copy check; the job summary; the artifact upload; and the push path filter. Run the workflow on a throwaway branch of a private repo and read each step's output before relying on any of it.

Not built yet: a real or dev-CA certificate in Key Vault, a GitHub environment limited to `main` with a named approver, RFC 3161 timestamping, SHA-pinned actions, and publishing to the read-only pickup library.
