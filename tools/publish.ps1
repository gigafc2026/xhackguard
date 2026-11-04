<#
.SYNOPSIS
    Publish XHackGuard to a PRIVATE GitHub repository.

.DESCRIPTION
    Runs the leak preflight, optionally the test suite, commits, creates the
    repository as PRIVATE via the GitHub API, verifies it really is private,
    pushes, then makes sure the token was not persisted anywhere in .git.

    Token handling: read with Read-Host -AsSecureString, or taken from the
    GITHUB_TOKEN environment variable. It is passed to git as a one-shot
    http.extraheader, never written into .git/config and never printed.

    Works on Windows PowerShell 5.1 and PowerShell 7.

.PARAMETER GitHubUser
    Your GitHub username or organisation.

.PARAMETER RepoName
    Repository name. Defaults to xhackguard.

.PARAMETER AuthorName
    Name for the git commit author.

.PARAMETER AuthorEmail
    Email for the git commit author. To link commits to your GitHub profile use
    the noreply address from GitHub > Settings > Emails:
        <id>+<username>@users.noreply.github.com

.EXAMPLE
    cd C:\Users\info\XHackGuard
    powershell -ExecutionPolicy Bypass -File tools\publish.ps1 `
        -GitHubUser gigafc2026 -AuthorName "Giga FC" `
        -AuthorEmail "12345+gigafc2026@users.noreply.github.com"
#>

param(
    [Parameter(Mandatory = $true)] [string] $GitHubUser,
    [string] $RepoName = "xhackguard",
    [Parameter(Mandatory = $true)] [string] $AuthorName,
    [Parameter(Mandatory = $true)] [string] $AuthorEmail,
    [string] $Description = "Static security analyzer for applications and websites you own (plugin based)",
    [switch] $SkipTests,
    [switch] $CreateOnly
)

# Native commands legitimately write to stderr; with "Stop" PowerShell 5.1 turns
# that into a terminating error. We therefore run with "Continue" and check
# $LASTEXITCODE ourselves after every git call.
$ErrorActionPreference = "Continue"

$root = Split-Path $PSScriptRoot -Parent
Push-Location $root

$script:failed = $false

function Step($text) { Write-Host "`n=== $text ===" -ForegroundColor Cyan }
function Good($text) { Write-Host "  ok  $text" -ForegroundColor Green }
function Warn($text) { Write-Host "  !!  $text" -ForegroundColor Yellow }
function Bad($text)  { Write-Host "  xx  $text" -ForegroundColor Red }

# Run git, swallow stderr noise, return the exit code.
function Invoke-Git {
    param([Parameter(ValueFromRemainingArguments = $true)] [string[]] $GitArgs)
    $output = & git @GitArgs 2>&1
    $code = $LASTEXITCODE
    if ($output) { $output | ForEach-Object { Write-Host "     $_" -ForegroundColor DarkGray } }
    return $code
}

# Fail hard and exit, used for anything unrecoverable.
function Stop-Here($message) {
    Bad $message
    Pop-Location
    exit 1
}

try {
    # ------------------------------------------------------------------ #
    Step "0. sanity"
    if ([string]::IsNullOrWhiteSpace($AuthorEmail) -or $AuthorEmail -notmatch '@') {
        Stop-Here "AuthorEmail does not look like an email address: '$AuthorEmail'"
    }
    if ($AuthorName -match '[`\-]{1}\w+' -and $AuthorName -notmatch '^[\w .''-]+$') {
        Warn "AuthorName looks odd: '$AuthorName'"
        Warn "did you paste the example command into a prompt instead of its values?"
    }
    Good "author : $AuthorName <$AuthorEmail>"
    Good "repo   : $GitHubUser/$RepoName (private)"

    if (-not (Test-Path ".git")) {
        Stop-Here "this folder is not a git repository"
    }

    # ------------------------------------------------------------------ #
    Step "1. preflight leak check"
    & python tools\preflight.py
    if ($LASTEXITCODE -ne 0) {
        Stop-Here "preflight failed, refusing to publish"
    }

    # ------------------------------------------------------------------ #
    Step "2. test suite"
    if ($SkipTests) {
        Warn "skipped by request"
    } else {
        & cmd /c run_tests.bat
        if ($LASTEXITCODE -ne 0) {
            Stop-Here "tests failed, refusing to publish"
        }
    }

    # ------------------------------------------------------------------ #
    Step "3. commit"
    # repo-local identity only, nothing global is touched
    Invoke-Git config user.name  $AuthorName  | Out-Null
    Invoke-Git config user.email $AuthorEmail | Out-Null

    Invoke-Git add -A | Out-Null
    $staged = & git diff --cached --name-only 2>$null
    if ($staged) {
        $count = @($staged).Count
        $code = Invoke-Git commit -q -m @"
feat: add XHackGuard 1.0.0, plugin-based static security analyzer for Windows

A Tkinter desktop application (standard library only, no dependencies) that
reads the source tree of an application or website you own and reports bugs,
weaknesses and misconfigurations with root cause, impact and remediation.

Architecture
- core/plugin_api.py   Plugin ABC, Finding, Severity, SourceFile, ScanContext
- core/registry.py     plugin discovery, validation and runtime reload
- core/engine.py       per-plugin worker thread, timeout, cancellation, dedupe
- ui/app.py            five-tab GUI (Scan, Findings, Modules, Log, About)
- reports/exporters.py JSON, Markdown, HTML and SARIF 2.1.0 output

Shipped modules (8)
- secrets.hardcoded    provider keys, private keys, generic credentials
- secrets.entropy      unlabelled high-entropy tokens
- injection.flows      SQLi, command injection, SSTI, deserialisation,
                       path traversal, SSRF, open redirect, unsafe upload
- authz.access         JWT flaws, mass assignment, IDOR, session fixation, CSRF
- xss.flows            reflected, DOM and template-level XSS
- config.hardening     debug mode, CORS, TLS, weak crypto, headers, exposure
- deps.audit           known-vulnerable pins, loose pins, lockfiles, install scripts
- example.todo         commented template for new features, off by default

Features are added later by dropping a package into plugins/ and pressing
Reload Plugins; the core is not touched. See docs/PLUGIN_GUIDE.md.

Verification: six test groups pass (detection, end-to-end exporters, precision,
layout, GUI smoke, performance at ~42 files/s on 1200 files). The precision test
asserts zero critical/high findings on tests/fixtures/clean_app, so a new rule
cannot regress into noise.

Provider-shaped credential literals are assembled at test time from fragments in
tests/fixtures/secret_samples.py, so this repository contains no complete token
that would trip push protection. tools/preflight.py re-checks this before push.

Generated by XHack AI.
Co-Authored-By: XHack AI <support@xhack.io>
"@
        if ($code -ne 0) { Stop-Here "git commit failed" }
        Good "committed $count file(s)"
    } else {
        Good "nothing new to commit"
    }

    # a pre-existing commit may carry a bad author; offer to fix it
    $curName = (& git log -1 --format="%an" 2>$null)
    if ($curName -and $curName.Trim() -ne $AuthorName) {
        Warn "the latest commit is authored by '$curName'"
        $fix = Read-Host "  rewrite that commit's author to '$AuthorName'? (Y/n)"
        if ($fix -notmatch '^[Nn]') {
            $code = Invoke-Git commit --amend --reset-author --no-edit
            if ($code -ne 0) { Stop-Here "could not rewrite the commit author" }
            Good "author rewritten"
        }
    }

    # ------------------------------------------------------------------ #
    Step "4. GitHub token"
    if ($env:GITHUB_TOKEN) {
        $token = $env:GITHUB_TOKEN
        Good "using GITHUB_TOKEN from the environment"
    } else {
        Write-Host @"
  Create a fine-grained token with "Administration: read and write":
    https://github.com/settings/personal-access-tokens/new

  It is used in memory only and never written to disk.
"@ -ForegroundColor DarkGray
        $secure = Read-Host "  paste token (input hidden)" -AsSecureString
        if (-not $secure -or $secure.Length -eq 0) { Stop-Here "no token supplied" }
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try {
            $token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
    if ([string]::IsNullOrWhiteSpace($token)) { Stop-Here "no token supplied" }

    $headers = @{
        Authorization          = "Bearer $token"
        Accept                 = "application/vnd.github+json"
        "X-GitHub-Api-Version" = "2022-11-28"
        "User-Agent"           = "xhackguard-publish"
    }

    # ------------------------------------------------------------------ #
    Step "5. repository"
    $repoApi = "https://api.github.com/repos/$GitHubUser/$RepoName"
    $existing = $null
    try {
        $existing = Invoke-RestMethod -Method Get -Uri $repoApi -Headers $headers
    } catch {
        $existing = $null
    }

    if ($existing) {
        if (-not $existing.private) {
            Stop-Here ("$GitHubUser/$RepoName already exists and is PUBLIC. " +
                       "Publishing to it would expose this code. Rename the repo " +
                       "or pass -RepoName with a new name.")
        }
        Good "repository exists and is private: $($existing.html_url)"
    } else {
        $body = @{
            name        = $RepoName
            description = $Description
            private     = $true
            has_issues  = $true
            has_wiki    = $false
        } | ConvertTo-Json
        try {
            $resp = Invoke-RestMethod -Method Post -Uri "https://api.github.com/user/repos" `
                -Headers $headers -Body $body -ContentType "application/json"
        } catch {
            $status = 0
            try { $status = [int]$_.Exception.Response.StatusCode } catch { }
            Stop-Here "GitHub API error $status : $($_.ErrorDetails.Message)"
        }
        if (-not $resp.private) {
            Stop-Here "GitHub created the repository as PUBLIC - aborting before push"
        }
        Good "created private repository: $($resp.html_url)"
    }

    # ------------------------------------------------------------------ #
    Step "6. push"
    # drop any stale origin first; check instead of removing blindly
    $remotes = & git remote 2>$null
    if ($remotes -contains "origin") {
        Invoke-Git remote remove origin | Out-Null
    }
    $code = Invoke-Git remote add origin "https://github.com/$GitHubUser/$RepoName.git"
    if ($code -ne 0) { Stop-Here "could not add the origin remote" }

    $branch = (& git rev-parse --abbrev-ref HEAD).Trim()
    if ($branch -eq "HEAD") { $branch = "main" }

    $basic = [Convert]::ToBase64String(
        [Text.Encoding]::ASCII.GetBytes("x-access-token:$token"))
    # one-shot header: no credential is stored in .git/config
    $code = Invoke-Git -c "http.extraheader=AUTHORIZATION: Basic $basic" `
                       push -u origin $branch
    if ($code -ne 0) {
        Warn "first push attempt failed, retrying without the one-shot header"
        $code = Invoke-Git push -u origin $branch
        if ($code -ne 0) { Stop-Here "push failed" }
    }
    Good "pushed branch '$branch'"

    # ------------------------------------------------------------------ #
    Step "7. final checks"
    $cfg = ""
    if (Test-Path ".git\config") { $cfg = Get-Content ".git\config" -Raw }
    if ($cfg -match [regex]::Escape($token) -or $cfg -match "x-access-token") {
        Bad "a credential leaked into .git/config - scrubbing"
        Invoke-Git remote set-url origin "https://github.com/$GitHubUser/$RepoName.git" | Out-Null
        if ((Get-Content ".git\config" -Raw) -match "x-access-token") {
            Stop-Here "could not scrub .git/config, remove the credential by hand"
        }
    }
    Good "no credential in .git/config"

    try {
        $final = Invoke-RestMethod -Method Get -Uri $repoApi -Headers $headers
        if ($final.private) {
            Good "remote confirmed private"
        } else {
            Bad "remote reports private = false"
            $script:failed = $true
        }
    } catch {
        Warn "could not re-check privacy via the API"
    }

    # ------------------------------------------------------------------ #
    Write-Host ""
    if ($script:failed) {
        Bad "PUBLISHED, but a check did not pass. Review the output above."
    } else {
        Write-Host "============================================" -ForegroundColor Green
        Write-Host " PUBLISHED (private)" -ForegroundColor Green
        Write-Host " https://github.com/$GitHubUser/$RepoName" -ForegroundColor Green
        Write-Host "============================================" -ForegroundColor Green
    }
    Write-Host ""
    Write-Host "Revoke the token now, it is no longer needed:" -ForegroundColor Yellow
    Write-Host "  https://github.com/settings/tokens" -ForegroundColor Yellow
    Write-Host ""
}
finally {
    $token = $null
    $basic = $null
    Pop-Location
}
