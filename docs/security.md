# How Sam looks for security problems

Sam reviews every change the way an attacker would read it. This page explains what it looks for, where those ideas come from, how it checks them, and what it can't do.

## Four layers

1. **Line rules (free, instant).** 62 rules run on the lines a change adds, before the model is called. Each rule knows its CWE, its OWASP 2025 category, what an attacker can do with it and how to fix it. `sam rules` lists them.
2. **Flow tracking (free, instant).** 11 more rules follow request data (query strings, form fields, headers, route parameters) through variables inside one function, in Python, JavaScript and TypeScript, Java, Go, Ruby, PHP and C#. They report when that data reaches SQL, a shell, a file path, HTML, a redirect, an outgoing request, `eval`, a deserializer, XPath, LDAP or a session key, and they stay quiet when it passes a check on the way (an allow-list, an escape function, a number cast, a `safe_join`, a host check). Their hits are leads for the model.
3. **Dependency checks (free).** New dependencies are checked for look-alike names, install scripts, git or URL sources, extra package indexes and, for exact versions, published advisories.
4. **The model, with an attacker's checklist.** The review prompt walks the model through sources and sinks, access control, crypto, failure handling, business logic, supply chain, CI and LLM features. Rule hits that need judgment are handed to it as leads to confirm or drop. In pull requests it also gets the whole text of the changed files (up to 40 files), so it can see checks made outside the diff.

How the layers work together:

- Rules marked **high confidence** (for example `yaml.load` without a safe loader, `pickle.loads`, `verify=False`, a `${{ github.event.* }}` value inside a workflow `run:` step) are posted as comments straight away.
- Rules marked **medium confidence** (for example `shell=True`, SQL built with an f-string, `innerHTML =`) are often, but not always, a problem. In a review they go to the model as leads, and only the real ones are posted, in the model's own words. With no model (`sam scan`), they are printed with "(check)".
- When the model comments on the same line as a rule, Sam keeps the model's comment, because it explains the problem in context.
- Several hits of one rule in one file become one comment that lists the other lines.

## Running it

In pull requests the checks run automatically. Locally, with no model and no cost:

```bash
sam scan                         # your branch against origin/main
sam scan --staged                # before you commit
sam scan --all .                 # every file in the repository
sam scan --all . --high-confidence --fail-on major   # a CI gate with few false alarms
sam scan --format json           # for scripts
sam rules                        # list the rules
```

To skip a line on purpose, end it with `# sam-ignore` or `# nosec`. To skip files (for example test fixtures full of fake secrets), use `security_ignore_paths` in `.sam.yaml`. To switch a rule off, add its id to `disabled_security_rules`. See [configuration](configuration.md).

## What attackers go after

The rules and the prompt are built from these lists of what actually gets exploited.

**OWASP Top 10 (2025).** A01 Broken Access Control (now including SSRF), A02 Security Misconfiguration, A03 Software Supply Chain Failures (new), A04 Cryptographic Failures, A05 Injection, A06 Insecure Design, A07 Authentication Failures, A08 Software or Data Integrity Failures, A09 Security Logging and Alerting Failures, A10 Mishandling of Exceptional Conditions (new).

**CWE Top 25 (2025)**, the weaknesses behind the most published vulnerabilities, in order: cross-site scripting (79), SQL injection (89), CSRF (352), missing authorization (862), out-of-bounds write (787), path traversal (22), use after free (416), out-of-bounds read (125), OS command injection (78), code injection (94), classic buffer overflow (120), unrestricted file upload (434), NULL dereference (476), stack overflow (121), deserialization of untrusted data (502), heap overflow (122), incorrect authorization (863), improper input validation (20), improper access control (284), information exposure (200), missing authentication (306), SSRF (918), command injection (77), authorization bypass through a user-controlled key, or IDOR (639), and resource allocation without limits (770).

**OWASP Top 10 for LLM applications.** Prompt injection, improper handling of model output (sending it to a shell, SQL, `eval` or HTML), and excessive agency (giving a model tools it doesn't need).

**CI/CD attacks.** GitHub Actions is now a common way in. The main patterns, as catalogued by tools such as zizmor and Gato-X: template injection (`${{ github.event.issue.title }}` pasted into a shell), "pwn requests" (`pull_request_target` or `workflow_run` plus a checkout of the pull request's code, which runs a stranger's code with your secrets), unpinned third-party actions, over-broad `permissions`, and secrets passed wholesale.

## The attacker's toolkit, and what Sam catches before it is used

Attackers rarely find bugs by hand. They run tools that look for the same patterns at scale. Each row says which of Sam's checks catch the code those tools exploit.

| Attacker tool | What it exploits | Sam's checks |
| --- | --- | --- |
| sqlmap, NoSQLMap | SQL and NoSQL injection | `sql-string-build`, `sql-string-concat`, `nosql-injection` |
| commix, Metasploit | OS command injection | `py-shell-true`, `py-os-system`, `js-command-injection`, `go-shell`, `php-command-exec`, `php-shell-variable`, `pipe-to-shell` |
| SSTImap, tplmap | Server-side template injection | `ssti`, `eval-exec` |
| dalfox, XSStrike, Burp Suite, OWASP ZAP | Cross-site scripting, open redirects, CSRF, CORS and cookie mistakes | `xss-dom-sink`, `xss-server-template`, `php-echo-request`, `open-redirect`, `csrf-disabled`, `cors-wildcard`, `cookie-flags-off` |
| ysoserial, ysoserial.net, marshalsec | Unsafe deserialization | `unsafe-deserialization`, `yaml-unsafe-load` |
| XXEinjector | XML external entities | `xxe` |
| SSRFmap, Interactsh | Server-side request forgery | `ssrf` |
| ffuf, gobuster, dotdotpwn | Path traversal, exposed debug pages, uploads | `path-from-request`, `archive-extract`, `debug-enabled`, `unrestricted-upload` |
| jwt_tool | Unverified or `alg: none` JWTs | `jwt-unverified`, `timing-unsafe-compare` |
| hashcat, John the Ripper | Weak password hashes, predictable tokens | `weak-hash-for-secrets`, `weak-cipher`, `insecure-random` |
| trufflehog, gitleaks | Secrets committed to git | the secret scanner, `hardcoded-credential`, `docker-secrets-in-image`, `sensitive-data-in-logs` |
| Gato-X | GitHub Actions takeovers | `gha-script-injection`, `gha-checkout-pr-head`, `gha-privileged-trigger`, `gha-unpinned-action`, `gha-broad-permissions` |
| Pacu, ScoutSuite, Prowler, nmap, Shodan | Cloud and network exposure | `iac-public-exposure`, `iac-wildcard-iam`, `iac-encryption-off`, `container-privileged`, `docker-unpinned-base`, `docker-remote-add` |
| Typosquatted and hijacked packages | Supply chain | `dep-typosquat`, `dep-install-script`, `dep-untrusted-source`, `dep-insecure-index`, `dep-known-vulnerability` |
| Prompt-injection payloads | LLM features | `llm-output-to-sink`, plus the prompt's LLM checklist |

Real incidents the supply-chain and CI rules are aimed at:

- **tj-actions/changed-files (March 2025, CVE-2025-30066).** A popular action's tags were moved to malicious code that printed secrets into build logs. Pinning actions to a full commit SHA (`gha-unpinned-action`) protects against this.
- **xz-utils backdoor (2024, CVE-2024-3094).** A maintainer account slowly added a backdoor through build scripts and test files. Reviews of build and release changes matter as much as application code.
- **Self-spreading npm worms (2025).** Compromised packages used `postinstall` scripts to steal tokens and publish themselves into more packages. `dep-install-script` flags new install hooks.
- **Dependency confusion.** Publishing an internal package name on the public registry so `--extra-index-url` picks the attacker's copy. `dep-insecure-index` flags it.

Defensive tools that encode the same knowledge, and whose rule sets informed Sam's: Semgrep, CodeQL, Bandit, gosec, Brakeman, zizmor, Trivy, Checkov and OSV-Scanner. Sam doesn't replace them; it puts the most common findings into the review where the author sees them. Running CodeQL or Semgrep in CI alongside Sam is still worth it for deep data-flow analysis.

## How well it works

### Large, many-component projects

Measured on December 20, 2026 on five large open-source codebases that mix backends, data pipelines, AI services, front ends, Docker, Kubernetes and CI. "Sure-thing" means high-confidence findings, which Sam posts without asking the model; the rest are leads the model checks first.

| Project | What it is | Whole-repo findings | Sure-thing findings | Last 200 commits as PRs |
| --- | --- | --- | --- | --- |
| Apache Airflow (16,000 files) | Data pipeline orchestrator | 405 → 141 | 104 → 6 | 1 lead in 199 commits |
| dbt-core (7,000 files) | Data transformation, Python and Rust | 79 → 61 | 54 → 13 | 5 leads in 3 of 200 commits |
| Saleor (4,700 files) | E-commerce GraphQL backend | 44 → 14 | 9 → 0 | 1 lead in 200 commits |
| Dify (19,600 files) | LLM app platform (Python, TypeScript, Go) | 381 → 189 | 82 → 12 | 3 leads in 2 of 200 commits |
| Open WebUI (5,600 files) | AI chat app (Python, Svelte) | 130 → 89 | 38 → 4 | 6 findings in 2 of 54 commits |

The arrows show the first run and the run after tuning. The first run was noisy: sample database URLs in tests and docs, the words "select" and "update" in log messages read as SQL, table names in migrations, ORM `token == ...` filters, translated UI strings read as passwords, private-key headers in parsers and placeholders, `${{ inputs.* }}` treated like attacker input, `psycopg` and `httpx2` taken for typos, and custom YAML loaders that are already safe. Those patterns are now skipped, each with a test.

What's left are mostly real but minor points (third-party actions pinned to a tag instead of a commit, `chmod 777` in CI scripts) and genuine leads, for example TLS hostname checks turned off for a vector database client and a JWT read without verifying its signature. These are leads for the projects to confirm, not confirmed vulnerabilities.

In normal pull requests the scan is quiet: across about 850 recent commits, 9 had anything to say, and only 1 high-confidence item came up (an action pinned to a branch).

### Small projects and deliberately vulnerable apps

`sam scan --all` on whole repositories (every line treated as new), after the tuning above:

| Repository | Kind | Findings |
| --- | --- | --- |
| requests | Well-kept library | 3 (2 places where TLS checks can be turned off on purpose, 1 git dependency) |
| flask | Well-kept library | 5 leads for the model, 0 high-confidence findings |
| fastapi | Well-kept framework | 34 (mostly unpinned third-party actions, real but minor) |
| DVWA | Deliberately vulnerable PHP app | 90 (SQL injection, command injection, file uploads, weak hashes, `eval`) |
| OWASP Juice Shop | Deliberately vulnerable Node app | 76 (SQL and NoSQL injection, XSS sinks, exposed infrastructure) |
| WebGoat | Deliberately vulnerable Java app | 66 |
| pygoat | Deliberately vulnerable Django app | 108 (SQL injection, `yaml.load`, `pickle`, `eval`, command injection) |
| RailsGoat | Deliberately vulnerable Rails app | 26 |
| NodeGoat | Deliberately vulnerable Node app | 15 (`eval` on request data, NoSQL injection) |

The tuning cost a few hits on the vulnerable apps, mostly made-up demo keys and passwords with no digits (`swordfish`). The model still reviews those lines.

### Code with known vulnerabilities

Measured on December 22, 2026, with the free checks only (no model, so no cost).

**OWASP Benchmark.** Thousands of small test programs, each labelled "really vulnerable" or "looks similar but safe". The score is the catch rate minus the false-alarm rate, so a tool that flags everything scores 0.

| Benchmark | Caught | False alarms | Score |
| --- | --- | --- | --- |
| Python, 1,230 cases, first run | 15% | 7% | 9% |
| Python, line rules only | 29% | 22% | 20% |
| Python, now (with flow tracking) | 49% | 25% | 37% |
| Java, 2,740 cases, line rules only | 27% | 17% | 16% |
| Java, now (with flow tracking) | 58% | 40% | 21% |

Strong: insecure cookies, SQL built from strings, unsafe deserialization, broken ciphers, XML external entities. The Java score is held down on purpose: many of its "safe" cases hide the safety in dead code (a branch whose condition is always false, a value swapped out of a list), and following that would mean running the program in Sam's head. Tuning for those tricks would help the score and nobody's real code, so Sam doesn't.

**Real security bugs.** Published GitHub advisories from 2024 to 2026 (Python, JavaScript, Java, Go, PHP, Ruby) with a single fix commit. Sam scanned each file as it was just before the fix. The rules were tuned against the first set only. The two held-out sets were never looked at case by case, so their numbers show how Sam does on bugs it wasn't shaped around.

| Set | Advisories | Flagged at the bug (right kind, within 10 lines) | Right kind anywhere in the file | Anything flagged in the file |
| --- | --- | --- | --- | --- |
| Tuning set, first run | 212 | 20 (9%) | 30 (14%) | 60 (28%) |
| Tuning set, now | 212 | 23 (11%) | 33 (16%) | 63 (30%) |
| Held-out 1, first run | 237 | 34 (14%) | 41 (17%) | 80 (34%) |
| Held-out 1, now | 237 | 37 (16%) | 44 (19%) | 81 (34%) |
| Held-out 2, first run | 231 | 18 (8%) | 24 (10%) | 72 (31%) |
| Held-out 2, now | 231 | 18 (8%) | 24 (10%) | 72 (31%) |

Held-out 2 was added after flow tracking and stayed flat through every round below. That is expected: those rounds removed false alarms, which doesn't add catches.

The dependency check (`dep-known-vulnerability`) wasn't part of this test: it looks versions up in GitHub's advisory database at review time.

### Rounds on code Sam had never seen

Each round took 10 open-source projects Sam had never been run on, ran `sam scan --all` on the whole repository, and checked every high-confidence ("sure-thing") finding by hand. Sure-thing findings matter most, because Sam posts them without asking the model. Every false one became a fix with a test, and then the whole measurement (benchmarks, all three advisory sets, the vulnerable apps and every earlier project) ran again to check that no catch was lost.

| Round | Projects | Sure-thing findings right at first look (without unpinned actions) | False ones per project |
| --- | --- | --- | --- |
| 3 | NetBox, healthchecks, Outline, Gogs, Firefly III, Forem, Bitwarden server, OpenMRS, Mealie, Strapi | about 84% | not counted |
| 4 | Answer, Koel, Halo, Hoppscotch, Directus, Redash, pretix, PhotoPrism, Chatwoot, Label Studio | about 93% | not counted |
| 5 | CTFd, wger, Umami, Docmost, File Browser, Woodpecker, Lobsters, wallabag, Monica, Traccar | 4 of 21 | 1.7 |
| 6 | InvenTree, SearXNG, listmonk, memos, Solidus, Leantime, mall, Documenso, Vikunja, Linkwarden | 9 of 10 | 0.1 |
| 7 | calibre-web, changedetection.io, Uptime Kuma, Flowise, Miniflux, Navidrome, Huginn, Kimai, grocy, RuoYi | 14 of 22 | 0.8 (6 in one project) |
| 8 | OctoPrint, I Hate Money, Shiori, Photoview, Actual, FreshRSS, Shaarli, Maybe, eladmin, Kavita | 5 of 10 | 0.5 |

Unpinned third-party actions are left out of that column because they are true but minor and there are many of them (32 in round 7, 41 in round 8). Counting them, rounds 7 and 8 were 85% and 90% right.

The false alarms were narrow and different each round: sample `.env` and compose files, opt-in "skip TLS" settings, a local Postgres `sslmode=disable`, a test key named "CANARY", the French word "des" read as the DES cipher, a websocket option named `InsecureSkipVerify` that has nothing to do with TLS. A new project will keep turning up a few of these. What changed is how many: from almost 2 per project in round 5 to about half of one in rounds 6 to 8.

**When we call it done.** Sam counts as ready when all of these hold, and they did after round 8:

1. The held-out advisory sets, never tuned on, don't get worse.
2. The deliberately vulnerable apps keep every catch.
3. The benchmarks don't get worse.
4. On three rounds in a row of unseen projects, false sure-thing findings average under 1 per project at first look, and each one is fixed with a test before the next round.

Across the 78 real projects measured now (vulnerable apps left out), Sam reports about 60 findings per whole repository, 6 of them sure-thing. In a pull request it only reads changed lines, so most reviews have nothing or one item.

**The ceiling of the free checks.** With no model, Sam flags the exact spot of about 1 in 10 real advisories (8 to 16% depending on the set), and finds something in the same file about a third of the time. The rest are logic bugs that look like ordinary code. Catching those is the AI review's job. To measure it, run the [AI review test](../eval/ai-review/README.md): 50 known bugs, reviewed with the free checks and then with the model, from a button in the Actions tab. On the same 50 cases the free checks alone catch 5 (10%) at the bug.

## What it can't do

- **Flow tracking stays inside one function of one file.** It misses request data that is stored, passed to another function or file, or read back from the database before it reaches a dangerous call. The model, which gets the whole changed files, catches some of these; CodeQL catches more.
- **Most real security bugs are missing or weak checks, which free rules can't see.** On published advisories the free checks flag the exact spot only 8 to 16% of the time (see "Code with known vulnerabilities"). A permission check in the wrong place, an allow-list that can be bypassed or a regex that is too slow look like ordinary code. Only the AI review, which reads the change as a whole, has a chance at those, and the [AI review test](../eval/ai-review/README.md) measures how often it does.
- **The model sees the diff and a little around it, not the whole codebase.** With `related_code` on it also gets the start of each changed function and a few places that call it, but it still can't always tell whether a value was validated somewhere further away, so some comments ask you to confirm rather than state a bug.
- **Known-vulnerability lookups need exact versions.** `requests==2.19.1` is checked; `requests>=2` is not, because the installed version depends on the lock file. The lookup uses GitHub's advisory database with the workflow's `GITHUB_TOKEN`; locally it uses `GITHUB_TOKEN` or `GH_TOKEN` if set, and otherwise GitHub's lower anonymous rate limit. It sends only package names and versions. Turn it off with `advisory_lookup: false` or `sam scan --no-lookup`.
- **No scanner proves code is safe.** Treat a clean scan as "nothing obvious", not "secure".

## Rules

| Rule | What it finds | Severity | Confidence | CWE |
| --- | --- | --- | --- | --- |
| `py-shell-true` | Shell command built with shell=True | major | medium | CWE-78 |
| `py-os-system` | Shell command built from a variable | major | medium | CWE-78 |
| `eval-exec` | Dynamic code execution | major | medium | CWE-94 |
| `sql-string-build` | SQL query built from a string | major | medium | CWE-89 |
| `sql-string-concat` | SQL text joined with a variable | major | medium | CWE-89 |
| `php-shell-variable` | Shell command joined with a variable | major | medium | CWE-78 |
| `js-command-injection` | Shell command built from a string | major | medium | CWE-78 |
| `go-shell` | Command run through a shell | major | medium | CWE-78 |
| `php-command-exec` | Shell or code execution with request data | critical | high | CWE-78 |
| `ruby-dynamic-call` | Method or class chosen by request parameters | major | medium | CWE-470 |
| `nosql-injection` | Query built directly from request data | major | medium | CWE-943 |
| `ldap-injection` | LDAP filter built from a variable | major | medium | CWE-90 |
| `xpath-injection` | XPath query built from a variable | major | medium | CWE-643 |
| `ssti` | Template rendered from a dynamic string | critical | medium | CWE-1336 |
| `unsafe-deserialization` | Unsafe deserialization | critical | medium | CWE-502 |
| `yaml-unsafe-load` | YAML loaded with an unsafe loader | major | high | CWE-502 |
| `xxe` | XML parser that resolves external entities | major | high | CWE-611 |
| `xss-dom-sink` | HTML written from a variable | major | medium | CWE-79 |
| `xss-server-template` | Template output marked safe or unescaped | major | medium | CWE-79 |
| `php-echo-request` | Request data echoed into the page | major | high | CWE-79 |
| `path-from-request` | File path built from request data | major | medium | CWE-22 |
| `archive-extract` | Archive extracted without checking entry paths | major | medium | CWE-22 |
| `path-prefix-check` | Folder check that compares strings, not paths | minor | medium | CWE-22 |
| `ssrf` | Outgoing request to a URL from request data | major | medium | CWE-918 |
| `open-redirect` | Redirect to a URL from request data | minor | medium | CWE-601 |
| `mass-assignment` | Model created or updated from the whole request body | major | medium | CWE-915 |
| `tls-verify-off` | TLS certificate checks turned off | major | high | CWE-295 |
| `weak-hash-for-secrets` | MD5 or SHA-1 used for passwords or tokens | major | medium | CWE-328 |
| `weak-cipher` | Broken cipher or mode | major | high | CWE-327 |
| `insecure-random` | Predictable random used for a security value | major | medium | CWE-338 |
| `jwt-unverified` | JWT read without checking its signature | major | medium | CWE-347 |
| `timing-unsafe-compare` | Secret compared with == | minor | medium | CWE-208 |
| `hardcoded-credential` | Credential written in the code | major | medium | CWE-798 |
| `sensitive-data-in-logs` | Secret written to logs | minor | medium | CWE-532 |
| `debug-enabled` | Debug mode switched on | major | medium | CWE-489 |
| `csrf-disabled` | CSRF protection turned off | major | medium | CWE-352 |
| `cors-wildcard` | CORS open to every origin | minor | medium | CWE-942 |
| `cookie-flags-off` | Session cookie without Secure or HttpOnly | minor | medium | CWE-1004 |
| `unrestricted-upload` | Upload saved under the client's file name | major | medium | CWE-434 |
| `regex-from-input` | Regular expression built from request data | minor | medium | CWE-1333 |
| `c-unsafe-copy` | Unbounded string copy | major | medium | CWE-120 |
| `c-gets` | gets() reads without any limit | critical | high | CWE-242 |
| `c-format-string` | printf called with a variable format | major | medium | CWE-134 |
| `world-writable` | Permissions open to everyone | minor | high | CWE-732 |
| `pipe-to-shell` | Remote script piped straight into a shell | major | medium | CWE-494 |
| `temp-file-race` | Insecure temporary file | minor | high | CWE-377 |
| `swallowed-exception` | Error silently ignored | minor | medium | CWE-390 |
| `llm-output-to-sink` | Model output passed to code execution or a shell | critical | medium | CWE-94 |
| `gha-script-injection` | Untrusted event text expanded inside a script | critical | high | CWE-94 |
| `gha-input-in-script` | Workflow input expanded inside a script | minor | medium | CWE-94 |
| `gha-checkout-pr-head` | Workflow checks out the pull request's code | major | medium | CWE-829 |
| `gha-privileged-trigger` | Privileged workflow trigger | minor | medium | CWE-829 |
| `gha-unpinned-action` | Third-party action pinned to a moving tag | minor | high | CWE-829 |
| `gha-broad-permissions` | Workflow gets more access than it needs | major | high | CWE-250 |
| `gha-secrets-inherit` | Reusable workflow gets every secret | minor | medium | CWE-250 |
| `docker-unpinned-base` | Base image not pinned | minor | medium | CWE-1357 |
| `docker-secrets-in-image` | Secret baked into the image | major | medium | CWE-538 |
| `docker-remote-add` | ADD from a URL | minor | high | CWE-494 |
| `container-privileged` | Container runs with host-level privileges | major | high | CWE-250 |
| `iac-public-exposure` | Cloud resource open to the internet | major | medium | CWE-284 |
| `iac-wildcard-iam` | IAM policy allows everything | major | medium | CWE-732 |
| `iac-encryption-off` | Storage encryption turned off | minor | high | CWE-311 |
| `flow-sql-injection` | Request data reaches a SQL query | major | medium | CWE-89 |
| `flow-command-injection` | Request data reaches a shell command | critical | medium | CWE-78 |
| `flow-path-traversal` | Request data reaches a file path | major | medium | CWE-22 |
| `flow-xss` | Request data written into a page | major | medium | CWE-79 |
| `flow-open-redirect` | Request data picks a redirect target | minor | medium | CWE-601 |
| `flow-ssrf` | Request data picks a URL the server calls | major | medium | CWE-918 |
| `flow-code-injection` | Request data reaches code evaluation | critical | medium | CWE-94 |
| `flow-deserialization` | Request data is deserialized | critical | medium | CWE-502 |
| `flow-xpath-injection` | Request data reaches an XPath query | major | medium | CWE-643 |
| `flow-ldap-injection` | Request data reaches an LDAP filter | major | medium | CWE-90 |
| `flow-trust-boundary` | Request data chooses a session key | minor | medium | CWE-501 |
| `dep-known-vulnerability` | Dependency version with a known vulnerability | major | high | CWE-1395 |
| `dep-typosquat` | Package name looks like a typo of a popular package | major | medium | CWE-1357 |
| `dep-install-script` | Install-time script added | minor | medium | CWE-506 |
| `dep-untrusted-source` | Dependency installed from a git URL or file outside the registry | minor | medium | CWE-829 |
| `dep-insecure-index` | Extra or insecure package index | major | high | CWE-427 |
