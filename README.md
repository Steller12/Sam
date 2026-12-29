# Sam

Sam is an AI code reviewer for GitHub pull requests, in the spirit of CodeRabbit and PR-Agent. It runs as a GitHub Action in your own repositories, uses Claude by default, and keeps your code inside your own GitHub and model accounts.

## What Sam does

On every pull request Sam:

- **Writes a summary comment**: what changed and why, a walkthrough, a table of changes by file, a sequence diagram when the flow changed, and an estimate of review effort. It updates this one comment instead of posting new ones.
- **Reviews the diff line by line**: inline comments with a severity (critical, major, minor, nitpick), a category (bug, security, performance, testing and so on) and, where it can, a one-click ```` ```suggestion ```` fix.
- **Reviews only what's new on each push**: after the first review, Sam looks at the commits pushed since its last review and doesn't repeat comments it has already made.
- **Catches leaked secrets**: AWS keys, GitHub and Slack tokens, API keys, private keys and database URLs with passwords in added lines are flagged as critical, with the value masked.
- **Reviews like an attacker**: about 60 security rules (injection, unsafe deserialization, SSRF, weak crypto, risky GitHub Actions, containers, cloud settings) and dependency checks (look-alike package names, install scripts, known vulnerabilities) run on every change at no model cost, and the model checks the rest with an attacker's checklist. See [security](docs/security.md).
- **Answers questions**: mention `@sam` in a comment, or reply to one of Sam's review comments, and it answers with the diff in view.
- **Follows your team's rules**: a `.sam.yaml` file sets the tone, strictness, which paths to review and extra instructions per path. Sam also reads `CONTRIBUTING.md`, `AGENTS.md`, `CLAUDE.md` and similar guideline files.

You can also run Sam on your own machine before you push: `sam review`.

## Turn it on in a repository (5 minutes)

1. **Let Sam sign in to your Claude Console account.** No API key needed: set up Workload Identity Federation once in the Console and add three IDs as GitHub Actions variables ([steps](docs/setup.md#sign-in-without-an-api-key)). An `ANTHROPIC_API_KEY` secret works too.
2. **Add the workflow.** Copy [`examples/workflows/sam.yml`](examples/workflows/sam.yml) to `.github/workflows/sam.yml` in your repository and replace `OWNER` with the account that hosts this repository.
3. **Optional: add settings.** Copy [`.sam.yaml.example`](.sam.yaml.example) to `.sam.yaml` at the root of your repository and change what you need.
4. **Open a pull request.** Sam posts its summary and review within a few minutes.

If this repository is private, other repositories can only use it after you allow access: see [Sharing Sam with colleagues](docs/setup.md#sharing-sam-with-colleagues).

The full guide, including Amazon Bedrock and other model providers, is in [docs/setup.md](docs/setup.md).

## Talking to Sam

Write these in a pull request comment:

| Command | What it does |
|---|---|
| `@sam review` | Review the commits pushed since the last review |
| `@sam full review` | Review the whole pull request again from scratch |
| `@sam summary` | Rewrite the summary comment |
| `@sam pause` / `@sam resume` | Stop or restart automatic reviews on this pull request |
| `@sam <question>` | Ask anything about the pull request |
| `@sam config` | Show the settings Sam is using |
| `@sam missed <what>` | Report a problem Sam should have flagged |
| `@sam help` | List the commands |

Reply to any of Sam's inline comments to discuss that comment, for example "@sam is this really a problem if the list is always sorted?". Put `@sam ignore` in a pull request description to skip automatic reviews for that pull request. More in [docs/commands.md](docs/commands.md).

Only repository owners, organization members and collaborators can trigger Sam, so strangers can't spend your API credit.

## Sam improves by itself

React 👍 or 👎 on Sam's comments, reply when one is wrong, and write `@sam missed <what>` when Sam overlooked something. Sam learns from that on its own once a day: checks your team keeps marking wrong are turned off (in one folder or everywhere), and the team's notes become lessons the model reads on every review. Only owners, members and collaborators count.

Every week Sam also tests itself on the newest security advisories and adds new checks for the bugs it missed, keeping only those that catch the bug and stay quiet on well-known projects.

Both run with no one in the loop. See [docs/evolving.md](docs/evolving.md) for how it works and how to undo it, and [docs/feedback.md](docs/feedback.md) for a report of the team's feedback (`sam feedback`).

## Use it locally

```bash
pip install "git+https://github.com/OWNER/sam.git"
ant auth login                 # once: signs in to your Claude Console account, no key

sam review                 # current branch against origin/main
sam review --staged        # what you're about to commit
sam review --uncommitted   # everything you haven't committed
sam review --base develop --fail-on major   # exit 1 on major or critical findings
git diff main | sam review --diff-file -
```

`sam review --format json` gives machine-readable output for scripts and pre-push hooks.

`sam scan` runs only the security checks, with no model and no cost: `sam scan --staged` before a commit, or `sam scan --all .` for a whole repository.

## Configuration

Everything is optional. A typical `.sam.yaml` for a Python data team:

```yaml
reviews:
  profile: chill            # or "assertive" for maintainability and style comments too
  path_filters:
    - "!**/fixtures/**"
  path_instructions:
    - path: "**/*.py"
      instructions: "Flag broad except clauses and missing type hints on public functions."
    - path: "pipelines/**"
      instructions: "Check that a retried run can't write the same data twice."
    - path: "**/*.sql"
      instructions: "Flag SQL built by string concatenation."
```

Every key is described in [docs/configuration.md](docs/configuration.md). Run `sam config validate .sam.yaml` to check a file.

## Models and cost

Sam uses Claude Opus 5.5 at high effort by default, through the official Anthropic SDK, billed to your Claude Console organization. You can switch to another Claude model, use Claude through Amazon Bedrock, or point Sam at any OpenAI-compatible endpoint. A typical pull request is one to a few model calls, plus one small call to double-check the comments before they're posted. Each batch also carries the start of each changed function and a few places that call it, which adds some input tokens. Large pull requests are split into batches. Lower `model.effort` or pick a smaller model in `.sam.yaml` to spend less.

When Claude declines a request on safety grounds, Sam retries it on another Claude model automatically (`model.fallbacks`, Anthropic API only).

## How Sam keeps your repository safe

- Settings are read from the pull request's **base** branch, so a pull request can't loosen the rules it's reviewed under.
- Code, comments and descriptions are passed to the model as data inside tags, and the model is told never to follow instructions found in them.
- Sam needs only `contents: read`, `pull-requests: write` and `issues: write`, plus `id-token: write` when it signs in without a key. With federation there is no long-lived key to leak: each run gets a token that lasts minutes and only works for the repositories your rule names.
- GitHub Actions doesn't give repository secrets to pull requests from forks, so Sam can't review those. Don't switch the workflow to `pull_request_target` unless you understand the risks.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest
```

The tests use a fake model and an in-memory GitHub API, so they make no network calls and need no keys. Background on the tools Sam borrows from is in [docs/research.md](docs/research.md).

## License

MIT. See [LICENSE](LICENSE).
