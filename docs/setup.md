# Setting up Sam

This guide is for anyone turning Sam on for a repository: you, a colleague, or a team lead doing it for a whole organization.

## 1. Choose how Sam signs in to Claude

Sam calls Claude through the official Anthropic SDK. It can use your Claude Console account directly, with no API key to create, copy or rotate. Pick one:

- **Your Console account, no key (recommended).** On your machine, `ant auth login`. In GitHub Actions, Workload Identity Federation: GitHub proves to Anthropic which repository the run belongs to, and Anthropic hands Sam a token that lasts a few minutes. See [Sign in without an API key](#sign-in-without-an-api-key).
- **An API key.** Create one in the [Claude Console](https://platform.claude.com/) and store it as a secret. See [Use an API key instead](#use-an-api-key-instead).
- **Amazon Bedrock.** Use Claude through your AWS account. See [Amazon Bedrock](#amazon-bedrock).
- **Any OpenAI-compatible endpoint**, such as an internal gateway. See [Other providers](#other-providers).

Either way, usage is billed to your Claude Console organization. A claude.ai Pro or Max subscription can't pay for API calls; if your plan includes monthly API credits, claim them into your Console organization from claude.ai Settings → Billing and Sam uses them.

### Sign in without an API key

**On your machine.** Install the `ant` CLI and run `ant auth login` once. It opens a browser, you sign in to the Claude Console, and the sign-in is saved under `~/.config/anthropic/`. `sam review` picks it up automatically. Check it with `ant auth status`.

**In GitHub Actions.** Set this up once per Console organization:

1. Open the Claude Console's workload identity page, https://platform.claude.com/keys/workload-identity, and start the setup wizard.
2. Issuer: choose GitHub Actions. The issuer URL is `https://token.actions.githubusercontent.com` and the audience is `https://api.anthropic.com`.
3. Service account: create one, for example `sam-reviewer`, in the workspace whose spend you want Sam to use.
4. Federation rule: match on the subject. Every subject GitHub issues for a repository starts with `repo:OWNER/REPO:`, so the safest rule lists the repository: subject prefix `repo:OWNER/REPO:`. For example, pull request runs have the subject `repo:OWNER/REPO:pull_request` and `@sam` comment runs `repo:OWNER/REPO:ref:refs/heads/<default branch>`, so a rule on one exact subject would miss some of Sam's runs. To cover every repository in an organization, use `repo:ORG/`, which is wider, so read the note below first.
5. Copy the three IDs the wizard shows: the federation rule (`fdrl_...`), the organization, and the service account (`svac_...`).
6. In GitHub, add them as Actions **variables** (they aren't secrets): Settings → Secrets and variables → Actions → Variables. Names: `ANTHROPIC_FEDERATION_RULE_ID`, `ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_SERVICE_ACCOUNT_ID`. Organization variables cover every repository at once.

The example workflow already asks for `id-token: write` and passes these variables. There is nothing to store as a secret.

**Pull requests from forks.** A pull request run uses the workflow file from the pull request itself, and its subject is the same `repo:OWNER/REPO:pull_request` as one of your own. In Settings → Actions → General → "Approval for running fork pull request workflows from contributors", choose "Require approval for all external contributors", so nobody outside your team can run a workflow that spends your credit.

If the sign-in fails, the run says "The Anthropic API rejected Sam's credentials (Workload Identity Federation (no key))". The reason is on the Console's authentication history page for the rule; the usual causes are a subject that doesn't match the rule, a missing `id-token: write`, or a service account in a different workspace.

### Use an API key instead

Never put a key in a file in the repository.

- **One repository:** Settings → Secrets and variables → Actions → New repository secret. Name: `ANTHROPIC_API_KEY`.
- **Whole organization:** Organization settings → Secrets and variables → Actions → New organization secret. Name it `ANTHROPIC_API_KEY` and choose which repositories can use it. Colleagues then only need step 3.

When the secret is set, Sam uses it even if the federation variables are also set. You can then remove `id-token: write` from the workflow.

## 2. Check your plan's API access

Sam needs a Console organization that can call the model in `.sam.yaml` (Claude Opus 5.5 by default). A new organization may have to add credit first, under Console → Billing.

## 3. Add the workflow

Copy [`examples/workflows/sam.yml`](../examples/workflows/sam.yml) to `.github/workflows/sam.yml` in the repository and replace `OWNER` with the account or organization that hosts Sam. Commit it to the default branch.

The workflow listens to three events:

| Event | Why |
|---|---|
| `pull_request` (opened, reopened, synchronize, ready_for_review) | Automatic reviews |
| `issue_comment` (created) | `@sam` commands and questions |
| `pull_request_review_comment` (created) | Replies in Sam's review threads |

It asks for `contents: read`, `pull-requests: write`, `issues: write` and `id-token: write` (only for signing in without a key), and runs one Sam job per pull request at a time.

You can also start a review by hand from the Actions tab ("Run workflow", then enter the pull request number).

## 4. Optional: add `.sam.yaml`

Copy [`.sam.yaml.example`](../.sam.yaml.example) to `.sam.yaml` in the repository root, or run `sam config init`. Sam reads this file from the pull request's base branch, so changes take effect after they're merged. See [configuration.md](configuration.md).

## 5. Check it works

Open a small pull request. Within a few minutes you should see:

1. A comment titled **Sam review** with the summary.
2. A review with inline comments, if Sam found anything worth saying.

If nothing appears, open the Actions tab and look at the Sam run. Lines starting with `sam:` explain what Sam did or why it skipped (for example a draft, a "WIP" title, or a bot author).

To see what Sam would post without posting it, set `dry_run: "true"` on the action.

## Sharing Sam with colleagues

How colleagues reference Sam depends on where this repository lives:

- **Public repository:** anyone can use `OWNER/sam@main`. Nothing else to do.
- **Private repository in an organization:** in this repository go to Settings → Actions → General → Access, and choose "Accessible from repositories in the organization". Repositories in that organization can then use `OWNER/sam@main`.
- **Private repository in a personal account:** GitHub only lets repositories owned by the same account use it (Settings → Actions → General → Access → "Accessible from repositories owned by the user"). To share with colleagues, move or fork Sam into your company's organization and use the option above.

Pin a release tag instead of `@main` once you start tagging releases, so a change to Sam doesn't surprise every repository at once:

```bash
git tag v0.1.0 && git push origin v0.1.0
```

Then use `OWNER/sam@v0.1.0` in the workflow.

## Amazon Bedrock

1. Give the workflow AWS credentials, ideally with GitHub's OIDC role, before the Sam step:

   ```yaml
   permissions:
     contents: read
     pull-requests: write
     issues: write
     id-token: write   # for OIDC

   steps:
     - uses: aws-actions/configure-aws-credentials@v4
       with:
         role-to-assume: arn:aws:iam::<account>:role/<role-with-bedrock-access>
         aws-region: us-east-1
     - uses: OWNER/sam@main
       with:
         extras: bedrock
   ```

2. Set the provider in `.sam.yaml`:

   ```yaml
   model:
     provider: bedrock
     name: claude-opus-5-5     # Sam adds the "anthropic." prefix
     aws_region: us-east-1
   ```

The role needs permission to invoke the Claude model in Bedrock, and the model must be enabled in that AWS account and region.

## Other providers

Any endpoint that speaks the OpenAI chat completions API with JSON schema output works:

```yaml
model:
  provider: openai_compatible
  base_url: https://llm-gateway.example.com/v1
  name: your-model-name
  api_key_env: LLM_GATEWAY_KEY   # name of the environment variable holding the key
```

Then pass the key into the job as an environment variable:

```yaml
jobs:
  sam:
    env:
      LLM_GATEWAY_KEY: ${{ secrets.LLM_GATEWAY_KEY }}
```

Review quality depends on the model. Sam's prompts are written and tested for Claude.

## Running Sam on your machine

```bash
pip install "git+https://github.com/OWNER/sam.git"
```

If the repository is private, Git needs to be signed in to GitHub (for example with `gh auth login` and `gh auth setup-git`).

Then sign in once with `ant auth login` (your Console account, no key), or set `ANTHROPIC_API_KEY` in your shell, and run:

```bash
sam review                  # this branch against origin/main
sam review --staged         # staged changes
sam review --uncommitted    # all uncommitted changes
sam review --base develop   # this branch against develop
```

Add `--fail-on major` to exit with code 1 when Sam finds a major or critical problem. That makes a simple pre-push hook:

```bash
# .git/hooks/pre-push  (make it executable)
#!/bin/sh
exec sam review --fail-on critical --no-summary
```

## Troubleshooting

| What you see | What to do |
|---|---|
| "The Anthropic API rejected Sam's credentials" | The text in brackets says which sign-in Sam tried. API key: the secret is missing, empty or wrong (forks never get secrets). No key: look at the rule's authentication history in the Console. |
| "Sam found no Claude credentials" | Nothing is set. Run `ant auth login` locally, or set the federation variables or the `ANTHROPIC_API_KEY` secret in GitHub. |
| "GitHub didn't give this job an identity token" | Add `id-token: write` to the workflow's `permissions`. |
| `sam: skipped: ...` or `sam: ignored: ...` in the log | Sam skipped on purpose; the line says why (draft, title keyword, bot author, label, `@sam ignore`, commenter not a member). |
| `@sam` comments get no answer | The commenter must be an owner, member or collaborator, and the workflow's `if:` must contain the same trigger as `chat.trigger`. |
| A warning that `.sam.yaml` is invalid | Run `sam config validate .sam.yaml` locally; Sam used the defaults for that run. |
| Comments appear in the review body instead of on lines | GitHub refused a line position (usually the diff changed mid-run). Sam falls back to listing them in the review body. |
| Rate limit errors | Lower `model.effort`, `reviews.max_files` or `reviews.batch_chars`, or ask Anthropic for a higher limit. |
