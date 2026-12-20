# Setting up Sam

This guide is for anyone turning Sam on for a repository: you, a colleague, or a team lead doing it for a whole organization.

## 1. Get a model key

Sam needs access to a model. Pick one:

- **Anthropic API (default).** Create a key in the [Claude Console](https://console.anthropic.com/). Usage is billed to the Console organization the key belongs to, so a team usually shares one organization-level key.
- **Amazon Bedrock.** Use Claude through your AWS account. No Anthropic key needed. See [Amazon Bedrock](#amazon-bedrock).
- **Any OpenAI-compatible endpoint**, such as an internal gateway. See [Other providers](#other-providers).

## 2. Store the key as a secret

Never put a key in a file in the repository.

- **One repository:** Settings → Secrets and variables → Actions → New repository secret. Name: `ANTHROPIC_API_KEY`.
- **Whole organization:** Organization settings → Secrets and variables → Actions → New organization secret. Name it `ANTHROPIC_API_KEY` and choose which repositories can use it. Colleagues then only need step 3.

## 3. Add the workflow

Copy [`examples/workflows/sam.yml`](../examples/workflows/sam.yml) to `.github/workflows/sam.yml` in the repository and replace `OWNER` with the account or organization that hosts Sam. Commit it to the default branch.

The workflow listens to three events:

| Event | Why |
|---|---|
| `pull_request` (opened, reopened, synchronize, ready_for_review) | Automatic reviews |
| `issue_comment` (created) | `@sam` commands and questions |
| `pull_request_review_comment` (created) | Replies in Sam's review threads |

It asks for `contents: read`, `pull-requests: write` and `issues: write`, and runs one Sam job per pull request at a time.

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

Then sign in to the Anthropic API once with `ant auth login`, or set `ANTHROPIC_API_KEY` in your shell, and run:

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
| "The Anthropic API rejected the credentials" | The `ANTHROPIC_API_KEY` secret is missing, empty or wrong, or the workflow doesn't pass it. Pull requests from forks never get secrets. |
| `sam: skipped: ...` or `sam: ignored: ...` in the log | Sam skipped on purpose; the line says why (draft, title keyword, bot author, label, `@sam ignore`, commenter not a member). |
| `@sam` comments get no answer | The commenter must be an owner, member or collaborator, and the workflow's `if:` must contain the same trigger as `chat.trigger`. |
| A warning that `.sam.yaml` is invalid | Run `sam config validate .sam.yaml` locally; Sam used the defaults for that run. |
| Comments appear in the review body instead of on lines | GitHub refused a line position (usually the diff changed mid-run). Sam falls back to listing them in the review body. |
| Rate limit errors | Lower `model.effort`, `reviews.max_files` or `reviews.batch_chars`, or ask Anthropic for a higher limit. |
