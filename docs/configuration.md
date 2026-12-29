# Configuring Sam

Sam reads `.sam.yaml` from the root of the repository. In pull requests it reads the file from the **base** branch, so a change to `.sam.yaml` takes effect once it's merged. Every key is optional, and unknown keys are reported as errors so typos don't go unnoticed.

Check a file with `sam config validate .sam.yaml`, see the settings Sam will use with `sam config show`, and write a commented starter file with `sam config init`. In a pull request, `@sam config` shows the settings in use.

## Top level

| Key | Default | Meaning |
|---|---|---|
| `language` | `en` | Language for summaries and comments. Code is never translated. |
| `tone_instructions` | `""` | Extra guidance on tone, up to 500 characters, for example "Be brief. Our team prefers direct comments." |

## `model`

| Key | Default | Meaning |
|---|---|---|
| `provider` | `anthropic` | `anthropic`, `bedrock` or `openai_compatible`. |
| `name` | `claude-opus-5-5` | Model to use. |
| `effort` | `high` | `low`, `medium`, `high`, `xhigh` or `max`. Higher finds more and costs more. |
| `max_output_tokens` | `32000` | Upper limit on each model reply. |
| `fallbacks` | `true` | When Claude declines a request, retry it on another Claude model. Anthropic API only. |
| `aws_region` | `""` | AWS region, for `bedrock`. |
| `base_url` | `""` | Endpoint, for `openai_compatible`. |
| `api_key_env` | `""` | Name of the environment variable holding the key, for `openai_compatible` (default `OPENAI_API_KEY`). |

## `reviews`

| Key | Default | Meaning |
|---|---|---|
| `profile` | `chill` | `chill` reports real problems only. `assertive` also comments on maintainability, readability and style. |
| `min_severity` | `""` | Lowest severity to post: `critical`, `major`, `minor` or `nitpick`. Empty means `minor` for chill and `nitpick` for assertive. |
| `high_level_summary` | `true` | Bullet summary of the change. |
| `summary_in_description` | `false` | Also add the bullets to the pull request description, between markers, without touching the rest of it. |
| `walkthrough` | `true` | Short narrative of how the change fits together. |
| `changes_table` | `true` | Table of changes grouped by file. |
| `sequence_diagrams` | `true` | Mermaid sequence diagram when the control flow changed. |
| `estimate_effort` | `true` | Review effort from 1 to 5 with a time estimate. |
| `poem` | `false` | A short poem about the change, for fun. |
| `request_changes_workflow` | `false` | Mark the review "Changes requested" when there's a critical finding. |
| `verify_findings` | `true` | Before posting, the model looks again at each of its comments next to the code around it and drops the ones the code doesn't back up. Scanner and secret findings aren't re-checked. It's one small extra call, and only when there are comments to post. If the call fails, every comment is kept. The summary shows how many were dropped. |
| `related_code` | `true` | The model also sees code the diff doesn't show: the start of each changed function, and up to three places elsewhere in the repository that call a changed function. In the GitHub Action, Sam downloads the base branch's source as plain text for this; nothing from it is run, and links, `..` paths and very large files are skipped. Locally it reads your checkout. If the download fails, the review goes on without it. Turn it off to keep the prompt to the diff alone. |
| `max_comments` | `30` | Inline comments per review. The rest are listed in the review body. |
| `max_files` | `150` | Files reviewed per pull request. |
| `max_patch_lines` | `2000` | Files whose diff is longer are skipped. |
| `batch_chars` | `120000` | Size of each batch of diff sent to the model. Large pull requests are split into batches. |
| `summary_chars` | `200000` | Most diff text used for the summary. |
| `secret_scan` | `true` | Flag secrets in added lines. This runs without the model. |
| `security_scan` | `true` | Run Sam's security rules on added lines (injection, deserialization, weak crypto, risky workflows, containers, infrastructure). Runs without the model. See [security.md](security.md). |
| `dependency_check` | `true` | Check new dependencies for look-alike names, install scripts, git or URL sources and extra package indexes. |
| `advisory_lookup` | `true` | Look up exact new dependency versions in GitHub's advisory database. Sends only package names and versions. |
| `disabled_security_rules` | `[]` | Rule ids to switch off, for example `gha-unpinned-action`. `sam rules` lists them. |
| `security_ignore_paths` | `[]` | Glob patterns of files the security rules skip. They are still reviewed by the model. To skip one line, end it with a `# sam-ignore` or `# nosec` comment. |
| `path_filters` | `[]` | Glob patterns of paths to review. A leading `!` excludes. |
| `path_instructions` | `[]` | Extra instructions per path, as a list of `{path, instructions}`. |

### Path patterns

- `*` matches within one folder, `**` matches across folders, `?` one character, `[abc]` and `{py,sql}` alternatives.
- A pattern without `/`, like `*.py`, matches at any depth.
- A pattern ending in `/`, like `docs/`, matches everything under it.
- Lock files, `dist/`, `build/`, `vendor/`, `node_modules/`, minified and generated files, binaries and notebooks are skipped by default. List them in `path_filters` to review them anyway.

```yaml
reviews:
  path_filters:
    - "src/**"
    - "!**/migrations/**"
  path_instructions:
    - path: "**/*.py"
      instructions: "Flag broad except clauses and missing type hints on public functions."
    - path: "dags/**"
      instructions: "Check that tasks are idempotent and that retries can't write data twice."
```

### `reviews.auto_review`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Review automatically when a pull request opens or gets new commits. Commands still work when this is off. |
| `drafts` | `false` | Also review draft pull requests. |
| `incremental` | `true` | On new pushes, review only the commits since the last review. |
| `base_branches` | `[]` | Regexes for extra base branches to review. The default branch is always reviewed. |
| `ignore_title_keywords` | `["WIP", "DO NOT REVIEW", "[skip review]"]` | Skip pull requests whose title contains one of these. |
| `ignore_usernames` | `["dependabot[bot]", "renovate[bot]"]` | Skip pull requests opened by these accounts. |
| `labels` | `[]` | Only review pull requests with one of these labels. `"!label"` skips pull requests with that label. |

## `learning`

What Sam learns from the team's reactions and replies. See [evolving.md](evolving.md).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Learn from the team's feedback and use what was learned. |
| `days` | `90` | How far back feedback counts. |
| `min_wrong` | `3` | Wrong marks from the team before a check is turned off. |
| `refresh_hours` | `12` | How old Sam's memory may get before a review learns again. |
| `keep_rules` | `[]` | Checks that are never turned off or demoted, whatever the feedback. |

## `knowledge`

| Key | Default | Meaning |
|---|---|---|
| `guideline_files` | `CONTRIBUTING.md`, `AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.cursorrules`, `docs/CODING_GUIDELINES.md` | Files read from the base branch and given to the model as team guidelines. Missing files are ignored. |
| `max_guideline_chars` | `20000` | Most guideline text used. |

## `chat`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Answer `@sam` questions. Commands like `@sam review` work either way. |
| `trigger` | `@sam` | The mention Sam answers to. If you change it, change the `if:` line in the workflow too. |
| `allow_non_members` | `false` | Let people who aren't owners, members or collaborators trigger Sam. This spends your API credit. |
