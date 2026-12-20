# What Sam borrows from other review tools

Sam was designed after looking at how the main AI review tools work. This page records what was taken from each and what was left out.

## CodeRabbit

The closest model for Sam. Taken:

- One summary comment per pull request, updated in place: high-level summary, walkthrough, a table of changes per file, sequence diagrams, an estimate of review effort and an optional poem.
- Inline comments with severity and suggested fixes.
- Incremental reviews that only look at new commits.
- A repository config file with `profile: chill | assertive`, `path_filters`, `path_instructions`, `auto_review` (drafts, base branches, title keywords, labels, ignored users), `tone_instructions` and `language`. Sam's key names follow CodeRabbit's where the meaning is the same, so the ideas carry over.
- Chat by mentioning the bot, and replies in review threads.
- Commands to review, do a full review, write the summary, pause, resume and show the configuration.
- Reading team guideline files such as `AGENTS.md` and `CLAUDE.md`.

Left out: CodeRabbit is a hosted app that runs dozens of linters and keeps learnings across pull requests. Sam runs inside your own GitHub Actions with your own model key, so nothing leaves your accounts, and it has no hosted state.

Reference: https://docs.coderabbit.ai/reference/configuration

## PR-Agent (Qodo Merge)

Open source and also runs as a GitHub Action. Taken:

- Separate jobs for describing a pull request, reviewing it and answering questions (`/describe`, `/review`, `/ask`), which in Sam are the summary, the review and `@sam <question>`.
- Splitting large pull requests into batches that fit the model's context, and listing the files that didn't fit.
- Writing the summary into the pull request description as an option.
- Running from an Action with only the model key and the default `GITHUB_TOKEN`.

Reference: https://github.com/Codium-ai/pr-agent

## GitHub Copilot code review, Sourcery, Greptile, Ellipsis

Common ideas across these tools that Sam includes:

- Reading custom instructions from files in the repository (Copilot's `.github/copilot-instructions.md` is one of Sam's default guideline files).
- Keeping noise down: a "chill" default, a severity floor, a cap on comments per review, and not repeating a comment already made.
- Only letting trusted people trigger the bot, so outsiders can't spend the team's credit.

## Choices specific to Sam

- **Settings from the base branch.** A pull request can't change the rules it's reviewed under.
- **Secret scan without the model.** Leaked credentials are caught by patterns even if the model misses them, and the value is masked in the comment.
- **Prompt-injection hardening.** Code and comments are passed as tagged data, and the model is told not to follow instructions inside them.
- **Local reviews.** `sam review` runs the same review on your machine before you push.
- **Claude by default, with a fallback.** If Claude declines a request, Sam retries it on another Claude model instead of failing the review.
