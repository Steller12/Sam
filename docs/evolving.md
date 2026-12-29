# How Sam keeps improving by itself

Sam improves in two loops, and neither needs anyone to approve anything.

## 1. Learning from your team (every repository that uses Sam)

After reviews, Sam reads how your team responded to its comments:

- 👍, a thankful reply, or code changed under the comment counts as useful;
- 👎, 😕 or a reply pushing back ("false positive, this is checked upstream") counts as wrong;
- `@sam missed <what>` tells Sam what it overlooked.

Only owners, members and collaborators of the repository count. Reactions and replies from anyone else are ignored, so an outsider can't switch Sam's checks off.

Once a day (the `schedule` trigger in [the example workflow](../examples/workflows/sam.yml)), and whenever its memory is more than 12 hours old, Sam updates what it learned:

| What the team did | What Sam does |
|---|---|
| Marked one check wrong at least 3 times, and wrong in at least 60% of the responses | Turns that check off in this repository |
| Marked a check wrong only inside one folder, and never useful there | Turns it off in that folder only, for example `tests/fixtures/**` |
| Kept marking a critical check wrong (secrets, workflow injection) | Never turns it off; the model now has to confirm it before it is posted |
| Replied with a reason, or wrote `@sam missed` | Keeps the note (up to 40) and shows it to the model on every review as a lesson from the team |

Only the last 90 days count, so a check that was turned off comes back on once the old complaints age out, and gets a fresh chance.

The summary comment on each pull request has a "What Sam learned from your team" section, so everyone can see what changed.

### Where it is kept

Sam keeps its memory in `memory.json` on a branch called `sam-memory` in your repository. It never touches your code. To save it, the workflow needs `contents: write`; with `contents: read` Sam still learns for each run but can't keep it.

### Undo or control it

- **Keep a check on no matter what:** list it in `.sam.yaml`:

  ```yaml
  learning:
    keep_rules: [py-sql-fstring]
  ```

- **Start over:** delete the `sam-memory` branch.
- **Switch learning off:** `learning: {enabled: false}`.
- **See what Sam has learned:** `sam learn --repo OWNER/REPO --show`.

| `learning` key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Learn from the team's feedback. |
| `days` | `90` | How far back feedback counts. |
| `min_wrong` | `3` | Wrong marks needed before a check is turned off. |
| `refresh_hours` | `12` | How old the memory may get before a review learns again. |
| `keep_rules` | `[]` | Checks that are never turned off or demoted. |

## 2. Learning from new security advisories (Sam's own repository)

Every Monday the [Sam evolve workflow](../.github/workflows/evolve.yml) runs in Sam's repository:

1. It reads the GitHub-reviewed security advisories published that week that link to their fix commit.
2. For each, it takes the code just before the fix and checks whether Sam's free checks flag the right kind of problem within 10 lines of the fix. Every result is added to [`eval/evolve/cases.jsonl`](../eval/evolve/cases.jsonl), a test set of real bugs that grows every week, one case per repository per run.
3. For bugs Sam missed, and only when a model is signed in, it asks the model for a new pattern check, at most 10 a week (roughly $1 to $3 with Claude Opus 5.5).
4. A draft is kept only if it passes every test:
   - it is a valid rule whose own good and bad examples behave, with no regex that can run forever;
   - it flags the vulnerable code at the bug, and flags less once the fix is applied;
   - it runs in time and flags at most 2 lines across 16 pinned, well-known projects (Django, Flask, FastAPI, Express, Rails, Laravel, Gin and others).
5. Kept checks go into `src/sam_reviewer/security/rule_packs/evolved.yaml` at medium confidence, so when a model is in use they are hints the model has to confirm, not comments posted directly. The full test suite runs, and the change is pushed to main only if it passes.

Every repository that uses `Steller12/Sam@main` picks up the new checks on its next review.

Without a model signed in, the workflow still runs and records the results, so the test set keeps growing for free.

To run it by hand: Actions → Sam evolve → Run workflow. To run it locally:

```bash
sam evolve --days 8 --free-only --dry-run
```

`--advisory-db PATH` reads a local copy of [github/advisory-database](https://github.com/github/advisory-database) instead of the API.

### Safety

The advisory text and the fetched code come from the internet and are treated as data. The code is only read with plain git (nothing is checked out or run), and the model's answer can only ever become a regex rule that has to pass the tests above. A rule that fails to load is skipped with a warning instead of breaking reviews, and the test suite fails on it, so a broken rule can't be pushed.
