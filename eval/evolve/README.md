# Bugs from new security advisories

`cases.jsonl` holds one known, fixed security bug per line, from GitHub-reviewed advisories that link to their fix commit, one per repository. `sam evolve` adds to it every week (see [docs/evolving.md](../../docs/evolving.md)).

Each line has the advisory id, the repository, the commit before the fix (`vulnerable_commit`), the fix commit, the kind of bug (CWE), the lines the fix touched in each file, whether Sam's free checks caught it (`free_at_bug`), and `split`:

- `train`: cases anyone may study when improving Sam;
- `held`: a fixed third of repositories, chosen by a hash of the repository name, kept for checking that a change really helps. Don't look at why Sam missed these.

Run the AI review test on them:

```bash
python eval/ai-review/run.py --cases-file eval/evolve/cases.jsonl --split held --free-only
```

or from GitHub: Actions → AI review test → choose "new advisories, held back".
