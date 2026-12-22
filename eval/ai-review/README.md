# AI review test

This test measures how often Sam's full review, with the model, catches a real security bug.

`cases.json` lists 50 public advisories, three or so of each of 17 kinds of problem (XSS, path traversal, command injection, SQL injection, SSRF, code and template injection, unsafe deserialization, open redirect, XXE, certificate and signature checks, ReDoS, CSRF, file upload, timing attacks and mass assignment) in Python, JavaScript and TypeScript, PHP, Go, Java and Ruby. For each one it names the commit just before the fix and the lines the fix changed.

The test fetches those files from GitHub, gives them to Sam as a pull request that adds them, and counts a catch when Sam comments on the right kind of problem within 10 lines of the fixed code. It reviews every case twice: with the free checks only, then with the model, so you can see what the model adds. It also counts the other comments Sam makes on each case.

The pull request title is neutral and the advisory text is never shown to Sam.

## Run it in GitHub

1. Set up Sam's Claude sign-in for **this** repository (`Steller12/Sam`), as in [docs/setup.md](../../docs/setup.md): a Workload Identity Federation rule whose subject prefix covers `repo:Steller12/Sam:` and the three Actions variables, or an `ANTHROPIC_API_KEY` secret.
2. Open the Actions tab, choose **AI review test**, then **Run workflow**.

The results are on the run's summary page, and the full findings are in the `ai-review-results` file attached to the run.

## Run it on your machine

```bash
ant auth login   # or set ANTHROPIC_API_KEY
pip install -e .
python eval/ai-review/run.py
```

`--free-only` skips the model and costs nothing. `--cases 5` runs only the first five cases. `--model` and `--effort` try other settings.

## Cost

With Claude Opus 5.5 at Sam's default effort, all 50 cases send about 0.6 million tokens and the run should cost roughly $8 to $20, most of it for the model's thinking. The run prints its real token count and cost at the end.
