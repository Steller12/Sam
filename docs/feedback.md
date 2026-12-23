# Making Sam better with your team's feedback

Sam gets better the same way a new reviewer does: by hearing when it was helpful, when it was wrong and what it missed. This page is how a team collects that and turns it into fixes.

## 1. What the team does on pull requests

| When | Do this |
|---|---|
| A Sam comment helped | React 👍, or just fix the code |
| A Sam comment was wrong or noise | React 👎, and if you have a moment reply with why, for example "false positive, the URL is checked in middleware" |
| Sam missed something | Comment `@sam missed <what>`, ideally on the line in question, for example `@sam missed: this query is built from the request` |

`@sam missed` gets a short reply and never calls the model, so it costs nothing.

## 2. Collect it

```bash
pip install "git+https://github.com/Steller12/Sam.git"
export GITHUB_TOKEN=...        # or GH_TOKEN; needs read access to the repository
sam feedback --repo OWNER/REPO --days 30 --cases sam-cases.json
```

The report shows:

- how many of Sam's comments were useful (👍, a thankful reply, or the code under the comment changed afterwards), wrong (👎, 😕 or a reply pushing back) or got no response,
- which security rules and which kinds of model comment the wrong ones came from,
- each comment the team called wrong, with the reason they gave, and
- every `@sam missed` report.

`--cases` also writes the false alarms and the missed reports to a JSON file, with the pull request, commit, file and line of each, so they can become test cases. `--format json` gives the whole report as JSON. `sam feedback` only reads GitHub; nothing is sent to a model.

To get the report every month without anyone running it, copy [`examples/workflows/sam-feedback.yml`](../examples/workflows/sam-feedback.yml) into the repository. It puts the report on the run's summary page and attaches the cases file.

The report quotes your team's comments and file paths, so keep it with the repository it came from. Don't paste a private repository's cases into Sam's public repository.

## 3. Turn it into fixes

- **One rule is noisy in one repository:** switch it off there with `disabled_security_rules` in `.sam.yaml`, skip some paths with `security_ignore_paths`, or end a line with `# sam-ignore`.
- **The model keeps getting something about your code wrong:** write it down where Sam reads it, in `CLAUDE.md`, `CONTRIBUTING.md` or `path_instructions` in `.sam.yaml`, for example "Requests to /api are already authenticated by the gateway."
- **A rule is wrong everywhere, or a whole kind of bug is missed:** fix Sam itself. Turn the case into a test (a unit test for a rule, or a case for the [AI review test](../eval/ai-review/README.md)), change the rule or the prompt, and rerun the tests to check nothing else got worse.

A good rhythm is to read the report once a month and fix the top two or three sources of wrong comments.
