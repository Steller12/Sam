# Commands and chat

Mention Sam in a pull request comment. Only repository owners, organization members and collaborators can trigger it, unless `chat.allow_non_members` is on. Sam adds an 👀 reaction when it picks up a comment.

| Comment | What Sam does |
|---|---|
| `@sam review` | Reviews the commits pushed since its last review. If it hasn't reviewed the pull request yet, it reviews all of it. |
| `@sam full review` | Reviews the whole pull request again, ignoring what it reviewed before. Comments it already made are not repeated. |
| `@sam summary` | Rewrites the summary comment without posting a new review. |
| `@sam pause` | Stops automatic reviews on this pull request. Commands still work. |
| `@sam resume` | Restarts automatic reviews. |
| `@sam config` | Posts the settings in use. |
| `@sam help` | Lists the commands. |
| `@sam missed <what>` | Records a problem Sam should have flagged, for example "@sam missed: no rate limit on the login endpoint". Sam replies to say it's noted, with no model call. Write it on the line in question to record the file and line too. `sam feedback` collects these. See [feedback.md](feedback.md). |
| `@sam <question>` or `@sam ask <question>` | Answers a question with the diff and recent comments in view, for example "@sam what happens if `load_batch` gets an empty list?" |
| `@sam ignore` in the pull request description | Skips automatic reviews for that pull request. |

Commands must be the whole first line after the mention, so "@sam review this function for races" is treated as a question, not as the `review` command.

## Discussing a review comment

Reply in the thread of any comment Sam posted, and Sam answers in that thread with the comment and its code in view. You don't need to mention it there. In threads Sam didn't start, mention `@sam` to bring it in.

Sam ignores `@sam` inside quoted replies (lines starting with `>`) and inside code, so quoting an earlier comment doesn't run a command again.

## What Sam remembers between runs

Sam keeps a small hidden note at the end of its summary comment with the last commit it reviewed and whether reviews are paused. Deleting the summary comment makes Sam start over with a full review on the next push.
