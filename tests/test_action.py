import json

from conftest import SAMPLE_PATCH, FakeLLM, comment

from sam_reviewer import render
from sam_reviewer.github.action import ActionRunner, run_from_env
from sam_reviewer.render import State


def make_runner(gh, event_name, event, llm=None, **kw):
    llm = llm or FakeLLM()
    runner = ActionRunner(gh.client(), event_name, event, llm_factory=lambda cfg: llm, **kw)
    return runner, llm


def pr_event(action="opened", number=7):
    return {"action": action, "pull_request": {"number": number}, "sender": {"login": "alice", "type": "User"}}


def review_llm():
    return FakeLLM(
        review={
            "file_summaries": [{"path": "app/loader.py", "summary": "Adds mode."}],
            "comments": [
                comment("app/loader.py", 3, 4, "major", "File handle is never closed", suggestion="    with open(path, mode) as f:\n        return f.read()"),
                comment("app/loader.py", 99, 99, "minor", "Docs not updated"),
            ],
        }
    )


def test_opened_posts_review_and_summary(fake_github):
    fake_github.add_pr()
    fake_github.contents[(".sam.yaml", "base000")] = "reviews:\n  profile: chill\n"
    fake_github.contents[("CONTRIBUTING.md", "base000")] = "Always close files."
    runner, llm = make_runner(fake_github, "pull_request", pr_event(), review_llm())
    assert runner.run() == 0

    assert len(fake_github.reviews) == 1
    review = fake_github.reviews[0]
    assert review["event"] == "COMMENT" and review["commit_id"] == "aaa1111"
    [c] = review["comments"]
    assert c["path"] == "app/loader.py" and c["start_line"] == 3 and c["line"] == 4 and c["side"] == "RIGHT"
    assert "```suggestion" in c["body"]
    assert "outside the diff (1)" in review["body"]

    [summary] = fake_github.summary_comments()
    assert "### Summary" in summary["body"]
    assert State.parse(summary["body"]).last_reviewed_sha == "aaa1111"
    assert "Always close files." in llm.calls[0]["user"]


def test_synchronize_reviews_only_new_commits(fake_github):
    fake_github.add_pr()
    runner, _ = make_runner(fake_github, "pull_request", pr_event(), review_llm())
    runner.run()

    fake_github.pulls[7]["head"]["sha"] = "bbb2222"
    new_patch = "@@ -5,2 +5,3 @@\n \n def other():\n+    return 42"
    fake_github.files[7] = [
        {"filename": "app/loader.py", "status": "modified", "patch": SAMPLE_PATCH + "\n" + new_patch.split("\n", 1)[1]},
    ]
    fake_github.compares[("aaa1111", "bbb2222")] = {
        "status": "ahead",
        "files": [{"filename": "app/loader.py", "status": "modified", "patch": new_patch}],
    }
    llm2 = FakeLLM(review={"file_summaries": [], "comments": [comment("app/loader.py", 7, 7, "major", "Magic number")]})
    runner2, _ = make_runner(fake_github, "pull_request", pr_event("synchronize"), llm2)
    runner2.run()

    review_call = [c for c in llm2.calls if c["kind"] == "review"][0]
    assert "return 42" in review_call["user"] and "f = open" not in review_call["user"]
    assert len(fake_github.reviews) == 2
    assert "aaa1111"[:7] + ".." + "bbb2222"[:7] in fake_github.reviews[1]["body"]
    [summary] = fake_github.summary_comments()  # updated in place, not duplicated
    assert State.parse(summary["body"]).last_reviewed_sha == "bbb2222"


def test_repeat_findings_are_not_reposted(fake_github):
    fake_github.add_pr()
    make_runner(fake_github, "pull_request", pr_event(), review_llm())[0].run()
    runner, _ = make_runner(fake_github, "issue_comment", comment_event("@sam full review"), review_llm())
    runner.run()
    assert len(fake_github.reviews) == 2
    assert fake_github.reviews[1]["comments"] == []
    assert "Already raised earlier" in fake_github.summary_comments()[0]["body"]


def test_force_push_falls_back_to_full_review(fake_github):
    fake_github.add_pr()
    make_runner(fake_github, "pull_request", pr_event(), review_llm())[0].run()
    fake_github.pulls[7]["head"]["sha"] = "fff9999"
    runner, llm = make_runner(fake_github, "pull_request", pr_event("synchronize"), FakeLLM())
    runner.run()
    assert any("full review" in a for a in runner.actions)
    assert "f = open" in [c for c in llm.calls if c["kind"] == "review"][0]["user"]


def test_skip_rules(fake_github):
    fake_github.add_pr(draft=True)
    runner, llm = make_runner(fake_github, "pull_request", pr_event())
    runner.run()
    assert llm.calls == [] and any("draft" in a for a in runner.actions)

    fake_github.add_pr(title="WIP: stuff")
    runner, llm = make_runner(fake_github, "pull_request", pr_event())
    runner.run()
    assert llm.calls == []

    fake_github.add_pr(body="Please @sam ignore this one")
    runner, llm = make_runner(fake_github, "pull_request", pr_event())
    runner.run()
    assert llm.calls == []

    fake_github.add_pr(base={"ref": "release/1", "sha": "base000", "repo": {"default_branch": "main"}})
    fake_github.contents[(".sam.yaml", "base000")] = "reviews:\n  auto_review:\n    base_branches: ['develop']\n"
    runner, llm = make_runner(fake_github, "pull_request", pr_event())
    runner.run()
    assert llm.calls == []


def test_invalid_config_uses_defaults_and_says_so(fake_github):
    fake_github.add_pr()
    fake_github.contents[(".sam.yaml", "base000")] = "reviews: {profile: loud}"
    make_runner(fake_github, "pull_request", pr_event())[0].run()
    body = fake_github.summary_comments()[0]["body"]
    assert "is invalid" in body and "reviews.profile" in body


def comment_event(body, association="MEMBER", sender_type="User", number=7):
    return {
        "action": "created",
        "issue": {"number": number, "pull_request": {"url": "x"}},
        "comment": {"id": 555, "body": body, "author_association": association, "user": {"login": "bob", "type": sender_type}},
        "sender": {"login": "bob", "type": sender_type},
    }


def test_pause_and_resume(fake_github):
    fake_github.add_pr()
    make_runner(fake_github, "pull_request", pr_event())[0].run()

    make_runner(fake_github, "issue_comment", comment_event("@sam pause"))[0].run()
    body = fake_github.summary_comments()[0]["body"]
    assert State.parse(body).paused and "paused" in body and "### Summary" in body
    assert (555, "eyes") in fake_github.reactions

    runner, llm = make_runner(fake_github, "pull_request", pr_event("synchronize"))
    runner.run()
    assert llm.calls == [] and any("paused" in a for a in runner.actions)

    make_runner(fake_github, "issue_comment", comment_event("@sam resume"))[0].run()
    body = fake_github.summary_comments()[0]["body"]
    assert not State.parse(body).paused
    assert render.paused_notice(runner.config) not in body


def test_ask_answers_with_context(fake_github):
    fake_github.add_pr()
    runner, llm = make_runner(fake_github, "issue_comment", comment_event("@sam why add a mode argument?"), FakeLLM(text="Because binary files."))
    runner.run()
    reply = fake_github.issue_comments[-1]["body"]
    assert reply.startswith("> why add a mode argument?") and "Because binary files." in reply
    assert "f = open" in llm.calls[0]["user"]


def test_help_config_and_summary_commands(fake_github):
    fake_github.add_pr()
    make_runner(fake_github, "issue_comment", comment_event("@sam help"))[0].run()
    assert "@sam full review" in fake_github.issue_comments[-1]["body"]
    make_runner(fake_github, "issue_comment", comment_event("@sam config"))[0].run()
    assert "claude-opus-5-5" in fake_github.issue_comments[-1]["body"]
    runner, llm = make_runner(fake_github, "issue_comment", comment_event("@sam summary"))
    runner.run()
    assert [c["kind"] for c in llm.calls] == ["summary"] and fake_github.reviews == []


def test_untrusted_and_bot_comments_are_ignored(fake_github):
    fake_github.add_pr()
    runner, llm = make_runner(fake_github, "issue_comment", comment_event("@sam review", association="NONE"))
    runner.run()
    assert llm.calls == [] and fake_github.reviews == []
    runner, llm = make_runner(fake_github, "issue_comment", comment_event("@sam review", sender_type="Bot"))
    runner.run()
    assert llm.calls == []
    fake_github.contents[(".sam.yaml", "base000")] = "chat: {allow_non_members: true}"
    runner, llm = make_runner(fake_github, "issue_comment", comment_event("@sam review", association="NONE"))
    runner.run()
    assert len(fake_github.reviews) == 0 or llm.calls  # ran the review
    assert llm.calls


def test_review_thread_reply(fake_github):
    fake_github.add_pr()
    make_runner(fake_github, "pull_request", pr_event(), review_llm())[0].run()
    root = fake_github.review_comments[0]
    event = {
        "action": "created",
        "pull_request": {"number": 7},
        "comment": {
            "id": 777,
            "in_reply_to_id": root["id"],
            "body": "Isn't the file closed by the GC?",
            "path": "app/loader.py",
            "diff_hunk": SAMPLE_PATCH,
            "author_association": "OWNER",
            "user": {"login": "alice", "type": "User"},
        },
        "sender": {"login": "alice", "type": "User"},
    }
    fake_github.review_comments.append({**event["comment"], "created_at": "2026-12-20T11:30:00Z"})
    runner, llm = make_runner(fake_github, "pull_request_review_comment", event, FakeLLM(text="Not reliably."))
    runner.run()
    reply = fake_github.review_comments[-1]
    assert reply["in_reply_to_id"] == root["id"] and reply["body"].startswith("Not reliably.")
    assert "File handle is never closed" in llm.calls[0]["user"] and "GC?" in llm.calls[0]["user"]


def test_review_comment_not_for_sam_is_ignored(fake_github):
    fake_github.add_pr()
    event = {
        "action": "created",
        "pull_request": {"number": 7},
        "comment": {"id": 1, "body": "nit: rename", "author_association": "OWNER", "user": {"login": "a", "type": "User"}},
        "sender": {"login": "a", "type": "User"},
    }
    runner, llm = make_runner(fake_github, "pull_request_review_comment", event)
    runner.run()
    assert llm.calls == []


def test_request_changes_and_422_fallback(fake_github):
    fake_github.add_pr()
    fake_github.contents[(".sam.yaml", "base000")] = "reviews: {request_changes_workflow: true}"
    fake_github.reject_inline_once = True
    llm = FakeLLM(review={"file_summaries": [], "comments": [comment("app/loader.py", 3, 3, "critical", "Path traversal")]})
    make_runner(fake_github, "pull_request", pr_event(), llm)[0].run()
    [review] = fake_github.reviews
    assert review["event"] == "REQUEST_CHANGES" and review["comments"] == []
    assert "Path traversal" in review["body"]


def test_summary_in_description(fake_github):
    fake_github.add_pr()
    fake_github.contents[(".sam.yaml", "base000")] = "reviews: {summary_in_description: true}"
    make_runner(fake_github, "pull_request", pr_event())[0].run()
    assert render.DESC_START in fake_github.pulls[7]["body"]
    assert fake_github.pulls[7]["body"].startswith("Lets callers choose")


def test_dry_run_posts_nothing(fake_github, capsys):
    fake_github.add_pr()
    runner, _ = make_runner(fake_github, "pull_request", pr_event(), review_llm(), dry_run=True)
    runner.run()
    assert fake_github.reviews == [] and fake_github.issue_comments == []
    assert "would post review" in " ".join(runner.actions)
    assert "File handle is never closed" in capsys.readouterr().out


def test_run_from_env_requires_variables(capsys):
    assert run_from_env({}) == 2
    assert "GITHUB_TOKEN" in capsys.readouterr().out


def test_run_from_env_reads_event_file(tmp_path, monkeypatch):
    path = tmp_path / "event.json"
    path.write_text(json.dumps({"action": "closed", "pull_request": {"number": 1}}))
    env = {"GITHUB_TOKEN": "x", "GITHUB_REPOSITORY": "o/r", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(path)}
    assert run_from_env(env) == 0


def test_missed_report_is_acknowledged_without_the_model(fake_github):
    fake_github.add_pr()
    runner, llm = make_runner(fake_github, "issue_comment", comment_event("@sam missed: the loader never checks the path"))
    runner.run()
    assert llm.calls == []
    assert fake_github.issue_comments[-1]["body"].startswith("Thanks, I've noted this as something I missed.")


def test_missed_report_in_a_review_thread(fake_github):
    fake_github.add_pr()
    event = {
        "action": "created",
        "pull_request": {"number": 7},
        "comment": {
            "id": 778, "body": "@sam missed this path is user controlled", "path": "app/loader.py",
            "author_association": "OWNER", "user": {"login": "alice", "type": "User"},
        },
        "sender": {"login": "alice", "type": "User"},
    }
    fake_github.review_comments.append({**event["comment"], "created_at": "2026-12-20T11:30:00Z"})
    runner, llm = make_runner(fake_github, "pull_request_review_comment", event)
    runner.run()
    assert llm.calls == []
    assert fake_github.review_comments[-1]["in_reply_to_id"] == 778


def test_scheduled_run_only_learns_and_reviews_nothing(fake_github):
    runner, llm = make_runner(fake_github, "schedule", {"schedule": "0 3 * * *"})
    assert runner.run() == 0
    assert llm.calls == [] and fake_github.reviews == [] and fake_github.issue_comments == []
    # It read the team's comments and tried to save its memory.
    assert ("GET", "/repos/o/r/pulls/comments") in fake_github.requests


def test_review_still_runs_when_memory_cannot_be_saved(fake_github):
    fake_github.add_pr()
    runner, _ = make_runner(fake_github, "pull_request", pr_event(), review_llm())
    assert runner.run() == 0
    assert len(fake_github.reviews) == 1


def test_review_uses_what_sam_learned(fake_github):
    fake_github.add_pr()
    memory = {
        "version": 1, "updated_at": "2099-01-01T00:00:00Z",
        "lessons": [{"kind": "missed", "text": "Watch for unclosed files in loaders", "url": "u", "at": "x"}],
        "turned_off": [{"rule": "py-shell-true", "path": ""}],
    }
    fake_github.contents[("memory.json", "sam-memory")] = json.dumps(memory)
    runner, llm = make_runner(fake_github, "pull_request", pr_event(), review_llm())
    runner.run()
    assert "Watch for unclosed files in loaders" in llm.calls[0]["user"]
    [summary] = fake_github.summary_comments()
    assert "What Sam learned from your team" in summary["body"] and "py-shell-true" in summary["body"]


def _source_tarball(files: dict[str, str]) -> bytes:
    import io
    import tarfile

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(f"o-r-base000/{name}")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_review_shows_callers_from_the_base_branch(fake_github):
    fake_github.add_pr()
    fake_github.files[7] = [{
        "filename": "app/settings.py", "status": "modified", "additions": 2, "deletions": 0,
        "patch": "@@ -1,2 +1,4 @@\n import os\n+def load_settings(path):\n+    return open(path).read()\n x = 1",
    }]
    fake_github.tarballs["base000"] = _source_tarball({
        "app/settings.py": "import os\nx = 1\n",
        "app/web.py": "cfg = load_settings(request.args['file'])\n",
    })
    runner, llm = make_runner(fake_github, "pull_request", pr_event())
    assert runner.run() == 0
    user = [c for c in llm.calls if c["kind"] == "review"][0]["user"]
    assert "app/web.py:1: cfg = load_settings(request.args['file'])" in user


def test_review_goes_on_without_the_base_branch(fake_github):
    fake_github.add_pr()
    runner, llm = make_runner(fake_github, "pull_request", pr_event(), review_llm())
    assert runner.run() == 0
    assert len(fake_github.reviews) == 1
    assert "<related_code>" not in [c for c in llm.calls if c["kind"] == "review"][0]["user"]
