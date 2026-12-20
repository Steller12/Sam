from sam_reviewer import render
from sam_reviewer.config import load_config_text
from sam_reviewer.render import State
from sam_reviewer.review import Finding, ReviewResult, Summary


def _summary():
    return Summary(["**Bug Fix**: x"], "Walk.", [{"files": ["a.py"], "summary": "Did | stuff"}], "sequenceDiagram\nA->>B: hi", 3, 20, "")


def test_state_roundtrip_and_tamper():
    s = State("abcdef1234", True)
    assert State.parse("x " + s.to_marker() + " y") == s
    assert State.parse('<!-- sam:state {"last_reviewed_sha":"zz; rm","paused":false} -->').last_reviewed_sha == ""
    assert State.parse(None) == State()


def test_summary_comment_contents():
    cfg = load_config_text(None)
    result = ReviewResult(reviewed_files=["a.py"], skipped=[("b.lock", "lock")])
    result.inline = [Finding("a.py", 1, 1, "major", "bug", "T", "B")]
    body = render.summary_comment(cfg, State("abc1234", False), summary=_summary(), result=result)
    assert body.startswith(render.SUMMARY_MARKER)
    assert "### Summary" in body and "Did \\| stuff" in body
    assert "```mermaid" in body and "3 (Moderate)" in body
    assert "1 major" in body and "`b.lock`" in body
    assert "@sam full review" in body
    assert State.parse(body).last_reviewed_sha == "abc1234"


def test_summary_kept_when_not_rewritten():
    cfg = load_config_text(None)
    first = render.summary_comment(cfg, State(), summary=_summary(), result=ReviewResult())
    second = render.summary_comment(cfg, State("abc1234"), summary=None, result=ReviewResult(), previous_body=first)
    assert "### Summary" in second and "Walk." in second
    assert second.count("<details>\n<summary>Review status") == 1


def test_inline_body_with_suggestion_and_fingerprint():
    f = Finding("a.py", 1, 2, "critical", "security", "SQL injection", "Use params.", 'cur.execute("...", (x,))')
    body = render.inline_comment_body(f)
    assert body.startswith("**🔴 Critical · Security**: SQL injection")
    assert "```suggestion\ncur.execute" in body
    assert render.existing_fingerprints([body]) == {f.fingerprint()}


def test_suggestion_with_backticks_uses_longer_fence():
    f = Finding("a.md", 1, 1, "minor", "documentation", "T", "B", "```py\nx\n```")
    assert "````suggestion" in render.inline_comment_body(f)


def test_review_body_lists_outside_and_overflow():
    r = ReviewResult()
    r.outside_diff = [Finding("a.py", 50, 50, "major", "bug", "Out", "Body")]
    r.overflow = [Finding("a.py", 2, 3, "minor", "testing", "More", "Body")]
    body = render.review_body(r, incremental_range="aaa..bbb")
    assert "Actionable comments posted: 0" in body
    assert "outside the diff (1)" in body and "over the comment limit (1)" in body
    assert "aaa..bbb" in body and "lines 2-3" in body


def test_update_description_idempotent():
    s = _summary()
    once = render.update_description("Original text", s)
    twice = render.update_description(once, s)
    assert once == twice and once.startswith("Original text")
    assert once.count(render.DESC_START) == 1


def test_local_report():
    cfg = load_config_text(None)
    r = ReviewResult(summary=_summary())
    r.inline = [Finding("a.py", 3, 3, "major", "bug", "Off by one", "Loop ends early.", "for i in range(n + 1):")]
    text = render.local_report(r, cfg)
    assert "a.py:3" in text and "Off by one" in text and "Suggested change" in text
