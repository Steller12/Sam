"""The second look that drops model comments the code does not back up."""

import json

from conftest import SAMPLE_PATCH, SECOND_PATCH, FakeLLM, comment

from sam_reviewer.config import load_config_text
from sam_reviewer.diff import file_patch_from_github
from sam_reviewer.llm.base import LLMError
from sam_reviewer import render
from sam_reviewer.render import State
from sam_reviewer.review import PRInfo, Reviewer, finding_excerpt


def files():
    return [
        file_patch_from_github({"filename": "app/loader.py", "status": "modified", "patch": SAMPLE_PATCH}),
        file_patch_from_github({"filename": "app/thing.py", "status": "modified", "patch": SECOND_PATCH}),
    ]


REVIEW = {
    "file_summaries": [],
    "comments": [
        comment("app/loader.py", 3, 3, "major", "File handle is never closed"),
        comment("app/thing.py", 12, 12, "major", "Leftover TODO hides a bug"),
        comment("app/loader.py", 40, 40, "major", "Caller ignores new arg"),  # outside the diff
    ],
}


def ids_in(user: str, title: str) -> int:
    for block in user.split("### Comment ")[1:]:
        if f"Title: {title}" in block:
            return int(block.split("\n", 1)[0])
    raise AssertionError(title)


def test_second_look_drops_what_the_code_does_not_back_up():
    def verify(user):
        return {"verdicts": [
            {"id": ids_in(user, "Leftover TODO hides a bug"), "keep": False, "reason": "Line 12 is only a comment."},
            {"id": ids_in(user, "File handle is never closed"), "keep": True, "reason": "Line 3 opens without closing."},
        ]}

    llm = FakeLLM(review=REVIEW, verify=verify)
    result = Reviewer(load_config_text(None), llm).review(PRInfo(title="t"), files(), do_summary=False)
    assert [f.title for f in result.inline] == ["File handle is never closed"]
    assert [f.title for f in result.outside_diff] == ["Caller ignores new arg"]  # no verdict means keep
    assert [(f.title, why) for f, why in result.dropped] == [("Leftover TODO hides a bug", "Line 12 is only a comment.")]
    calls = [c for c in llm.calls if c["kind"] == "verify"]
    assert len(calls) == 1
    assert "<comments>" in calls[0]["user"] and "f = open(path, mode)" in calls[0]["user"]
    body = render.summary_comment(load_config_text(None), State(), summary=None, result=result)
    assert "Dropped after a second look at the code: 1" in body


def test_a_failed_second_look_keeps_everything():
    def verify(user):
        raise LLMError("overloaded")

    llm = FakeLLM(review=REVIEW, verify=verify)
    result = Reviewer(load_config_text(None), llm).review(PRInfo(), files(), do_summary=False)
    assert len(result.inline) == 2 and len(result.outside_diff) == 1
    assert result.dropped == []
    assert any("double-check 3 comments" in e for e in result.errors)


def test_only_comments_that_would_be_posted_are_checked():
    review = {"file_summaries": [], "comments": [
        comment("app/loader.py", 3, 3, "major", "File handle is never closed"),
        comment("app/loader.py", 2, 2, "nitpick", "Name the mode constant"),
        comment("app/thing.py", 12, 12, "major", "Already said"),
    ]}
    llm = FakeLLM(review=review)
    reviewer = Reviewer(load_config_text(None), llm)
    first = reviewer.review(PRInfo(), files(), do_summary=False)
    old = {f.fingerprint() for f in first.inline if f.title == "Already said"}
    llm.calls.clear()
    reviewer.review(PRInfo(), files(), do_summary=False, existing_fingerprints=old)
    sent = [c["user"] for c in llm.calls if c["kind"] == "verify"][0]
    assert "File handle is never closed" in sent
    assert "Name the mode constant" not in sent and "Already said" not in sent


def test_no_second_look_when_turned_off_or_nothing_found():
    llm = FakeLLM(review=REVIEW)
    Reviewer(load_config_text("reviews: {verify_findings: false}"), llm).review(PRInfo(), files(), do_summary=False)
    assert not [c for c in llm.calls if c["kind"] == "verify"]
    llm = FakeLLM()
    Reviewer(load_config_text(None), llm).review(PRInfo(), files(), do_summary=False)
    assert not [c for c in llm.calls if c["kind"] == "verify"]


def test_excerpt_shows_only_lines_near_the_comment():
    patch = "@@ -1,2 +1,3 @@\n a\n+b\n c\n@@ -100,2 +101,3 @@\n x\n-old\n+new\n y"
    fp = file_patch_from_github({"filename": "f.py", "status": "modified", "patch": patch})
    near_top = finding_excerpt(fp, 2, 2, window=5)
    assert "    2 + b" in near_top and "new" not in near_top
    near_end = finding_excerpt(fp, 102, 102, window=5)
    assert "  102 + new" in near_end and "- old" in near_end and "+ b" not in near_end
    json.dumps(near_end)
