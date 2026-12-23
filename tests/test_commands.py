import pytest

from sam_reviewer.commands import mentions, parse


@pytest.mark.parametrize(
    "text, name, arg",
    [
        ("@sam review", "review", ""),
        ("@Sam full review", "full_review", ""),
        ("@sam summary", "summary", ""),
        ("@sam pause", "pause", ""),
        ("@sam resume.", "resume", ""),
        ("@sam help", "help", ""),
        ("@sam missed: no rate limit on /login", "missed", "no rate limit on /login"),
        ("@sam missed", "missed", ""),
        ("@sam", "help", ""),
        ("@sam config", "config", ""),
        ("@sam ask why is this slow?", "ask", "why is this slow?"),
        ("@sam is this thread safe?", "ask", "is this thread safe?"),
        ("Hey @sam review the retry logic please", "ask", "Hey\nreview the retry logic please"),
    ],
)
def test_parse(text, name, arg):
    cmd = parse(text, "@sam")
    assert cmd is not None and cmd.name == name and cmd.argument == arg


def test_not_mentioned_or_quoted():
    assert parse("looks good", "@sam") is None
    assert parse("> @sam review\nthanks", "@sam") is None
    assert parse("see `@sam review` in docs", "@sam") is None
    assert parse("email me at bob@sam.io", "@sam") is None
    assert parse("@samuel can you check", "@sam") is None
    assert mentions("ping @sam", "@sam")
