import pytest

from sam_reviewer.config import ConfigError, load_config_text


def test_defaults():
    cfg = load_config_text(None)
    assert cfg.model["name"] == "claude-opus-5-5"
    assert cfg.profile == "chill" and cfg.min_severity == "minor"
    assert cfg.trigger == "@sam"


def test_profile_sets_floor():
    assert load_config_text("reviews: {profile: assertive}").min_severity == "nitpick"
    assert load_config_text("reviews: {profile: assertive, min_severity: major}").min_severity == "major"


@pytest.mark.parametrize(
    "text, message",
    [
        ("unknown_key: 1", "Unknown config key"),
        ("reviews: {profile: loud}", "reviews.profile"),
        ("model: {provider: other}", "model.provider"),
        ("model: {provider: openai_compatible}", "base_url"),
        ("reviews: {max_comments: 0}", "greater than 0"),
        ("reviews: {max_comments: true}", "number"),
        ("reviews: {path_instructions: [{path: a}]}", "path_instructions"),
        ("chat: {trigger: sam}", "start with @"),
        ("- a\n- b", "mapping"),
        ("reviews: 5", "mapping"),
    ],
)
def test_invalid(text, message):
    with pytest.raises(ConfigError, match=message):
        load_config_text(text)


def test_commented_out_lists_keep_defaults():
    cfg = load_config_text("reviews:\n  path_filters:\n  path_instructions:\n")
    assert cfg.reviews["path_filters"] == []


def test_example_config_is_valid():
    import os

    import sam_reviewer

    path = os.path.join(os.path.dirname(sam_reviewer.__file__), "example_config.yaml")
    with open(path) as fh:
        load_config_text(fh.read())
