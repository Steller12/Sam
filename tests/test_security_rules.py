import pytest

from sam_reviewer.diff import file_patch_from_github
from sam_reviewer.security.rules import RULES, RULES_BY_ID, scan_patch, yaml_block_key

SEVERITIES = {"critical", "major", "minor"}


def _fp(path, lines, status="added"):
    patch = f"@@ -0,0 +1,{len(lines)} @@\n" + "\n".join("+" + ln for ln in lines)
    return file_patch_from_github({"filename": path, "status": status, "patch": patch})


def test_rule_ids_are_unique_and_complete():
    assert len(RULES_BY_ID) == len(RULES)
    for r in RULES:
        assert r.severity in SEVERITIES and r.confidence in {"high", "medium"}
        assert r.risk and r.fix and r.title
        assert r.bad, f"{r.id} needs at least one bad example"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_examples(rule):
    for path, line in rule.bad:
        assert rule.applies_to(path), (rule.id, path)
        hits = [h for h in scan_patch(_fp(path, line.split("\n"))) if h.rule.id == rule.id]
        assert hits, f"{rule.id} should flag {line!r} in {path}"
    for path, line in rule.good:
        hits = [h for h in scan_patch(_fp(path, line.split("\n"))) if h.rule.id == rule.id]
        assert not hits, f"{rule.id} should not flag {line!r} in {path}"


def test_only_added_lines_and_not_comments():
    patch = "@@ -1,2 +1,2 @@\n-r = requests.get(u, verify=False)\n+r = requests.get(u)\n # verify=False is bad"
    fp = file_patch_from_github({"filename": "a.py", "status": "modified", "patch": patch})
    assert scan_patch(fp) == []
    assert scan_patch(_fp("a.py", ["# requests.get(u, verify=False)"])) == []


def test_test_files_are_skipped():
    assert scan_patch(_fp("tests/test_api.py", ["requests.get(u, verify=False)"])) == []
    assert scan_patch(_fp("api.py", ["requests.get(u, verify=False)"]))


def test_hits_per_rule_are_capped():
    hits = scan_patch(_fp("a.py", ["requests.get(u, verify=False)"] * 10))
    assert len(hits) == 3


def test_workflow_injection_only_inside_run():
    lines = [
        "on: issues",
        "jobs:",
        "  a:",
        "    steps:",
        "      - run: |",
        "          echo \"${{ github.event.issue.title }}\"",
        "      - uses: actions/github-script@v7",
        "        with:",
        "          title: ${{ github.event.issue.title }}",
    ]
    hits = [h for h in scan_patch(_fp(".github/workflows/t.yml", lines)) if h.rule.id == "gha-script-injection"]
    assert [h.line for h in hits] == [6]


def test_yaml_block_key():
    text = ["steps:", "  - name: x", "    run: |", "      echo hi", "      echo there"]
    assert yaml_block_key(text, 4) == "run"
    assert yaml_block_key(text, 1) == "name"


def test_pwn_request_is_critical_with_privileged_trigger():
    lines = [
        "on:",
        "  pull_request_target:",
        "jobs:",
        "  build:",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "        with:",
        "          ref: ${{ github.event.pull_request.head.sha }}",
    ]
    hits = {h.rule.id: h for h in scan_patch(_fp(".github/workflows/t.yml", lines))}
    assert hits["gha-checkout-pr-head"].severity == "critical"
    assert "gha-privileged-trigger" in hits


def _ids(path, lines):
    return {h.rule.id for h in scan_patch(_fp(path, lines))}


def test_prose_is_not_sql_and_migrations_are_skipped():
    assert "sql-string-build" not in _ids("a.py", ['msg = f"Please select a {kind} from the list"'])
    assert "sql-string-build" not in _ids("a.py", ['log(f"Update the connection: {err}")'])
    assert "sql-string-build" in _ids("a.py", ['cur.execute(f"SELECT * FROM users WHERE id = {uid}")'])
    assert "sql-string-build" not in _ids("app/migrations/0042_x.py", ['op.execute(f"ALTER TABLE {t} ADD c int")'])


def test_workflow_inputs_are_a_lead_not_critical():
    wf = ".github/workflows/release.yml"
    lines = ["    steps:", "      - run: echo ${{ inputs.version }}"]
    assert _ids(wf, lines) == {"gha-input-in-script"}
    assert RULES_BY_ID["gha-input-in-script"].confidence == "medium"


def test_sensitive_log_needs_the_value_itself():
    assert "sensitive-data-in-logs" not in _ids("a.py", ['logger.info("Rotated the secret for the tenant")'])
    assert "sensitive-data-in-logs" in _ids("a.py", ['logger.info(f"login with password={password}")'])


def test_tls_off_skips_conditionals_imports_and_examples():
    assert "tls-verify-off" not in _ids("a.py", ["ctx.verify_mode = CERT_REQUIRED if strict else CERT_NONE"])
    assert "tls-verify-off" not in _ids("a.py", ["from ssl import CERT_NONE, CERT_REQUIRED"])
    assert "tls-verify-off" not in _ids("api/.env.example", ["REDIS_SSL_CERT_REQS=CERT_NONE"])
    assert "tls-verify-off" in _ids("a.py", ["requests.get(url, verify=False)"])


def test_yaml_custom_safe_loaders_are_not_flagged():
    assert "yaml-unsafe-load" not in _ids("a.py", ["d = yaml.load(f, Loader=UniqueKeyLoader)"])
    assert "yaml-unsafe-load" not in _ids("a.py", ["d = yaml.load(f, Loader=_YAML_LOADER)"])
    assert "yaml-unsafe-load" in _ids("a.py", ["d = yaml.load(f, Loader=yaml.FullLoader)"])
    assert "yaml-unsafe-load" in _ids("a.py", ["d = yaml.load(f, Loader=yaml.Loader)"])


def test_docker_socket_in_ci_and_dev_setups_is_skipped():
    line = ["      - /var/run/docker.sock:/var/run/docker.sock"]
    assert "container-privileged" not in _ids("scripts/ci/docker-compose/base.yml", line)
    assert "container-privileged" not in _ids(".devcontainer/compose.yml", line)
    assert "container-privileged" in _ids("deploy/compose.yml", line)


def test_mappings_opt_ins_and_permission_removal_are_not_flagged():
    assert "tls-verify-off" not in _ids("a.py", ['    "CERT_NONE": ssl.CERT_NONE,'])
    assert "tls-verify-off" not in _ids("a.ts", ["if (opts.insecure) init.tls = { rejectUnauthorized: false }"])
    assert "world-writable" not in _ids("a.py", ["new = mode & ~stat.S_IWGRP & ~stat.S_IWOTH"])
    assert "world-writable" in _ids("x.sh", ["chmod 777 /srv/app"])


def test_credential_names_with_suffixes_and_long_literal_compares():
    assert "hardcoded-credential" in _ids("a.py", ['app.secret_key = "business_logic_secret_key_2024"'])
    assert "hardcoded-credential" in _ids("a.rb", ['password_confirmation: "admin1234",'])
    assert "hardcoded-credential" not in _ids("a.py", ['PASSWORD_REQUIRED = "Password is required"'])
    assert "timing-unsafe-compare" in _ids("a.php", ['if ($client_secret == "ABigLongSecret") {'])
    assert "timing-unsafe-compare" not in _ids("a.py", ['if token_kind == "bearer":'])


def test_timing_compare_skips_constants_flags_and_digests():
    for line in ("if signature == olefile.MAGIC:", "if claims.token_source != \"webapp_account_login\":",
                 "if computed_digest != declared_digest:", "const x = provider.allow_custom_token === false",
                 "if payload.api_key_route_calls != 0:"):
        assert "timing-unsafe-compare" not in _ids("a.py", [line]), line
    assert "timing-unsafe-compare" in _ids("a.py", ["if client_secret != provider_app.client_secret:"])
    assert "timing-unsafe-compare" not in _ids("a.py", ["if props[key].tokenization != tokenizer:"])
    assert "timing-unsafe-compare" not in _ids("a.py", ["    OAuthAccessToken.token_hash == token_hash,"])
