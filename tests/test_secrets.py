from sam_reviewer.diff import file_patch_from_github
from sam_reviewer.secrets_scan import mask, scan_patch

# Built at runtime so this file never contains a key-shaped string.
FAKE_AWS = "AKIA" + "QX7ZB2ML" + "N4P8R3TW"
FAKE_GH = "ghp_" + "a1" * 18


def _fp(lines):
    patch = f"@@ -0,0 +1,{len(lines)} @@\n" + "\n".join("+" + ln for ln in lines)
    return file_patch_from_github({"filename": "cfg.py", "status": "added", "patch": patch})


def test_detects_added_secrets():
    found = scan_patch(_fp([f'KEY = "{FAKE_AWS}"', "x = 1", f"token = '{FAKE_GH}'"]))
    assert [(f.line, f.kind) for f in found] == [(1, "AWS access key ID"), (3, "GitHub token")]
    assert FAKE_AWS not in found[0].masked and found[0].masked.startswith("AKIA")


def test_ignores_removed_lines_and_placeholders():
    patch = f'@@ -1,1 +1,1 @@\n-KEY = "{FAKE_AWS}"\n+KEY = os.environ["KEY"]'
    fp = file_patch_from_github({"filename": "cfg.py", "status": "modified", "patch": patch})
    assert scan_patch(fp) == []
    assert scan_patch(_fp(["url = 'postgres://user:changeme@db/x'"])) == []


def test_private_key_and_db_url():
    found = scan_patch(_fp(["-----BEGIN RSA PRIVATE KEY-----", "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7", "DB = 'postgres://app:s3cr3tpw@db:5432/x'"]))
    assert [f.kind for f in found] == ["Private key", "Database URL with password"]


def test_mask_short():
    assert mask("abc") == "***"


def test_well_known_default_passwords_are_not_reported():
    # Seen in Apache Airflow's Celery tests: RabbitMQ's default guest account.
    lines = [
        '["amqps://guest:guest@rabbitmq:5671//", "amqp://guest:guest@rabbitmq:5672//"]',
        "url = 'postgresql://airflow:airflow@localhost/airflow'",
        "url = 'redis://default:password@redis:6379/0'",
    ]
    assert scan_patch(_fp(lines)) == []
    found = scan_patch(_fp(["BROKER = 'amqps://svc:Zq8-vT3r-Lm2@mq.internal:5671//'"]))
    assert [f.kind for f in found] == ["Database URL with password"]


def test_doc_and_template_values_are_not_reported():
    assert scan_patch(_fp(["SLACK = 'xoxb-" + "1234567890-abcdefghijklmnopqrstuvwx'"])) == []
    assert scan_patch(_fp(["AWS = 'AKIA" + "Z" * 16 + "'"])) == []
    assert scan_patch(_fp(["uri = f'postgresql://{user}:{password}@{host}/db'"])) == []
    patch = "@@ -0,0 +1,1 @@\n+DB = 'postgres://app:s3cr3tpw@db:5432/x'"
    for name in ("tests/test_db.py", "docs/howto.rst"):
        fp = file_patch_from_github({"filename": name, "status": "added", "patch": patch})
        assert scan_patch(fp) == []


def _fp_at(path, lines):
    patch = f"@@ -0,0 +1,{len(lines)} @@\n" + "\n".join("+" + ln for ln in lines)
    return file_patch_from_github({"filename": path, "status": "added", "patch": patch})


def test_private_key_needs_a_key_not_just_its_header():
    header = "-----BEGIN " + "PRIVATE KEY-----"
    # Constants and placeholders that only name the header are not leaks.
    assert scan_patch(_fp_at("src/pem.rs", [f'pub const START: &str = "{header}";'])) == []
    assert scan_patch(_fp_at("ui/Modal.svelte", [f'placeholder="{header}"'])) == []
    assert scan_patch(_fp_at("tests/fixtures/key.pem", [header])) == []
    # A key file, a key opened in a multi-line string, or a key with its body is.
    assert scan_patch(_fp_at("deploy/id.pem", [header]))
    assert scan_patch(_fp_at("app.py", [f'KEY = """{header}', "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIB"]))
    assert scan_patch(_fp_at("app.rs", [f"    {header}", "    XYZ"])) == []
    assert scan_patch(_fp_at("app.py", [f'KEY = "{header}\\n' + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIB" + '"']))


def test_made_up_and_local_values_are_not_reported():
    slack = "xoxb-" + "test-bot-token"
    assert scan_patch(_fp_at("tests/test_slack.py", [f'token = "{slack}"'])) == []
    assert scan_patch(_fp_at("src/app.py", [f'token = "{slack}"']))
    assert scan_patch(_fp(["url = 'postgresql://admin:secretpass@db.example.net/x'"])) == []
    assert scan_patch(_fp(["url = 'postgres://ro:Xk2pLm9q@localhost:5432/app'"])) == []
    assert scan_patch(_fp(["url = 'postgres://ro:Xk2pLm9q@db.internal:5432/app'"]))


def test_public_key_ids_and_hand_made_values_are_not_reported():
    from sam_reviewer.diff import whole_file_patch

    shop = '<a href="https://shop.example/dp/B00?SubscriptionId=AKIAJ7IODE3ZIX6FGTPB&amp;tag=x">'
    assert scan_patch(whole_file_patch("page.html", shop)) == []
    assert scan_patch(whole_file_patch("a.py", 'k = "AKIAJ7IODE3ZIX6FGTPB"\n'))
    fake = 'key = "AIzaA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r"\n'
    assert scan_patch(whole_file_patch("spec/a_spec.rb", fake)) == []


def test_named_test_keys_and_fake_webhooks_are_not_reported():
    from sam_reviewer.diff import whole_file_patch

    key = 'const TEST_FAKE_RSA_KEY_1: &str = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKjMzEfYyjiWA4R4\n'
    assert scan_patch(whole_file_patch("src/rsa_keys.rs", key)) == []
    hook = "url: 'https://hooks.slack.com/services/T01ACME0001/B01HOOK0001/x',\n"
    assert scan_patch(whole_file_patch("src/conformance.ts", hook)) == []


def test_sample_settings_and_local_compose_stacks_are_not_reported():
    def found(name, line):
        fp = file_patch_from_github({"filename": name, "status": "added", "patch": "@@ -0,0 +1,1 @@\n+" + line})
        return scan_patch(fp)

    url = "DATABASE_URL=postgresql://wallabag:wallapass9@postgres:5432/wallabag"
    assert found(".env.dev.example", url) == []
    assert found("podman/env.sample", url) == []
    assert found(".env.test", url) == []
    assert found("docker-compose.yml", "  DATABASE_URL: postgresql://app:Zx81secret@db:5432/app") == []
    assert found("compose.yaml", "  - REDIS=redis://default:filebrowser1@redis:6379") == []
    assert found("settings.py", "PG = 'postgres://app:STRONG_DB_PASSWORD@db.example.org:5432/x'") == []
    assert found("settings.py", "PG = 'postgres://sync:powersync_password@db:5432/x'") == []
    assert found("settings.py", "PG = 'postgres://u:replace-me-with-a-random-string@db/x'") == []
    # a real-looking password on a real host is still reported, even in a compose file
    assert [f.kind for f in found("docker-compose.yml", "  DB: postgresql://app:Zx81qPm2@prod-db.corp.io:5432/app")] == ["Database URL with password"]
    assert [f.kind for f in found("settings.py", "DB = 'postgres://app:s3cr3tpw@db:5432/x'")] == ["Database URL with password"]


def test_canary_values_in_tests_are_not_reported():
    fp = file_patch_from_github({"filename": "tests/test_keys.py", "status": "added", "patch": "@@ -0,0 +1,1 @@\n+CANARY_KEY = 'sk-CANARY-SECRET-DO-NOT-EXPOSE-12345'"})
    assert scan_patch(fp) == []


def test_dev_compose_files_count_as_compose_files():
    fp = file_patch_from_github({"filename": "dev-compose.yaml", "status": "added", "patch": "@@ -0,0 +1,1 @@\n+      PG_URL: postgres://photoview:photosecret@postgres:5432/photoview_test"})
    assert scan_patch(fp) == []
