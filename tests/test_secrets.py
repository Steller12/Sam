from sam_reviewer.diff import file_patch_from_github
from sam_reviewer.secrets_scan import mask, scan_patch

# Built at runtime so this file never contains a key-shaped string.
FAKE_AWS = "AKIA" + "Z" * 16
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
    found = scan_patch(_fp(["-----BEGIN RSA PRIVATE KEY-----", "DB = 'postgres://app:s3cr3tpw@db:5432/x'"]))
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
