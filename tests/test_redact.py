from app.redact import redact


def test_masks_common_secrets():
    raw = (
        "Authorization: Bearer abcdef1234567890xyz\n"
        "password=hunter2 db_token: s3cr3t\n"
        "key AKIAABCDEFGHIJKLMNOP and sk-ant-api03-AAAAAAAAAAAAAAAAAAAA\n"
        "dsn postgres://admin:p4ss@db:5432/app user bob@example.com\n"
    )
    out, found = redact(raw)
    for secret in ["abcdef1234567890xyz", "hunter2", "s3cr3t", "AKIAABCDEFGHIJKLMNOP",
                   "sk-ant-api03", "p4ss", "bob@example.com"]:
        assert secret not in out
    assert {"bearer", "key_value", "aws_key", "api_key", "url_credentials", "email"} <= set(found)


def test_leaves_normal_logs_alone():
    line = "2026-12-06T08:04:02Z ERROR [api] connection refused to 10.0.0.5:6379"
    assert redact(line) == (line, {})


def test_private_key_block():
    out, found = redact("x\n-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\ny")
    assert "MIIabc" not in out and found["private_key"] == 1
