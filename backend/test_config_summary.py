import pytest
from config import load_config

# Define the set of fields that are considered secret and should be redacted to a boolean.
SECRET_FIELDS = {
    "metrics_token",
    "tracing_endpoint",
    "register_api_key",
    "register_api_key_previous",
}

# Fields summarized as a count so owner addresses and digests never reach logs.
COUNTED_FIELDS = {"register_scoped_keys"}

def test_redacted_summary_all_fields_classified():
    cfg = load_config()
    summary = cfg.redacted_summary()

    # Ensure every field of AppConfig is present in the summary.
    for field in cfg.__dataclass_fields__:
        assert field in summary, f"Missing field {field} in redacted summary"
        if field in COUNTED_FIELDS:
            assert summary[field] == len(getattr(cfg, field))
        elif field in SECRET_FIELDS:
            # Secret fields must be a boolean indicating presence.
            assert isinstance(summary[field], bool), f"Secret field {field} not redacted to bool"
            # The boolean should reflect whether the original value was set.
            original = getattr(cfg, field)
            assert summary[field] == (original is not None), f"Incorrect redaction for {field}"
        else:
            # Non‑secret fields must retain their original value.
            assert summary[field] == getattr(cfg, field), f"Non‑secret field {field} value altered"

    # Ensure no secret value appears in the summary.
    for secret in SECRET_FIELDS:
        val = getattr(cfg, secret)
        if val is not None:
            assert summary[secret] is not val, f"Secret value for {secret} leaked in summary"


def test_scoped_keys_and_expiry_are_loggable_without_leaking(monkeypatch):
    import json
    import logging

    from logging_utils import log_structured

    token_digest = "ab" * 32
    from strkey import make_strkey

    owner = make_strkey(6 << 3, bytes([7]) * 32)  # ed25519 public key (G...)
    monkeypatch.setenv("REGISTER_SCOPED_KEYS", f"{owner}:{token_digest}")
    monkeypatch.setenv("REGISTER_API_KEY", "x" * 32)
    monkeypatch.setenv("REGISTER_API_KEY_EXPIRES", "2099-01-01T00:00:00Z")
    summary = load_config().redacted_summary()
    assert summary["register_scoped_keys"] == 1

    records = []

    class Capture(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())

    logger = logging.getLogger("test_config_summary")
    logger.addHandler(Capture())
    logger.setLevel(logging.INFO)
    log_structured(logger, logging.INFO, {"event": "app_start", "config": summary})
    assert json.loads(records[0])["event"] == "app_start"
    assert token_digest not in records[0]
    assert owner not in records[0]
