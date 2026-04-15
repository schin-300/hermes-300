import json
from pathlib import Path

import pytest

from hermes_cli.auth_snapshots import (
    AUTO_SNAPSHOT_KEEP,
    SNAPSHOT_FORMAT,
    auto_snapshot_provider_auth_state,
    restore_provider_auth_state,
    snapshot_provider_auth_state,
)


def _write_auth_store(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _sample_auth_store() -> dict:
    return {
        "version": 1,
        "active_provider": "openai-codex",
        "providers": {
            "openai-codex": {
                "tokens": {
                    "access_token": "access-1",
                    "refresh_token": "refresh-1",
                },
                "last_refresh": "2026-04-15T00:00:00Z",
                "auth_mode": "chatgpt",
            },
            "nous": {
                "access_token": "nous-token",
                "refresh_token": "nous-refresh",
            },
        },
        "credential_pool": {
            "openai-codex": [
                {
                    "id": "abc123",
                    "label": "work",
                    "auth_type": "oauth",
                    "priority": 0,
                    "source": "manual:device_code",
                    "access_token": "pool-access-1",
                    "refresh_token": "pool-refresh-1",
                    "last_refresh": "2026-04-15T00:00:00Z",
                },
            ],
            "nous": [
                {
                    "id": "nous01",
                    "label": "portal",
                    "auth_type": "oauth",
                    "priority": 0,
                    "source": "manual:device_code",
                    "access_token": "nous-pool-token",
                },
            ],
        },
        "suppressed_sources": {
            "openai-codex": ["claude_code"],
            "nous": ["env"],
        },
    }


def test_snapshot_writes_private_provider_slice(tmp_path, monkeypatch):
    home = tmp_path / "home"
    hermes_home = home / ".hermes"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    auth_store = _sample_auth_store()
    _write_auth_store(hermes_home / "auth.json", auth_store)

    snapshot_path = snapshot_provider_auth_state("openai-codex")

    payload = _read_json(snapshot_path)
    assert payload["format"] == SNAPSHOT_FORMAT
    assert payload["provider"] == "openai-codex"
    assert payload["active_provider"] is True
    assert payload["provider_state"] == auth_store["providers"]["openai-codex"]
    assert payload["credential_pool"] == auth_store["credential_pool"]["openai-codex"]
    assert payload["suppressed_sources"] == auth_store["suppressed_sources"]["openai-codex"]
    assert snapshot_path.parent == home / "hermes-auth-snapshots"
    assert (snapshot_path.stat().st_mode & 0o777) == 0o600


def test_snapshot_rejects_missing_provider_state(tmp_path, monkeypatch):
    home = tmp_path / "home"
    hermes_home = home / ".hermes"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    _write_auth_store(
        hermes_home / "auth.json",
        {"version": 1, "providers": {}, "credential_pool": {}},
    )

    with pytest.raises(ValueError, match="No Hermes auth-store state found"):
        snapshot_provider_auth_state("openai-codex")


def test_restore_replaces_provider_slice_and_preserves_others(tmp_path, monkeypatch):
    home = tmp_path / "home"
    hermes_home = home / ".hermes"
    rollback_dir = tmp_path / "rollbacks"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    current = _sample_auth_store()
    current["active_provider"] = "nous"
    current["providers"]["openai-codex"] = {
        "tokens": {"access_token": "old-access", "refresh_token": "old-refresh"},
        "last_refresh": "2026-01-01T00:00:00Z",
        "auth_mode": "chatgpt",
    }
    current["credential_pool"]["openai-codex"] = [
        {
            "id": "old001",
            "label": "old-account",
            "auth_type": "oauth",
            "priority": 0,
            "source": "manual:device_code",
            "access_token": "old-pool-access",
            "refresh_token": "old-pool-refresh",
        },
    ]
    current["suppressed_sources"]["openai-codex"] = ["env"]
    _write_auth_store(hermes_home / "auth.json", current)

    snapshot_payload = _sample_auth_store()
    snapshot_path = tmp_path / "openai-codex-snapshot.json"
    snapshot_path.write_text(json.dumps({
        "format": SNAPSHOT_FORMAT,
        "provider": "openai-codex",
        "created_at": "2026-04-15T00:00:00Z",
        "source_auth_store": str(hermes_home / "auth.json"),
        "auth_store_version": 1,
        "active_provider": True,
        "provider_state": snapshot_payload["providers"]["openai-codex"],
        "credential_pool": snapshot_payload["credential_pool"]["openai-codex"],
        "suppressed_sources": snapshot_payload["suppressed_sources"]["openai-codex"],
    }, indent=2) + "\n", encoding="utf-8")

    auth_path, rollback_path = restore_provider_auth_state(
        "openai-codex",
        str(snapshot_path),
        rollback_dir=rollback_dir,
    )

    restored = _read_json(auth_path)
    assert restored["providers"]["openai-codex"] == snapshot_payload["providers"]["openai-codex"]
    assert restored["credential_pool"]["openai-codex"] == snapshot_payload["credential_pool"]["openai-codex"]
    assert restored["suppressed_sources"]["openai-codex"] == snapshot_payload["suppressed_sources"]["openai-codex"]
    assert restored["providers"]["nous"] == current["providers"]["nous"]
    assert restored["credential_pool"]["nous"] == current["credential_pool"]["nous"]
    assert restored["suppressed_sources"]["nous"] == current["suppressed_sources"]["nous"]
    assert restored["active_provider"] == "openai-codex"

    assert rollback_path is not None
    rollback = _read_json(rollback_path)
    assert rollback["provider"] == "openai-codex"
    assert rollback["provider_state"] == current["providers"]["openai-codex"]
    assert rollback["credential_pool"] == current["credential_pool"]["openai-codex"]
    assert rollback["suppressed_sources"] == current["suppressed_sources"]["openai-codex"]
    assert rollback["active_provider"] is False
    assert (rollback_path.stat().st_mode & 0o777) == 0o600


def test_restore_rejects_provider_mismatch(tmp_path, monkeypatch):
    home = tmp_path / "home"
    hermes_home = home / ".hermes"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    _write_auth_store(hermes_home / "auth.json", _sample_auth_store())

    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text(json.dumps({
        "format": SNAPSHOT_FORMAT,
        "provider": "nous",
        "created_at": "2026-04-15T00:00:00Z",
        "source_auth_store": str(hermes_home / "auth.json"),
        "auth_store_version": 1,
        "active_provider": False,
        "provider_state": {"access_token": "nous-token"},
        "credential_pool": [],
        "suppressed_sources": [],
    }, indent=2) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Snapshot is for provider nous"):
        restore_provider_auth_state("openai-codex", str(snapshot_path))


def test_auto_snapshot_writes_to_automatic_backup_folder(tmp_path, monkeypatch):
    home = tmp_path / "home"
    hermes_home = home / ".hermes"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    auth_store = _sample_auth_store()
    _write_auth_store(hermes_home / "auth.json", auth_store)

    snapshot_path = auto_snapshot_provider_auth_state("openai-codex")

    assert snapshot_path.parent == home / "hermes-auth-snapshots" / "automatic" / "openai-codex"
    payload = _read_json(snapshot_path)
    assert payload["provider"] == "openai-codex"
    assert payload["credential_pool"] == auth_store["credential_pool"]["openai-codex"]


def test_auto_snapshot_prunes_old_backups(tmp_path, monkeypatch):
    home = tmp_path / "home"
    hermes_home = home / ".hermes"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    auth_store = _sample_auth_store()
    _write_auth_store(hermes_home / "auth.json", auth_store)

    root = home / "hermes-auth-snapshots" / "automatic" / "openai-codex"
    root.mkdir(parents=True, exist_ok=True)
    for i in range(AUTO_SNAPSHOT_KEEP + 3):
        old_path = root / f"old-{i:02d}.json"
        old_path.write_text("{}", encoding="utf-8")

    auto_snapshot_provider_auth_state("openai-codex")

    current = sorted(item.name for item in root.iterdir() if item.is_file())
    assert len(current) == AUTO_SNAPSHOT_KEEP
    assert any(name.startswith("auto-openai-codex-") for name in current)


def test_auth_add_creates_automatic_disk_snapshot(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from hermes_cli.auth_commands import auth_add_command

    home = tmp_path / "home"
    hermes_home = home / ".hermes"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("HERMES_HOME", str(hermes_home))

    auth_add_command(SimpleNamespace(
        provider="openrouter",
        auth_type="api_key",
        label="backup-test",
        api_key="sk-test",
        portal_url=None,
        inference_url=None,
        client_id=None,
        scope=None,
        no_browser=False,
        timeout=None,
        insecure=False,
        ca_bundle=None,
    ))

    out = capsys.readouterr().out
    assert 'Added openrouter credential #1: "backup-test"' in out
    assert "Auto-snapshot saved:" in out

    root = home / "hermes-auth-snapshots" / "automatic" / "openrouter"
    snapshots = list(root.glob("auto-openrouter-*.json"))
    assert len(snapshots) == 1

    payload = _read_json(snapshots[0])
    assert payload["provider"] == "openrouter"
    assert len(payload["credential_pool"]) == 1
    assert payload["credential_pool"][0]["label"] == "backup-test"
