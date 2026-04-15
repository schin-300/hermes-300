"""Snapshot and restore provider slices from Hermes auth.json."""

from __future__ import annotations

import copy
import json
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from hermes_cli.auth import _auth_file_path, _auth_store_lock, _load_auth_store, _save_auth_store

SNAPSHOT_FORMAT = "hermes-auth-store-snapshot.v1"
AUTO_SNAPSHOT_KEEP = 25


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")


def _snapshot_root() -> Path:
    return Path.home() / "hermes-auth-snapshots"


def _automatic_snapshot_root() -> Path:
    return _snapshot_root() / "automatic"


def _slugify_provider(provider: str) -> str:
    slug = re.sub(r"[^a-z0-9._-]+", "-", (provider or "").strip().lower())
    return slug.strip("-") or "provider"


def _default_snapshot_path(provider: str, *, prefix: str = "hermes-auth") -> Path:
    root = _snapshot_root()
    return root / f"{prefix}-{_slugify_provider(provider)}-{_timestamp()}.json"


def _resolve_output_path(provider: str, output: Optional[str], *, prefix: str = "hermes-auth") -> Path:
    if output:
        out_path = Path(output).expanduser().resolve()
        if out_path.is_dir():
            out_path = out_path / f"{prefix}-{_slugify_provider(provider)}-{_timestamp()}.json"
    else:
        out_path = _default_snapshot_path(provider, prefix=prefix)

    if out_path.suffix.lower() != ".json":
        out_path = out_path.with_suffix(out_path.suffix + ".json")

    return out_path


def _write_private_json(path: Path, payload: Dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    try:
        with tmp_path.open("w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return path
    finally:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


def _prune_old_snapshots(root: Path, *, keep: int) -> None:
    if keep <= 0 or not root.is_dir():
        return
    snapshots = sorted(
        (
            item for item in root.iterdir()
            if item.is_file() and item.suffix.lower() == ".json"
        ),
        key=lambda item: item.stat().st_mtime,
        reverse=True,
    )
    for stale in snapshots[keep:]:
        try:
            stale.unlink()
        except OSError:
            pass


def _build_provider_snapshot(auth_store: Dict[str, Any], provider: str) -> Dict[str, Any]:
    providers = auth_store.get("providers")
    if not isinstance(providers, dict):
        providers = {}

    pool = auth_store.get("credential_pool")
    if not isinstance(pool, dict):
        pool = {}

    suppressed = auth_store.get("suppressed_sources")
    if not isinstance(suppressed, dict):
        suppressed = {}

    provider_state = providers.get(provider)
    if not isinstance(provider_state, dict):
        provider_state = None

    credential_pool = pool.get(provider)
    if not isinstance(credential_pool, list):
        credential_pool = []

    suppressed_sources = suppressed.get(provider)
    if not isinstance(suppressed_sources, list):
        suppressed_sources = []

    return {
        "format": SNAPSHOT_FORMAT,
        "provider": provider,
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source_auth_store": str(_auth_file_path()),
        "auth_store_version": auth_store.get("version"),
        "active_provider": auth_store.get("active_provider") == provider,
        "provider_state": copy.deepcopy(provider_state),
        "credential_pool": copy.deepcopy(credential_pool),
        "suppressed_sources": copy.deepcopy(suppressed_sources),
    }


def _snapshot_has_content(snapshot: Dict[str, Any]) -> bool:
    return bool(
        snapshot.get("provider_state")
        or snapshot.get("credential_pool")
        or snapshot.get("suppressed_sources")
        or snapshot.get("active_provider")
    )


def snapshot_provider_auth_state(provider: str, *, output: Optional[str] = None) -> Path:
    """Write one provider's auth-store slice to a private JSON snapshot."""
    with _auth_store_lock():
        auth_store = _load_auth_store()
        snapshot = _build_provider_snapshot(auth_store, provider)

    if not _snapshot_has_content(snapshot):
        raise ValueError(f"No Hermes auth-store state found for provider {provider}.")

    out_path = _resolve_output_path(provider, output)
    return _write_private_json(out_path, snapshot)


def auto_snapshot_provider_auth_state(provider: str, *, keep: int = AUTO_SNAPSHOT_KEEP) -> Path:
    """Write an automatic provider snapshot to a disk backup folder."""
    root = _automatic_snapshot_root() / _slugify_provider(provider)
    out_path = root / f"auto-{_slugify_provider(provider)}-{_timestamp()}.json"
    snapshot_path = snapshot_provider_auth_state(provider, output=str(out_path))
    _prune_old_snapshots(root, keep=keep)
    return snapshot_path


def _load_snapshot(path: Path) -> Dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Snapshot file must contain a JSON object.")
    if payload.get("format") != SNAPSHOT_FORMAT:
        raise ValueError(
            f"Unsupported snapshot format. Expected {SNAPSHOT_FORMAT}."
        )

    provider = payload.get("provider")
    if not isinstance(provider, str) or not provider.strip():
        raise ValueError("Snapshot is missing a provider id.")

    provider_state = payload.get("provider_state")
    if provider_state is not None and not isinstance(provider_state, dict):
        raise ValueError("Snapshot provider_state must be an object or null.")

    credential_pool = payload.get("credential_pool")
    if not isinstance(credential_pool, list):
        raise ValueError("Snapshot credential_pool must be a list.")

    suppressed_sources = payload.get("suppressed_sources")
    if not isinstance(suppressed_sources, list):
        raise ValueError("Snapshot suppressed_sources must be a list.")

    active_provider = payload.get("active_provider")
    if not isinstance(active_provider, bool):
        raise ValueError("Snapshot active_provider must be true or false.")

    return payload


def restore_provider_auth_state(
    provider: str,
    snapshot_path: str,
    *,
    apply_active_provider: bool = True,
    rollback_dir: Optional[Path] = None,
) -> tuple[Path, Optional[Path]]:
    """Restore one provider's auth-store slice from a snapshot."""
    src_path = Path(snapshot_path).expanduser().resolve()
    if not src_path.is_file():
        raise FileNotFoundError(f"Snapshot file not found: {src_path}")

    snapshot = _load_snapshot(src_path)
    if snapshot["provider"] != provider:
        raise ValueError(
            f"Snapshot is for provider {snapshot['provider']}, not {provider}."
        )

    rollback_path: Optional[Path] = None
    with _auth_store_lock():
        auth_store = _load_auth_store()
        current = _build_provider_snapshot(auth_store, provider)
        if _snapshot_has_content(current):
            rollback_root = rollback_dir or _snapshot_root()
            rollback_path = rollback_root / (
                f"hermes-auth-rollback-{_slugify_provider(provider)}-{_timestamp()}.json"
            )
            _write_private_json(rollback_path, current)

        providers = auth_store.get("providers")
        if not isinstance(providers, dict):
            providers = {}
            auth_store["providers"] = providers

        pool = auth_store.get("credential_pool")
        if not isinstance(pool, dict):
            pool = {}
            auth_store["credential_pool"] = pool

        suppressed = auth_store.get("suppressed_sources")
        if not isinstance(suppressed, dict):
            suppressed = {}
            auth_store["suppressed_sources"] = suppressed

        provider_state = snapshot.get("provider_state")
        if provider_state is None:
            providers.pop(provider, None)
        else:
            providers[provider] = copy.deepcopy(provider_state)

        credential_pool = snapshot.get("credential_pool") or []
        if credential_pool:
            pool[provider] = copy.deepcopy(credential_pool)
        else:
            pool.pop(provider, None)

        suppressed_sources = snapshot.get("suppressed_sources") or []
        if suppressed_sources:
            suppressed[provider] = copy.deepcopy(suppressed_sources)
        else:
            suppressed.pop(provider, None)

        if apply_active_provider:
            if snapshot.get("active_provider"):
                auth_store["active_provider"] = provider
            elif auth_store.get("active_provider") == provider:
                auth_store["active_provider"] = None

        auth_path = _save_auth_store(auth_store)

    return auth_path, rollback_path
