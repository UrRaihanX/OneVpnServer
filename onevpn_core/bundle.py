"""Fail-closed bundle integrity validator and atomic output directory writer."""

import base64
import hashlib
import json
import os
import shutil
import tempfile
import time

from .config import APPROVED_SOURCES, CDN_BASE_URL, CONFIG_PATH_RE
from .probing import filter_max_ping_servers


def validate_output_bundle(
    bundle_dir: str,
    min_servers: int = 1,
    require_sha256: bool = True,
    require_e2e_verified: bool = False,
) -> dict:
    """Fail-closed bundle integrity validator shared by collector, pruner, and publish workflows."""
    root = os.path.abspath(bundle_dir)
    if not os.path.isdir(root) or os.path.islink(root):
        raise ValueError(f"Bundle root is missing or a symlink: {bundle_dir}")
    for dp, dn, fn in os.walk(root):
        for entry in fn + dn:
            if os.path.islink(os.path.join(dp, entry)):
                raise ValueError("Refusing to publish bundle containing symlinks.")

    meta_file = os.path.join(root, "servers_meta.json")
    full_file = os.path.join(root, "servers.json")
    if not os.path.isfile(meta_file) or not os.path.isfile(full_file):
        raise FileNotFoundError("Bundle missing servers_meta.json or servers.json")

    with open(meta_file, encoding="utf-8") as f:
        meta = json.load(f)
    with open(full_file, encoding="utf-8") as f:
        full = json.load(f)

    if not isinstance(meta, dict) or not isinstance(full, dict):
        raise ValueError("Manifest payload must be a JSON object")
    meta_servers = meta.get("servers")
    full_servers = full.get("servers")
    if not isinstance(meta_servers, list) or not isinstance(full_servers, list):
        raise ValueError("Manifest 'servers' field must be a list")

    if len(meta_servers) < int(min_servers):
        raise ValueError(f"Server count {len(meta_servers)} is below minimum threshold {min_servers}")
    if len(meta_servers) != len(full_servers):
        raise ValueError(
            f"Manifest parity mismatch: servers_meta={len(meta_servers)} vs servers={len(full_servers)}"
        )
    if int(meta.get("total_servers", -1)) != len(meta_servers) or int(full.get("total_servers", -1)) != len(full_servers):
        raise ValueError("Manifest total_servers field does not match servers list length")

    meta_ids = [s.get("id") for s in meta_servers if isinstance(s, dict)]
    full_ids = [s.get("id") for s in full_servers if isinstance(s, dict)]
    if len(meta_ids) != len(meta_servers) or meta_ids != full_ids:
        raise ValueError("Manifest server ID list mismatch between servers_meta.json and servers.json")
    if len(set(meta_ids)) != len(meta_ids):
        raise ValueError("Duplicate server IDs found in manifest")

    configs_root = os.path.join(root, "configs")
    seen_paths = set()
    for srv in meta_servers:
        src = str(srv.get("source", "")).strip().lower()
        if src not in APPROVED_SOURCES:
            raise ValueError(f"Non-approved source in bundle: {srv.get('source')!r}")
        if require_e2e_verified and srv.get("e2e_verified") is not True:
            raise ValueError(f"Unverified server {srv.get('id')!r} rejected under require_e2e_verified")
        cp = str(srv.get("config_path") or "")
        if not CONFIG_PATH_RE.match(cp):
            raise ValueError(f"Invalid config_path: {cp!r}")
        if cp in seen_paths:
            raise ValueError(f"Duplicate config_path in manifest: {cp!r}")
        target = os.path.abspath(os.path.join(root, cp))
        if not target.startswith(configs_root + os.sep) or not os.path.isfile(target) or os.path.islink(target):
            raise ValueError(f"Missing or invalid config file: {cp!r}")
        with open(target, "rb") as cf:
            raw_bytes = cf.read()
        if not raw_bytes:
            raise ValueError(f"Empty OpenVPN config file: {cp!r}")
        expected_sha = str(srv.get("config_sha256") or "").strip().lower()
        if require_sha256 or expected_sha:
            actual_sha = hashlib.sha256(raw_bytes).hexdigest()
            if expected_sha != actual_sha:
                raise ValueError(f"SHA-256 mismatch for {cp}: expected {expected_sha!r}, got {actual_sha!r}")
        seen_paths.add(cp)

    return {"total_servers": len(meta_servers), "validated_configs": len(seen_paths)}


def write_output_bundle(healthy_servers: list, output_dir: str, history_state: dict | None = None) -> None:
    """লাইটওয়েট servers_meta.json, আলাদা configs/*.ovpn এবং ব্যাকওয়ার্ড-কম্প্যাটিবল servers.json তৈরি করে।"""
    healthy_servers = filter_max_ping_servers(healthy_servers)
    for server in healthy_servers:
        source = str(server.get("source", "")).strip().lower()
        if source not in APPROVED_SOURCES:
            raise ValueError(
                f"Refusing to publish non-approved/private source: {server.get('source', 'unknown')}"
            )
        cp = str(server.get("config_path") or "")
        if not CONFIG_PATH_RE.match(cp):
            raise ValueError(f"Invalid config_path: {cp!r}")

    parent_dir = os.path.dirname(os.path.abspath(output_dir))
    os.makedirs(parent_dir, exist_ok=True)
    staging_dir = tempfile.mkdtemp(prefix=".onevpn-staging-", dir=parent_dir)
    backup_dir = None
    try:
        configs_dir = os.path.join(staging_dir, "configs")
        os.makedirs(configs_dir, exist_ok=True)

        now_unix = int(time.time())
        meta_servers = []
        full_servers = []

        for original in healthy_servers:
            server = {
                key: value
                for key, value in original.items()
                if key not in {"_ovpn_text", "_publishable", "_has_tls_key"}
            }
            ovpn_text = original["_ovpn_text"]
            server["config_sha256"] = hashlib.sha256(ovpn_text.encode("utf-8")).hexdigest()
            ovpn_file = os.path.abspath(os.path.join(staging_dir, server["config_path"]))
            if not ovpn_file.startswith(os.path.abspath(configs_dir) + os.sep):
                raise ValueError(f"Refusing out-of-bounds config write: {server['config_path']!r}")
            os.makedirs(os.path.dirname(ovpn_file), exist_ok=True)
            with open(ovpn_file, "w", encoding="utf-8") as f:
                f.write(ovpn_text)
            meta_servers.append(server)
            full_servers.append({**server, "ovpn_base64": base64.b64encode(ovpn_text.encode("utf-8")).decode("utf-8")})

        meta_payload = {
            "app": "OneVPN",
            "last_updated_unix": now_unix,
            "total_servers": len(meta_servers),
            "cdn_base_url": CDN_BASE_URL,
            "servers": meta_servers,
        }
        full_payload = {
            "app": "OneVPN",
            "last_updated_unix": now_unix,
            "total_servers": len(full_servers),
            "cdn_base_url": CDN_BASE_URL,
            "servers": full_servers,
        }

        with open(os.path.join(staging_dir, "servers_meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta_payload, f, separators=(",", ":"), ensure_ascii=False)
        with open(os.path.join(staging_dir, "servers.json"), "w", encoding="utf-8") as f:
            json.dump(full_payload, f, separators=(",", ":"), ensure_ascii=False)
        if history_state is not None:
            with open(os.path.join(staging_dir, "history.json"), "w", encoding="utf-8") as f:
                json.dump(history_state, f, separators=(",", ":"), ensure_ascii=False)

        validate_output_bundle(
            staging_dir,
            min_servers=1 if meta_servers else 0,
            require_sha256=True,
        )

        if os.path.exists(output_dir):
            backup_dir = output_dir + ".backup-" + str(os.getpid())
            os.replace(output_dir, backup_dir)
        os.replace(staging_dir, output_dir)
        if backup_dir and os.path.exists(backup_dir):
            shutil.rmtree(backup_dir)
    except Exception:
        if backup_dir and os.path.exists(backup_dir) and not os.path.exists(output_dir):
            os.replace(backup_dir, output_dir)
        raise
    finally:
        if os.path.exists(staging_dir):
            shutil.rmtree(staging_dir, ignore_errors=True)
