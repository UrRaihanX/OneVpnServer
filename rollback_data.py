"""Verify and prepare safe rollback from the rolling `data-prev` snapshot branch.

Before every force-push to `origin/data`, the publish workflows save the previous
signed snapshot commit to `refs/heads/data-prev`. This utility validates a
checked-out/exported rollback snapshot directory (manifests, Ed25519 `.sig`
presence/cryptographic validity, and `configs/*.ovpn` SHA-256 integrity) and
generates the exact jsDelivr CDN purge URLs needed after restoring `data-prev`.
"""

import argparse
import base64
import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import fetch_servers
import sign_manifest


def load_public_key(raw_value: str) -> Ed25519PublicKey:
    value = (raw_value or "").strip()
    if not value:
        raise ValueError("Empty Ed25519 public key")
    if "BEGIN" in value:
        key = serialization.load_pem_public_key(value.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("Provided PEM public key is not an Ed25519 public key")
        return key
    raw_bytes = base64.b64decode(value, validate=True)
    if len(raw_bytes) != 32:
        raise ValueError("Raw Ed25519 public key must be 32 bytes (base64-encoded)")
    return Ed25519PublicKey.from_public_bytes(raw_bytes)


def verify_rollback_snapshot(
    snapshot_dir: str,
    min_servers: int | None = None,
    public_key_raw: str | None = None,
) -> dict:
    """Validate bundle integrity and detached Ed25519 `.sig` files before rollback."""
    threshold = fetch_servers.MIN_SERVERS_THRESHOLD if min_servers is None else int(min_servers)
    summary = fetch_servers.validate_output_bundle(
        snapshot_dir,
        min_servers=threshold,
        require_sha256=True,
    )

    pub_key = load_public_key(public_key_raw) if (public_key_raw or "").strip() else None

    for manifest_name in sign_manifest.REQUIRED_MANIFESTS:
        manifest_path = os.path.join(snapshot_dir, manifest_name)
        sig_path = manifest_path + ".sig"
        if not os.path.isfile(sig_path) or os.path.islink(sig_path):
            raise FileNotFoundError(f"Rollback snapshot missing signature file: {sig_path}")
        with open(sig_path, encoding="ascii") as sf:
            sig_text = sf.read().strip()
        try:
            sig_bytes = base64.b64decode(sig_text, validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 signature in {sig_path}: {exc}") from exc
        if len(sig_bytes) != 64:
            raise ValueError(f"Ed25519 signature in {sig_path} must be 64 bytes, got {len(sig_bytes)}")

        if pub_key is not None:
            with open(manifest_path, "rb") as mf:
                payload = mf.read()
            try:
                pub_key.verify(sig_bytes, payload)
            except InvalidSignature as exc:
                raise ValueError(f"Ed25519 signature mismatch for {manifest_name}") from exc

    return {
        **summary,
        "signature_files_present": True,
        "signature_cryptographically_verified": pub_key is not None,
    }


def build_purge_urls(
    snapshot_dir: str,
    repo: str | None = None,
    branch: str | None = None,
) -> list[str]:
    """Return all jsDelivr purge URLs for manifests, signatures, and config files in snapshot_dir."""
    active_repo = (repo or fetch_servers.GITHUB_REPOSITORY).strip()
    active_branch = (branch or fetch_servers.DATA_BRANCH).strip()
    base = f"https://purge.jsdelivr.net/gh/{active_repo}@{active_branch}"

    urls = [
        f"{base}/servers_meta.json",
        f"{base}/servers.json",
        f"{base}/servers_meta.json.sig",
        f"{base}/servers.json.sig",
    ]
    meta_path = os.path.join(snapshot_dir, "servers_meta.json")
    with open(meta_path, encoding="utf-8") as f:
        meta = json.load(f)
    for srv in meta.get("servers", []):
        if not isinstance(srv, dict):
            continue
        cp = str(srv.get("config_path") or "")
        if fetch_servers.CONFIG_PATH_RE.match(cp):
            urls.append(f"{base}/{cp}")
    return urls


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate and inspect OneVPN data-prev rollback snapshots")
    sub = parser.add_subparsers(dest="command", required=True)

    verify_cmd = sub.add_parser("verify", help="Verify rollback snapshot integrity and signatures")
    verify_cmd.add_argument("snapshot_dir")
    verify_cmd.add_argument("--min-servers", type=int, default=fetch_servers.MIN_SERVERS_THRESHOLD)

    purge_cmd = sub.add_parser("purge-urls", help="Print jsDelivr purge URLs for a rollback snapshot")
    purge_cmd.add_argument("snapshot_dir")
    purge_cmd.add_argument("--repo", default=fetch_servers.GITHUB_REPOSITORY)
    purge_cmd.add_argument("--branch", default=fetch_servers.DATA_BRANCH)

    args = parser.parse_args(argv)
    if args.command == "verify":
        pub_key = os.environ.get("MANIFEST_SIGNING_PUBLIC_KEY", "").strip()
        try:
            info = verify_rollback_snapshot(
                args.snapshot_dir,
                min_servers=args.min_servers,
                public_key_raw=pub_key or None,
            )
        except Exception as exc:
            print(f"ERROR: Rollback snapshot verification failed: {exc}", file=sys.stderr)
            return 1
        print(
            f"Rollback snapshot verified ({info['total_servers']} servers, "
            f"crypto_verified={info['signature_cryptographically_verified']})."
        )
        return 0

    if args.command == "purge-urls":
        for url in build_purge_urls(args.snapshot_dir, repo=args.repo, branch=args.branch):
            print(url)
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
