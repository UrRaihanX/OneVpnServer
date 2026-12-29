"""Sign OneVPN server manifests (servers_meta.json & servers.json) with Ed25519.

Reads the private key from MANIFEST_SIGNING_PRIVATE_KEY (never printed or logged):
- Accepts either a PEM-encoded Ed25519 private key or a base64-encoded 32-byte raw seed.
Writes detached base64-encoded 64-byte Ed25519 signatures to:
- <output_dir>/servers_meta.json.sig
- <output_dir>/servers.json.sig
"""

import base64
import json
import os
import sys
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def load_private_key(raw_value: str) -> Ed25519PrivateKey:
    value = raw_value.strip()
    if not value:
        raise ValueError("Empty signing key")
    if "BEGIN" in value:
        key = serialization.load_pem_private_key(value.encode("utf-8"), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Signing key PEM is not an Ed25519 private key")
        return key
    seed = base64.b64decode(value, validate=True)
    if len(seed) != 32:
        raise ValueError("Raw Ed25519 private key must be 32 bytes (base64-encoded)")
    return Ed25519PrivateKey.from_private_bytes(seed)


REQUIRED_MANIFESTS = ("servers_meta.json", "servers.json")


def sign_bundle(output_dir: str, raw_key: str) -> list[str]:
    key = load_private_key(raw_key)
    payloads: list[tuple[str, bytes]] = []
    server_counts: list[int] = []

    for name in REQUIRED_MANIFESTS:
        target = os.path.join(output_dir, name)
        if not os.path.isfile(target) or os.path.islink(target):
            raise FileNotFoundError(f"Required manifest file not found: {target}")
        with open(target, "rb") as f:
            payload = f.read()
        parsed = json.loads(payload.decode("utf-8"))
        if not isinstance(parsed, dict) or not isinstance(parsed.get("servers"), list):
            raise ValueError(f"Invalid manifest JSON structure in {target}")
        payloads.append((target, payload))
        server_counts.append(len(parsed["servers"]))

    if len(set(server_counts)) > 1:
        raise ValueError(f"Manifest server count mismatch across {REQUIRED_MANIFESTS}: {server_counts}")

    staged: list[tuple[str, str]] = []
    try:
        for target, payload in payloads:
            sig_b64 = base64.b64encode(key.sign(payload)).decode("ascii")
            sig_path = target + ".sig"
            fd, tmp_path = tempfile.mkstemp(prefix=".sig-tmp-", dir=os.path.dirname(os.path.abspath(sig_path)))
            try:
                with os.fdopen(fd, "w", encoding="ascii") as f:
                    f.write(sig_b64 + "\n")
            except Exception:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
                raise
            staged.append((tmp_path, sig_path))

        written = []
        for tmp_path, sig_path in staged:
            os.replace(tmp_path, sig_path)
            written.append(sig_path)
        return written
    finally:
        for tmp_path, _ in staged:
            if os.path.exists(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    output_dir = args[0] if args else os.environ.get("OUTPUT_DIR", "dist")
    raw_key = os.environ.get("MANIFEST_SIGNING_PRIVATE_KEY", "").strip()
    if not raw_key:
        print(
            "ERROR: MANIFEST_SIGNING_PRIVATE_KEY is not set; refusing to publish unsigned manifests.",
            file=sys.stderr,
        )
        return 1
    try:
        written = sign_bundle(output_dir, raw_key)
    except Exception as exc:
        print(f"ERROR: Failed to sign manifests: {exc}", file=sys.stderr)
        return 1
    print(f"Signed {len(written)} manifest file(s) with Ed25519.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
