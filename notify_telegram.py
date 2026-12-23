"""Send Telegram alerts for OneVPN pipeline failures and stale data snapshots.

Reads TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID from environment variables.
Never prints or logs token values.
"""

import argparse
import json
import os
import sys
import time
import requests


def send_telegram_message(
    text: str,
    token: str,
    chat_id: str,
    timeout: float = 15.0,
) -> bool:
    """Post a plain-text message via Telegram Bot API without leaking secrets in logs."""
    clean_token = (token or "").strip()
    clean_chat_id = (chat_id or "").strip()
    if not clean_token or not clean_chat_id:
        print("Telegram secrets not configured; skipping alert.")
        return False

    url = f"https://api.telegram.org/bot{clean_token}/sendMessage"
    payload = {
        "chat_id": clean_chat_id,
        "text": text[:4000],
        "disable_web_page_preview": True,
    }
    try:
        response = requests.post(url, json=payload, timeout=timeout)
    except requests.RequestException as exc:
        # Never print str(exc) because it can include the request URL containing the bot token.
        print(f"Telegram alert failed ({type(exc).__name__}).", file=sys.stderr)
        return False

    if response.status_code != 200:
        print(f"Telegram alert rejected (HTTP {response.status_code}).", file=sys.stderr)
        return False
    print("Telegram alert sent.")
    return True


def check_stale_metadata(
    meta_path: str,
    max_age_hours: float = 6.0,
    now_unix: int | None = None,
) -> tuple[bool, float, str]:
    """Check whether servers_meta.json is missing, unreadable, or older than max_age_hours."""
    now = int(time.time()) if now_unix is None else int(now_unix)
    if not os.path.isfile(meta_path):
        return True, float("inf"), f"servers_meta.json not found at {meta_path}."
    try:
        with open(meta_path, encoding="utf-8") as f:
            data = json.load(f)
        last_updated = int(data["last_updated_unix"])
        total_servers = int(data.get("total_servers", len(data.get("servers", []))))
    except Exception as exc:
        return True, float("inf"), f"servers_meta.json is invalid ({type(exc).__name__})."

    age_seconds = max(0, now - last_updated)
    age_hours = round(age_seconds / 3600.0, 2)
    if age_hours > max_age_hours:
        return (
            True,
            age_hours,
            f"OneVPN data is stale: last updated {age_hours:.2f}h ago "
            f"(limit: {max_age_hours:.1f}h, total_servers={total_servers}).",
        )
    return (
        False,
        age_hours,
        f"OneVPN data is fresh: updated {age_hours:.2f}h ago (total_servers={total_servers}).",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OneVPN Telegram alert utility")
    subparsers = parser.add_subparsers(dest="command", required=True)

    alert_cmd = subparsers.add_parser("alert", help="Send a failure/warning alert")
    alert_cmd.add_argument("--title", required=True)
    alert_cmd.add_argument("--message", required=True)

    stale_cmd = subparsers.add_parser("check-stale", help="Check if servers_meta.json is stale")
    stale_cmd.add_argument("meta_path")
    stale_cmd.add_argument(
        "--max-age-hours",
        type=float,
        default=float(os.environ.get("STALE_DATA_MAX_HOURS", "6")),
    )

    args = parser.parse_args(argv)
    token = os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")

    if args.command == "alert":
        text = f"[OneVpnServer] {args.title}\n{args.message}"
        send_telegram_message(text, token, chat_id)
        return 0

    if args.command == "check-stale":
        is_stale, _, detail = check_stale_metadata(args.meta_path, max_age_hours=args.max_age_hours)
        print(detail)
        if is_stale:
            send_telegram_message(f"[OneVpnServer] Stale Data Alert\n{detail}", token, chat_id)
            if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
                print(f"::error::{detail}")
            return 2
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
