#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Optional stdlib Discord webhook status publisher. No Gateway or pip needed."""
import json
import os
import signal
import threading
import urllib.error
import urllib.parse
import urllib.request

STOP = threading.Event()

def request(url, method="GET", payload=None):
    body = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, method=method,
                                 headers={"Content-Type": "application/json", "User-Agent": "OveredV-Status/1.0"})
    with urllib.request.urlopen(req, timeout=10) as response:
        raw = response.read(131072)
        return json.loads(raw) if raw else {}

def content(stats, pilot_map):
    regions = ", ".join(f"{r['region']}: {r['pilots']}" for r in pilot_map["regions"])
    # Disable mentions and all room/name-derived formatting in the message.
    name = str(stats["server_name"]).replace("`", "").replace("\n", " ")[:80]
    text = (f"**OveredV matchmaking** · {name}\n"
            f"Pilots **{stats['online_pilots']}** · Open lobbies **{stats['open_rooms']}** · "
            f"Active matches **{stats['active_matches']}**\n"
            f"Relay privacy: {'ON' if stats['relay_only'] else 'OFF'}\n"
            f"Coarse regions: {regions or 'No pilots online'}")
    return {"content": text[:1900], "allowed_mentions": {"parse": []}}

def main():
    base = os.environ.get("OVEREDV_API", "http://127.0.0.1:36101").rstrip("/")
    webhook = os.environ.get("DISCORD_WEBHOOK_URL", "")
    parsed = urllib.parse.urlsplit(webhook)
    if parsed.scheme != "https" or parsed.hostname not in {"discord.com", "canary.discord.com", "ptb.discord.com"} or not parsed.path.startswith("/api/webhooks/"):
        raise SystemExit("Set DISCORD_WEBHOOK_URL to a Discord HTTPS webhook")
    message_id = os.environ.get("DISCORD_MESSAGE_ID", "")
    if message_id and not message_id.isdecimal():
        raise SystemExit("DISCORD_MESSAGE_ID must be numeric")
    interval = max(30, int(os.environ.get("POLL_SECONDS", "60")))
    state = os.environ.get("DISCORD_STATE_FILE", "")
    if state and not message_id:
        try:
            with open(state, encoding="utf-8") as file:
                message_id = file.read(32).strip()
            if not message_id.isdecimal():
                message_id = ""
        except FileNotFoundError:
            pass
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: STOP.set())
    while not STOP.is_set():
        delay = interval
        try:
            stats = request(base + "/api/stats")
            pilot_map = request(base + "/api/map")
            payload = content(stats, pilot_map)
            # Reuse one message; query parameters from pasted webhook URLs are stripped.
            endpoint = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path.rstrip("/"), "", ""))
            if message_id:
                request(endpoint + "/messages/" + message_id, "PATCH", payload)
            else:
                message_id = str(request(endpoint + "?wait=true", "POST", payload)["id"])
                if state:
                    tmp = state + ".tmp"
                    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "w", encoding="utf-8") as file:
                        file.write(message_id)
                        file.flush()
                        os.fsync(file.fileno())
                    os.replace(tmp, state)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                message_id = ""
            elif error.code == 429:
                try:
                    delay = min(3600, max(interval, float(json.loads(error.read(4096)).get("retry_after", interval))))
                except (ValueError, TypeError):
                    pass
            print("Status publication unavailable; retrying.", flush=True)
        except (OSError, ValueError, KeyError, TypeError):
            # Exceptions can contain URLs/tokens. Never print them.
            print("Status publication unavailable; retrying.", flush=True)
        STOP.wait(delay)

if __name__ == "__main__":
    main()
