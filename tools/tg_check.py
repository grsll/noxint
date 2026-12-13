#!/usr/bin/env python3
"""Telegram registration check via Telethon (MTProto).

Setup (once):
    pip install telethon
    export TG_API_ID=... TG_API_HASH=...
    python tools/tg_check.py --login +6281234567890     # enter code + 2FA

Check:
    python tools/tg_check.py 6281234567890 6289999999999
    -> {"number": "6281234567890", "registered": true}

Session: ../.workdir/tg.session
"""
import asyncio
import json
import os
import sys

SESSION = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", ".workdir", "tg.session")


async def main():
    try:
        from telethon import TelegramClient
        from telethon.errors import FloodWaitError
        from telethon.tl.functions.contacts import ImportContactsRequest
        from telethon.tl.types import InputPhoneContact
    except ImportError:
        print("telethon not installed: pip install telethon", file=sys.stderr)
        return 3

    api_id = os.environ.get("TG_API_ID")
    api_hash = os.environ.get("TG_API_HASH")
    if not api_id or not api_hash:
        print("set TG_API_ID and TG_API_HASH", file=sys.stderr)
        return 4

    args = sys.argv[1:]
    login = "--login" in args
    numbers = [a for a in args if a.replace("+", "").isdigit() and len(a) >= 6]

    client = TelegramClient(SESSION, int(api_id), api_hash)
    await client.start()
    if login:
        me = await client.get_me()
        print(json.dumps({"login": "ok", "user": getattr(me, "username", None)}))
        await client.disconnect()
        return 0

    for i, raw in enumerate(numbers):
        phone = "+" + raw.lstrip("+")
        try:
            contact = InputPhoneContact(client_id=i, phone=phone, first_name="noxint", last_name="")
            res = await client(ImportContactsRequest([contact]))
            registered = bool(res.users)
            out = {"number": phone, "registered": registered}
            if res.users:
                u = res.users[0]
                out.update({"user_id": u.id, "username": getattr(u, "username", None),
                            "first_name": getattr(u, "first_name", None)})
            print(json.dumps(out))
        except FloodWaitError as exc:
            print(json.dumps({"number": phone, "error": f"flood wait {exc.seconds}s"}))
            await asyncio.sleep(min(exc.seconds, 60))
        except Exception as exc:
            print(json.dumps({"number": phone, "error": str(exc)[:160]}))
    await client.disconnect()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
