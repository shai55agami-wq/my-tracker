"""
Fetch the latest AirTag locations from Apple's Find My network and publish
them as an encrypted file for the map page.

Runs on GitHub Actions (see .github/workflows/track.yml).

Inputs (environment variables):
  FINDMY_BOOTSTRAP  The string produced once by mac/setup_mac.py (GitHub secret).
  VIEW_PASSWORD     The password used to open the map page (GitHub secret).
  DATA_DIR          Folder with the previous run's output (default: ./data).
  OUT_DIR           Folder to write this run's output to (default: ./out).
  LIBS_PATH         Where to cache the anisette libraries (default: ~/.cache/airtag-tracker/libs.bin).
  HISTORY_DAYS      How many days of history to keep (default: 14).

Outputs in OUT_DIR:
  state.bin         Encrypted login state + keys + history (key derived from FINDMY_BOOTSTRAP).
  locations.json    Encrypted locations for the page (key derived from VIEW_PASSWORD).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import secrets
import sys
import traceback
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

BOOTSTRAP_PREFIX = "ATT1."
STATE_MAGIC = b"ATS1"
PBKDF2_ITERATIONS = 600_000  # OWASP 2023 recommendation for PBKDF2-HMAC-SHA256
MIN_PASSWORD_LEN = 10
MAX_POINTS_PER_TAG = 4000

log = logging.getLogger("airtag-tracker")


# --------------------------------------------------------------------------- helpers


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode()


def b64d(s: str) -> bytes:
    return base64.b64decode(s)


def now_utc() -> datetime:
    return datetime.now(tz=timezone.utc)


def decode_bootstrap(text: str) -> dict:
    text = "".join(text.split())  # tolerate line breaks / spaces from copy-paste
    if not text.startswith(BOOTSTRAP_PREFIX):
        raise ValueError(
            "FINDMY_BOOTSTRAP does not look right (it should start with 'ATT1.'). "
            "Copy it again from the Mac setup."
        )
    data = json.loads(zlib.decompress(base64.urlsafe_b64decode(text[len(BOOTSTRAP_PREFIX):])))
    if data.get("v") != 1:
        raise ValueError("Unsupported bootstrap version")
    return data


def state_key(bootstrap_text: str) -> bytes:
    material = "".join(bootstrap_text.split()).encode()
    return hashlib.sha256(b"airtag-tracker/state/v1\0" + material).digest()


def bootstrap_id(bootstrap_text: str) -> str:
    material = "".join(bootstrap_text.split()).encode()
    return hashlib.sha256(b"airtag-tracker/id/v1\0" + material).hexdigest()[:16]


def encrypt_state(state: dict, key: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    raw = zlib.compress(json.dumps(state, separators=(",", ":")).encode(), 9)
    return STATE_MAGIC + nonce + AESGCM(key).encrypt(nonce, raw, STATE_MAGIC)


def decrypt_state(blob: bytes, key: bytes) -> dict:
    if not blob.startswith(STATE_MAGIC):
        raise ValueError("bad state file")
    nonce, ct = blob[4:16], blob[16:]
    return json.loads(zlib.decompress(AESGCM(key).decrypt(nonce, ct, STATE_MAGIC)))


def derive_view_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=PBKDF2_ITERATIONS)
    return kdf.derive(password.encode("utf-8"))


def encrypt_for_page(payload: dict, password: str, salt: bytes) -> dict:
    key = derive_view_key(password, salt)
    iv = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(iv, json.dumps(payload, ensure_ascii=False).encode("utf-8"), None)
    return {
        "v": 1,
        "kdf": "PBKDF2-SHA256",
        "iter": PBKDF2_ITERATIONS,
        "salt": b64e(salt),
        "iv": b64e(iv),
        "ct": b64e(ct),
    }


def password_fingerprint(password: str, salt: bytes) -> str:
    # Lets us notice a changed VIEW_PASSWORD (and rotate the salt) without storing the password.
    return hashlib.sha256(salt + password.encode("utf-8")).hexdigest()[:16]


def merge_history(old: list, new: list, days: int) -> list:
    """Points are [unix_ts, lat, lon, accuracy_m]. Dedupe by timestamp, keep recent, sort."""
    cutoff = (now_utc() - timedelta(days=days)).timestamp()
    by_ts: dict[int, list] = {}
    for p in old + new:
        if p[0] >= cutoff:
            by_ts[int(p[0])] = p
    pts = [by_ts[t] for t in sorted(by_ts)]
    return pts[-MAX_POINTS_PER_TAG:]


# --------------------------------------------------------------------------- state


def load_state(data_dir: Path, bootstrap_text: str) -> tuple[dict, str]:
    """Return (state, how). Falls back to a fresh state built from the bootstrap."""
    bid = bootstrap_id(bootstrap_text)
    state_file = data_dir / "state.bin"
    if state_file.is_file():
        try:
            state = decrypt_state(state_file.read_bytes(), state_key(bootstrap_text))
            if state.get("bootstrap_id") == bid:
                return state, "restored"
            log.info("State belongs to a different setup, starting fresh from the bootstrap")
        except (InvalidTag, ValueError, zlib.error, json.JSONDecodeError):
            log.info("Previous state cannot be read with the current FINDMY_BOOTSTRAP, starting fresh")

    boot = decode_bootstrap(bootstrap_text)
    return {
        "bootstrap_id": bid,
        "account": boot["account"],
        "accessories": boot["accessories"],
        "history": {},
        "last_success": None,
        "view_salt": None,
        "view_fp": None,
    }, "bootstrap"


# --------------------------------------------------------------------------- fetch


async def fetch(state: dict, libs_path: Path, days: int) -> None:
    from findmy import AsyncAppleAccount, FindMyAccessory, LoginState

    account = AsyncAppleAccount.from_json(state["account"], anisette_libs_path=libs_path)
    try:
        if account.login_state != LoginState.LOGGED_IN:
            raise RuntimeError(
                f"Apple login is not active (state: {account.login_state.name}). "
                "Run the Mac setup again."
            )

        accessories = [FindMyAccessory.from_json(m) for m in state["accessories"]]
        results = await account.fetch_location_history(accessories)

        for acc, reports in results.items():
            acc_id = acc.identifier or acc.name or "unknown"
            new_points = [
                [
                    int(r.timestamp.timestamp()),
                    round(r.latitude, 6),
                    round(r.longitude, 6),
                    int(r.horizontal_accuracy),
                ]
                for r in reports
            ]
            log.info("%s: %d report(s) from Apple", acc.name, len(new_points))
            state["history"][acc_id] = merge_history(
                state["history"].get(acc_id, []), new_points, days
            )

        # Key alignment moves forward as reports arrive; persist it so future runs stay fast.
        state["accessories"] = [acc.to_json() for acc in accessories]
        state["last_success"] = now_utc().isoformat()
    finally:
        # Always persist the account (tokens may have been refreshed), even on failure.
        state["account"] = account.to_json()
        await account.close()


def build_payload(state: dict, error: str | None) -> dict:
    tags = []
    for m in state["accessories"]:
        acc_id = m.get("identifier") or m.get("name") or "unknown"
        hist = state["history"].get(acc_id, [])
        tags.append(
            {
                "id": acc_id,
                "name": m.get("name") or "AirTag",
                "model": m.get("model"),
                "history": hist,
            }
        )
    return {
        "v": 1,
        "generated": now_utc().isoformat(),
        "last_success": state.get("last_success"),
        "error": error,
        "tags": tags,
    }


# --------------------------------------------------------------------------- main


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("findmy").setLevel(logging.WARNING)

    bootstrap_text = os.environ.get("FINDMY_BOOTSTRAP", "").strip()
    password = os.environ.get("VIEW_PASSWORD", "")
    data_dir = Path(os.environ.get("DATA_DIR", "data"))
    out_dir = Path(os.environ.get("OUT_DIR", "out"))
    libs_path = Path(
        os.environ.get("LIBS_PATH", Path.home() / ".cache" / "airtag-tracker" / "libs.bin")
    )
    days = int(os.environ.get("HISTORY_DAYS", "14"))

    if not bootstrap_text:
        print("::error::Missing secret FINDMY_BOOTSTRAP. See README, step 3.")
        return 2
    if len(password) < MIN_PASSWORD_LEN:
        print(
            f"::error::Secret VIEW_PASSWORD is missing or too short "
            f"(at least {MIN_PASSWORD_LEN} characters). See README, step 2."
        )
        return 2

    out_dir.mkdir(parents=True, exist_ok=True)
    libs_path.parent.mkdir(parents=True, exist_ok=True)

    state, how = load_state(data_dir, bootstrap_text)
    log.info("State: %s, %d tag(s)", how, len(state["accessories"]))

    error = None
    try:
        asyncio.run(fetch(state, libs_path, days))
    except Exception as e:  # noqa: BLE001 - we want to report any failure on the page
        traceback.print_exc()
        error = f"{type(e).__name__}: {e}"
        print(f"::error::Fetching locations failed: {error}")

    # Page encryption salt: keep it stable so the browser can reuse its derived key,
    # but rotate it if the password or the iteration count changed (the browser notices
    # the new salt and asks for the password again).
    salt = b64d(state["view_salt"]) if state.get("view_salt") else None
    if (
        salt is None
        or state.get("view_fp") != password_fingerprint(password, salt)
        or state.get("view_iter") != PBKDF2_ITERATIONS
    ):
        salt = secrets.token_bytes(16)
        state["view_salt"] = b64e(salt)
        state["view_fp"] = password_fingerprint(password, salt)
        state["view_iter"] = PBKDF2_ITERATIONS

    envelope = encrypt_for_page(build_payload(state, error), password, salt)
    (out_dir / "locations.json").write_text(json.dumps(envelope))
    (out_dir / "state.bin").write_bytes(encrypt_state(state, state_key(bootstrap_text)))
    log.info("Wrote %s", out_dir.resolve())

    return 1 if error else 0


if __name__ == "__main__":
    sys.exit(main())
