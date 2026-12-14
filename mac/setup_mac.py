# /// script
# requires-python = ">=3.10,<3.14"
# dependencies = [
#   "FindMy==0.10.2",
#   # cryptography 49+ ships no wheels for Intel Macs (incl. macOS VMs) and would
#   # need a Rust compiler to build from source.
#   "cryptography>=42,<49",
# ]
# ///
"""
One-time setup, run on a Mac that is signed in to YOUR Apple ID.

What it does:
  1. Reads your AirTags' keys from this Mac's Find My data (macOS asks for the
     Mac login password - that is the keychain, it is expected).
  2. Signs in to your Apple ID (you'll get a 2FA code on your iPad / phone).
  3. Tests that it can actually fetch the location of each AirTag.
  4. Produces one long text ("bootstrap") that you paste into GitHub as the
     secret FINDMY_BOOTSTRAP. It is also copied to the clipboard.

Nothing is sent anywhere except to Apple. Run it with:
    curl -LsSf https://astral.sh/uv/install.sh | sh
    ~/.local/bin/uv run <URL or path of this file>
"""

from __future__ import annotations

import asyncio
import base64
import getpass
import json
import platform
import subprocess
import sys
import zlib
from datetime import datetime, timezone
from pathlib import Path

BOOTSTRAP_PREFIX = "ATT1."
WORK_DIR = Path.home() / ".airtag-tracker"
OUT_FILE = Path.home() / "Desktop" / "airtag-bootstrap.txt"


def say(msg: str = "") -> None:
    print(msg, flush=True)


def title(msg: str) -> None:
    say()
    say("=" * 64)
    say(f"  {msg}")
    say("=" * 64)


def ask(prompt: str) -> str:
    return input(f"{prompt} ").strip()


def fail(msg: str) -> None:
    say()
    say(f"ERROR: {msg}")
    sys.exit(1)


# --------------------------------------------------------------------------- step 1


def read_accessories():
    from findmy.plist import list_accessories

    search_path = Path.home() / "Library" / "com.apple.icloud.searchpartyd"
    try:
        has_items = any((search_path / "OwnedBeacons").iterdir())
    except PermissionError:
        fail(
            "macOS blocked access to the Find My data.\n"
            "  Go to System Settings > Privacy & Security > Full Disk Access,\n"
            "  turn ON 'Terminal', then quit Terminal (Cmd+Q), open it and run again."
        )
    except OSError:
        has_items = False
    if not has_items:
        fail(
            "No Find My items were found on this Mac.\n"
            "  - Make sure this Mac (this user account) is signed in to YOUR Apple ID\n"
            "    (System Settings > Apple ID) with 'Find My' enabled in iCloud.\n"
            "  - Open the Find My app, go to the 'Items' tab and wait until your\n"
            "    AirTags appear on the map. Then run this script again."
        )

    say("macOS will now ask for this Mac's login password (usually twice).")
    say("Type it and click 'Allow' (or 'Always Allow'). This unlocks the AirTag keys.")
    try:
        accs = list_accessories()
    except Exception as e:  # noqa: BLE001
        fail(
            f"Could not read the Find My keys: {e}\n"
            "  If you clicked 'Deny' on the password window, run the script again and allow it.\n"
            "  If Terminal has no access to the files, go to System Settings > Privacy & Security >\n"
            "  Full Disk Access, enable 'Terminal', quit Terminal and try again."
        )
    if not accs:
        fail("Find My data was found, but it contains no items. Open Find My > Items and wait.")
    return accs


def choose_accessories(accs):
    title("Step 2/4 - Choose which items to track")
    for i, a in enumerate(accs, 1):
        say(f"  {i}. {a.name or '(no name)'}   [{a.model or 'unknown model'}]")
    say()
    say("Press Enter to track ALL of them, or type numbers separated by commas (e.g. 1,3).")
    while True:
        ans = ask(">")
        if not ans:
            return accs
        try:
            idx = sorted({int(x) for x in ans.replace(" ", "").split(",") if x})
            if idx and all(1 <= i <= len(accs) for i in idx):
                return [accs[i - 1] for i in idx]
        except ValueError:
            pass
        say("Please type valid numbers from the list, e.g. 1,2 - or just press Enter.")


# --------------------------------------------------------------------------- step 3


async def login():
    from findmy import (
        AsyncAppleAccount,
        LocalAnisetteProvider,
        LoginState,
        SmsSecondFactorMethod,
        TrustedDeviceSecondFactorMethod,
    )

    title("Step 3/4 - Sign in to your Apple ID")
    say("This is the same Apple ID your iPad uses for Find My.")
    say("Your password is stored only inside the encrypted GitHub secret, so the")
    say("tracker can renew its Apple session by itself.")
    say()

    WORK_DIR.mkdir(exist_ok=True)
    anisette = LocalAnisetteProvider(libs_path=WORK_DIR / "libs.bin")
    account = AsyncAppleAccount(anisette=anisette)

    for attempt in range(3):
        email = ask("Apple ID (email):")
        password = getpass.getpass("Apple ID password (typing is hidden): ")
        try:
            state = await account.login(email, password)
            break
        except Exception as e:  # noqa: BLE001
            say(f"Sign-in failed: {e}")
            if attempt == 2:
                await account.close()
                fail("Could not sign in. Check the Apple ID and password and run again.")
            say("Let's try again.")

    if state == LoginState.REQUIRE_2FA:
        methods = await account.get_2fa_methods()
        if not methods:
            await account.close()
            fail("Apple asked for 2FA but offered no method. Try again in a few minutes.")
        say()
        say("Apple needs a verification code. Where should it be sent?")
        for i, m in enumerate(methods, 1):
            if isinstance(m, TrustedDeviceSecondFactorMethod):
                say(f"  {i}. A popup on your Apple devices (iPad / iPhone / this Mac)")
            elif isinstance(m, SmsSecondFactorMethod):
                say(f"  {i}. SMS to {m.phone_number}")
        choice = 1
        if len(methods) > 1:
            while True:
                a = ask(f"Choose 1-{len(methods)} [1]:") or "1"
                if a.isdigit() and 1 <= int(a) <= len(methods):
                    choice = int(a)
                    break
        method = methods[choice - 1]
        await method.request()
        say("If a popup appears on your iPad, tap 'Allow' to see the code.")
        for attempt in range(3):
            code = ask("Enter the 6-digit code:").replace(" ", "")
            try:
                state = await method.submit(code)
                if state == LoginState.LOGGED_IN:
                    break
            except Exception as e:  # noqa: BLE001
                say(f"Code not accepted: {e}")
        if state != LoginState.LOGGED_IN:
            await account.close()
            fail("Verification failed. Run the script again.")

    if state != LoginState.LOGGED_IN:
        await account.close()
        fail(f"Unexpected sign-in state: {state}. Run the script again.")

    say(f"Signed in as {account.account_name}.")
    return account


# --------------------------------------------------------------------------- step 4


async def test_and_export(account, accs) -> str:
    title("Step 4/4 - Testing: fetching the location of each item from Apple")
    say("(this can take up to a minute)")
    try:
        results = await account.fetch_location(accs)
    except Exception as e:  # noqa: BLE001
        say(f"Warning: the test fetch failed: {e}")
        say("The setup will still be saved; GitHub will try again every 15 minutes.")
        results = {}

    for acc in accs:
        r = results.get(acc)
        if r is None:
            say(f"  - {acc.name}: no recent report (normal if it hasn't moved near other")
            say("    Apple devices in the last 7 days, or if it's right next to your iPad)")
        else:
            when = r.timestamp.astimezone().strftime("%d/%m %H:%M")
            say(f"  - {acc.name}: {r.latitude:.5f}, {r.longitude:.5f}  (at {when})")

    bootstrap = {
        "v": 1,
        "created": datetime.now(tz=timezone.utc).isoformat(),
        "account": account.to_json(),
        "accessories": [a.to_json() for a in accs],
    }
    await account.close()
    raw = zlib.compress(json.dumps(bootstrap, separators=(",", ":")).encode(), 9)
    return BOOTSTRAP_PREFIX + base64.urlsafe_b64encode(raw).decode()


# --------------------------------------------------------------------------- main


async def amain() -> None:
    if platform.system() != "Darwin":
        fail("This script must run on a Mac (it reads the Mac's Find My data).")

    title("AirTag Tracker - one-time Mac setup")
    title("Step 1/4 - Reading your AirTag keys from this Mac")
    accs = read_accessories()
    say(f"Found {len(accs)} item(s).")

    accs = choose_accessories(accs)
    account = await login()
    text = await test_and_export(account, accs)

    if len(text) > 45_000:
        fail("The result is too large for a GitHub secret. Choose fewer items and run again.")

    OUT_FILE.write_text(text + "\n")
    copied = False
    try:
        subprocess.run(["pbcopy"], input=text.encode(), check=True)
        copied = True
    except Exception:  # noqa: BLE001
        pass

    title("Done!")
    if copied:
        say("The setup text was COPIED TO THE CLIPBOARD.")
    say(f"It was also saved to: {OUT_FILE}")
    say()
    say("Now, in your GitHub repository:")
    say("  Settings > Secrets and variables > Actions > New repository secret")
    say("  Name:   FINDMY_BOOTSTRAP")
    say("  Secret: paste (Cmd+V)")
    say()
    say("IMPORTANT: this text gives access to your AirTags' locations and contains")
    say("your Apple ID login. After pasting it into GitHub, DELETE the file from the")
    say("Desktop and empty the Trash. If this is not your Mac, sign out of your")
    say("Apple ID on it afterwards.")


def main() -> None:
    try:
        asyncio.run(amain())
    except KeyboardInterrupt:
        say("\nCancelled.")
        sys.exit(130)


if __name__ == "__main__":
    main()
