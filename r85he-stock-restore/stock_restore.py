#!/usr/bin/env python3
"""R85HE Stock Restore - one job: put exact stock firmware back.

For Attack Shark R85HE keyboards (device ID 3123) that are dark,
stuck after an interrupted firmware update, or just need to go
back to factory firmware. No SignalRGB, no custom firmware,
no options to get wrong.

Double-click R85HE-Stock-Restore.bat (single file), or run:
    python stock_restore.py
    python stock_restore.py --mock        (simulation, sends nothing)
    python stock_restore.py --mock-dfu    (simulate DFU-stuck board)

Safety gates (reused from the audited R85HE flasher):
- restore image is SHA-256 pinned and shape-validated before
  any device contact;
- normal mode: dev_id must read 3123 before you are asked to
  type "yes", and is re-checked before the bootloader is entered;
- DFU mode (3151:502A): identity cannot be checked, so you are
  told to unplug/replug first and only continue on your own R85HE;
- transfer pacing is 5 ms/DATA + settle delays (~15 s total).
  The bootloader has a single receive buffer and no flow
  control - faster silently loses frames. Slower is correct.
- bootloader region is never written; an interrupted restore
  leaves the board in DFU, recoverable by running this again.
"""
import argparse
import hashlib
import os
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from restore_core import device as dev_mod      # noqa: E402
from restore_core import flasher                # noqa: E402
from restore_core import protocol as proto      # noqa: E402

IMAGE_PATH = os.path.join(ROOT, "firmware", "r85he-restore-dfu.bin")
RESTORE_SHA256 = proto.KNOWN_HASHES["restore"]

BANNER = """\
============================================================
  R85HE Stock Restore
  Puts the exact factory firmware back on an Attack Shark
  R85HE (device ID 3123). Nothing else - no custom firmware.
============================================================
Before you start:
  * Keyboard plugged in with its USB cable (wired, not wireless)
  * Close GearHub, SignalRGB and the IoT driver
  * Only ONE keyboard like this plugged in
  * Your settings (profiles, actuation, lighting) will reset -
    plan to set them again in GearHub. Hall calibration is kept.
  * It takes about 15 seconds. Do not unplug mid-restore.
"""

WARNINGS = (
    "This flashes the exact stock firmware image\n"
    f"  sha256 {RESTORE_SHA256}\n"
    "Settings reset (calibration kept). Bootloader is never "
    "written,\nso an interrupted restore is recoverable by "
    "running this again.")


def load_restore_image(path=IMAGE_PATH):
    """Pinned-hash + shape validation BEFORE any device contact."""
    try:
        with open(path, "rb") as fh:
            image = fh.read()
    except OSError as exc:
        raise ValueError(
            "The stock firmware file is missing from this "
            f"download ({exc}). Re-download the whole file and "
            "try again. Nothing was sent to the keyboard.")
    digest = hashlib.sha256(image).hexdigest()
    if digest != RESTORE_SHA256:
        raise ValueError(
            "The stock firmware file does not match the "
            "known-good copy (corrupted or swapped download), "
            "so it will not be flashed. Re-download and try "
            "again. Nothing was sent to the keyboard.")
    proto.validate_image(image)
    return image


def dfu_present(device):
    """True if a 3151:502A DFU board is enumerated."""
    if getattr(device, "mock", False) is True:
        return bool(getattr(device, "in_dfu", False))
    hid = getattr(device, "_hid", None)
    if hid is None:
        return False
    try:
        devices = hid.enumerate(proto.VID, proto.PID_DFU)
    except (Exception, SystemExit):
        return False
    return type(devices) in (list, tuple) and len(devices) > 0


def classify(device):
    """-> (state, info) state: normal | dfu | wrong | notfound"""
    info = device.detect()
    if info.found and info.dev_id == proto.DEV_ID:
        return "normal", info
    if info.found:
        return "wrong", info
    if dfu_present(device):
        return "dfu", info
    return "notfound", info


def run_restore(device, ask=input, log=print, image=None):
    """Whole flow, testable with MockDevice + scripted ask().

    ask(prompt) -> str. Returns (ok: bool, headline: str).
    Flashing only happens after the user types exactly "yes"
    (the flasher re-verifies dev_id / opens DFU before that
    confirmation callback is invoked... see note in code).
    """
    if image is None:
        image = load_restore_image()
    log(BANNER)
    state, info = classify(device)

    if state == "wrong":
        headline = (f"Found a device, but it is not the R85HE "
                    f"(dev_id {info.dev_id}, need {proto.DEV_ID}). "
                    "Nothing was sent to it. This tool is only "
                    "for the Attack Shark R85HE, device ID 3123.")
        log(headline)
        return False, headline

    if state == "notfound":
        headline = ("No R85HE found. Plug it in with its USB "
                    "cable, make sure it is awake, close "
                    "GearHub/SignalRGB/IoT, unplug any second "
                    "similar keyboard, then run this again. If "
                    "the keyboard is completely dark after an "
                    "interrupted update, unplug it, wait 5 "
                    "seconds, plug it back in, and run this "
                    "again - it should show up in recovery mode.")
        log(headline)
        return False, headline

    dfu_only = False
    if state == "dfu":
        dfu_only = True
        log("Found the keyboard in recovery (DFU) mode "
            "(3151:502A). That usually means an earlier "
            "firmware update was interrupted. It is NOT a "
            "brick - the bootloader is still alive.\n"
            "\n"
            "First: unplug the keyboard, wait 5 seconds, and "
            "plug it back in. It stays in recovery mode and "
            "clears cleanly. (Skipping this can make the "
            "restore fail.)\n"
            "Note: in recovery mode the keyboard's identity "
            "cannot be checked, so only continue if this is "
            "your own R85HE and it is the only such keyboard "
            "plugged in.")
        ask("Press Enter once you have unplugged and replugged "
            "it (or Ctrl-C to stop)... ")
        # Re-check after replug; board must still be in DFU.
        state2, _ = classify(device)
        if state2 == "normal":
            dfu_only = False
            log("It came back in normal mode - continuing as a "
                "normal restore (identity will be checked).")
        elif state2 != "dfu":
            headline = ("The keyboard is no longer showing in "
                        "recovery mode. Unplug/replug it and run "
                        "this again. Nothing was sent.")
            log(headline)
            return False, headline
    else:
        log(f"Found your R85HE (dev_id {proto.DEV_ID}) in "
            "normal mode.")

    log("\n" + WARNINGS)

    # The flasher calls confirm() only AFTER its own gates:
    # normal mode = dev_id 3123 read (and re-read) first;
    # DFU mode = exactly-one DFU board opened first.
    def confirm():
        answer = ask('\nType yes and press Enter to restore '
                     'stock firmware (anything else cancels): ')
        return answer.strip() == "yes"

    def progress(done, total):
        if done == total or done % 224 == 0:
            log(f"  sending firmware... {done}/{total} frames")

    try:
        ok = flasher.flash_image(
            device, image, kind="restore", confirm=confirm,
            progress=progress, log=log, dfu_only=dfu_only,
            allow_unknown=False)
    except (Exception, SystemExit) as exc:
        ok = False
        log(f"Restore stopped: {proto.sanitize_text(exc)}")

    if not ok:
        headline = ("The restore did not confirm OK - do not "
                    "panic and do not open the keyboard. "
                    "Unplug it, wait 5 seconds, replug, and "
                    "run this tool again: if it is in recovery "
                    "mode it will say so and retry safely; if "
                    "it already came back normally, it will "
                    "find it in normal mode. The bootloader is "
                    "never written, so this is recoverable "
                    "over USB.")
        log("\n" + headline)
        return False, headline

    # Verify: board must answer in normal mode as dev_id 3123.
    state3, info3 = classify(device)
    if state3 == "normal":
        headline = ("SUCCESS - exact stock firmware restored "
                    "and verified (normal mode, dev_id 3123). "
                    "Your keyboard should type and light up "
                    "again. Re-do your profiles/actuation/"
                    "lighting in GearHub when ready.")
        log("\n" + headline)
        return True, headline

    headline = ("The firmware was sent and the bootloader "
                "confirmed it, but the keyboard has not "
                "answered in normal mode yet. Unplug it, wait "
                "5 seconds, replug, and run this tool again - "
                "if it finds the keyboard normally, you are "
                "done; if it finds recovery mode, let it "
                "restore once more. Do not open the keyboard.")
    log("\n" + headline)
    return False, headline


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Restore exact stock firmware to an "
                    "Attack Shark R85HE (dev_id 3123).")
    ap.add_argument("--mock", action="store_true",
                    help="simulation only - sends nothing")
    ap.add_argument("--mock-dfu", action="store_true",
                    help="simulate a DFU-stuck board")
    ap.add_argument("--mock-wrong", action="store_true",
                    help="simulate a wrong-dev_id board")
    args = ap.parse_args(argv)

    try:
        image = load_restore_image()
    except ValueError as exc:
        print(exc)
        return 2

    if args.mock_wrong:
        device = dev_mod.MockDevice(dev_id=9999)
    elif args.mock_dfu:
        device = dev_mod.MockDevice(start_in_dfu=True)
    elif args.mock:
        device = dev_mod.MockDevice()
    else:
        try:
            device = dev_mod.HidDevice()
        except RuntimeError as exc:
            print(f"Cannot talk to the keyboard: {exc}\n"
                  "Install the connection software with:\n"
                  "    pip install hidapi\n"
                  "then run this again. (The single-file .bat "
                  "does this for you.)")
            return 2

    try:
        ok, _ = run_restore(device, image=image)
    except KeyboardInterrupt:
        print("\nStopped. Nothing was sent unless the sending "
              "step had already started; if it had, unplug/"
              "replug and run this again to recover.")
        return 130
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
