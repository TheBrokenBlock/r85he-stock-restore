"""Flash / restore / DFU-recovery service with the audited safety
gates (ported from r85he-loader/tools/flasher.py, AUDIT.md):

1. Image must be exactly 0x23000 bytes with the AT32F405 chip-ID
   header and sane app vectors - validated BEFORE any device contact.
2. Dev_id is read (read-only GET_INFOR) and verified == 3123 BEFORE
   the typed confirmation and long before ISP_PREPARE /
   ENTER_BOOTLOADER. Wrong board = abort, nothing else sent.
3. The HID interface is selected by vendor usage page (device.py);
   the app refuses to guess among VID:PID interfaces.
4. DFU recovery (dfu_only=True): a board stuck in DFU (502A) after an
   interrupted flash is reflashed after an unplug/replug (mailbox
   keeps DFU, app region re-erases; a mid-DATA board would swallow
   the recovery START as DATA). Dev_id cannot be
   verified in DFU and the log says so; typed confirmation still
   required. This is the first recovery path - reflash over USB,
   no case opening.
5. Bootloader ACK is polled with a timeout; transfer errors print
   the DFU-recovery path; dev_id is re-checked after the flash.

Pass-B host-audit additions:
- Pinned-hash gate: shape validation alone accepts a same-shape
  sibling-board image, so by default the image hash must match the
  pinned audited hash for `kind` (loader / loader-stream / restore
  are not interchangeable). Anything else needs the caller's
  explicit allow_unknown=True, which the CLI/GUI only pass after a
  separate user-facing override. This also neutralises a tampered
  images.json or a swapped/corrupted bundled .bin.
- confirm is mandatory and must return exactly True; a missing or
  truthy-but-not-True confirmation never flashes.
- dev_id is re-read immediately before ENTER_BOOTLOADER (the board
  could have been unplugged/swapped while the user typed), and a
  second board already sitting in DFU aborts the flash before the
  config erase, instead of making the post-ENTER DFU open ambiguous.
- DFU recovery opens the DFU device (proving exactly one is
  present) before asking for confirmation.
- ACK must echo COMPLETE and carry this image's checksum; a stale
  ACK, wrong-phase ACK, short report, or the device disappearing
  during the ACK wait cannot be read as success, and the message
  tells the user to check Detect before reflashing (the board may
  already have reset into the new app).
- Frames/checksum are built before entering the bootloader, and a
  failing progress callback cannot interrupt the transfer.
"""
import hashlib
import math
import time

# DFU pacing (2026-12-28 incident, AUDIT.md): the resident
# bootloader has ONE 64 B receive buffer, no queue, no flow
# control and no per-DATA ACK - the EP0 callback overwrites an
# unconsumed frame silently and the dispatcher handles one
# frame per pass, while a DATA chunk costs 64 byte-programs +
# readback. The old 1 ms/frame pacing lost ~1 DATA frame, so
# COMPLETE was consumed as the 2240th DATA chunk and no ACK
# ever came (board stayed in DFU, image-independent). Upstream
# ry5088-flasher uses 30 ms after START, 2 ms after DATA,
# 30 ms before COMPLETE, 60 ms after COMPLETE; we keep those
# settles and use a safer 5 ms after DATA for this board
# (2240 x 5 ms = 11.2 s total, ~15 s with settles; the ~4 s
# data-mode inactivity timer resets per chunk, so this is
# well inside it). This module is the SINGLE source of DFU
# pacing - the transport must not add its own per-frame sleep.
START_SETTLE_S = 0.030   # after probe ACK, dummy, real START ACK
DATA_FRAME_DELAY_S = 0.005  # after every DATA frame
PRE_COMPLETE_S = 0.030   # after last DATA, before COMPLETE
POST_COMPLETE_S = 0.060  # after COMPLETE, before first ACK poll

from . import protocol as p


class FlashAborted(RuntimeError):
    pass


def image_info(image):
    size = p._byte_len(image)
    if size is None or size > p.APP_REGION_SIZE:
        # Pass 15: refuse before copying a huge duck image.
        raise ValueError("firmware image must be bytes")
    image = bytes(image)
    digest = hashlib.sha256(image).hexdigest()
    return {
        "size": len(image),
        "sha256": digest,
        "known": [name for name, h in p.KNOWN_HASHES.items()
                  if h == digest],
    }


def _read_dev_id(device):
    """Read dev_id with a few retries. A stale reply to another
    packet is rejected by parse_dev_id's opcode check; retrying
    gives the real GET_INFOR reply a chance to land instead of
    aborting (or worse, trusting the stale bytes)."""
    last_exc = None
    for _ in range(3):
        try:
            dev_id = p.parse_dev_id(device.send_recv(p.dev_id_packet()))
        except (Exception, SystemExit) as exc:  # device gone / short read
            # Pass 9: SystemExit(0) from a device object read
            # as a successful process exit with nothing sent.
            last_exc = exc
            continue
        if dev_id is not None:
            return dev_id
    if last_exc is not None:
        raise FlashAborted(
            f"Could not read the keyboard's dev_id "
            f"({p.sanitize_text(last_exc)}). "
            "Nothing was sent except the read-only dev_id check. "
            "Check the USB cable, close GearHub/SignalRGB/IoT, and "
            "try Detect. If a flash was interrupted and the board "
            "is stuck in DFU (3151:502A), unplug/replug it "
            "(stays in DFU, re-erases) and use DFU recovery "
            "(--dfu-only).") from last_exc
    return None


def _check_no_dfu(device):
    # Pass 10: getattr itself could raise SystemExit(0) from a
    # duck device property, outside the old try - process success
    # before any erase check ran.
    try:
        check = getattr(device, "check_no_dfu_present", None)
    except (Exception, SystemExit) as exc:
        raise FlashAborted(p.sanitize_text(exc)) from exc
    if not callable(check):
        raise FlashAborted(
            "Device object has no second-DFU check - "
            "refusing before any erase.")
    try:
        # Pass 15: return value was ignored - a duck returning
        # False (second DFU board present) flashed anyway.
        if check() is not True:
            raise FlashAborted(
                "Another board is already in DFU mode - "
                "unplug it before flashing.")
    except FlashAborted:
        raise
    except (Exception, SystemExit) as exc:
        raise FlashAborted(p.sanitize_text(exc)) from exc


def flash_image(device, image, kind="loader", confirm=None,
                progress=None, log=lambda *a: None, dfu_only=False,
                ack_timeout=5.0, ack_poll_interval=0.05,
                frame_delay=None, allow_unknown=False, sleep=None):
    """Flash `image` to device. confirm() must return exactly True
    to proceed and is called only AFTER the read-only dev_id check
    (or, in dfu_only recovery, after the DFU device is open and the
    cannot-verify warning is logged). progress(done, total) is
    called as frames go out. Returns True only on a bootloader ACK
    that echoes COMPLETE with this image's checksum."""
    if not callable(confirm):
        raise FlashAborted(
            "No confirmation callback - refusing to flash. A typed "
            "confirmation is mandatory.")
    def _timing(v, hi, strict):
        # bool is an int subclass: frame_delay=True used to mean
        # a 1-second sleep per frame (pass 4). Strings raised a
        # bare TypeError from math.isfinite. Pass 5 caps: a huge
        # frame_delay stalls mid-DATA until the bootloader timer
        # resets the board, then keeps sending into command mode
        # for hours; a huge ack_poll_interval slept straight
        # past the ack deadline.
        # Pass 16: bound before isfinite (huge int Overflow).
        return type(v) in (int, float) and -1 <= v <= hi \
            and math.isfinite(v) \
            and (v > 0 if strict else v >= 0)
    if not _timing(ack_timeout, 30.0, True) \
            or not _timing(ack_poll_interval, 5.0, True) \
            or (frame_delay is not None
                and not _timing(frame_delay, 1.0, False)):
        raise ValueError("ack_timeout must be finite, > 0 and "
                         "<= 30 s; ack_poll_interval finite, > 0 "
                         "and <= 5 s; frame_delay finite, >= 0 "
                         "and <= 1 s")
    if sleep is not None and not callable(sleep):
        raise ValueError("sleep must be callable or None")
    # frame_delay=None = audited DATA pacing; an explicit value
    # overrides only the per-DATA delay (tests/simulation).
    data_delay = DATA_FRAME_DELAY_S if frame_delay is None \
        else frame_delay
    if sleep is None:
        # Mocks process instantly; pacing exists for the real
        # single-buffer bootloader. Explicit sleep always wins.
        sleep = (lambda s: None) \
            if getattr(device, "mock", False) is True \
            else time.sleep
    if allow_unknown is not True and allow_unknown is not False:
        raise ValueError("allow_unknown must be True or False")
    if dfu_only is not True and dfu_only is not False:
        raise ValueError("dfu_only must be True or False")
    _log = log
    def log(*a):  # a broken log sink must not interrupt a transfer
        try:
            _log(*[p.sanitize_text(x) if isinstance(x, str)
                   else x for x in a])  # pass 15 exc spoofing
        except (Exception, SystemExit):
            pass
    if type(kind) is not str or kind not in p.KNOWN_HASHES:
        # Pass 3: a typo'd kind + allow_unknown used to flash an
        # unknown image under a meaningless label/phrase.
        # Pass 8: exact str (unhashable str subclass raised
        # TypeError) and no repr of untrusted kind (escapes).
        raise FlashAborted(
            "Unknown image kind - refusing before any "
            "device contact.")
    if isinstance(image, (bytearray, memoryview)) \
            and p._byte_len(image) == p.APP_REGION_SIZE:
        image = bytes(image)  # pass 15: no huge pre-copy
    # Gate 1: exact image validation before ANY device contact.
    p.validate_image(image)
    info = image_info(image)
    log(f"Image: {info['size']} bytes, sha256 {info['sha256']}")
    expected = p.KNOWN_HASHES.get(kind)
    known = info["known"][0] if info["known"] else None
    if expected is not None and info["sha256"] == expected:
        log(f"This matches the known-good audited {kind} image.")
    elif known:
        # Pass 2: a known image of the WRONG kind is refused even
        # with allow_unknown - the override is for truly unknown
        # images, and flashing e.g. loader under the RESTORE
        # confirmation phrase would make the typed phrase lie.
        raise FlashAborted(
            f"This is the audited {known} image, not the {kind} "
            "image this action expects. Refusing before any "
            "device contact - pick the matching action/image.")
    elif not allow_unknown:
        raise FlashAborted(
            "This image does not match any known-good audited hash "
            "(loader / loader-stream / restore). It could be a "
            "corrupted download or firmware for a different board "
            "with the same chip. Refusing before any device "
            "contact. (An explicit unknown-image override exists "
            "for deliberate experiments only.)")
    else:
        log("WARNING: unknown image hash, flashing only because an "
            "explicit unknown-image override was given. This is "
            "not one of the audited images.")
    # Build every frame + the checksum now, before anything can
    # erase: no host-side failure may strand the board in DFU.
    frames = list(p.dfu_frames(image))
    expected_cksum = p.transfer_checksum(image)

    if dfu_only:
        # Recovery path: board already in DFU, identity unverifiable.
        # Open it first so "exactly one DFU board" is proven before
        # the user is asked to confirm.
        log("DFU-ONLY RECOVERY: dev_id cannot be verified in DFU mode. "
            "Only continue if this is your own R85HE stuck in DFU "
            "after an interrupted flash. If the previous transfer "
            "was interrupted mid-way, unplug/replug the keyboard "
            "first (it stays in DFU and the app region re-erases "
            "clean), then run this recovery - reflashing over a "
            "half-written app without that erase can fail.")
        try:
            # Pass 15: exact True required (return was ignored).
            if device.open_dfu_only() is not True:
                raise FlashAborted(
                    "Could not open the board in DFU mode - "
                    "nothing was erased.")
        except FlashAborted:
            raise
        except (Exception, SystemExit) as exc:
            raise FlashAborted(p.sanitize_text(exc)) from exc
    else:
        # Gate 2: read-only identity check FIRST, before confirmation
        # and before anything that can erase.
        dev_id = _read_dev_id(device)
        log(f"Keyboard dev_id: {dev_id} (need {p.DEV_ID})")
        if dev_id != p.DEV_ID:
            raise FlashAborted(
                f"Wrong board (dev_id {dev_id}, need {p.DEV_ID}). "
                "Aborting - nothing was sent except the read-only "
                "dev_id check. If the board is stuck in DFU after an "
                "interrupted flash, unplug/replug it (stays in "
                "DFU, re-erases) and use DFU recovery "
                "(--dfu-only).")
        # A second board already in DFU would make the post-ENTER
        # DFU open ambiguous - abort now, before the config erase.
        # Pass 8: a device object without the second-DFU check
        # silently skipped a safety gate; require it.
        _check_no_dfu(device)  # pass 10

    # Gate 3: typed confirmation, consequences stated by the caller.
    def _close_quietly():
        # Pass 7: a failing close() masked Ctrl-C / cancel.
        if dfu_only:
            try:
                device.close()
            except (Exception, SystemExit):
                pass
    try:
        confirmed = confirm()
    except KeyboardInterrupt:
        # Pass 6: Ctrl-C at the confirm prompt left the DFU
        # handle open (the Exception path below closes it).
        _close_quietly()
        raise
    except (Exception, SystemExit) as exc:
        # Pass 9: confirm raising SystemExit(0) propagated as
        # a clean process exit (false success, DFU handle
        # left open). It is an interrupted confirmation.
        _close_quietly()
        raise FlashAborted(
            "Confirmation was interrupted - nothing was flashed."
        ) from exc
    if confirmed is not True:
        _close_quietly()
        raise FlashAborted(
            "Cancelled - nothing was sent except the read-only "
            "dev_id check." if not dfu_only else
            "Cancelled - nothing was sent to the keyboard.")

    if not dfu_only:
        # Re-verify identity immediately before the erase: the
        # board may have been unplugged or swapped while the user
        # was reading/typing the confirmation.
        dev_id = _read_dev_id(device)
        if dev_id != p.DEV_ID:
            raise FlashAborted(
                f"dev_id changed to {dev_id} before entering the "
                "bootloader (board unplugged or swapped?). "
                "Aborting - nothing was erased.")
        # Pass 8: a device object without the second-DFU check
        # silently skipped a safety gate; require it.
        _check_no_dfu(device)  # pass 10
        log("Entering bootloader. This erases the config header page "
            "+ 0x33800-0x37800 (plan to re-set profiles/actuation/"
            "lighting in GearHub; keymap/macro/actuation pages are "
            "not in the audited erase list, but the header reset "
            "may still drop settings. Hall calibration at 0x32000 "
            "is preserved) and the app region auto-erases. The "
            "bootloader is never written.")
        try:
            if device.enter_bootloader() is not True:
                # Pass 16: False may arrive after ISP/ENTER
                # was sent - do not claim nothing was erased.
                raise FlashAborted(
                    "The board did not confirm DFU entry. "
                    "Run Detect: normal mode = nothing "
                    "flashed; DFU (3151:502A) = unplug/replug "
                    "and use DFU recovery (--dfu-only).")
        except FlashAborted:
            raise
        except (Exception, SystemExit) as exc:
            raise FlashAborted(
                f"{p.sanitize_text(exc)} Board may or may not have reset into DFU. "
                "Run Detect first: if it shows the keyboard in "
                "normal mode, nothing was flashed; if it is stuck "
                "in DFU (3151:502A), recover with the DFU recovery "
                "reflash (--dfu-only). Do not open the keyboard."
            ) from exc

    # Probe START (chunk_count=1) + ACK poll, one 0xFF dummy
    # chunk, then the real START + ACK poll, all before DATA
    # (pass 2, bootloader disassembly): DATA is positional with
    # a single receive buffer, so DATA sent before START is
    # processed overwrites it and the whole transfer is ignored.
    # The probe count (1, never a real 2240) defeats the stale
    # START ACK an interrupted transfer leaves in the reply
    # buffer: still expecting DATA -> probe swallowed as DATA,
    # no count-1 ACK, abort here and leave the clean recovery
    # (unplug/replug, stays in DFU and re-erases). The 0xFF
    # dummy changes no flash byte (AND identity), BUT pass 3
    # re-derivation: START does not clear the bootloader
    # readback-error count, so dummy-over-non-erased-flash
    # (retry without replug after a completed/unread transfer)
    # poisons that count and the transfer fails ACK 0xAA -
    # then the ACK-read reset re-erases and a retry succeeds.
    # No false success, no brick; replug-first avoids it.
    chunks = len(frames) - 2
    def _start_ack(want):
        deadline = time.monotonic() + ack_timeout
        while True:
            try:
                ack = device.dfu_recv()
            except (Exception, SystemExit) as exc:
                log(f"Keyboard disappeared while waiting for the "
                    f"START ACK ({exc}). Run Detect: if it finds "
                    "dev_id 3123 in normal mode, nothing was "
                    "flashed. If the board is stuck in DFU "
                    "(3151:502A), unplug/replug it and use DFU "
                    "recovery (--dfu-only).")
                return False
            # Pass 7: dict ack raised KeyError, not a poll miss.
            if p._byte_len(ack) is not None \
                    and p._byte_len(ack) <= 1024:
                ack = bytes(ack)
                if len(ack) >= 4 and ack[0] == 0xAB \
                        and ack[1] == 0xC0 \
                        and int.from_bytes(ack[2:4], "little") == want:
                    return True
            if time.monotonic() >= deadline:
                log("No START ACK from the bootloader - the board "
                    "may still be expecting DATA from an "
                    "interrupted transfer (START is swallowed as "
                    "DATA then), or it is not really in DFU. "
                    "Unplug/replug it (mailbox keeps it in DFU "
                    "and the app region re-erases), then re-run "
                    "DFU recovery (--dfu-only). Nothing else was "
                    "sent.")
                return False
            time.sleep(min(ack_poll_interval,
                           max(0.0, deadline - time.monotonic())))
    probe = bytes([0xBA, 0xC0, 1, 0, 64, 0, 0]) + bytes(57)
    def _send(frame):
        if device.dfu_send(frame) is False:
            raise IOError('DFU send reported failure')
    try:
        _send(probe)
        if not _start_ack(1):
            return False
        sleep(START_SETTLE_S)
        _send(b"\xff" * 64)  # dummy chunk
        sleep(START_SETTLE_S)
        _send(frames[0])  # real START
        if not _start_ack(chunks):
            return False
        sleep(START_SETTLE_S)
    except (Exception, SystemExit) as exc:
        # Pass 9: dfu_send raising SystemExit(0) mid-transfer
        # exited the process as success over a half-written app.
        raise FlashAborted(
            f"Transfer interrupted at START: {p.sanitize_text(exc)}. The board "
            "should still be in DFU (mailbox set, bootloader "
            "resident) - that is expected, not a brick. "
            "Unplug/replug it (stays in DFU, app region "
            "re-erases), then re-run with DFU recovery "
            "(--dfu-only). Do not open the keyboard.") from exc
    try:
        # DATA frames only here; COMPLETE is sent separately
        # after the pre-COMPLETE settle (see pacing constants).
        for i, frame in enumerate(frames[1:-1], start=1):
            _send(frame)
            sleep(PRE_COMPLETE_S if i == len(frames) - 2
                  else data_delay)
            if progress is not None and (i % 50 == 0 or i == len(frames) - 2):  # pass 10: no truthiness call
                try:
                    progress(i + 1, len(frames))
                except (Exception, SystemExit):
                    pass  # a UI bug must not interrupt the transfer
        _send(frames[-1])  # COMPLETE
        sleep(POST_COMPLETE_S)
        if progress is not None:
            try:
                progress(len(frames), len(frames))
            except (Exception, SystemExit):
                pass
    except (Exception, SystemExit) as exc:
        raise FlashAborted(
            f"Transfer interrupted: {p.sanitize_text(exc)}. The board should still be "
            "in DFU (mailbox set, bootloader resident) - that is "
            "expected, not a brick. Unplug/replug it (stays in "
            "DFU, app region re-erases), then re-run with DFU "
            "recovery (--dfu-only) to reflash. Do not open the "
            "keyboard."
        ) from exc

    # Gate 4: poll for the bootloader ACK (device needs time). The
    # ACK must echo COMPLETE and carry this image's checksum.
    log(f"Sent probe+dummy+{len(frames)} frames, waiting for ACK...")
    deadline = time.monotonic() + ack_timeout
    verdict = None
    last_ack = bytes(64)
    while verdict is None:
        try:
            last_ack = device.dfu_recv()
        except (Exception, SystemExit) as exc:
            # Device vanished during the ACK wait: either it reset
            # into the new app after a good COMPLETE (success) or
            # it dropped mid-verify. Never claim either - tell the
            # user how to tell, instead of blindly reflashing.
            log(f"Keyboard disappeared while waiting for the ACK "
                f"({exc}). It may already have reset into the new "
                "firmware. Run Detect: if it finds dev_id 3123 in "
                "normal mode, the flash worked - do not reflash. "
                "If the board is stuck in DFU (3151:502A), "
                "unplug/replug it (stays in DFU, re-erases) and "
                "use DFU recovery (--dfu-only).")
            return False
        verdict = p.parse_dfu_ack(last_ack, expected_cksum, chunks)
        if verdict is None:
            if time.monotonic() >= deadline:
                shown = bytes(last_ack)[:16] \
                    if p._byte_len(last_ack) is not None \
                    and p._byte_len(last_ack) <= 1024 else b""
                meaning = (
                    "That is the stale START ACK (AB C0), not a "
                    "COMPLETE ACK: a DATA frame was most likely "
                    "lost/overwritten in the bootloader's single "
                    "receive buffer, so COMPLETE was eaten as "
                    "the last DATA chunk and the board is still "
                    "expecting DATA. " if shown[:2] == b"\xab\xc0"
                    else "It is not a COMPLETE ACK for this "
                    "transfer. ")
                log("ACK timeout - no valid ACK from the bootloader. "
                    f"Last ACK bytes: {shown.hex(' ') or '(none)'}. "
                    + meaning +
                    "Recovery: unplug/replug the keyboard FIRST "
                    "(it stays in DFU 3151:502A and the app region "
                    "re-erases clean), then re-run DFU recovery "
                    "(--dfu-only), restoring stock first. Run "
                    "Detect before reflashing only if the board "
                    "left DFU: dev_id 3123 in normal mode means "
                    "the flash landed - do not reflash.")
                return False
            time.sleep(min(ack_poll_interval,
                           max(0.0, deadline - time.monotonic())))
    # Pass 15: u16 memoryview ack sliced element-wise logged
    # cksum=0x0 beside a true OK verdict; convert first.
    last_ack = bytes(last_ack)
    if len(last_ack) >= 8:
        log(f"ACK status={'OK' if verdict else 'FAIL'} "
            f"cksum={int.from_bytes(last_ack[5:8], 'little'):#x} "
            f"expected={expected_cksum:#x}")
    if not verdict:
        log("Flash FAILED checksum check - keyboard resets back "
            "into DFU and re-erases the app region. Wait a few "
            "seconds (or unplug/replug), then re-run with DFU "
            "recovery (--dfu-only) to recover.")
        return False
    log("Flash OK - keyboard resets into the new firmware. "
        "Re-set your profiles/actuation/lighting in GearHub if "
        "they reset (Hall calibration was preserved).")

    # Gate 5: post-flash dev_id re-check (best effort).
    try:
        dev_id = device.post_flash_dev_id()
    except (Exception, SystemExit):
        dev_id = None
    # Pass 9: 3123.0 == 3123 read as confirmed; exact int only.
    # Pass 15: bound it - duck 10**100000 crashed formatting
    # after ACK OK instead of plain not-confirmed.
    if type(dev_id) is not int or not (0 <= dev_id <= 0xFFFF):
        dev_id = None
    if dev_id is None:
        # Pass 8: ACK OK + never reappears is NOT confirmed
        # success (shifted image can crash before USB); return
        # False so CLI/GUI do not report Done/exit 0.
        log("Post-flash check: keyboard did not reappear in normal "
            "mode - flash NOT confirmed (ACK was OK). Replug "
            "and run Detect before doing anything else; if it "
            "is in DFU, unplug/replug and use DFU recovery.")
        return False
    elif dev_id == p.DEV_ID:
        log(f"Post-flash dev_id {dev_id} (OK)")
    else:
        log(f"Post-flash dev_id {dev_id} (MISMATCH - stop and "
            "investigate with Detect; do not reflash blindly)")
        return False
    return True
