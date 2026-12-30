"""Keyboard access: real HID (hidapi, optional) or a full mock.

Nothing in this module talks to hardware until a HidDevice method is
called. MockDevice simulates stock + loader-only / loader+stream
firmware, the loader, LED streaming and the DFU bootloader, so the
whole app runs and tests with no keyboard attached.

Audit fixes ported here: the HID interface is selected by vendor
usage page (normal 0xFFFF, DFU 0xFF01) and the app refuses to guess
among VID:PID interfaces; a board stuck in DFU can be re-opened
directly (open_dfu_only) for the recovery reflash.

Pass-B: short/failed feature-report writes and short reads raise
instead of being padded into fake success; stale HID handles are
dropped on error so replugging/swapping boards recovers without an
app restart; DFU opens require the exact documented usage page
(identity cannot be verified in DFU); a pre-flight check refuses to
start a normal flash while another board already sits in DFU; and
Detect no longer calls a wrong-dev_id / no-reply device "found".
"""
import hashlib
import struct
import time
import unicodedata
from dataclasses import dataclass

from . import protocol as p


def hid_available():
    try:
        import hid  # noqa: F401
        return True
    except (Exception, SystemExit):  # pass 10
        return False


@dataclass
class DeviceInfo:
    found: bool = False
    mock: bool = False
    dev_id: int = None
    patched: bool = False
    ping: dict = None
    message: str = ""

    def __post_init__(self):
        # Pass 7: found="no"/patched="yes" read as truthy and a
        # spoof dev_id string reached summary() verbatim.
        self.found = self.found is True
        self.mock = self.mock is True
        self.patched = self.patched is True
        # Pass 14: bound it too - dev_id=10**100000 crashed
        # summary() on Python's int-string digit limit, and a
        # negative id printed as if real. parse_dev_id only
        # ever returns 0..65535.
        if type(self.dev_id) is not int \
                or not (0 <= self.dev_id <= 0xFFFF):
            self.dev_id = None
        # Pass 10: copy - caller mutating the dict later must
        # not flip stream/capabilities after Detect.
        # Pass 11: keep only the known scalar ping fields - a
        # nested mutable value stayed shared with the caller.
        # Pass 14: exact dict - a dict subclass whose items()
        # raised SystemExit(0) escaped construction as a clean
        # process exit. parse_ping_reply returns an exact dict.
        if type(self.ping) is dict:
            # Pass 13: bound the values too - a duck ping with
            # version=10**50 / features huge survived sanitising.
            _lim = {"version": 255, "led_count": 255,
                    "bar_offset": 255, "features": 255,
                    "payload_max": 0xFFFF}
            # Pass 15: read known keys only - walking items() of
            # a huge duck ping dict was unbounded work.
            kept = {}
            for k, lim in _lim.items():
                v = self.ping.get(k)
                if type(v) is int and 0 <= v <= lim:
                    kept[k] = v
            if type(self.ping.get("stream")) is bool:
                kept["stream"] = self.ping["stream"]
            # Pass 16: a ping dict with non-audited field
            # values (version 255 / led_count 1 / stream
            # contradicting features) must not summarise as
            # a patched loader+stream board.
            for k, want in (("version", 1),
                            ("led_count", p.LED_COUNT),
                            ("bar_offset", p.BAR_OFFSET)):
                if k in kept and kept[k] != want:
                    kept = None
                    break
            if kept is not None and "payload_max" in kept \
                    and kept["payload_max"] not in (0, p.PAYLOAD_MAX):
                kept = None
            if kept is not None and "features" in kept:
                if kept["features"] not in (0, 1):
                    kept = None
                elif "stream" in kept and kept["stream"] != \
                        bool(kept["features"]):
                    kept["stream"] = bool(kept["features"])
            self.ping = kept
        else:
            self.ping = None
        # Pass 14: exact str, sliced before sanitising - a str
        # subclass with an evil __iter__ escaped, and a huge
        # message was walked char by char before the cap.
        if type(self.message) is not str:
            self.message = ""
        else:
            self.message = self.message[:500]
            # Pass 8: message reaches CLI/GUI verbatim; a HID
            # exception string carrying escapes/bidi could fake
            # a verdict line. Sanitise + cap like other spoof text.
            self.message = "".join(
                c if not (ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F
                          or unicodedata.category(c) in ("Cf", "Cs")  # pass 11
                          or c in "\u034f\u115f\u1160\u17b4\u17b5"
                                  "\u180b\u180c\u180d\u180e\u180f"
                                  "\u2028\u2029\u2800\u3164"
                                  "\uffa0\ufffc"
                          or "\ufe00" <= c <= "\ufe0f"
                          or "\U000e0100" <= c <= "\U000e01ef")
                else "?" for c in self.message)[:500]

    @property
    def stream(self):
        # Pass 6: {"stream": "no"} read as stream=yes here,
        # the same bug capabilities_for_ping already fixed.
        return isinstance(self.ping, dict) \
            and self.ping.get("stream") is True

    @property
    def state(self):
        if not self.found:
            return "not found"
        return "patched" if self.patched else "stock"

    def summary(self):
        if not self.found:
            return self.message or "Keyboard not found."
        if self.dev_id != p.DEV_ID:
            return (f"Found a device, but dev_id is {self.dev_id} "
                    f"(need {p.DEV_ID}) - this is not the R85HE the "
                    "app flashes. Nothing was sent except the "
                    "read-only dev_id check.")
        kind = "MOCK keyboard" if self.mock else "Keyboard"
        if self.patched:
            loader = not (isinstance(self.ping, dict)
                          and self.ping.get("payload_max") == 0)
            fw = ("patched firmware (stream-only FINAL, "
                  "stream=yes, loader=no)" if not loader else
                  "patched firmware (loader ready, stream=%s)" % (
                      "yes" if self.stream else "no - loader-only"))
        else:
            fw = "stock firmware"
        return f"{kind} found - dev_id {self.dev_id}, {fw}."


def _writer_rgb(scale, r, g, b):
    # Pass 12: stock writer (dump 0x080071DC) channel gains are
    # r ~= 1.0, g = 0.625, b = 2/3 at scale 100 (white balance),
    # wrapping above 255. Mock LEDs show framebuffer colours.
    # Pass 13: exact ARM arithmetic - r/g via SMULBB (signed low
    # halfwords; run arg >= 32768 flips sign), 32-bit wrap before
    # each logical shift. Unbounded Python diverged there.
    def s16(v):
        v &= 0xFFFF
        return v - 0x10000 if v >= 0x8000 else v
    return ((((s16(r) * s16(scale) * 0xA3D7 + 0xA3D7)
              & 0xFFFFFFFF) >> 22) & 0xFF,
            (((s16(g) * s16(scale) * 0xCCCD)
              & 0xFFFFFFFF) >> 23) & 0xFF,
            (((0x369D * ((b * scale) & 0xFFFFFFFF) + 0x369D)
              & 0xFFFFFFFF) >> 21) & 0xFF)


class MockDevice:
    """Simulated R85HE. Starts on stock firmware unless patched=True.
    stream=False simulates the loader-only build (0x31/0xB1 are
    silent no-ops, exactly as audited). start_in_dfu=True simulates a
    board stuck in DFU after an interrupted flash."""

    def __init__(self, patched=False, stream=False, loader=None,
                 dev_id=p.DEV_ID,
                 fw_version=1, start_in_dfu=False):
        # Pass 5: exact types - patched="yes" used to simulate a
        # patched board, dev_id=True replied as dev_id 1.
        for label, v in (("patched", patched), ("stream", stream),
                         ("start_in_dfu", start_in_dfu)):
            if v is not True and v is not False:
                raise ValueError(f"{label} must be True or False")
        if loader is not None and loader is not True \
                and loader is not False:
            raise ValueError("loader must be True, False or None")
        for label, v in ():
            if v is not True and v is not False:
                raise ValueError(f"{label} must be True or False")
        if type(dev_id) is not int or not (0 <= dev_id <= 0xFFFF):
            raise ValueError("dev_id must be 0..65535")
        if type(fw_version) is not int or fw_version != 1:
            # Pass 6: version 0 is rejected by the ping parser,
            # so a patched mock reported itself as stock.
            # Pass 15: parser accepts only audited version 1.
            raise ValueError("fw_version must be 1")
        self.mock = True
        self.patched = patched
        self.stream = stream and patched
        # Default: patched boards have the loader (existing
        # variants); stream-only final firmware passes loader=False.
        self.loader = patched if loader is None else (loader and patched)
        self.dev_id = dev_id
        self.fw_version = fw_version
        self.sram = bytearray(p.PAYLOAD_MAX)
        self.leds = [(0, 0, 0)] * p.LED_COUNT
        self.events = []          # ordered log, tests check safety gates
        self._dfu_flash = bytearray(b"\xff" * p.APP_REGION_SIZE)
        self._dfu_expect = self._dfu_got = 0
        self._dfu_state = "idle"
        self._dfu_ack = bytes(64)
        self._in_dfu = start_in_dfu
        # Pass-2 bootloader fidelity (dump 0x0800048C/0x080006D0/
        # 0x080007F0): erase happens on DFU entry, not on START;
        # while expecting DATA every frame is positional DATA
        # (START/COMPLETE magic included); programming ANDs over
        # non-erased bytes and readback mismatch fails COMPLETE;
        # reading the COMPLETE ACK triggers the reset (app on
        # 0x55, back to DFU + re-erase on 0xAA).
        self._dfu_data_mode = False
        self._dfu_accum = 0
        self._dfu_errors = 0
        self._dfu_reset_pending = None
        # Pass 3: data-mode inactivity timer (bootloader struct+6,
        # threshold 2000 ticks at 0x0800044C; tick period is an
        # unverified ISR rate, so the mock does NOT run it on
        # wall-clock - tests call tick(n) explicitly. A real
        # board paused mid-DATA past the threshold resets into
        # DFU and re-erases; the host must not stall mid-transfer.
        self._dfu_timer = 0
        # Test knobs: ack_delay_polls = invalid ACKs before the real
        # one (ACK polling); fail_transfer_at = frame index to raise on.
        self.ack_delay_polls = 0
        self.fail_transfer_at = None
        self._frame_count = 0

    @property
    def in_dfu(self):
        return self._in_dfu

    # -- normal-mode packets --
    def send_recv(self, pkt):
        if p._byte_len(pkt) != 64:  # pass 15: cap before copy
            raise ValueError("packet must be 64 bytes")
        pkt = bytes(pkt)  # pass 7: element-count memoryview
        if self._in_dfu:
            raise RuntimeError("mock board is in DFU (502A), normal-mode "
                               "packets unavailable - use DFU recovery")
        if pkt[0] in (0x07, 0x08):
            # Stock lighting SET, Bit8 checksum (byte 8).
            if (sum(pkt[0:9]) & 0xFF) != 0xFF:
                return pkt
            self.events.append(
                "main_light_off" if pkt[0] == 0x07
                else "side_light_parked")
            return pkt
        if not p.checksum_ok(pkt):
            # Stock checksum reject is a silent no-op: the packet
            # buffer still holds the request, so a GET echoes it
            # (pass 3 mock fidelity; host parsers reject the echo).
            return pkt
        op, reply = pkt[0], bytearray(pkt)  # firmware echoes request;
        # status overwrites wire1, other header bytes stay as sent
        if op == 0x8F:
            reply[0] = 0x8F
            reply[1] = self.dev_id & 0xFF
            reply[2] = (self.dev_id >> 8) & 0xFF
            self.events.append("dev_id_check")
            return bytes(reply)
        if not self.patched:
            return pkt  # stock silent no-op: request echo
        if op == 0xB0 or (op == 0xB1 and self.stream) or \
                (op == 0x30 and pkt[1] == 0 and self.loader):
            reply[0:12] = bytes([0x30, 0]) + b"R85L" + bytes(
                [self.fw_version, 115, 83, 1 if self.stream else 0,
                 0x00, 0x40 if self.loader else 0x00])
            self.events.append("ping")
        elif op == 0x30 and pkt[1] == 1 and self.loader:
            off, ln = struct.unpack("<H", pkt[2:4])[0], pkt[4]
            crc = struct.unpack("<H", pkt[5:7])[0]
            if ln == 0 or ln > 56:
                reply[1] = 3
            elif off + ln > p.PAYLOAD_MAX:
                reply[1] = 1
            elif p.crc16(pkt[8:8 + ln]) != crc:
                reply[1] = 2
            else:
                self.sram[off:off + ln] = pkt[8:8 + ln]
                reply[1] = 0
                self.events.append("upload")
        elif op == 0x30 and pkt[1] == 2 and self.loader:
            entry = struct.unpack("<H", pkt[2:4])[0]
            reply[1] = 1 if (entry >= p.PAYLOAD_MAX or entry % 2) else 0
            if reply[1] == 0:
                self.events.append("payload_run")
                # Pretend the bar-gradient payload ran.
                # Pass 11/12: honour the arg scale like the writer
                # (scale 0 = black; channel gains + wrap above
                # 100 - the payload does not clamp its arg, the
                # host scale gate keeps real runs at <=100).
                scale = struct.unpack("<H", pkt[4:6])[0]
                for i in range(p.BAR_COUNT):
                    self.leds[p.BAR_OFFSET + i] = _writer_rgb(
                        scale, i * 8, 255 - i * 8, 128)
                    # Every writer call mirrors LED 75 to 79-82.
                    for m in (79, 80, 81, 82):
                        self.leds[m] = self.leds[75]
        elif op == 0x30 and pkt[1] == 3:
            self.sram = bytearray(p.PAYLOAD_MAX)
            reply[1] = 0
            self.events.append("clear")
        elif op == 0x31 and self.stream:
            start, count = pkt[1], pkt[2]
            if count > 18 or start >= p.LED_COUNT:
                reply[1] = 1
            else:
                # Pass 11/12: writer scale (clamped <=100 in
                # firmware) + channel gains apply in the mock.
                scale = min(100, pkt[3])
                for i in range(count):
                    if start + i < p.LED_COUNT:
                        self.leds[start + i] = _writer_rgb(
                            scale, *pkt[8 + 3 * i:11 + 3 * i])
                        # Writer mirrors LED 75 onto extras 79-82.
                        for m in (79, 80, 81, 82):
                            self.leds[m] = self.leds[75]
                reply[1] = 0
                self.events.append("led_stream")
        elif op == 0x30:
            reply[1] = 9  # unknown subcommand, as firmware
        else:
            return pkt  # silent no-op echo (stock / loader-only 0x31)
        return bytes(reply)

    def detect(self):
        if self._in_dfu:
            return DeviceInfo(found=False, mock=True, message=(
                "MOCK keyboard is stuck in DFU (3151:502A). Use the "
                "DFU recovery reflash - that is the expected state "
                "after an interrupted flash, not a brick."))
        dev_id = p.parse_dev_id(self.send_recv(p.dev_id_packet()))
        # Pass 3: never ping a wrong board - 0xB0 is only known
        # to be a no-op on THIS stock firmware.
        ping = p.parse_ping_reply(self.send_recv(p.ping_packet())) \
            if dev_id == p.DEV_ID else None
        return DeviceInfo(found=True, mock=True, dev_id=dev_id,
                          patched=ping is not None, ping=ping)

    # -- DFU --
    def enter_bootloader(self):
        self.events.append("enter_bootloader")
        self._in_dfu = True
        self._dfu_state = "idle"
        self._dfu_expect = self._dfu_got = 0
        self._frame_count = 0
        # DFU entry erases the app region (bootloader boot path).
        self._dfu_flash = bytearray(b"\xff" * p.APP_REGION_SIZE)
        self._dfu_data_mode = False
        self._dfu_accum = self._dfu_errors = 0
        self._dfu_reset_pending = None
        self._dfu_timer = 0
        self._dfu_ack = bytes(64)
        return True

    def replug(self):
        """Unplug/replug. In DFU the mailbox keeps the board in
        DFU and the app region re-erases - the clean recovery
        after a mid-DATA interruption. In normal mode SRAM
        payload/LEDs clear, firmware unchanged."""
        self.events.append("replug")
        if self._in_dfu:
            self._dfu_flash = bytearray(b"\xff" * p.APP_REGION_SIZE)
            self._dfu_state = "idle"
            self._dfu_expect = self._dfu_got = 0
            self._dfu_data_mode = False
            self._dfu_accum = self._dfu_errors = 0
            self._dfu_reset_pending = None
            self._dfu_timer = 0
            self._dfu_ack = bytes(64)
            self._frame_count = 0
        else:
            self.sram = bytearray(p.PAYLOAD_MAX)
            self.leds = [(0, 0, 0)] * p.LED_COUNT
        return True

    def open_dfu_only(self):
        """Recovery: board is already in DFU; open it directly."""
        self.events.append("open_dfu_only")
        if not self._in_dfu:
            raise RuntimeError(
                "No DFU device (3151:502A) found. DFU recovery is only "
                "for a board already stuck in DFU after an interrupted "
                "flash; for a normal board use the regular flash.")
        # Opening an already-DFU board does NOT erase or reset
        # transfer state: if a previous transfer died mid-DATA
        # the board is still expecting DATA (replug first).
        self._frame_count = 0
        return True

    def dfu_send(self, frame):
        if p._byte_len(frame) != 64 or not self._in_dfu:
            raise RuntimeError("DFU frame must be 64 bytes in DFU mode")
        # Pass 6: test knobs are plain assignments; a bool/str
        # knob silently matched frame 1 / raised bare TypeError.
        if self.fail_transfer_at is not None and (
                type(self.fail_transfer_at) is not int  # pass 10
                or self.fail_transfer_at < 0):
            raise ValueError("fail_transfer_at must be None or >= 0")
        frame = bytes(frame)
        if self.fail_transfer_at is not None and \
                self._frame_count == self.fail_transfer_at:
            self._frame_count += 1
            raise IOError("mock transfer interrupted")
        self._frame_count += 1
        if self._dfu_data_mode:
            # Positional DATA: magic bytes mean nothing here.
            base = self._dfu_got * 64
            for i, b in enumerate(frame):
                if base + i < len(self._dfu_flash):
                    self._dfu_flash[base + i] &= b
            # Readback breaks on first mismatch (dump
            # 0x0800070A): at most one error per chunk (pass 4).
            if any(base + i >= len(self._dfu_flash)
                   or self._dfu_flash[base + i] != b
                   for i, b in enumerate(frame)):
                self._dfu_errors += 1
            self._dfu_accum += sum(frame)
            self._dfu_got += 1
            if self._dfu_got == self._dfu_expect:
                self._dfu_data_mode = False
            self._dfu_timer = 0  # each DATA chunk clears struct+6
            self._dfu_state = "data"
            return
        if frame[0] == 0xBA and frame[1] == 0xC0:
            self._dfu_expect = struct.unpack("<H", frame[2:4])[0]
            self._dfu_got = 0
            self._dfu_accum = 0
            # Pass 3 (dump 0x080004D2): START does NOT clear the
            # readback-error count (struct+0x1C), and sets
            # data_mode unconditionally - even for count=0, where
            # got can never equal count and only the inactivity
            # timer / replug rescues the board. The old mock
            # cleared errors and skipped data mode for count=0,
            # hiding the dummy-chunk error-poisoning path.
            self._dfu_data_mode = True
            self._dfu_timer = 0
            self._dfu_reset_pending = None
            self._dfu_state = "data"
            ack = bytearray(self._dfu_ack)
            ack[0], ack[1] = 0xAB, 0xC0
            ack[2], ack[3] = frame[2], frame[3]
            self._dfu_ack = bytes(ack)
        elif frame[0] == 0xBA and frame[1] == 0xC2:
            cks = int.from_bytes(frame[4:7], "little")
            mine = self._dfu_accum & 0xFFFFFF
            ok = (cks == mine and self._dfu_errors == 0)
            if cks == mine and self._dfu_errors:
                # Dump 0x080005B4: checksum-ok + readback errors
                # clears the error count; checksum mismatch
                # (0x080005C6) leaves it for the next attempt.
                self._dfu_errors = 0
            # ACK bytes 8+ are stale buffer content on hardware
            # (only bytes 0..7 are written); keep the old tail.
            ack = bytearray(self._dfu_ack)
            ack[0:8] = bytes([0xAB, 0xC2, frame[2], frame[3],
                              0x55 if ok else 0xAA]) + \
                mine.to_bytes(3, "little")
            self._dfu_ack = bytes(ack)
            self._dfu_state = "done" if ok else "fail"
            # Reset happens after the host reads this ACK.
            self._dfu_reset_pending = "app" if ok else "dfu"
        elif frame[0] == 0xBA and frame[1] == 0xFF:
            ack = bytearray(self._dfu_ack)
            ack[0], ack[1] = 0xAB, 0xFF
            ack[2] = ack[3] = ack[4] = ack[5] = 0
            self._dfu_ack = bytes(ack)
        # other command-mode frames are ignored by the bootloader

    def tick(self, n=1):
        """Advance the bootloader data-mode inactivity timer by
        n ticks (manual, not wall-clock: the ISR period is
        unverified). At >=2000 ticks while expecting DATA the
        board resets into DFU and re-erases (dump 0x0800044C +
        main loop 0x0800133A)."""
        if type(n) is not int or n < 0:
            raise ValueError("tick count must be a whole number >= 0")
        if self._in_dfu and self._dfu_data_mode:
            self._dfu_timer += n
            if self._dfu_timer >= 2000:
                self.events.append("dfu_timer_reset")
                self._dfu_flash = bytearray(
                    b"\xff" * p.APP_REGION_SIZE)
                self._dfu_state = "idle"
                self._dfu_expect = self._dfu_got = 0
                self._dfu_data_mode = False
                self._dfu_accum = self._dfu_errors = 0
                self._dfu_reset_pending = None
                self._dfu_timer = 0
                self._dfu_ack = bytes(64)
        return True

    def dfu_recv(self):
        if type(self.ack_delay_polls) is not int \
                or self.ack_delay_polls < 0:  # pass 10 exact
            raise ValueError("ack_delay_polls must be a whole "
                             "number >= 0")
        if self.ack_delay_polls > 0:
            self.ack_delay_polls -= 1
            return bytes(64)  # not ready yet; flasher must poll
        ack = self._dfu_ack
        if self._dfu_reset_pending == "app" and \
                bytes(self._dfu_flash[:14]) != p.CHIP_ID_HEADER:
            # Mailbox cleared but chip-ID mismatch: boot stays in
            # DFU and re-erases (dump 0x08001288). The old mock
            # "booted" garbage flash into normal mode.
            self._dfu_reset_pending = None
            self._dfu_flash = bytearray(b"\xff" * p.APP_REGION_SIZE)
            self._dfu_state = "idle"
            self._dfu_expect = self._dfu_got = 0
            self._dfu_data_mode = False
            self._dfu_accum = self._dfu_errors = 0
            self._dfu_timer = 0
            self._dfu_ack = bytes(64)
            self.events.append("dfu_ack_ok_bad_chipid_stays_dfu")
        elif self._dfu_reset_pending == "app":
            self._dfu_reset_pending = None
            self._dfu_expect = self._dfu_got = 0
            self._dfu_data_mode = False
            self._dfu_accum = self._dfu_errors = 0
            self._dfu_timer = 0
            self._dfu_ack = bytes(64)  # struct memset on reset
            # Mock "boots" whatever was flashed. Identify it by
            # hash so loader-only vs loader+stream vs restore
            # behave like the real audited images.
            digest = hashlib.sha256(bytes(self._dfu_flash)).hexdigest()
            if digest == p.KNOWN_HASHES["loader"]:
                self.patched, self.stream, self.loader = True, False, True
            elif digest == p.KNOWN_HASHES["loader-stream"]:
                self.patched, self.stream, self.loader = True, True, True
            elif digest == p.KNOWN_HASHES["stream-only"]:
                self.patched, self.stream, self.loader = True, True, False
            elif digest == p.KNOWN_HASHES["restore"]:
                self.patched, self.stream, self.loader = False, False, False
            else:
                cave = self._dfu_flash[0x1CD90:0x1CD90 + 64]
                self.patched = any(b != 0xFF for b in cave)
                self.stream = False
                self.loader = self.patched
            self._in_dfu = False
            self.events.append("dfu_ack_ok")
        elif self._dfu_reset_pending == "dfu":
            self._dfu_reset_pending = None
            # ACK-FAIL reset: back into DFU, app region re-erases.
            self._dfu_flash = bytearray(b"\xff" * p.APP_REGION_SIZE)
            self._dfu_state = "idle"
            self._dfu_expect = self._dfu_got = 0
            self._dfu_data_mode = False
            self._dfu_accum = self._dfu_errors = 0
            self._dfu_timer = 0
            self._dfu_ack = bytes(64)  # struct memset on re-entry
            self.events.append("dfu_ack_fail_reset")
        return ack

    def check_no_dfu_present(self):
        if self._in_dfu:
            raise RuntimeError(
                "A board is already in DFU (3151:502A). Unplug it "
                "or recover it first - starting a normal flash now "
                "would make the DFU step ambiguous.")
        return True

    def post_flash_dev_id(self):
        """Dev_id after reset into the new app (mock: immediate)."""
        if self._in_dfu:
            return None
        self.events.append("post_flash_dev_id_check")
        return self.dev_id

    def close(self):
        pass


class HidDevice:
    """Real keyboard via hidapi. Only constructed on explicit user action.
    Interfaces are chosen by vendor usage page, never guessed."""

    def __init__(self, hid_module=None):
        if hid_module is None:
            try:
                import hid as hid_module
            except (Exception, SystemExit):  # pass 11/12: broken
                # hidapi install can raise RuntimeError/OSError
                # (DLL load), not just ImportError.
                raise RuntimeError(
                    "hidapi is not installed, so the app can't talk to a real "
                    "keyboard. Install it with:  pip install hidapi\n"
                    "(Mock mode still works without it.)")
        self._hid = hid_module
        self.mock = False
        self._dev = None
        self._dfu = None
        self.usage_page = None

    def _open(self, pid, preferred_usage, preferred_usage_value=None,
              allow_fallback=True):
        try:
            devices = self._hid.enumerate(p.VID, pid)
        except (Exception, SystemExit) as exc:  # pass 10
            raise IOError(
                f"could not list HID devices {p.VID:04x}:{pid:04x} "
                f"({exc}); check permissions and close "
                "GearHub/SignalRGB/IoT") from exc
        # Pass 14: exact type + true length before truthiness -
        # an evil list subclass __bool__/__len__ escaped here
        # before the (now exact-type) picker ever ran.
        if type(devices) not in (list, tuple) or len(devices) == 0:
            raise IOError(f"no HID device {p.VID:04x}:{pid:04x} found")
        chosen = p.pick_interface(
            devices, preferred_usage,
            preferred_usage_value=preferred_usage_value,
            allow_fallback=allow_fallback, vid=p.VID, pid=pid)
        if chosen is None:
            # Pass 6: enumeration fields reach the terminal/log;
            # a non-int field could carry escape sequences.
            def _shown(v):
                if type(v) is int and abs(v) < 1000000:
                    return v
                name = type(v).__name__  # pass 15: name can spoof
                return name if name.isidentifier() else "object"
            # Pass 16: cap listing (huge duck enumeration).
            seen = [(_shown(d.get("usage_page")),
                     _shown(d.get("usage")),
                     _shown(d.get("interface_number")))
                    for d in devices[:32] if type(d) is dict]
            raise IOError(
                f"cannot identify the vendor HID interface for "
                f"{p.VID:04x}:{pid:04x}; interfaces seen "
                f"(usage_page, usage, iface): {seen}. Refusing to "
                "guess - nothing was sent. If two boards are plugged "
                "in, unplug the other one.")
        try:
            dev = self._hid.device()
            if dev.open_path(chosen["path"]) is False:
                raise IOError("open_path reported failure")
        except (Exception, SystemExit) as exc:  # pass 10
            raise IOError(
                f"could not open the vendor HID interface for "
                f"{p.VID:04x}:{pid:04x} ({exc}). Close "
                "GearHub/SignalRGB/IoT (they may hold it) and check "
                "permissions; nothing was sent.") from exc
        self.usage_page = chosen.get("usage_page")
        return dev

    def _normal(self):
        if self._dev is None:
            self._dev = self._open(p.PID_NORMAL, p.USAGE_NORMAL,
                                   preferred_usage_value=p.USAGE_NORMAL_VALUE)
        return self._dev

    @staticmethod
    def _send(dev, pkt):
        """Send one 64-byte feature report; a short/failed write is
        an error, never silent success. hidapi returns bytes
        written including the report ID (65); some stacks report
        64. Anything less means the packet did not go out whole -
        in DFU that would desync the positional DATA chunks."""
        if p._byte_len(pkt) != 64:  # pass 15: cap before copy
            raise ValueError("packet must be 64 bytes")
        pkt = bytes(pkt)  # pass 7: element-count memoryview
        n = dev.send_feature_report(b"\x00" + pkt)
        if type(n) is not int or n not in (64, 65):
            # Pass 12: never repr an untrusted return (escapes).
            shown = n if type(n) is int and abs(n) < 1000000 \
                else (type(n).__name__
                      if type(n).__name__.isidentifier()
                      else "object")  # pass 13/15
            raise IOError(f"send_feature_report wrote {shown} bytes "
                          "(expected 64/65) - packet not sent whole")
        return n

    @staticmethod
    def _recv(dev):
        """Read one feature report as exactly 64 wire bytes. A
        short read raises instead of being zero-padded: padding
        turned truncated ACK/dev_id/status replies into fake
        success (byte 1 / byte 4 reading as 0 / 0x55)."""
        raw = dev.get_feature_report(0, 65)
        if raw is None:
            raise IOError("feature report read returned nothing")
        # hidapi returns bytes or a list of ints; an int would
        # bytes()-expand into zero padding and fake a reply.
        if not isinstance(raw, (bytes, bytearray, memoryview,
                                list, tuple)):
            raise IOError("unreadable feature report "
                          f"({type(raw).__name__ if type(raw).__name__.isidentifier() else 'object'})")
        if isinstance(raw, (list, tuple)):
            # Pass 12: materialise once, capped - a changing list
            # subclass swapped content between validation and
            # bytes(); a huge/endless list hung validation.
            # Pass 14: index with the true length - a subclass
            # __iter__ raising SystemExit(0) escaped as a clean
            # exit, and a lying __len__ hid the real size.
            true_len = (list.__len__(raw) if isinstance(raw, list)
                        else tuple.__len__(raw))
            if true_len > 65:
                raise IOError("oversized feature report "
                              "(expected 64/65 bytes)")
            get = (list.__getitem__ if isinstance(raw, list)
                   else tuple.__getitem__)
            try:
                items = [get(raw, i) for i in range(true_len)]
            except (Exception, SystemExit) as exc:
                raise IOError(
                    "unreadable feature report") from exc
            if any(type(v) is not int
                   or not (0 <= v <= 255) for v in items):
                raise IOError("unreadable feature report "
                              "(non-byte values in report list)")
            data = bytes(items)
        else:
            # Pass 13: cap before copying (duck 1 GB report was
            # copied whole before the length refusal; the list
            # path was capped in pass 12).
            # Pass 14: measure the TRUE length - a bytes/bytearray
            # subclass lying about nbytes (or raising SystemExit
            # from it) bypassed the cap and was copied whole.
            if isinstance(raw, bytes):
                size = bytes.__len__(raw)
            elif isinstance(raw, bytearray):
                size = bytearray.__len__(raw)
            else:  # memoryview: nbytes is the real byte count
                try:
                    size = raw.nbytes
                except (Exception, SystemExit) as exc:
                    raise IOError(
                        "unreadable feature report") from exc
            if size > 65:
                raise IOError("oversized feature report "
                              "(expected 64/65 bytes)")
            try:
                data = bytes(raw)
            except (Exception, SystemExit) as exc:
                raise IOError(
                    "unreadable feature report") from exc
        if len(data) == 65:
            if data[0] != 0:
                raise IOError("feature report has unexpected report "
                              f"ID {data[0]}")
            return data[1:65]
        if len(data) == 64:
            return data  # stack already stripped the report ID
        raise IOError(f"short feature report ({len(data)} bytes, "
                      "expected 64/65)")

    def _drop_normal(self):
        if self._dev is not None:
            try:
                self._dev.close()
            except (Exception, SystemExit):  # pass 10 cleanup
                pass
            self._dev = None

    def _drop_dfu(self):
        if self._dfu is not None:
            try:
                self._dfu.close()
            except (Exception, SystemExit):  # pass 10 cleanup
                pass
            self._dfu = None

    def send_recv(self, pkt):
        dev = self._normal()
        try:
            self._send(dev, pkt)
            time.sleep(0.017)  # ~16ms reply latency (Linux driver); 60ms made stream frames visibly sweep chunk-by-chunk
            return self._recv(dev)
        except (Exception, SystemExit):  # pass 10: drop stale too
            # Stale handle (unplug/replug/swap, permission change):
            # drop it so the next call re-enumerates instead of
            # failing forever on a dead handle.
            self._drop_normal()
            raise

    def detect(self):
        try:
            dev_id = None
            for _ in range(3):
                dev_id = p.parse_dev_id(
                    self.send_recv(p.dev_id_packet()))
                if dev_id is not None:
                    break
            ping = None
            if dev_id == p.DEV_ID:
                # Pass 3: do not send the loader ping to a wrong
                # board; 0xB0 is only known-safe on this firmware.
                for _ in range(3):  # stale shifted reply retries
                    ping = p.parse_ping_reply(
                        self.send_recv(p.ping_packet()))
                    if ping is not None:
                        break
        except (Exception, SystemExit) as exc:  # pass 10
            return DeviceInfo(found=False, mock=False, message=(
                "Keyboard not found in normal mode. Plug it in with a "
                "USB cable, close GearHub/SignalRGB/IoT, then try "
                "Detect again. If a flash was interrupted it may be "
                "stuck in DFU (3151:502A) - use DFU recovery to "
                f"reflash. ({exc})"))
        if dev_id is None:
            return DeviceInfo(found=False, mock=False, message=(
                "A device answered on the vendor interface but gave "
                "no valid dev_id reply - wrong interface or wrong "
                "board. Nothing was sent except read-only checks; "
                "close GearHub/SignalRGB/IoT and try Detect again."))
        return DeviceInfo(found=True, mock=False, dev_id=dev_id,
                          patched=ping is not None and dev_id == p.DEV_ID,
                          ping=ping if dev_id == p.DEV_ID else None)

    def check_no_dfu_present(self):
        """Refuse to start a normal flash while any 3151:502A DFU
        device is already present: after ENTER_BOOTLOADER there
        would be two DFU boards and the transfer target would be
        ambiguous. Checked before the config erase."""
        try:
            devices = self._hid.enumerate(p.VID, p.PID_DFU)
        except (Exception, SystemExit) as exc:  # pass 10
            # Fail closed (pass 2): cannot tell whether another
            # board sits in DFU -> do not erase this one.
            raise RuntimeError(
                "Could not check whether another board is already "
                f"in DFU ({exc}). Nothing was erased; close "
                "GearHub/SignalRGB/IoT and try again.") from exc
        # Pass 14: exact type - a list subclass lying about
        # __len__/__bool__ read as "no DFU board" (fail open).
        if type(devices) not in (list, tuple):
            raise RuntimeError(
                "Could not check whether another board is already "
                "in DFU (unexpected device list). Nothing was "
                "erased; close GearHub/SignalRGB/IoT and try again.")
        # Pass 9: a DFU row without a path still means a DFU
        # board is present; requiring path failed open and the
        # post-ENTER open could pick the wrong board.
        # Pass 11: a non-dict row is still an enumerated DFU
        # device; filtering to dicts failed open the same way.
        if len(devices) > 0:
            raise RuntimeError(
                "Another board is already in DFU mode (3151:502A). "
                "Unplug it (or recover it first), then flash - "
                "starting now would make the DFU step ambiguous. "
                "Nothing was erased.")
        return True

    def _wait_dfu(self):
        # DFU entry erases the whole app region before USB
        # enumerates; allow 30 s so a slow erase is not read as
        # "never appeared".
        last_exc = None
        for _ in range(150):
            time.sleep(0.2)
            try:
                # Exact DFU usage page only, no fallback: dev_id
                # cannot be verified in DFU, so a lone sibling
                # board on a different vendor page must not be
                # flashed. Refusing leaves the board in DFU,
                # recoverable once the interface is identified.
                self._dfu = self._open(p.PID_DFU, p.USAGE_DFU,
                                       allow_fallback=False)
                return True, None
            except (Exception, SystemExit) as exc:  # pass 10
                last_exc = exc
                continue
        return False, last_exc

    def enter_bootloader(self):
        """ISP_PREPARE then ENTER_BOOTLOADER, then wait for DFU device.
        Caller MUST have verified dev_id == 3123 and taken the typed
        confirmation first (flasher does, in that order)."""
        dev = self._normal()
        try:
            self._send(dev, p.isp_prepare_packet())
        except SystemExit as exc:  # pass 10: not a clean exit
            self._drop_normal()
            raise RuntimeError(
                "ISP_PREPARE interrupted - nothing was erased") from exc
        except Exception:
            self._drop_normal()
            raise
        time.sleep(0.1)
        try:
            self._send(dev, p.enter_bootloader_packet())
        except (Exception, SystemExit):  # pass 10: may have reset
            # The ENTER packet may have been delivered and the
            # board reset mid-send (the write then errors). Do not
            # assume failure: look for the DFU device either way.
            pass
        self.close()
        ok, last_exc = self._wait_dfu()
        if ok:
            return True
        raise RuntimeError(
            "DFU device never appeared"
            + (f" (last error: {last_exc})" if last_exc else "")
            + ". If the board enumerates as 3151:502A, unplug/"
            "replug it (it stays in DFU and re-erases) and recover "
            "with the DFU recovery reflash (--dfu-only). The "
            "bootloader stays resident; do not open the keyboard.")

    def open_dfu_only(self):
        """Recovery: board already in DFU (502A) after an interrupted
        flash. Dev_id cannot be verified in DFU - caller warns."""
        self.close()
        ok, last_exc = self._wait_dfu()
        if ok:
            return True
        raise RuntimeError(
            "No DFU device (3151:502A) found"
            + (f" (last error: {last_exc})" if last_exc else "")
            + ". DFU recovery is only for a board already stuck in "
            "DFU after an interrupted flash; for a normal board use "
            "the regular flash.")

    def dfu_send(self, frame):
        if self._dfu is None:
            raise IOError("DFU device is not open")
        try:
            self._send(self._dfu, frame)
        except (Exception, SystemExit):  # pass 10
            self._drop_dfu()
            raise
        # No sleep here: DFU pacing is owned solely by
        # core/flasher.py (START_SETTLE/DATA/PRE-/POST-COMPLETE
        # constants). The old 1 ms sleep here lost DATA frames
        # in the bootloader's single receive buffer - see
        # flasher.py pacing comment / AUDIT.md 2026-12-28.

    def dfu_recv(self):
        if self._dfu is None:
            raise IOError("DFU device is not open")
        try:
            return self._recv(self._dfu)
        except (Exception, SystemExit):  # pass 10
            self._drop_dfu()
            raise

    def post_flash_dev_id(self):
        """Best-effort dev_id re-check after reset into the new app.
        Returns dev_id or None if the board does not reappear."""
        self._drop_dfu()
        for _ in range(50):
            time.sleep(0.2)
            try:
                dev_id = p.parse_dev_id(
                    self.send_recv(p.dev_id_packet()))
                if dev_id is not None:
                    return dev_id
            except (Exception, SystemExit):  # pass 10
                continue  # send_recv already dropped the stale handle
        return None

    def close(self):
        self._drop_normal()
        self._drop_dfu()


def make_device(mock):
    # Pass 6: make_device("yes")/make_device(1) silently made
    # a mock; the mock/real choice must be exact.
    if mock is not True and mock is not False:
        raise ValueError("mock must be True or False")
    return MockDevice() if mock else HidDevice()
