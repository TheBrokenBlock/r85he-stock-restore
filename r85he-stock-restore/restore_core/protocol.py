"""Wire protocol for the R85HE loader patch.

Framing matches the audited r85he-loader/tools/uploader.py and
flasher.py byte-for-byte (see AUDIT.md in r85he-loader; the audit
fixed the firmware CRC, so the host CRC16-CCITT below is the one the
fixed firmware verifies). All packets are 64-byte feature reports,
report ID 0. Header byte 7 is the Bit7 checksum:
0xFF - (sum of bytes 0..6 & 0xFF). Payload bytes 8..63 sit outside
that checksum, so uploads carry their own CRC16.

Pass-B host audit hardening: packet builders raise ValueError (not
assert, which `python -O` strips), replies are validated for opcode
echo so a stale/short report cannot masquerade as success, and the
interface picker dedupes identical paths, prefers the documented
normal-mode usage, and can refuse the single-vendor fallback (used
for DFU, where board identity cannot be verified).
"""
import struct
import unicodedata

VID = 0x3151
PID_NORMAL = 0x5029
PID_DFU = 0x502A
DEV_ID = 3123
# Vendor HID usage pages (audit fix: never open "the first interface
# with this VID:PID" - that can be the keyboard/mouse interface).
USAGE_NORMAL = 0xFFFF
USAGE_DFU = 0xFF01
# Normal-mode vendor collection usage (Cayden's SignalRGB plugin
# Validate(): usage_page 0xFFFF, usage 2). Used only to break a tie
# between several 0xFFFF collections; never to override dev_id.
USAGE_NORMAL_VALUE = 0x0002

LED_COUNT = 115
BAR_OFFSET = 83          # bar LEDs are indices 83..114
BAR_COUNT = 32
MAIN_COUNT = 83
PAYLOAD_MAX = 0x4000     # 16 KB SRAM payload region
UPLOAD_CHUNK = 56        # max data bytes per upload packet
STREAM_MAX = 18          # max LEDs per 0x31 packet (18*3=54 <= 56)

CHIP_ID_HEADER = b"AT32F405 8KMKB"
APP_REGION_SIZE = 0x23000   # image must be EXACTLY this (audit fix)

# Known-good image hashes (audited builds, r85he-loader/AUDIT.md).
# The pre-audit patched image is NO-GO and is not bundled anywhere.
# These pinned hashes - not images.json, which is tamperable - are
# the trust anchor for what may be flashed without an explicit
# unknown-image override.
KNOWN_HASHES = {
    "loader": "cb38b4e3b98a8b92beb35e572ae13a19cc858149ec9bbd5d459673d65ec493dc",
    "loader-stream": "d7f6d26b7f2af70c2980b92cf3fe0c99df4687561c5cccd327156bbfeae3b94c",
    "stream-only": "8590403b105f4065be3000e207b6d6aa12150de12b8d2419538b813be5ffd858",
    "restore": "61c3783fc2ddfde54d1fa1be26f3597eae762b61f7b91ef71e8ee63e8de7894e",
}


def _is_int(v):
    # Pass 8: exact int - a lying int subclass passed gates.
    return type(v) is int


def _byte_len(v):
    # Pass 15: true byte length before any bytes() copy - the
    # pass-13/14 pre-copy cap covered HID recv, but parsers/
    # builders still copied a huge duck report/image whole
    # before refusing it. Subclasses can lie about nbytes.
    if isinstance(v, bytes):
        return bytes.__len__(v)
    if isinstance(v, bytearray):
        return bytearray.__len__(v)
    if isinstance(v, memoryview):
        try:
            return v.nbytes
        except (Exception, SystemExit):
            return None
    return None


def _bytes_like(v, cap=None):
    """bytes(v) for bytes/bytearray/memoryview, else None.
    Parsers return None / builders raise ValueError on other
    types instead of leaking TypeError (pass 3 fuzz). Pass 15:
    cap is checked on the true length before copying."""
    size = _byte_len(v)
    if size is None or (cap is not None and size > cap):
        return None
    return bytes(v)


def sanitize_text(text, cap=500):
    # Pass 15: exception/path text reaching CLI/GUI/log raw
    # could carry control/bidi chars faking a verdict line
    # (the pass-6 spoof class at the exception seam).
    # Pass 16: an evil __str__ raising SystemExit(0) escaped
    # the sanitiser itself as a clean exit; exact str is
    # sliced before any walk.
    if type(cap) is not int or cap < 0:
        cap = 500
    if type(text) is str:
        text = text[:cap]
    else:
        try:
            text = str(text)[:cap]
        except (Exception, SystemExit):
            return "<unprintable>"
    return "".join(
        c if not (ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F
                  or unicodedata.category(c) in ("Cf", "Cs")
                  or c in "\u034f\u115f\u1160\u17b4\u17b5"
                          "\u180b\u180c\u180d\u180e\u180f"
                          "\u2028\u2029\u2800\u3164"
                          "\uffa0\ufffc"
                  or "\ufe00" <= c <= "\ufe0f"
                  or "\U000e0100" <= c <= "\U000e01ef")
        else "?" for c in text)


def bit7(pkt):
    """Return pkt (64 bytes) with byte 7 set to the Bit7 checksum."""
    raw = _bytes_like(pkt, cap=64)
    if raw is None or len(raw) != 64:
        raise ValueError("packet must be 64 bytes")
    pkt = bytearray(raw)
    pkt[7] = 0xFF - (sum(pkt[0:7]) & 0xFF)
    return bytes(pkt)


def bit8(pkt):
    """Byte 8 checksum for stock lighting SET 0x07/0x08:
    0xFF - (sum(bytes 0..7) & 0xFF), per Cayden's captures."""
    raw = _bytes_like(pkt, cap=64)
    if raw is None or len(raw) != 64:
        raise ValueError("packet must be 64 bytes")
    pkt = bytearray(raw)
    pkt[8] = 0xFF - (sum(pkt[0:8]) & 0xFF)
    return bytes(pkt)


def stock_light_off_packet(opcode):
    """Park stock lighting so it stops overwriting stream writes.
    Main 0x07: mode 0 Off (keys verified fine, Cayden 2026-12-29).
    Side 0x08: mode 6, NOT mode 0. Disassembly of Cayden's dump
    (side dispatch 0x08012658): mode 0 handler at 0x08012696
    writes ONE bar LED black per main-loop pass, cycling indices
    83-114 - it actively erases the bar (one-LED flicker Cayden
    saw). Modes >=6 hit cmp #6 / pophs and return immediately,
    leaving bar framebuffer untouched. Mode 6 = parked renderer.
    Bit8 checksum."""
    if opcode not in (0x07, 0x08):
        raise ValueError("stock light opcode must be 0x07 or 0x08")
    mode = 0 if opcode == 0x07 else 6
    return bit8(bytes([opcode, mode, 0, 0, 0x07, 0, 0, 0])
                + bytes(56))


def checksum_ok(pkt):
    raw = _bytes_like(pkt, cap=64)
    return raw is not None and len(raw) == 64 \
        and (sum(raw[0:8]) & 0xFF) == 0xFF


def crc16(data, crc=0xFFFF):
    """CRC16-CCITT (poly 0x1021, init 0xFFFF), as verified by the
    fixed firmware on every upload chunk. Identical to the audited
    uploader's crc16."""
    # Pass 16: cap before copy/loop (a huge duck input was
    # copied whole and CRC'd for seconds; real chunks <=56).
    data = _bytes_like(data, cap=PAYLOAD_MAX)
    if data is None:
        raise ValueError("crc16 data must be bytes (<=16 KB)")
    if not _is_int(crc) or not (0 <= crc <= 0xFFFF):
        raise ValueError("crc16 initial value must be 0..65535")
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def pick_interface(devices, preferred_usage, preferred_usage_value=None,
                   allow_fallback=True, vid=None, pid=None):
    """Choose the vendor HID interface from hid.enumerate() dicts.
    Returns the device dict or None. Never guesses among non-vendor
    interfaces; prefers the exact documented usage page.

    Pass-B rules:
    - entries whose vendor/product id is present and does not match
      the requested VID/PID are ignored (enumerate() should already
      filter, but a wrong entry must never be opened);
    - duplicate enumeration rows for the identical path count once
      (some stacks list a collection twice);
    - several distinct exact-page interfaces: only the documented
      usage value may break the tie, and only if exactly one has it
      (two physical boards both match -> refuse, do not pick first);
    - allow_fallback=False refuses a lone vendor interface on some
      other usage page. DFU uses this: dev_id cannot be checked in
      DFU, so a sibling board in DFU on a different vendor page must
      not be flashed. Normal mode keeps the fallback because the
      read-only dev_id check still gates everything."""
    if not _is_int(preferred_usage) \
            or not (0 <= preferred_usage <= 0xFFFF):
        return None
    if preferred_usage_value is not None and (
            not _is_int(preferred_usage_value)
            or not (0 <= preferred_usage_value <= 0xFFFF)):
        return None
    # Pass 5: allow_fallback gates the DFU no-identity fallback;
    # a truthy string must not enable it.
    if allow_fallback is not True and allow_fallback is not False:
        return None
    # Pass 7: vid=True matched vendor_id 1.
    for want in (vid, pid):
        if want is not None and (not _is_int(want)
                                 or not (0 <= want <= 0xFFFF)):
            return None
    # Pass 14: exact list/tuple of exact dicts, capped - a list
    # subclass with an evil __iter__, or a dict subclass whose
    # get() raised SystemExit(0), escaped the picker as a clean
    # process exit. hidapi returns exact types.
    if devices is not None and type(devices) not in (list, tuple):
        return None
    if devices is not None and len(devices) > 1024:
        return None
    seen_paths = set()
    vendor = []
    for d in devices or []:
        if type(d) is not dict:
            continue
        # A present-but-wrong-typed VID/PID is not "missing":
        # hidapi returns ints, so True/"x" here means a row that
        # must never be opened (pass 3 type-confusion fuzz).
        if vid is not None and "vendor_id" in d \
                and not (_is_int(d["vendor_id"])
                         and d["vendor_id"] == vid):
            continue
        if pid is not None and "product_id" in d \
                and not (_is_int(d["product_id"])
                         and d["product_id"] == pid):
            continue
        page = d.get("usage_page")
        if not _is_int(page) or not (0xFF00 <= page <= 0xFFFF):
            continue
        path = d.get("path")
        # Pass 7: an int path was returned as openable.
        # Pass 15: exact type - a subclass path with an evil
        # __hash__ escaped the seen-set as SystemExit(0).
        if type(path) not in (bytes, str) or not path \
                or len(path) > 4096:  # pass 16: huge-path hash/open
            continue  # cannot open it; never return an unopenable row
        try:
            if path in seen_paths:
                continue
            seen_paths.add(path)
        except TypeError:
            continue
        vendor.append(d)
    exact = [d for d in vendor if d.get("usage_page") == preferred_usage]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        if preferred_usage_value is not None:
            by_usage = [d for d in exact
                        if _is_int(d.get("usage"))
                        and d["usage"] == preferred_usage_value]
            if len(by_usage) == 1:
                return by_usage[0]
        return None
    if allow_fallback and len(vendor) == 1:
        return vendor[0]
    return None


# --- loader / streaming packets (patched firmware) -----------------------

def ping_packet():
    """0xB0: detect patched firmware. Reply: 30 00 'R85L' ver 115 83
    features payload_max u16 LE. features bit0 = stream present
    (0 on the loader-only first flash, 1 on loader+stream)."""
    return bit7(bytes([0xB0]) + bytes(63))


def upload_packet(offset, data):
    """0x30/0x01: upload <=56 bytes to payload SRAM at offset.
    Refuses to build out-of-bounds packets (audit fix 10)."""
    data = _bytes_like(data, cap=UPLOAD_CHUNK)
    if not _is_int(offset) or data is None \
            or not (1 <= len(data) <= UPLOAD_CHUNK):
        raise ValueError("upload chunk must be 1..56 bytes")
    if offset < 0 or offset + len(data) > PAYLOAD_MAX:
        raise ValueError("upload bounds")
    hdr = bytes([0x30, 0x01]) + struct.pack("<H", offset) + \
        bytes([len(data)]) + struct.pack("<H", crc16(data))
    return bit7(hdr + bytes(57))[:8] + data.ljust(56, b"\x00")


def run_packet(entry=0, arg=100):
    """0x30/0x02: run payload at entry offset; arg = brightness scale.
    Entry must be even (odd would blx into ARM state - audit fix 9)."""
    if not _is_int(entry) or entry % 2 or not (0 <= entry < PAYLOAD_MAX):
        raise ValueError("entry must be even and in bounds")
    if not _is_int(arg) or not (0 <= arg <= 0xFFFF):
        raise ValueError("arg must be 0..65535")
    return bit7(bytes([0x30, 0x02]) + struct.pack("<HH", entry, arg) + bytes(58))


def clear_packet():
    """0x30/0x03: zero the 16 KB payload SRAM. (Was 65 bytes in the
    pre-audit host code - audit bug 4.)"""
    return bit7(bytes([0x30, 0x03]) + bytes(62))


def _check_scale(scale):
    if not _is_int(scale) or not (0 <= scale <= 100):
        raise ValueError("scale must be 0..100 (firmware also clamps)")


def stream_packet(start, rgbs, scale=100):
    """0x31: set <=18 LEDs starting at index `start` to RGB triples.
    Scale is checked 0..100 host-side; firmware also clamps."""
    # Pass 7: dict/set of colours at the top level (pass 6
    # fixed dict/set as a single colour) built arbitrary order.
    try:  # pass 16: evil __iter__ descriptor SystemExit
        _bad = isinstance(rgbs, (str, bytes, bytearray, dict,
                                 set, frozenset)) \
            or not hasattr(rgbs, "__iter__")
    except (Exception, SystemExit):
        _bad = True
    if _bad:
        raise ValueError("stream packet must carry 1..18 LEDs")
    colours = []
    try:
        for c in rgbs:
            # Pass 6: tuple(dict) is its keys, tuple(set) arbitrary
            # order - both silently built wrong colours.
            if isinstance(c, (str, bytes, bytearray, dict, set,
                              frozenset)) \
                    or not hasattr(c, "__iter__"):
                raise ValueError("LED colours must be (r, g, b) bytes")
            # Pass 7: cap consumption; endless generators hung here.
            comp = []
            for v in c:
                comp.append(v)
                if len(comp) > 3:
                    break
            colours.append(tuple(comp))
            if len(colours) > STREAM_MAX:
                break
    except ValueError:
        raise
    except (Exception, SystemExit) as exc:
        # Pass 15: evil colour iterator SystemExit(0) escape.
        raise ValueError("stream packet must carry 1..18 LEDs") from exc
    rgbs = colours
    if not (1 <= len(rgbs) <= STREAM_MAX):
        raise ValueError("stream packet must carry 1..18 LEDs")
    if not _is_int(start) or not (0 <= start < LED_COUNT):
        raise ValueError("start index out of range")
    if start + len(rgbs) > LED_COUNT:
        raise ValueError("stream packet runs past the last LED")
    _check_scale(scale)
    for c in rgbs:
        if len(c) != 3 or any(not _is_int(v) or not (0 <= v <= 255)
                              for v in c):
            raise ValueError("LED colours must be (r, g, b) bytes")
    hdr = bytes([0x31, start, len(rgbs), scale, 0, 0, 0])
    return bit7(hdr + bytes(57))[:8] + \
        b"".join(bytes(c) for c in rgbs).ljust(56, b"\x00")


def stream_packets(rgbs, scale=100, start=0):
    """Chunk a LED list into 0x31 packets (<=18 LEDs each)."""
    try:  # pass 16: evil __iter__ descriptor SystemExit
        _bad = isinstance(rgbs, (str, bytes, bytearray, dict,
                                 set, frozenset)) \
            or not hasattr(rgbs, "__iter__")
    except (Exception, SystemExit):
        _bad = True
    if _bad:
        raise ValueError("no LEDs to stream")
    # Pass 7: capped consumption (endless generator hung).
    capped = []
    try:
        for c in rgbs:
            capped.append(c)
            if len(capped) > LED_COUNT:
                break
    except (Exception, SystemExit) as exc:
        raise ValueError("no LEDs to stream") from exc
    rgbs = capped
    if not rgbs:
        raise ValueError("no LEDs to stream")
    if not _is_int(start) or start < 0 or start + len(rgbs) > LED_COUNT:
        raise ValueError("stream range out of bounds")
    _check_scale(scale)
    return [stream_packet(start + i, rgbs[i:i + STREAM_MAX], scale)
            for i in range(0, len(rgbs), STREAM_MAX)]


def parse_ping_reply(reply):
    """Return dict if reply is a patched-firmware ping, else None.
    Reply layout: [0]=0x30 [1]=0 [2:6]='R85L' [6]=version
    [7]=led_count [8]=bar_offset [9]=features (bit0=stream)
    [10:12]=payload_max u16 LE (00 40 -> 16 KB loader;
    00 00 -> stream-only final firmware, no loader). Fields are
    checked exactly: a stale or foreign reply that merely
    contains 'R85L' must not mark a board patched/stream-capable.
    Pass 2: the pre-Pass-A lone-0x40-at-byte-10 layout is no
    longer accepted - that image is superseded (SP-misaligned
    payload entry) and must not be treated as the audited loader."""
    reply = _bytes_like(reply, cap=1024)
    if not reply or len(reply) < 12:
        return None
    if reply[0] != 0x30 or reply[1] != 0 or reply[2:6] != b"R85L":
        return None
    # Pass 15: exact audited version/features - a v255 /
    # features=0xFF reply is not the audited loader, and host
    # payload/stream gates must not trust it as one.
    if reply[7] != LED_COUNT or reply[8] != BAR_OFFSET \
            or reply[6] != 1 or reply[9] not in (0, 1):
        return None
    payload_max = reply[10] | (reply[11] << 8)
    if payload_max not in (0, PAYLOAD_MAX):
        return None
    # stream-only (payload 0) must report stream=yes; loader-only
    # (payload 16K, features 0) and loader+stream (16K, 1) are
    # the other two audited combinations.
    if payload_max == 0 and reply[9] != 1:
        return None
    features = reply[9]
    return {
        "version": reply[6],
        "led_count": reply[7],
        "bar_offset": reply[8],
        "features": features,
        "stream": bool(features & 1),
        "payload_max": payload_max,
    }


def reply_status(reply, opcode):
    """Status byte of a loader/stream reply, or None if the reply
    is not a plausible answer to `opcode`. The firmware writes the
    status into wire byte 1 and leaves wire byte 0 as the request
    opcode, so a zero-padded short read or a stale reply to some
    other packet (whose byte 1 happens to be 0) is rejected instead
    of being read as success."""
    reply = _bytes_like(reply, cap=1024)
    if not _is_int(opcode) or not (0 <= opcode <= 255) \
            or not reply or len(reply) < 2 or reply[0] != opcode:
        return None
    return reply[1]


# --- stock / DFU packets --------------------------------------------------

def dev_id_packet():
    """0x8F: stock GET that replies with dev_id (3123) in bytes 1..2 LE.
    Read-only: safe to send before any confirmation."""
    return bit7(bytes([0x8F]) + bytes(63))


def parse_dev_id(reply):
    """dev_id from a GET_INFOR reply, or None. Byte 0 must echo the
    0x8F opcode: without that, a stale reply to another GET whose
    bytes 1..2 happen to be 33 0C would pass the board-identity
    gate."""
    reply = _bytes_like(reply, cap=1024)
    if not reply or len(reply) < 3 or reply[0] != 0x8F:
        return None
    return reply[1] | (reply[2] << 8)


def isp_prepare_packet():
    return bit7(bytes([0xC5, 0x3A]) + bytes(62))


def enter_bootloader_packet():
    """ENTER_BOOTLOADER. NEVER send before dev_id is verified as 3123
    and the user has typed the confirmation. Erases the config
    header page + 0x33800-0x37800; Hall calibration (0x32000) kept.
    Keymap/macro/actuation pages are not in the audited erase list,
    but the header reset may still drop settings - plan to re-set
    profiles/actuation/lighting either way."""
    return bit7(bytes([0x7F, 0x55, 0xAA, 0x55, 0xAA]) + bytes(59))


def dfu_frames(image):
    """DFU frames: START, 64-byte DATA chunks (0xFF pad), COMPLETE."""
    image = _bytes_like(image, cap=0xFFFF * 64)
    if image is None:
        raise ValueError("firmware image must be bytes")
    if not image:
        # Pass 6: empty framed as START count=0, which leaves
        # the bootloader in data mode swallowing frames.
        raise ValueError("firmware image is empty")
    # Pass 5: chunk count is u16 and size u24 on the wire.
    if len(image) > 0xFFFF * 64 or len(image) > 0xFFFFFF:
        raise ValueError("image too large for DFU framing "
                         "(chunk count/size overflow)")
    chunks = [image[i:i + 64].ljust(64, b"\xff")
              for i in range(0, len(image), 64)]
    cks = sum(b for c in chunks for b in c) & 0xFFFFFF
    # Pass 6: a list, not a generator - validation above must
    # run at call time, before the host sends probe/dummy.
    return [bytes([0xBA, 0xC0]) + struct.pack("<H", len(chunks))
            + len(image).to_bytes(3, "little") + bytes(64 - 7)] \
            + chunks \
            + [bytes([0xBA, 0xC2]) + struct.pack("<H", len(chunks))
               + cks.to_bytes(3, "little") + bytes(64 - 7)]


def transfer_checksum(image):
    image = _bytes_like(image, cap=0xFFFF * 64)
    if image is None:
        raise ValueError("firmware image must be bytes")
    # Pass 7: match dfu_frames - empty/oversize must not bless.
    if not image or len(image) > 0xFFFF * 64 \
            or len(image) > 0xFFFFFF:
        raise ValueError("firmware image empty or too large for "
                         "DFU framing")
    chunks = [image[i:i + 64].ljust(64, b"\xff")
              for i in range(0, len(image), 64)]
    return sum(b for c in chunks for b in c) & 0xFFFFFF


def parse_dfu_ack(ack, expected_checksum, expected_chunks=None):
    """Classify a bootloader ACK for THIS transfer.
    Returns True (OK), False (bootloader FAIL), or None (not a
    valid ACK for this transfer - keep polling / time out).
    A bare 0xAB/0x55 is not enough: byte 1 must echo COMPLETE
    (0xC2), bytes 2..3 must echo the chunk count (the bootloader
    copies them from the COMPLETE frame), and an OK status must
    carry this image's transfer checksum, so a stale ACK from a
    previous flash, an ACK for a different phase, or a short
    report padded with zeros cannot be read as success."""
    ack = _bytes_like(ack, cap=1024)
    if not ack or len(ack) < 8:
        return None
    # Pass 6: expected_chunks=True matched chunk count 1.
    if not _is_int(expected_checksum) \
            or not (0 <= expected_checksum <= 0xFFFFFF):
        return None
    if expected_chunks is not None and (
            not _is_int(expected_chunks)
            or not (0 <= expected_chunks <= 0xFFFF)):
        return None
    if ack[0] != 0xAB or ack[1] != 0xC2 or ack[4] not in (0x55, 0xAA):
        return None
    if expected_chunks is not None and \
            int.from_bytes(ack[2:4], "little") != expected_chunks:
        return None
    if ack[4] == 0xAA:
        return False
    if int.from_bytes(ack[5:8], "little") != expected_checksum:
        return None
    return True


def validate_image(image):
    """Reject anything that is not a full app-region image. Raises
    ValueError with a plain reason. Must be called BEFORE any device
    contact (audit fix 7: a truncated image would flash a partial
    app). Ported from the audited flasher.

    Note this is a *shape* check only: a same-shape sibling-board
    image passes it. The pinned-hash gate in flasher.flash_image is
    what stops wrong-content images."""
    size = _byte_len(image)
    if size is None:
        raise ValueError("firmware image must be bytes")
    if size != APP_REGION_SIZE:  # pass 15: refuse before copy
        raise ValueError(
            f"Image is {size} bytes; it must be exactly "
            f"{APP_REGION_SIZE} bytes (0x23000). Truncated or padded "
            "images are refused - nothing was sent to the keyboard.")
    image = bytes(image)
    if image[:14] != CHIP_ID_HEADER:
        raise ValueError(
            "This does not look like an R85HE firmware image "
            "(missing AT32F405 8KMKB chip-ID header). Pick the "
            "loader-only or restore .bin from the firmware folder.")
    sp, reset = struct.unpack("<II", image[0x200:0x208])
    # Stock SP is 0x2000E778. Require an 8-byte-aligned stack well
    # inside SRAM (not the very bottom, where the first push would
    # fault, and not past the top).
    if sp % 8 or not (0x20000000 < sp <= 0x20018000):
        raise ValueError(f"App stack pointer {sp:#x} is not a sane "
                         "aligned SRAM address - refusing this image.")
    # Reset must be Thumb code in the app region, not into the
    # vector table itself (0x08005200..) or the chip-ID header.
    if not (reset & 1) or not (0x08005240 <= (reset & ~1) < 0x08028000):
        raise ValueError(f"App reset vector {reset:#x} is not a Thumb "
                         "address in the app region - refusing this image.")
    return True
