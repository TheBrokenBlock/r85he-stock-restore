# R85HE Stock Restore

**Put the exact factory firmware back on an Attack Shark R85HE keyboard** — for keyboards that are dark, stuck after an interrupted firmware update, or just need to go back to stock.

One file, one job. No custom firmware, no SignalRGB, no options to get wrong. If your R85HE stopped working after a firmware update, this is the tool to try before opening the keyboard or giving up on it.

> For the **Attack Shark R85HE, device ID `3123`** only. The tool checks the device ID before flashing in normal mode and refuses other boards.

## Quick start

1. Download **`R85HE-Stock-Restore.bat`** from the [latest release](https://github.com/TheBrokenBlock/r85he-stock-restore/releases/latest) (one file, everything inside).
2. Plug the keyboard in with its **USB cable** (wired, not wireless). Close GearHub, SignalRGB and the IoT driver. Unplug any second similar keyboard.
3. Double-click the file. If Python is missing it tells you where to get it (free, tick *"Add python.exe to PATH"*); it installs the small `hidapi` connection library for you.
4. Read what it found, type **`yes`**, wait ~15 seconds. **Do not unplug mid-restore.**
5. It verifies the keyboard answers again in normal mode (`dev_id 3123`) and says **SUCCESS**. Re-do your profiles/actuation/lighting in GearHub afterwards.

**Keyboard completely dark / not detected?** That's usually recovery (DFU) mode after an interrupted update — not a brick. Unplug it, wait 5 seconds, plug it back in, and run the tool again. It detects recovery mode (`3151:502A`), walks you through the unplug/replug, and restores from there. Don't open the keyboard.

## Who this is for

- A firmware update (GearHub or otherwise) was interrupted and the keyboard is dark or not typing.
- The keyboard shows up as `3151:502A` / "USB KEYBOARD BOOT" instead of a keyboard.
- You installed custom firmware and want exact stock back.
- GearHub says no firmware is available / "already up to date" but the board is clearly not OK. (The vendor cloud has no published image for device 3123, which is why this exists.)

## Warnings, plainly

- **Settings reset.** Entering the bootloader erases the config area — stock behavior, happens on every flash including restore. Profiles, actuation and lighting need redoing in GearHub. **Hall-effect calibration is preserved.**
- **Wired only**, one board plugged in, GearHub/SignalRGB/IoT closed.
- **Don't unplug during the ~15 s transfer.** If it does get interrupted, unplug/replug and run the tool again — the bootloader region is never written, so recovery over USB is the designed path.
- In recovery (DFU) mode the keyboard's identity **cannot** be checked, so the tool asks you to confirm it's your own R85HE and the only such board plugged in.
- Unofficial community tool, not affiliated with Attack Shark. Flashing firmware is at your own risk; provided as-is, without warranty.

## How it works

The R85HE's resident bootloader accepts a firmware image over USB HID. This tool sends the exact stock app image with the pacing the bootloader actually needs: it has a **single 64-byte receive buffer, no queue and no flow control**, so sending frames too fast silently loses one and the board waits in recovery mode forever. The transfer here is paced at 5 ms/frame plus settle delays (~15 s total) — slower is correct.

Safety gates: the image is SHA-256-pinned and shape-validated before any device contact; in normal mode the device ID must read `3123` before you're asked to type `yes` (and is re-checked before the bootloader is entered); success is only claimed after the board answers again in normal mode as `dev_id 3123`.

| Image | SHA-256 |
|---|---|
| `r85he-restore-dfu.bin` (exact stock restore) | `61c3783fc2ddfde54d1fa1be26f3597eae762b61f7b91ef71e8ee63e8de7894e` |

## Running from source

```bat
python stock_restore.py            :: real keyboard
python stock_restore.py --mock     :: simulation, sends nothing
python stock_restore.py --mock-dfu :: simulate a stuck board
python tests\run_tests.py          :: mock test suite
```

Needs Python 3.10+ and `pip install hidapi` for a real keyboard.

## Related

- **[r85he-signalrgb](https://github.com/TheBrokenBlock/r85he-signalrgb)** — per-LED SignalRGB control for this keyboard (all 115 LEDs, including the 32-LED top bar). This restore tool is its safety net, split out so people who only need recovery don't have to touch custom firmware.

## Credits

Made by **Cayden Braswell**, who tore down his R85HE, dumped and reverse-engineered the firmware, recovered his own board from a failed flash with this exact path, and figured nobody else should have to go through that blind.

If this brought your keyboard back, a star is appreciated — and saying so in the thread where you found it helps the next person.
