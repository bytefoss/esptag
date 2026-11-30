# esptag

_Turn a few-dollar ESP32 into a Google Find Hub locator tag — on firmware you control._

![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)

**esptag** is an open-source Google Fast Pair **locator tag** for the **ESP32**. It pairs through the
normal Android Fast Pair sheet and registers in **Google Find Hub** (the Find My Device network), so
it can be located on the crowd-sourced finding network like a commercial tracker tag — but on a
few-dollar ESP32 dev board, with firmware you control.

It is a clean-room implementation written from Google's public
[Fast Pair](https://developers.google.com/nearby/fast-pair/specifications/introduction) and
[Find Hub Network](https://developers.google.com/nearby/fast-pair/specifications/extensions/fmdn)
specifications and the IETF
[DULT](https://datatracker.ietf.org/doc/html/draft-ietf-dult-accessory-protocol) draft, on
**ESP-IDF + NimBLE**. It shares no code with any vendor SDK.

Verified on an **ESP32-C6** and a **classic ESP32** (the original ESP32-WROOM, Bluetooth 4.2): both
pair and register in Find Hub on real hardware.

<p align="center">
  <img src="assets/fast-pair-sheet.jpg" alt="The Android Fast Pair pairing sheet appearing next to an ESP32 dev board, ready to connect" width="300">
  &nbsp;&nbsp;
  <img src="assets/find-hub-located.jpg" alt="A classic ESP32 dev board located in Google Find Hub as “ESPtag” — shown on the map, “Near you right now”, with Play sound and Battery OK" width="300">
</p>
<p align="center">
  <em>A classic ESP32 running esptag: pairing through the Android Fast Pair sheet (left), then located live in Google Find Hub (right).</em>
</p>

**Tested end to end on real hardware** — both boards were paired from a phone, added to the finding
network, located remotely, rung on demand, and reset; the protocol parsers are additionally fuzzed on
the host.

The demo was produced with a Fast Pair model ID and anti-spoofing key that aren't mine to share, so
they're not in this repo. To reproduce it you'll need your own registered credentials — see
[Bring your own Fast Pair credentials](#you-must-bring-your-own-fast-pair-credentials).

> **Disclaimer.** This is an independent hobby project, not affiliated with or endorsed by Google. You
> must supply your own Google-registered Fast Pair credentials, and using them is subject to Google's
> program terms (see below). Don't impersonate another company's product. No warranty.

## Contents

- [Supported boards](#supported-boards)
- [What it does](#what-it-does) · [How it works](#how-it-works)
- [Bring your own Fast Pair credentials](#you-must-bring-your-own-fast-pair-credentials)
- [Prerequisites](#prerequisites) · [Build](#build) · [Flash](#flash)
- [Button and LED](#button-and-led) · [Verify in Find Hub](#verify-in-find-hub-android)
- [Testing](#testing) · [Limitations](#limitations)
- [Contributing](#contributing) · [License](#license)

## Supported boards

One codebase, any BLE-capable ESP32 — a single `#if` in `main.c` picks the advertising path:

| Variant | Advertising | Status |
|---|---|---|
| ESP32-C6 | Extended (BLE 5) | hardware-verified; BLE light sleep enabled |
| Classic ESP32 | Legacy (BLE 4.2) | hardware-verified; BLE modem sleep enabled |
| ESP32-C3 / S3 / H2 / C2 | Extended (BLE 5) | build-verified; same code path as the C6 |

Build it for your target with `./build.sh <target>` (see [Build](#build)). The C6 and classic ESP32
are tested on real hardware; the others compile from the identical BLE-5 path and are build-verified.
(Note: there's no way to *simulate* this — ESP32 emulators don't model the Bluetooth radio, so Find
Hub behaviour can only be confirmed on a physical board.)

---

## What it does

- Advertises as a Fast Pair device and shows the Android pairing sheet.
- Completes Fast Pair key-based pairing and stores the owner account key.
- Provisions into Find Hub and advertises a **rotating ephemeral identifier** so the network can
  locate it without linking it across time.
- Rotates the identifier and BLE address together every ~17 minutes, and recovers its clock after a
  power loss.
- Rings (drives an LED) on request from Find Hub.
- Implements the **DULT Accessory Non-Owner Service** and **unwanted-tracking (separated) mode**, so a
  stranger's phone can detect and silence a tag that is travelling with them — the anti-stalking
  safety feature required of a location tracker.

### Status

| Feature | ESP32-C6 | Classic ESP32 |
|---|---|---|
| Fast Pair pairing + Find Hub provisioning | working (on hardware) | working (on hardware) |
| Rotating identifier, clock recovery | working | working |
| DULT Accessory Non-Owner Service | working | working |
| Ringing (LED) | working | working |
| Unwanted-tracking mode (frame `0x41`, 24 h address) | implemented* | implemented* |
| Recovery / identification modes, BLE identifier lookup | not built yet | not built yet |
| Low-power sleep | BLE light sleep (CPU + radio sleep between adverts) | not yet (needs a 32 kHz crystal) |

\* Unwanted-tracking mode is activated remotely by the Find Hub network, so it is covered by the host
test and code review rather than a live over-the-air activation.

The crypto is checked at every boot against Google's published test vectors and an independently
computed identifier, and the identifier's rotation-window behaviour is checked too; the tag refuses to
start if any check fails.

---

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/how-it-works-dark.svg">
  <img alt="How esptag works: 1) the owner pairs the tag through the Android Fast Pair sheet and keys are stored on the tag; 2) the tag beacons a rotating encrypted ID over BLE every 2s; 3) any nearby Android silently relays an encrypted location to Google; 4) the owner opens Find Hub and only their key decrypts the reports. End-to-end encrypted, with DULT anti-stalking." src="assets/how-it-works-light.svg" width="100%">
</picture>

A Bluetooth 5 part (ESP32-C6, C3, S3, …) advertises the Find Hub and Fast Pair frames as two
concurrent **extended-advertising** sets, each with its own address. The classic ESP32 is Bluetooth
4.2 and has no extended advertising, so it uses a single **legacy advertiser** carrying one frame at a
time — a provisioned tag is not discoverable, so the two frames never need to run at once. The split
is one `#if CONFIG_BT_NIMBLE_EXT_ADV` in [`main/main.c`](main/main.c); everything else is shared.

Crypto uses ESP-IDF's Mbed TLS (AES, SHA-256, HMAC, P-256 ECDH) plus a vendored
[micro-ecc](https://github.com/kmackay/micro-ecc) for **secp160r1**, which the 160-bit ephemeral
identifier needs and Mbed TLS no longer provides.

```
main/
  main.c         boot, NVS, advertising (extended + legacy), rotation, button + LED, factory reset
  fast_pair.c    Fast Pair GATT service, key-based pairing, owner account key, advertising payloads
  fmdn.c         Find Hub: Beacon Actions, clock, ephemeral identifier, ringing, unwanted-tracking mode
  dult.c         DULT Accessory Non-Owner Service (accessory info, play sound)
components/
  secp160r1/     micro-ecc wrapper for the 160-bit curve
test/            host-side tests (see Testing)
```

---

## You must bring your own Fast Pair credentials

Google Fast Pair and Find Hub require a Google-registered **Fast Pair Model ID** and its matching
**anti-spoofing private key** (a 32-byte P-256 scalar), issued to device makers enrolled in Google's
Fast Pair program, and the model ID must have the **Find Hub** capability enabled in the Nearby Device
Console. **This repository contains no model ID and no key** — you supply your own at build time, and
doing so is subject to Google's Fast Pair program terms.

Do not use another product's identity. Keep your model ID and key out of the repo (they live in
`secrets.env`, which is gitignored) and never commit a built `.bin` — it embeds the key.

---

## Prerequisites

- An **ESP32-C6** (or other Bluetooth 5 ESP32) **or** a classic **ESP32** dev board.
- **ESP-IDF v6.0** installed, with `IDF_PATH` set or ESP-IDF at `~/esp/esp-idf`.
  See the [ESP-IDF getting-started guide](https://docs.espressif.com/projects/esp-idf/en/latest/esp32/get-started/).
- Your **Fast Pair model ID + anti-spoofing key** (see above).

## Build

1. **Add your credentials** (once):

   ```bash
   cp secrets.env.example secrets.env
   # then edit secrets.env — set FP_MODEL_ID and FP_ANTI_SPOOFING_KEY
   ```

2. **Build** for your board:

   ```bash
   ./build.sh                  # ESP32-C6 (default) -> build_esp32c6/esptag.bin
   ./build.sh esp32            # classic ESP32      -> build_esp32/esptag.bin
   ./build.sh esp32c3          # any BLE-capable ESP32 target works: c3, s3, h2, c2, ...
   ```

`build.sh` loads `secrets.env`, selects the target, and runs the ESP-IDF build. The target can be any
BLE-capable ESP32 (`esp32`, `esp32c3`, `esp32c6`, `esp32s3`, `esp32h2`, `esp32c2`, …); `esp32` uses the
legacy-advertiser path and the rest use extended advertising. If `idf.py` is not on your `PATH` it
sources `$IDF_PATH/export.sh` (default `~/esp/esp-idf`).

### Cloning a specific product's identity

To make the tag report a specific manufacturer/model name and firmware version (for example to match a
model ID registered for an existing product), copy `sdkconfig.local.example` to `sdkconfig.local`
(gitignored) and fill it in. Find Hub reads the firmware version over DULT and compares it with the
console, so it must match or provisioning is refused with `FIRMWARE_OUT_OF_DATE`.

## Flash

```bash
./build.sh flash            # build the C6, flash over USB, open the serial log (Ctrl+] to exit)
./build.sh esp32 flash      # same for the classic ESP32
```

The ESP32-C6 appears as a native USB-JTAG serial port; a classic ESP32 dev board appears as a
CP2102/CH340 USB-serial port. If your board does not auto-reset into the bootloader, hold its **BOOT**
button while flashing starts.

## Button and LED

Defaults (override in `sdkconfig.local` or with `idf.py menuconfig`):

| | ESP32-C6 | Classic ESP32 | Behaviour |
|---|---|---|---|
| Button | GPIO 9 (BOOT) | GPIO 0 (BOOT) | Short press: pairing mode on/off, or stop ringing. Hold 10 s (fast-strobe warning) then to 13 s: factory reset. Release during the warning to cancel. |
| LED | GPIO 15 | GPIO 2 | The pattern shows the state at a glance (below). |

The LED patterns, from a glance:

| Pattern | State |
|---|---|
| Slow blink (1 Hz) | Unprovisioned — ready to pair |
| Medium blink (~2.5 Hz) | Paired, Find Hub setup in progress |
| Double-pulse beacon every 1 s | Ringing — "find me" (Find Hub or DULT) |
| Brief double-flash every 3 s | Provisioned and tracked in Find Hub (a low-power heartbeat) |
| Fast strobe | Factory-reset warning while the button is held — release to cancel |
| Off | Idle and unprovisioned (e.g. just after a factory reset, before you press the button) |

A fresh tag starts in pairing mode. After a factory reset it stays silent until you press the button.

## Verify in Find Hub (Android)

Hold the tag close to an Android phone; the Fast Pair sheet appears only at close range. With `adb`:

```bash
adb shell dumpsys activity service com.google.android.gms/.nearby.discovery.service.DiscoveryService | grep -iE 'ModelId|bonded|hasSpot|result='
```

The serial log shows each step: `Key-based pairing accepted`, `Owner account key stored`,
`Ephemeral identity key set: the tag is provisioned`.

---

## Testing

`test/run.sh` runs on the host — no board required:

- **GATT parser fuzz** — compiles the real `fmdn.c`, `dult.c` and `fast_pair.c` against a fake platform
  and drives their write handlers with a million malformed, boundary, oversized, replayed and random
  inputs each, under AddressSanitizer + UndefinedBehaviorSanitizer. Any out-of-bounds read, overflow
  or failed assert fails the run. (This found and fixed a reboot a crafted Beacon Actions write could
  trigger.) It also checks that unwanted-tracking mode flips the advertised frame `0x40` ⇄ `0x41`.
- **secp160r1 EID vector** — checks the identifier maths against an independently computed value.

```bash
source ~/esp/esp-idf/export.sh    # for the bundled micro-ecc source (sets IDF_PATH)
./test/run.sh
```

`test/ble_fuzz.py` is an optional on-device resilience test: it connects over Bluetooth and hammers
every characteristic while watching the serial log for a crash. It needs a host with Bluetooth
permission and `pip install bleak pyserial`.

---

## Limitations

- **Battery life.** The ESP32-C6 build enables BLE light sleep (`CONFIG_BT_LE_SLEEP_ENABLE` +
  `CONFIG_PM_ENABLE`, see `sdkconfig.defaults.esp32c6`): the CPU and radio sleep between the 2 s
  advertising events, using the main crystal as the low-power clock so no extra parts are needed. That
  still idles well above a dedicated BLE tag SoC — adding a 32.768 kHz crystal (with
  `CONFIG_RTC_CLK_SRC_EXT_CRYS`) and slowing the firmware's 50 ms UI tick when idle would lower it
  further. The classic ESP32 has no sleep yet (it needs a 32 kHz crystal for BLE light sleep) and idles
  near 2 mA. Treat both as USB-powered or large-battery devices, and measure actual current with a meter
  for your board.
- **No real sounder or accelerometer.** Ringing drives an LED, and motion detection is absent, so the
  DULT unwanted-tracking experience is nominal — fine for personal use, not certification.
- **Not certified.** This is a hobby implementation, not a Google-certified Find Hub accessory.

## Contributing

Issues and pull requests are welcome. A few conventions keep it maintainable:

- The GATT write parsers are covered by a host AddressSanitizer fuzz (`test/run.sh`, no board needed).
  Run it before submitting changes to `fmdn.c`, `fast_pair.c` or `dult.c`.
- Keep chip-specific code behind the `#if CONFIG_BT_NIMBLE_EXT_ADV` split in `main.c`; everything else
  is shared across variants.
- Never commit `secrets.env`, `sdkconfig.local`, or a built `.bin` — they carry credentials or the
  anti-spoofing key (all are gitignored).

## License

Apache-2.0 — see [LICENSE](LICENSE).

Not affiliated with or endorsed by Google. "Fast Pair", "Find Hub" and "Find My Device" are trademarks
of Google LLC. Use of the Fast Pair program, and of any model ID and key, is subject to Google's terms.
