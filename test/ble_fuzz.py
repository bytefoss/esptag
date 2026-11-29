#!/usr/bin/env python3
"""On-device BLE resilience test for the esptag ESP32 build.

Bombards every writable GATT characteristic with malformed, boundary, oversized, replayed and
random input while watching the tag's serial log for any crash (assert / abort / reboot). After
each battery it checks the tag is still alive and rejecting input, not crashing. The tag rejects
every unauthenticated operation, so this never changes its provisioning state.
"""
import asyncio
import os
import random
import sys
import threading
import time

import serial
from bleak import BleakClient, BleakScanner
from bleak.exc import BleakError

# Serial port the tag is on. Override with the ESPTAG_PORT env var (e.g. /dev/cu.usbmodem101 on
# macOS, /dev/ttyUSB0 or /dev/ttyACM0 on Linux).
SERIAL_PORT = os.environ.get("ESPTAG_PORT", "/dev/ttyUSB0")
FP_SERVICE = "0000fe2c-0000-1000-8000-00805f9b34fb"
KEY_BASED_PAIRING = "fe2c1234-8366-4814-8eb0-01de32100bea"
PASSKEY = "fe2c1235-8366-4814-8eb0-01de32100bea"
ACCOUNT_KEY = "fe2c1236-8366-4814-8eb0-01de32100bea"
BEACON_ACTIONS = "fe2c1238-8366-4814-8eb0-01de32100bea"
DULT_CHAR = "8e0c0001-1d68-fb92-bf61-48377421680e"
CRASH_MARKERS = ("assert", "abort", "Guru Meditation", "rst:0x", "Backtrace", "StoreProhibited",
                 "LoadProhibited", "panic")

random.seed(1234)  # reproducible


class SerialWatcher:
    """Reads the tag's serial log in a thread and records crash markers and reboots."""

    def __init__(self, port):
        self.serial = serial.Serial(port, 115200, timeout=0.2)
        self.lines = []
        self.crashes = []
        self.boots = 0
        self._stop = False
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self):
        buf = b""
        while not self._stop:
            buf += self.serial.read(4096)
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                line = raw.decode(errors="replace").rstrip()
                self.lines.append(line)
                if any(m in line for m in CRASH_MARKERS):
                    self.crashes.append(line)
                if "Calling app_main()" in line or "Crypto self-check passed" in line:
                    self.boots += 1

    def marker(self):
        return (len(self.crashes), self.boots)

    def stop(self):
        self._stop = True
        self._thread.join(timeout=2)
        self.serial.close()


async def find_tag(watcher):
    """Scan for the tag and return a connected client. Identifies it by the Beacon Actions char."""
    print("Scanning for the tag (up to 20 s)...")
    seen = {}
    for _ in range(4):
        devices = await BleakScanner.discover(timeout=5.0, return_adv=True)
        for dev, adv in devices.values():
            uuids = " ".join(adv.service_uuids or []).lower()
            if "feaa" in uuids or "fe2c" in uuids or (adv.local_name == "esptag"):
                seen[dev.address] = (dev, adv.rssi if adv.rssi is not None else -999)
        if seen:
            break
    for dev, _ in sorted(seen.values(), key=lambda x: -x[1]):
        try:
            client = BleakClient(dev)
            await client.connect(timeout=10.0)
            chars = {c.uuid.lower() for s in client.services for c in s.characteristics}
            if BEACON_ACTIONS in chars:
                print(f"Connected to the tag ({dev.address}).")
                return client
            await client.disconnect()
        except Exception as exc:
            print(f"  candidate {dev.address} not the tag ({exc})")
    return None


def payloads(sizes, rounds):
    """Boundary-length buffers plus random fuzz of each size."""
    out = [b"", b"\x00", b"\xff", bytes([0x00] * 15), bytes([0xff] * 16)]
    for n in sizes:
        out.append(bytes([0x41] * n))
        for _ in range(rounds):
            out.append(bytes(random.getrandbits(8) for _ in range(n)))
    return out


async def write_battery(client, char, bufs, results, name):
    """Write every buffer, swallowing GATT errors (a rejection is correct), and record crashes."""
    rejected = sent = 0
    for buf in bufs:
        try:
            await client.write_gatt_char(char, buf, response=True)
            sent += 1
        except BleakError:
            rejected += 1  # the tag returned a GATT error: a correct rejection
        except Exception as exc:
            results.append(f"FAIL {name}: unexpected error on {len(buf)}B write: {exc}")
            return False
    print(f"  {name}: {len(bufs)} writes ({sent} accepted, {rejected} rejected by the tag)")
    return True


async def beacon_actions_battery(client, results):
    """Beacon Actions needs a nonce read first; also test replayed and post-read writes."""
    bufs = payloads([2, 10, 16, 40, 100, 300], 8)
    # Opcode sweep with deliberately wrong auth (all data IDs, valid frame shape).
    for data_id in range(0x00, 0x10):
        for extra in (0, 8, 32, 40):
            length = 8 + extra
            bufs.append(bytes([data_id, length]) + bytes(length))
    ok = True
    for buf in bufs:
        try:
            await client.read_gatt_char(BEACON_ACTIONS)  # fresh nonce each time
        except Exception as exc:
            results.append(f"FAIL beacon-actions: read (nonce) failed: {exc}")
            return False
        try:
            await client.write_gatt_char(BEACON_ACTIONS, buf, response=True)
        except BleakError:
            pass
        except Exception as exc:
            results.append(f"FAIL beacon-actions: unexpected error on {len(buf)}B: {exc}")
            return False
    # Replay: one nonce, two writes (the second reuses a consumed nonce).
    try:
        await client.read_gatt_char(BEACON_ACTIONS)
        for _ in range(2):
            try:
                await client.write_gatt_char(BEACON_ACTIONS, bytes([0x01, 0x08]) + bytes(8),
                                             response=True)
            except BleakError:
                pass
    except Exception as exc:
        results.append(f"FAIL beacon-actions: replay path error: {exc}")
        return False
    print(f"  beacon-actions: {len(bufs) + 2} writes (each preceded by a nonce read)")
    return ok


async def liveness(client, results, label):
    """The tag must still answer a Beacon Actions read with a 9-byte challenge."""
    try:
        value = await client.read_gatt_char(BEACON_ACTIONS)
    except Exception as exc:
        results.append(f"FAIL liveness after {label}: tag unresponsive: {exc}")
        return False
    if len(value) != 9 or value[0] != 0x01:
        results.append(f"FAIL liveness after {label}: bad challenge {value.hex()}")
        return False
    return True


async def main():
    watcher = SerialWatcher(SERIAL_PORT)
    time.sleep(1)
    results = []
    client = await find_tag(watcher)
    if client is None:
        watcher.stop()
        print("\nFAIL: could not find the tag. Is it powered and in range?")
        return 2

    try:
        batteries = [
            ("key-based-pairing", KEY_BASED_PAIRING, payloads([1, 15, 16, 48, 80, 81, 100, 300], 8)),
            ("passkey", PASSKEY, payloads([1, 16, 80, 300], 6)),
            ("account-key", ACCOUNT_KEY, payloads([1, 16, 17, 80, 300], 6)),
            ("dult", DULT_CHAR, payloads([1, 2, 4, 20, 100, 300], 8)),
        ]
        start_crashes, start_boots = watcher.marker()
        for name, char, bufs in batteries:
            before = watcher.marker()
            if not await write_battery(client, char, bufs, results, name):
                break
            if not await liveness(client, results, name):
                break
            after = watcher.marker()
            if after != before:
                results.append(f"FAIL {name}: tag crashed/rebooted during the battery "
                               f"(crashes {before[0]}->{after[0]}, boots {before[1]}->{after[1]})")
        # Beacon Actions (authenticated channel) gets its own battery.
        before = watcher.marker()
        await beacon_actions_battery(client, results)
        await liveness(client, results, "beacon-actions")
        after = watcher.marker()
        if after != before:
            results.append(f"FAIL beacon-actions: tag crashed/rebooted "
                           f"(crashes {before[0]}->{after[0]}, boots {before[1]}->{after[1]})")
    finally:
        try:
            await client.disconnect()
        except Exception:
            pass
        time.sleep(1)
        watcher.stop()

    total_crashes, total_boots = watcher.marker()
    print("\n=== Result ===")
    if results:
        for line in results:
            print(line)
    if total_crashes > start_crashes or total_boots > start_boots:
        print(f"Serial saw {total_crashes - start_crashes} crash marker(s), "
              f"{total_boots - start_boots} reboot(s) during the run.")
        for c in watcher.crashes:
            print("  " + c)
    if not results and total_crashes == start_crashes and total_boots == start_boots:
        print("PASS: the tag survived every malformed, oversized, replayed and random write, "
              "stayed responsive, and never crashed or rebooted.")
        return 0
    print("FAIL: see above.")
    return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
