# BattLock Hardware — Arduino Firmware

ESP32 + MCP2515 + Adafruit ATECC608 (ATECC608A/608B) + 16x2 I2C LCD firmware
implementing the BattLock protocol. Two sketches mirror the Python
implementation in the repo:

- `battery.ino`  — battery module: identity, certificate, challenge signing, telemetry
- `vehicle.ino`  — vehicle/ECU: certificate + signature verification, replay/injection checks

Both include `battlock_protocol.h` (CAN IDs, state machine, fragmentation)
and drive a 16x2 I2C LCD showing live protocol state / telemetry (see
`lcd_line()` in each sketch).

`atecc_bridge.ino` is a separate provisioning/test tool (not part of the
vehicle/battery pair) that exposes the ATECC608 over USB serial for the
Python crypto tooling.

## How it maps to the Python code

| Concept | Python | Arduino |
|---------|--------|---------|
| CAN IDs | `can/can_ids.py` | `CAN_ID_*` in `battlock_protocol.h` |
| State machine | `protocol/state_machine.py` | `BattLockState` enum |
| Status layout | `can/encoder.py` (`IfffBBB`) | 2-frame telemetry (8-byte CAN limit) |
| Replay | `crypto/counters/replay_protection.py` | `last_counter` check in `vehicle.ino` |
| Injection | `can/simulation/vehicle_node.py` | voltage/current threshold check |
| Cert verify | `crypto/certs/certificate.py` | `verify_certificate()` in `vehicle.ino` |

## Wiring (defaults — confirm with hardware team)

| MCP2515 | ESP32 |
|---------|-------|
| CS | GPIO 5 |
| INT | GPIO 4 |
| MOSI | GPIO 23 |
| MISO | GPIO 19 |
| SCK | GPIO 18 |
| VCC / GND | 3.3V / GND |

| ATECC608 (Adafruit breakout) | ESP32 |
|-----------|-------|
| SDA | GPIO 21 |
| SCL | GPIO 22 |
| VCC / GND | 3.3V / GND |

| 16x2 LCD (I2C backpack) | ESP32 |
|-----------|-------|
| SDA | GPIO 21 (shared with ATECC608) |
| SCL | GPIO 22 (shared with ATECC608) |
| VCC / GND | 5V (or 3.3V, check backpack) / GND |

120 Ω termination at both ends of the CAN bus (required).

## Libraries (Arduino IDE / PlatformIO)

- `mcp_can` (MCP2515 driver) — `https://github.com/coryjfowler/mcp_can`
- `ArduinoECCX08` (ATECC608A/608B) — official Arduino library, install as
  "ArduinoECCX08" via Library Manager
  (`https://github.com/arduino-libraries/ArduinoECCX08`). This is the
  library Adafruit's ATECC608 breakout guide recommends.
- `LiquidCrystal I2C` (16x2 LCD) — install as "LiquidCrystal I2C" (Frank
  de Brabander) via Library Manager. Provides the `LiquidCrystal_I2C` class.
- SHA-256 comes from `mbedtls/sha256.h`, bundled with the ESP32 Arduino core
  — no separate install needed.

Install `mcp_can`, `ArduinoECCX08`, and `LiquidCrystal I2C` via Library Manager.

## Important notes before flashing

1. **CAN payload is 8 bytes max.** The certificate / nonce / signature do
   not fit one frame, so they are split using the `FRAGMENT_MARKER` (0xF0)
   scheme: each fragment is `[0xF0][sequence][total_fragments][reserved]`
   (4-byte header) + up to 4 payload bytes. This matches `can/fragmentation.py`
   and `can/transport.py`'s `CANBus` on the Python side. See
   `battlock_protocol.h` for the exact reassembly logic.

2. **ATECC608 calls go through ArduinoECCX08's global `ECCX08` instance** —
   `ECCX08.begin()`, `ECCX08.ecSign()`, `ECCX08.ecdsaVerify()`,
   `ECCX08.generatePublicKey()`, `ECCX08.random()`. It talks to the
   default I2C address (0x60) on the default `Wire` bus. If your Adafruit
   breakout is wired to a non-default address/bus, construct your own
   `ECCX08Class` instance instead of using the global `ECCX08` — see the
   library's README.

   **Verification runs on the chip** — `vehicle.ino` calls
   `ECCX08.ecdsaVerify()` through `atecc_ecdsa_verify_p256()` for both
   the certificate and the challenge signature. Two things are required
   to make that work, and both were what made it fail before:

   - **`Wire.setBufferSize(256)` before anything calls `Wire.begin()`.**
     ArduinoECCX08 sends `Verify(external)` as one **136-byte** I2C
     write (word address + count + opcode `0x45` + param1 `0x02` +
     param2 `0x0004` + 64-byte signature + 64-byte public key + CRC).
     The ESP32 core's `Wire` defaults to a **128-byte** TX buffer
     (`I2C_BUFFER_LENGTH`); `TwoWire::write()` silently drops the
     overflow, `ECCX08Class::sendCommand()` ignores the short return
     value, and `endTransmission()` still reports success. The chip
     receives a packet declaring 135 bytes when only 127 arrive, fails
     its CRC check, and `Verify` returns an error **for any key, digest
     and signature** — which is why signatures independently proven
     valid were still rejected while `locked()` read 1. Every other
     ECCX08 command is at most 40 bytes, so signing, the RNG, GenKey
     and Read were never affected. `battery.ino` does not verify, so it
     does not need this; `atecc_bridge.ino` does, and has it.

   - **Strip the `0x04` SEC1 prefix.** BattLock stores public keys in
     the 65-byte uncompressed form `0x04 || X || Y`; the chip's Verify
     command wants the raw **64-byte** `X || Y`. Passing the 65-byte
     array straight in shifts the whole key one byte and drops the last
     byte of Y. `atecc_ecdsa_verify_p256()` passes `&public_key[1]`.

   `Verify` in **external** mode carries the public key in the command
   itself — it uses no slot and no stored key, so **no slot or
   configuration-zone setting affects it**, and `locked()` says nothing
   about whether it will work. Nothing about the chip's provisioning
   needed to change, and no keys needed regenerating.

   **The chip's verdict is final.** If `ecdsaVerify()` rejects, the
   battery is rejected — there is no software second-guessing, or the
   secure element would be advisory and the decision would sit back on
   the host. If the chip never wakes (after `ATECC_BEGIN_ATTEMPTS`
   retries) the vehicle refuses to authenticate rather than quietly
   substituting a software verifier.

   `sw_ecdsa_verify_p256()` (mbedTLS) is still in `vehicle.ino` but
   nothing in the authentication path calls it: it is the independent
   reference `atecc_verify_selftest()` checks the chip against at boot,
   and it compiles out with the self-test.

3. **LCD address** — sketches default to `0x27` (`LCD_I2C_ADDR` near the
   top of each `.ino`). If the display doesn't come up, run an I2C scanner
   sketch; common alternates are `0x3F`. It shares the SDA/SCL bus with the
   ATECC608, so no extra pins are needed.

4. **Provisioning is NOT automated, and both sketches ship unprovisioned**
   (`battery_cert_bytes` / `root_ca_public_key` are all-zero placeholders —
   each sketch prints a loud warning at boot if they're still zero). Before
   real use:
   - Flash `atecc_bridge.ino` to the battery ESP32 and run
     `python provisioning/provision.py --port COM5` (generates the battery's
     keypair on-chip, issues a Root-CA-signed certificate in the canonical
     150-byte wire format, and writes ready-to-paste C arrays to
     `provisioning/out/battery_cert.h` and `provisioning/out/root_ca_public_key.h`).
   - Paste `battery_cert.h`'s array into `battery_cert_bytes` in `battery.ino`.
   - Paste `root_ca_public_key.h`'s array into `root_ca_public_key` in
     `vehicle.ino`. It MUST come from the same provisioning run as the
     battery's certificate, or verification will always fail.
   - Reflash `battery.ino` (with the bridge sketch replaced) and `vehicle.ino`.

5. **Baud rate — 125 kbps (`CAN_125KBPS`), set in both sketches.**
   Bench-verified on the lab rig: at 500 kbps the bus never completes a
   frame (both nodes' receive-error counters saturate, `EFLG=0x0B`, no
   frame is ever ACKed) while 125 kbps runs clean with `TEC=REC=0` on
   the identical wiring. Raise it only if the harness is re-worked with
   short, properly terminated twisted-pair; change **both** files
   together, since a mismatch produces the same total-failure symptom.

6. **SDA/SCL and the ATECC address** — defaults are GPIO 21/22 and `0x60`.
   Adjust to the actual wiring.

## Status of this code

> **Authentication protocol v1 (2026-10-07) has NOT yet been re-flashed.**
> The v1 change (below) compiles for `esp32doit-devkit-v1` and passes the
> host tests in `tests/host/`, but the bench result in this section was
> obtained with protocol v0. v0 and v1 nodes do not interoperate (the
> challenge grew from 32 to 41 bytes), so flash **both** boards together.
> Certificates and provisioning are unchanged.

The protocol v0 sketches were **flashed and verified end-to-end on real
hardware** (two ESP32 + MCP2515 + ATECC608 + 16x2 LCD nodes). The complete
protocol runs:

```
Battery ID VERIFIED -> Certificate VERIFIED -> Nonce sent
  -> Signature VERIFIED -> AUTHENTICATION SUCCESS -> SESSION ESTABLISHED
  -> live telemetry with an incrementing replay counter
```

### ATECC608 verification self-test

`vehicle.ino` runs `atecc_verify_selftest()` at boot (guarded by
`BATTLOCK_ATECC_SELFTEST`, set it to `0` to compile it out). It pushes
one known-good P-256 vector — a fixed public key, digest and signature,
verified with python-cryptography before being pasted in — through
mbedTLS *and* the ATECC608, then repeats with one bit of `r` flipped:

```
Vehicle: --- ATECC608 verify self-test ---
Vehicle:   serial number = ...
Vehicle:   config/data zones locked = yes
Vehicle:   mbedTLS reference  = PASS
Vehicle:   ATECC608 verify   = PASS
Vehicle:   ATECC608 rejects tampered sig = PASS
Vehicle: --- ATECC608 hardware verification OK ---
```

It separates the failure modes without needing a battery on the bus:

| Result | Meaning |
|--------|---------|
| mbedTLS FAIL | the pasted vector is corrupt; the chip is not at fault |
| mbedTLS PASS, chip FAIL | chip / I2C / library — check `BATTLOCK_I2C_BUFFER_BYTES` first |
| tampered signature PASSes | the chip is not verifying at all; treat every result as void |
| all PASS | key format, signature format, digest, slot config, library and I2C are all good |

Compile each sketch in its own Arduino sketch folder with
`battlock_protocol.h` beside it:

```
arduino-cli compile --fqbn esp32:esp32:esp32 hardware/battery
arduino-cli compile --fqbn esp32:esp32:esp32 hardware/vehicle
```

### Certificate and key must come from the same chip

The single most likely cause of `Signature REJECTED` on an otherwise
healthy bus is a certificate issued for a **different key** than the one
in the battery chip's slot 0. The certificate then verifies correctly
against the root CA (it is genuine) while the battery's signature can
never match it.

`battery.ino` checks this at boot and prints either

```
Battery: identity OK - certificate matches slot-0 key
```

or a loud mismatch warning telling you to re-provision. To issue a
certificate for the key already in the chip (without regenerating it):

```
# flash the bridge, then:
python provisioning/provision.py --port /dev/cu.usbserial-XXXX --skip-genkey
```

`provision.py` mints a **new root CA keypair on every run**, so
`battery_cert.h` and `root_ca_public_key.h` must always be pasted into
`battery.ino` and `vehicle.ino` together, from the same run.

### Timing constraints (do not tighten casually)

The MCP2515 has only two RX buffers and the protocol has no
retransmission, so a single dropped fragment fails a reassembly
permanently. Three settings keep that from happening:

- `FRAGMENT_GAP_MS` (5 ms) paces outgoing fragments.
- Both loops poll at `delay(1)`; a slower poll drops fragments.
- `battery.ino` waits 150 ms after the ID frame before sending the
  certificate, so the vehicle's blocking LCD writes finish first.

`vehicle.ino` also runs a `HANDSHAKE_TIMEOUT_MS` watchdog that returns
to `DISCONNECTED` if a handshake stalls, so a lost fragment causes a
retry instead of a permanent deadlock.

## Authentication protocol v1 (vehicle-bound response)

v0 had the battery sign `SHA-256(nonce)`. That response named neither the
vehicle nor the battery, so an attacker could relay a battery's answer to a
challenge from one vehicle and have a *different* vehicle accept it (found
by the Scyther model, `formal_verification/scyther/`).

v1 changes two messages:

| CAN ID | v0 | v1 |
|---|---|---|
| `0x101` V→B | nonce (32 B) | `vehicle_id (9) ‖ nonce (32)` = 41 B |
| `0x102` B→V | ECDSA(SHA-256(nonce)) | ECDSA(SHA-256(`"BATTLOCK-AUTH-V1" ‖ vehicle_id ‖ battery_id ‖ nonce`)) |

* `vehicle_id` is the vehicle ATECC608's 9-byte factory serial number
  (unique per chip, read-only). It is read at boot. If it cannot be read,
  the vehicle refuses to authenticate.
* The 64-byte transcript is built by `battlock_auth_transcript()` in
  `battlock_protocol.h`, which both sketches share. Every field has a fixed
  length. The Python reference is `crypto/crypto_api.py::auth_transcript()`.
* The vehicle rebuilds the transcript from **its own** id, the battery id
  from the **CA-verified** certificate, and the nonce **it** issued.
* The battery cannot verify `vehicle_id`, because the vehicle has no
  credential. The protocol authenticates the battery to the vehicle; it
  is not mutual authentication.

The same change also makes both state machines enforce message order:

* **Vehicle:**
  * a certificate is accepted only in `HELLO_RECEIVED`;
  * a certificate is committed to `cert_raw` only after it verifies;
  * a response is accepted only in `CHALLENGE_SENT`, with an outstanding
    nonce and a verified certificate;
  * the nonce is cleared after exactly one verification attempt;
  * every abort goes through `reset_handshake()`.
* **Battery:**
  * a challenge is signed only in `HELLO_RECEIVED`, once per `AUTH_REQUEST`;
  * `AUTH_RESULT` is accepted only after the battery has sent its signature;
  * `SESSION_ID` is accepted only after `AUTH_RESULT = 1`.

v0 processed these frames in any state. The host tests reproduce the
resulting authentication bypass and replays against the v0 sketch.

## Host tests

`tests/host/run_host_tests.sh` compiles the **real** `battery.ino` and
`vehicle.ino` on a PC against small stand-ins for the Arduino, MCP2515,
ATECC608, LCD and mbedTLS APIs (`tests/host/stubs/`). It then drives them
over a simulated CAN bus. ECDSA is replaced by a deterministic stand-in, so
these tests check protocol and state-machine logic, not cryptography.
SHA-256 is real.

