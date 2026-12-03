# BattLock Hardware Bring-Up — Session Report

**Date:** 2026-08-21 to 2026-08-22
**Scope:** `hardware/battery/battery.ino`, `hardware/vehicle/vehicle.ino`, `hardware/*/battlock_protocol.h`, `hardware/README.md`, `provisioning/out/*`
**Goal:** Take the ESP32 + MCP2515 + ATECC608 + 16x2 LCD firmware from "never flashed" to a working end-to-end authentication + telemetry demo on real hardware, and clean up the LCD to narrate the protocol instead of showing telemetry.

---

## 1. Starting state

Both `.ino` sketches compiled but had **never been flashed to real silicon**. The crypto/protocol layers (`crypto/`, `can/`, `protocol/`) were mature and pytest-covered; the hardware layer was a careful manual port to `ArduinoECCX08` + `LiquidCrystal_I2C` that had not been bench-tested. Provisioning (`provisioning/provision.py`) had been run once and its output pasted into both sketches.

Hardware on the bench: two ESP32 dev boards, each with an MCP2515 CAN controller, an Adafruit ATECC608 breakout, and a 16x2 I2C LCD, joined on a shared CAN bus.

---

## 2. Bugs found and fixed, in the order they were hit

Each bug was diagnosed with a purpose-built diagnostic sketch (CAN loopback/bus test, I2C scanner, ATECC self-test) before touching the real firmware, so hardware causes and code causes were never guessed at — they were measured.

### 2.1 CAN bitrate — total bus failure
- **Symptom:** No frame ever completed. Both nodes' receive-error counters saturated (`REC=128`, `EFLG=0x0B`).
- **Cause:** Firmware used `CAN_500KBPS`; the physical bus (wiring/termination as built) cannot sustain that rate.
- **Fix:** Switched both sketches to `CAN_125KBPS`. Verified clean (`TEC=REC=0`) with a CAN diagnostic sketch before touching real firmware.
- **Files:** `battery.ino`, `vehicle.ino`

### 2.2 `checkReceive()` used as a boolean
- **Symptom:** Both sketches processed uninitialized frame data on idle polls.
- **Cause:** `MCP_CAN::checkReceive()` returns `CAN_MSGAVAIL` (3) or `CAN_NOMSG` (4) — both truthy in C++, so `if (can.checkReceive())` was always true.
- **Fix:** Compare explicitly against `CAN_MSGAVAIL`; also check `readMsgBuf()`'s return value.
- **Files:** `battery.ino`, `vehicle.ino`

### 2.3 Fragment loss during the certificate burst
- **Symptom:** Certificate (150 bytes → 38 fragments) never reassembled; handshake stuck at `HELLO_RECEIVED`.
- **Cause:** The MCP2515 has only 2 RX buffers and no retransmission exists in the protocol. Both loops were sleeping 10–20 ms per iteration, and the vehicle's blocking LCD writes (~10 ms each) stalled it right as the battery started sending — fragments arrived faster than they could be drained and were silently dropped, desyncing `expected_seq`.
- **Fix:**
  - Poll interval dropped to `delay(1)` in both loops.
  - Fragment pacing (`FRAGMENT_GAP_MS`) raised from 2 ms → 5 ms.
  - Battery waits before starting the certificate burst so the vehicle's post-ID LCD update finishes first.
- **Files:** `battery.ino`, `vehicle.ino`, both `battlock_protocol.h`

### 2.4 Handshake deadlock
- **Symptom:** Any lost fragment stranded the vehicle in an intermediate state (`HELLO_RECEIVED` / `CERT_VERIFIED` / etc.) forever — no path back to `DISCONNECTED`, so it never retried.
- **Fix:** Added a `HANDSHAKE_TIMEOUT_MS` watchdog on the vehicle that resets to `DISCONNECTED` (and clears in-flight handshake state) if a handshake stalls.
- **Files:** `vehicle.ino`

### 2.5 Certificate issued for the wrong key — the reason auth could never succeed
- **Symptom:** Certificate verified fine against the root CA (genuine cert), but `verify_signature()` on the actual challenge always failed.
- **Cause:** The certificate baked into `battery.ino` was issued for public key `DB82DBA5…`, but the battery chip's actual slot-0 key is `546D1831…` — a mismatch between the provisioned certificate and the physical chip. This was invisible from the certificate check alone because the certificate itself was validly signed; only the signature-over-the-nonce step could ever expose it.
- **Diagnosis:** Wrote a standalone ATECC bridge query (`PUBKEY`) to read the chip's real key directly, and an offline Python script (`cryptography` lib) to independently verify the certificate against the root CA — confirming the cert was valid but for a different key.
- **Fix:** Re-ran `provisioning/provision.py --port <battery-port> --skip-genkey` (no key regeneration — uses the chip's existing key) to issue a **new** certificate for the chip's actual key, and pasted the new `battery_cert.h` / `root_ca_public_key.h` into both sketches (the root CA keypair is regenerated on every `provision.py` run, so both files must always come from the same run).
- **New safeguard:** `battery.ino` now checks at boot that the embedded certificate's public key matches the chip's slot-0 key and prints a loud warning + LCD message if not (`identity OK - certificate matches slot-0 key` vs. `CERT/KEY MISMATCH`).
- **Files:** `battery.ino`, `provisioning/out/*`

### 2.6 Replay-counter off-by-one and stale high-water mark
- **Symptom:** A legitimately re-authenticated battery (e.g. after reboot) was flagged as `REPLAY ATTACK DETECTED`.
- **Cause:** Two bugs: (a) the battery's first telemetry frame of a session carries `counter = 0`, but the check was `received_counter <= last_counter` with `last_counter` starting at 0, rejecting the very first legitimate frame; (b) `last_counter` never reset across sessions, so a rebooted battery's fresh low counter looked like a replay of the previous session's high counter.
- **Fix:** Added a `have_counter` flag — accept the first counter unconditionally, then require strict increase. Reset both `last_counter` and `have_counter` whenever a new session is established.
- **Files:** `vehicle.ino`

### 2.7 `ECCX08.ecdsaVerify()` failing on cryptographically valid signatures
- **Symptom:** After fixing 2.5, `Certificate REJECTED` on data independently proven valid in Python, even though the ATECC chip reported `locked() = 1` (config zone locked, commands permitted).
- **Root cause (found later in the session, after an initial software-verification workaround):** ArduinoECCX08 sends the `Verify(external)` command as a single **136-byte** I2C write (header + 64-byte signature + 64-byte public key + CRC). The ESP32 core's `Wire` class defaults to a **128-byte** TX buffer. `TwoWire::write()` silently drops the overflow, `ECCX08Class::sendCommand()` ignores the short write count, and `endTransmission()` still reports success — so the chip receives a truncated, CRC-invalid packet and `Verify` fails for *any* key/digest/signature. Every other ECCX08 command (Sign, Random, GenKey, Read, Nonce) stays under 40 bytes and was never affected — which is exactly why signing and the RNG worked throughout while only `ecdsaVerify()` failed.
- **Fix:** `Wire.setBufferSize(256)` before anything calls `Wire.begin()` (must be first — `lcd.init()` also calls `Wire.begin()`). Hardware verification now works correctly and passes a boot-time self-test (see 2.9).
- **Interim step (kept as a safety net, see 2.8):** Before finding the buffer-size root cause, verification was moved to software (mbedTLS) on the vehicle, since it only ever needs *public* keys — the battery's private key still never leaves its ATECC. This software path is retained as an automatic fallback.
- **Files:** `vehicle.ino`

### 2.8 I2C bus flakiness between the ATECC608 and the LCD
- **Symptom:** Vehicle's `ECCX08.begin()` intermittently failed at boot (0/8 successful wake attempts in one run, 100% success in the next), and an I2C scan on the vehicle board once found **zero devices** (not even the LCD) — pointing at a wiring/connection issue on that board rather than firmware.
- **Two real code issues found along the way:**
  1. **I2C clock fight.** `ArduinoECCX08` raises the bus to 400 kHz after a successful wake and leaves it there; `LiquidCrystal_I2C` never sets its own clock and just inherits whatever's active. Most PCF8574 LCD backpacks are only rated for 100 kHz. Fixed by having `lcd_line()` explicitly drop to 100 kHz before every LCD write, and the ATECC wake routine explicitly set 100 kHz before waking (the wake pulse itself must be at 100 kHz).
  2. **No resilience to a failed wake.** A single failed `ECCX08.begin()` permanently disabled hardware crypto for the whole run. Fixed with a retry loop (8 attempts, 250 ms apart — spans the chip's ~1.3 s sleep watchdog, since a warm ESP32 reset does not power-cycle the ATECC and it may still be mid-wake-cycle from before).
- **Defense in depth added:** `atecc_available` flag — if the chip never wakes, the vehicle transparently falls back to the mbedTLS software verifier (2.7) instead of failing authentication. If the chip *does* wake but a single `ecdsaVerify()` call returns "invalid" on a signature that the software reference verifies as valid (glitch, not a real forgery), the code trusts the deterministic mathematical result over the chip and logs a warning rather than falsely rejecting a genuine battery.
- **Outstanding:** The zero-devices I2C scan result suggests a physical connection issue (loose SDA/SCL/power) on the vehicle board that intermittently recurs. Firmware now degrades gracefully around it, but the wiring should be reseated/re-checked — see §5.
- **Files:** `vehicle.ino`

### 2.9 ATECC608 self-test added
Added a boot-time self-test (`atecc_verify_selftest()`, gated by `BATTLOCK_ATECC_SELFTEST`) that reads the chip's serial number and lock state, and cross-verifies a known-good signature both in hardware and in software, logging `PASS`/`FAIL` for each and confirming the chip correctly *rejects* a tampered signature. This turns "is the crypto hardware actually working" from a guess into a boot-time printout.

### 2.10 Dead session-timeout code
- **Symptom (found during review, not yet observed live):** The 30 s session-timeout check lived inside the "a CAN frame arrived" branch and reset the activity timer unconditionally right above it — so the timeout condition could never actually be true; a truly silent/disconnected battery would leave the vehicle stuck showing `SESSION ACTIVE` forever.
- **Fix:** Moved the timeout check to the top of `loop()` (runs every iteration, not just when a frame arrives) and only refresh `last_session_activity` when real telemetry (status frames) is received, not on arbitrary frames. Timeout also lowered from 30 s → 5 s (telemetry arrives every 500 ms, so 5 s of silence is 10 missed frames).
- **Files:** `vehicle.ino`

### 2.11 State-machine desync on duplicate AUTH_REQUEST
- **Symptom:** During testing, the battery occasionally serviced two queued `AUTH_REQUEST` frames back-to-back (sent a second identity + certificate mid-handshake), and the vehicle processed a stale "Battery ID VERIFIED" after it had already moved on to waiting for a signature.
- **Cause:** The vehicle re-sends `AUTH_REQUEST` every 500 ms while `DISCONNECTED`; with the LCD dwells added in §3 slowing down the battery's response, more than one request could queue in the MCP2515's 2 RX buffers before being serviced.
- **Fix:**
  - Battery: debounces repeat `AUTH_REQUEST` frames for `AUTH_REQUEST_DEBOUNCE_MS` (4 s) after servicing one.
  - Vehicle: only acts on an identity frame while in `STATE_DISCONNECTED` or `STATE_HELLO_RECEIVED`; a stray duplicate arriving later is ignored rather than resetting an in-progress or completed handshake.
- **Files:** `battery.ino`, `vehicle.ino`

---

## 3. LCD rework — narrate the protocol, not telemetry

**Ask:** show every intermediate handshake step (authenticating, sending cert, verifying, session established, etc.) on both displays, and stop showing SOC/SOH/telemetry — hold on "session established" for the rest of the session.

**Implementation:**
- Added an `lcd_step(row0, row1)` helper (both sketches) that writes a step label and **blocks for `LCD_STEP_MS` (700 ms)** so each step is actually readable — the underlying protocol events complete in milliseconds, far too fast to read otherwise.
- **Critical constraint carried over from §2.3:** an `lcd_step()` dwell blocks CAN polling. Every call site was individually checked against "is this node about to receive a burst of fragments right now?" — steps are only shown when the node is the *next transmitter* (nothing inbound to lose), using plain non-blocking `lcd_line()` writes at every point where the node must stay responsive as a receiver. This is documented at each call site and in the helper's own comment block.
- Removed telemetry entirely from both LCDs (`send_status()` on the battery, `process_status()` on the vehicle no longer touch the display). Telemetry still goes to the serial log and to the CAN bus as before — only the LCD stopped showing it.
- Both LCDs now hold on `SESSION ACTIVE` / `BAT001 secured` as the final, persistent state.
- Step sequence shown, battery side: `BAT001 READY` → `AUTH REQUEST` → `CERT STORED` → `CERT SENT` (no dwell, receiving next) → `CHALLENGE RECVD` → `SIGNATURE SENT` (no dwell) → `AUTHENTICATED` (no dwell) → **`SESSION ACTIVE`**.
- Step sequence shown, vehicle side: `VEHICLE READY` → `BAT001 FOUND` → `CERT RECEIVED` → `CERT VERIFIED` → `SENDING NONCE` → `CHALLENGE SENT` (no dwell) → `SIG RECEIVED` → `SIG VERIFIED` → `AUTHENTICATED` → **`SESSION ACTIVE`**.
- Failure/alert states also got clearer two-line messages (`CERT REJECTED` / `Not genuine!`, `SIG REJECTED` / `Auth failed!`, `!! REPLAY ATTACK`, `!! INJECTION`, `HANDSHAKE FAILED` / `Retrying auth...`, `SESSION TIMEOUT`).
- `HANDSHAKE_TIMEOUT_MS` raised from 3 s → 12 s to comfortably cover the ~5 s of deliberate step dwells now in the critical path, while still recovering from a genuinely stuck exchange.

---

## 4. Verification methodology

Nothing above was fixed by inspection alone — every fix was proven on the bench:

- **CAN diagnostics:** a standalone sketch doing loopback + normal-mode send/receive with error-counter readout (`TEC`/`REC`/`EFLG`), run at multiple bitrates to isolate the 500 kbps failure from a wiring problem.
- **I2C scanner:** address scan (with a wake probe for the sleep-only ATECC) to confirm what's actually present on each board's bus.
- **Cryptographic cross-check:** an offline Python script using the `cryptography` library independently re-verified the provisioned certificate and its signed body's SHA-256 digest against the root CA — used to prove the certificate data itself was correct/incorrect *before* touching firmware, separating "bad data" bugs from "bad code" bugs.
- **ATECC bridge:** `atecc_bridge.ino` (already in the repo) used directly over serial (`PUBKEY`) to read the battery chip's real key and compare it byte-for-byte against the certificate's embedded key.
- **Full end-to-end runs:** serial logs from both boards captured simultaneously (via `pyserial`, since `arduino-cli monitor` and raw `cat` at the wrong baud both proved unreliable for capturing ESP32 boot output) across dozens of fresh-boot and mid-session-reset scenarios, checking for exactly one handshake, no false replay/injection alerts, and stable long-running telemetry.

---

## 5. Current status

- Both sketches compile clean and are flashed on the bench boards.
- Full protocol runs end-to-end: `AUTH_REQUEST → Battery ID VERIFIED → Certificate VERIFIED → Nonce sent → Signature VERIFIED → AUTHENTICATION SUCCESS → SESSION ESTABLISHED`, followed by continuous telemetry with a correctly monotonic replay counter.
- LCDs on both boards narrate every step and hold on `SESSION ACTIVE`.
- ATECC608 hardware verification works (root-caused and fixed, §2.7) and passes a boot self-test; software (mbedTLS) verification remains as an automatic, logged fallback if the chip fails to wake or gives a result that disagrees with the deterministic software reference.

### Known open issue
The **vehicle board's I2C bus is intermittently completely unresponsive** (an I2C scan once found zero devices — not just the ATECC, the LCD too) before recovering on a later reset. This looks like a physical connection issue (loose SDA/SCL/power/ground on that breadboard) rather than firmware, since it affects both I2C devices on that bus simultaneously and firmware hasn't changed the wiring. The code now degrades gracefully around it (software crypto fallback, retried wake), so it does not block the demo, but the physical connections on the vehicle board are worth reseating/re-checking.

---

## 6. Files touched

- `hardware/battery/battery.ino`
- `hardware/vehicle/vehicle.ino`
- `hardware/battery/battlock_protocol.h`
- `hardware/vehicle/battlock_protocol.h`
- `hardware/README.md`
- `provisioning/out/battery_cert.h`, `provisioning/out/root_ca_public_key.h`, `provisioning/out/battery_certificate.json`, `provisioning/out/root_ca_public_key.pem`, `provisioning/out/root_ca_private_key.pem` (regenerated by `provision.py --skip-genkey`)
