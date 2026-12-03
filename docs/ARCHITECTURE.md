# BattLock architecture

How the system is put together: who the participants are, what travels on the bus, how
keys and certificates are handled, which threats are addressed, and — stated plainly —
which are not.

Protocol version described here is **v1** (current firmware) unless a section says
otherwise. For the v0/v1 split across the formal models, see
[`../MENTOR_START_HERE.md`](../MENTOR_START_HERE.md).

---

## 1. Entities

| Entity | Role | Credential | Where it lives |
|---|---|---|---|
| **Manufacturer Root CA** | Signs battery certificates, offline. Never on the bus. | P-256 private key `skCA` | `provisioning/provision.py` at issue time; its **public** key is compiled into the vehicle |
| **Battery node** | Prover. Presents a certificate, signs challenges. | P-256 private key in ATECC608B **slot 0** | `hardware/battery/battery.ino` |
| **Vehicle node / BMS** | Verifier. Decides whether to accept the battery. | **None** — holds only the Root CA public key as its trust anchor | `hardware/vehicle/vehicle.ino` |
| **Attacker** | Controls the CAN bus: read, drop, reorder, inject, replay. | — | Dolev-Yao, modelled in `formal_verification/` |

The vehicle has no credential of its own. This is a deliberate design decision with a
real consequence: **authentication is unilateral.** The vehicle authenticates the
battery; the battery cannot authenticate the vehicle. See §8.

Identity of each side:

* **Battery id** — `"BAT001\0"`, 7 bytes, bound to the battery's public key by the CA
  signature inside the certificate.
* **Vehicle id** — the 9-byte factory serial number of the vehicle's own ATECC608B,
  read at boot via `ECCX08.serialNumber()`. Unique per chip and read-only, so unlike a
  constant compiled into the firmware it is not shared by every flashed board. It is
  *bound* into the signed transcript but **not authenticated** — the battery has no way
  to verify it.

---

## 2. Hardware block diagram

Two physically identical nodes on one CAN bus.

```mermaid
flowchart TB
    subgraph BAT["BATTERY NODE (ESP32-DEVKITV1)"]
        direction TB
        BE["ESP32<br/>battery.ino"]
        BA["ATECC608B<br/>I2C 0x60<br/>slot 0 = battery private key"]
        BL["16x2 HD44780 LCD<br/>PCF8574 backpack, I2C 0x27"]
        BM["MCP2515<br/>SPI, 8 MHz crystal"]
        BT["TJA1050<br/>transceiver"]
        BE ---|"I2C SDA 21 / SCL 22"| BA
        BE ---|"same I2C bus"| BL
        BE ---|"SPI CS 5, INT 4<br/>MOSI 23 / MISO 19 / SCK 18"| BM
        BM --- BT
    end

    subgraph VEH["VEHICLE NODE (ESP32-DEVKITV1)"]
        direction TB
        VE["ESP32<br/>vehicle.ino<br/>holds Root CA public key"]
        VA["ATECC608B<br/>I2C 0x60<br/>serial no. = vehicle_id<br/>Verify(external) engine"]
        VL["16x2 HD44780 LCD<br/>PCF8574 backpack, I2C 0x27"]
        VM["MCP2515<br/>SPI, 8 MHz crystal"]
        VT["TJA1050<br/>transceiver"]
        VE ---|"I2C SDA 21 / SCL 22"| VA
        VE ---|"same I2C bus"| VL
        VE ---|"SPI CS 5, INT 4<br/>MOSI 23 / MISO 19 / SCK 18"| VM
        VM --- VT
    end

    BT <==>|"CAN_H / CAN_L<br/>Classic CAN 2.0A, 125 kbps<br/>120 ohm termination both ends"| VT
```

Two details that cost real debugging time and are worth knowing:

* **The ATECC608B and the LCD backpack share one I2C bus.** `ArduinoECCX08` raises the
  bus to 400 kHz and leaves it there; PCF8574 backpacks are typically rated for 100 kHz.
  Each device now selects its own clock before use (`lcd_line()` drops to 100 kHz), or
  the display garbles *and* the ATECC's next wake intermittently fails.
* **The vehicle needs a 256-byte I2C TX buffer** (`BATTLOCK_I2C_BUFFER_BYTES`, set
  before anything calls `Wire.begin()`). The ATECC608B `Verify(external)` command is a
  single 136-byte I2C write and the ESP32 core's `Wire` defaults to 128 bytes, silently
  truncating it — which made `Verify` fail for *every* key, digest and signature while
  every other ATECC command (all ≤ 40 bytes) worked fine.

A 3-pin `MATLAB_UART` header (GND/RX/TX) is reserved on each board for the future
MATLAB/Simulink telemetry link. Those pins are intentionally left free.

---

## 3. Protocol sequence (v1)

```mermaid
sequenceDiagram
    autonumber
    participant V as Vehicle (verifier)
    participant B as Battery (prover)

    Note over V,B: both start in DISCONNECTED

    V->>B: 0x100 AUTH_REQUEST (empty frame)
    B->>V: 0x100 battery_id "BAT001\0" (7 B)
    Note over V: id must match expected -> HELLO_RECEIVED

    B->>V: 0x104 CERTIFICATE (150 B, fragmented -> 38 frames)
    Note over V: ECDSA-P256 verify of the 86-byte body<br/>against Root CA public key,<br/>on the ATECC608B (Verify external mode).<br/>Committed to cert_raw ONLY if it verifies.<br/>-> CERT_VERIFIED

    Note over V: 32-byte nonce from ATECC608B RNG
    V->>B: 0x101 CHALLENGE = vehicle_id (9 B) || nonce (32 B) = 41 B, fragmented
    Note over V: -> CHALLENGE_SENT

    Note over B: transcript = "BATTLOCK-AUTH-V1" (16)<br/>|| vehicle_id (9) || battery_id (7) || nonce (32)<br/>= 64 B<br/>SHA-256, then ATECC608B Sign with slot 0
    B->>V: 0x102 SIGNATURE (raw 64-byte r||s, fragmented)

    Note over V: rebuild transcript from OWN vehicle_id,<br/>CA-verified battery_id, OWN nonce.<br/>Verify under the certified public key.<br/>Chip's verdict is final. -> AUTHENTICATED

    V->>B: 0x103 AUTH_RESULT (1 byte: 0 or 1)
    V->>B: 0x105 SESSION_ID
    Note over V,B: both -> ACTIVE_SESSION

    loop every 500 ms while ACTIVE_SESSION
        B->>V: 0x200 STATUS_A (counter, soc, soh, faults)
        B->>V: 0x201 STATUS_B (voltage, current)
        B->>V: 0x202 STATUS_C (temperature)
        Note over V: replay check (counter must increase)<br/>+ range checks + fault-flag check
    end
```

Why each element is there:

* **The nonce** makes the response fresh. Without it, one recorded signature would
  authenticate the battery forever.
* **`vehicle_id` in the transcript** binds the response to one verifier. In v0 the
  battery signed `SHA-256(nonce)` only, which named neither party, so a response made
  for vehicle A also verified at vehicle B — a relay attack found by the Scyther model.
  This is the entire reason v1 exists.
* **`battery_id` in the transcript** ties the response to the *certified* identity, so
  a response cannot be made on behalf of a different battery.
* **The domain tag `"BATTLOCK-AUTH-V1"`** keeps these signatures from being valid for
  any other use of the battery key.
* **Fixed field lengths** make the transcript encoding unambiguous — there is no
  delimiter to confuse, and no two different field splits produce the same 64 bytes.
* **The counter** on telemetry stops a captured status frame from being replayed.

### Divergence: the Python orchestrator skips `AUTH_RESULT`

`integration/orchestrator.py` goes straight from signature verification to
`SESSION_ID`, never sending `0x103`. The firmware **does** send and consume it, and the
battery firmware refuses `SESSION_ID` unless it has first seen `AUTH_RESULT = 1`. The
Python path is the one that is incomplete here, not the firmware.

---

## 4. State machine

Both sides implement the same six states (`protocol/state_machine.py`,
`BattLockState` in `hardware/*/battlock_protocol.h`).

```mermaid
stateDiagram-v2
    [*] --> DISCONNECTED
    DISCONNECTED --> HELLO_RECEIVED: battery id received
    HELLO_RECEIVED --> CERT_VERIFIED: certificate verifies against Root CA
    CERT_VERIFIED --> CHALLENGE_SENT: nonce generated and sent
    CHALLENGE_SENT --> AUTHENTICATED: signature verifies
    AUTHENTICATED --> ACTIVE_SESSION: session id issued
    ACTIVE_SESSION --> ACTIVE_SESSION: telemetry accepted

    HELLO_RECEIVED --> DISCONNECTED: bad cert / timeout
    CERT_VERIFIED --> DISCONNECTED: timeout
    CHALLENGE_SENT --> DISCONNECTED: bad signature / timeout
    AUTHENTICATED --> DISCONNECTED: timeout
    ACTIVE_SESSION --> DISCONNECTED: replay or range violation
```

Transitions are one-way and gated: each `protocol/state_machine.py` method returns
`False` if called from the wrong state, and the orchestrator aborts on `False`.
Telemetry is only accepted in `ACTIVE_SESSION` (`telemetry_allowed()`), which is what
stops a battery from skipping authentication and simply streaming status frames.

**Since v1 the firmware enforces message order too**, which v0 did not:

* Vehicle: a certificate is accepted only in `HELLO_RECEIVED`; it reaches `cert_raw`
  only *after* it verifies; a signature is accepted only in `CHALLENGE_SENT` with an
  outstanding nonce and a verified certificate; the nonce is cleared after exactly one
  verification attempt; every abort goes through `reset_handshake()`.
* Battery: a challenge is signed only in `HELLO_RECEIVED`, once per `AUTH_REQUEST`;
  `AUTH_RESULT` only after its signature was sent; `SESSION_ID` only after
  `AUTH_RESULT = 1`.

v0 processed these frames in any state, which is exactly the authentication bypass the
ProVerif firmware-level model finds (`formal_verification/results/attack_analysis.md`).
The vehicle also runs a `HANDSHAKE_TIMEOUT_MS` watchdog so a lost fragment causes a
retry rather than a permanent deadlock.

---

## 5. CAN identifier table

Classic CAN 2.0A, 11-bit identifiers, max 8 data bytes, **125 kbps**, all multi-byte
fields **little-endian**. Source of truth: `can/can_ids.py` and the `CAN_ID_*` defines
in `hardware/*/battlock_protocol.h`.

| ID | Name | Direction | Payload | Fragmented |
|---|---|---|---|---|
| `0x100` | `AUTH_REQUEST` | V -> B | empty (firmware) / `b"AUTH"` (Python) | no |
| `0x100` | battery id | B -> V | `"BAT001\0"` (7 B) | no |
| `0x101` | `NONCE` / challenge | V -> B | **v1:** `vehicle_id` (9) ‖ `nonce` (32) = 41 B | yes |
| `0x102` | `SIGNATURE` | B -> V | raw 64-byte `r‖s` | yes |
| `0x103` | `AUTH_RESULT` | V -> B | 1 byte, 0 or 1 | no |
| `0x104` | `CERTIFICATE` | B -> V | 150 B canonical wire cert | yes |
| `0x105` | `SESSION_ID` | V -> B | session identifier | yes |
| `0x200` | `BATTERY_STATUS_A` | B -> V | `<IBBBB`: counter, soc, soh, faults, pad | no |
| `0x201` | `BATTERY_STATUS_B` | B -> V | `<ff`: voltage, current | no |
| `0x202` | `BATTERY_STATUS_C` | B -> V | `<f4x`: temperature, pad | no |

`0x100` is **overloaded**: it carries both the request marker and the battery-id reply,
distinguished by direction and payload. This is existing behaviour, flagged rather than
fixed.

`BATTERY_STATUS` remains an alias for `BATTERY_STATUS_A` for backward compatibility.

Fault-flag bitmask (one byte in `STATUS_A`): `OVERVOLTAGE 0x01`, `UNDERVOLTAGE 0x02`,
`OVERCURRENT 0x04`, `OVERTEMP 0x08`, `COMM_ERROR 0x10`, `AUTH_FAILURE 0x20`.

---

## 6. Fragmentation — and an important inconsistency

Anything longer than 8 bytes is split. **The scheme actually used on the wire**, by both
`can/fragmentation.py` and the firmware's `send_payload()`:

```
byte 0   0xF0          FRAGMENT_MARKER
byte 1   sequence      0-based, increments by 1
byte 2   total         total number of fragments in this message
byte 3   reserved      0x00
byte 4-7 payload       up to 4 bytes
```

4-byte header + 4 payload bytes per frame, so `ceil(len / 4)` fragments, max 255
fragments = 1020 bytes. A 150-byte certificate becomes **38 frames**. Fragments of one
message share the arbitration ID. Completeness is known from the `total` field; there
is no end-of-message flag. The receiver rejects a set with a gap, a duplicate, a count
mismatch, an ID mismatch or an oversized frame.

> **Inconsistency to be aware of.** `can/transport.py` also exports `fragment()` /
> `reassemble()`, a **different, older scheme** (3-byte header: seq, length-low,
> length-high; 5 payload bytes in frame 0 and 7 thereafter). That is the scheme written
> up in [`can_transport_contract.md`](can_transport_contract.md) §4, and it is **not**
> what `CANBus` or the firmware use. It is still exercised by `tests/test_transport.py`.
> Treat `can/fragmentation.py` as authoritative for anything touching real hardware, and
> read the transport contract's fragmentation sections as describing the legacy path.
> The contract doc carries its own staleness note at the top.

`FRAGMENT_GAP_MS` (5 ms) paces outgoing fragments. This is not cosmetic: the MCP2515 has
only **two** RX buffers and the protocol has **no retransmission**, so one dropped
fragment fails a reassembly permanently. Both firmware loops poll at `delay(1)` for the
same reason, and the battery waits before starting the certificate burst so the
vehicle's blocking LCD writes finish first.

### Status frames: Python and firmware differ

The firmware sends the **A/B/C split** above (three 8-byte frames). The Python
simulation's live path (`encode_status` / `decode_status`, used by
`can/simulation/vehicle_node.py`) still uses a **single 19-byte** `<IfffBBB` payload
that `CANBus` then fragments. `encode_status_a/_b/_c` and `can/status_collector.py`
implement the split form and are tested, but the simulation path has not been migrated
to them. The vehicle node's malformed-frame check (`len(data) != 19`) is tied to the
19-byte form.

---

## 7. Keys and certificates

### The certificate: 150 bytes, canonical wire format

`can/certificate_wire_canonical.py` and the `BattLockCert` struct in
`battlock_protocol.h` must agree byte for byte.

| Offset | Len | Field |
|---|---|---|
| 0 | 7 | battery id, ASCII, NUL-padded |
| 7 | 8 | manufacturer id, ASCII, NUL-padded |
| 15 | 3 | issue date: `year - 2000`, month, day |
| 18 | 3 | expiry date: `year - 2000`, month, day |
| 21 | 65 | battery public key, SEC1 uncompressed `0x04 ‖ X ‖ Y` |
| 86 | 64 | Root CA signature, raw `r‖s` |

**Bytes 0..85 (86 bytes) are the signed body.** The CA signs
`ECDSA-P256(SHA-256(body))` with `skCA`. The vehicle verifies that signature with the
Root CA **public** key. Verification needs no private key on the verifying side.

Dates are packed as single bytes relative to the year 2000, which is why the format is
compact enough to fit the fragment budget — and why it cannot express a year before
2000 or after 2255.

### Where keys live, and the format boundary

| Key | Lives in | Leaves? |
|---|---|---|
| Root CA private | `provisioning/out/root_ca_private_key.pem`, lab only, **excluded from this package** | never goes near a vehicle or battery |
| Root CA public | compiled into `vehicle.ino` as a 65-byte array | public |
| Battery private | ATECC608B **slot 0** | **never** — signing happens on-chip |
| Battery public | inside the certificate; readable with `generatePublicKey(slot)` | public |

The ATECC608B works in **raw** formats: 64-byte `r‖s` signatures and 64-byte `X‖Y`
public keys. Python's `cryptography` works in DER signatures and PEM/SEC1 keys. The
conversion happens at exactly one boundary, in
`can/certificate_wire_canonical.py` (`_signature_to_raw` / `_signature_to_der`,
`_public_key_to_wire` / `_public_key_from_wire`). Two format traps that already bit us:

* The chip's `Verify` wants the **64-byte** `X‖Y`, not the 65-byte `0x04‖X‖Y`. Passing
  the 65-byte array shifts the whole key one byte and drops the last byte of Y, so
  `atecc_ecdsa_verify_p256()` passes `&public_key[1]`.
* `generatePublicKey()` returns `X‖Y`; the certificate format needs the `0x04` prefix
  prepended.

### Rules for the provisioned chips — do not break these

The chips are already provisioned and the certificate arrays in the sketches are real
output from that run.

* **Never** call GenKey (`atcab_genkey`, `ECCX08.generatePublicKey` in create mode) on a
  slot that already holds a key — it replaces the private key and instantly invalidates
  the certificate.
* **Never** lock a zone or write the config or data zone.
* To read a public key, use the read-only path only (`atcab_get_pubkey` /
  `ECCX08.generatePublicKey(slot, out)`).
* `provisioning/provision.py` mints a **new Root CA keypair on every run**, so
  `battery_cert.h` and `root_ca_public_key.h` must always be pasted into `battery.ino`
  and `vehicle.ino` **together, from the same run**. A mismatch produces a certificate
  that verifies correctly against the CA while the battery's signature can never match
  it — which is precisely the failure that cost a day of bring-up in August.
* `battery.ino` checks at boot that its certificate's public key matches slot 0, and
  prints a loud warning if not. `tools/verify_provisioning.py` performs the same check
  offline, in software, against the recorded provisioning artifacts.

---

## 8. Threats and countermeasures

| Threat | Countermeasure | Where |
|---|---|---|
| Counterfeit / cloned pack with no credential | CA-signed certificate, verified against the Root CA public key before anything else | `vehicle.ino`, `crypto/certs/certificate.py` |
| Forged or field-tampered certificate | ECDSA-P256 over the 86-byte body; any edit breaks the signature | `certificate_wire_canonical.py` |
| Self-signed / rogue-CA certificate | Only the compiled-in Root CA public key is trusted | `vehicle.ino` |
| Certificate valid but for a different key | Challenge-response proves possession of the *certified* key | §3 step 5 |
| Battery private-key extraction | Key generated in and never leaves the ATECC608B; signing on-chip | ATECC608B slot 0 |
| Replay of a captured signature | Fresh 32-byte nonce from the chip's RNG per handshake; nonce cleared after one verification attempt | `vehicle.ino` |
| **Relay to a different vehicle** | v1 transcript binds `vehicle_id`; a response for A fails at B | `battlock_auth_transcript()` |
| Signature reused for another purpose | Domain tag `"BATTLOCK-AUTH-V1"` in the transcript | `battlock_protocol.h` |
| Authentication bypass by frame reordering | Both state machines enforce message order; cert committed only after verifying | §4 |
| Telemetry replay | Monotonic counter; `received_counter <= last_counter` rejected | `vehicle.ino`, `replay_protection.py` |
| Out-of-range / injected telemetry | Range checks on voltage, current, temperature, SOC, SOH | `vehicle.ino`, `vehicle_node.py` |
| Fault-flag evasion | Any raised fault flag rejects the sample; near-limit values also flagged | `vehicle_node.py` |
| Telemetry before authentication | Gated on `ACTIVE_SESSION` | `telemetry_allowed()` |
| Session-id replay / hijack | A session id is accepted once; replay detected | `vehicle_node._handle_session_id` |
| Malformed / fuzzed frames | Length and decode validation; fragment-set validation rejects gaps, duplicates, oversized frames, mixed IDs | `fragmentation.py`, `vehicle_node.py` |
| Stalled handshake (lost fragment) | `HANDSHAKE_TIMEOUT_MS` watchdog resets to `DISCONNECTED` | `vehicle.ino` |
| Secure element unavailable | If the ATECC608B never wakes, the vehicle **refuses** to authenticate rather than falling back to software verification | `vehicle.ino` |

### Explicitly NOT addressed

| Gap | Why it exists |
|---|---|
| **Telemetry authenticity** | Status frames carry no MAC. A bus attacker can forge plausible telemetry. Only the counter and range checks stand in the way, and neither is cryptographic. |
| **Mutual authentication** | The vehicle has no credential, so the battery cannot verify it is talking to a genuine vehicle. |
| **Session confidentiality / integrity** | `SESSION_ID` is an identifier, not a key. Nothing after the handshake is cryptographically protected. |
| **Certificate expiry on hardware** | The ESP32 has no RTC, so the firmware cannot evaluate the validity dates it carries. The Python side does check them. |
| **Certificate revocation** | No CRL, no OCSP, no revocation list of any kind. |
| **Denial of service** | A node that floods the bus or holds it dominant prevents authentication. Not mitigated. |
| **Physical relay / wormhole** | No distance bounding, so a real-time relay over another channel is not detected. |
| **Side-channel and fault attacks** | Out of scope; relies on the ATECC608B's own tamper resistance. |

---

## 9. Known limitations of the current build

1. **Protocol v1 is not yet on silicon.** It compiles and passes
   `hardware/tests/host/`, but the end-to-end hardware demo was achieved on v0. v0 and
   v1 nodes do not interoperate (the challenge grew from 32 to 41 bytes), so **both**
   boards must be flashed together.
2. **Both nodes are currently down** with an MCP2515 initialisation fault, diagnosed at
   register level in [`hardware_can_fault_2026-10-21.md`](hardware_can_fault_2026-10-21.md).
3. **No on-silicon timing numbers yet.** Everything in `performance/` is desktop Python.
   See [`METRICS.md`](METRICS.md).
4. **Telemetry values are stubbed constants** in the firmware (51.2 V, 12.4 A, 30 °C,
   SOC 85, SOH 98) until the MATLAB UART link exists. They are not sensor readings.
5. **The bus runs at 125 kbps, not the 500 kbps** in the original design notes. At
   500 kbps the as-built harness never completes a frame (receive-error counters
   saturate, `EFLG=0x0B`); 125 kbps runs clean. Raising it needs a re-worked harness.
6. **The Simulink model's signature is a placeholder**: `signature = nonce + 100` (a
   Bias block), standing in for the real ECDSA flow. Documented in
   `simulink/README.md`. It demonstrates the protocol's control flow and the attack
   responses, not its cryptography.
7. **Two fragmentation schemes coexist** in the Python tree — see §6.
8. **Python status frames have not migrated to the A/B/C split** that the firmware uses
   — see §6.
9. **The Python orchestrator skips `AUTH_RESULT`** — see §3.
10. **AVISPA models have never been executed**, so they may still contain syntax errors.
    See [`../MENTOR_START_HERE.md`](../MENTOR_START_HERE.md).
