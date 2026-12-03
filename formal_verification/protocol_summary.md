# BattLock authentication protocol: summary from the source code

This summary was traced from the source code. Where the README or the docs
disagree with the code, the code wins, and the disagreement is listed in
§9. The hardware firmware (`hardware/`) counts as *the* implementation. The
Python packages (`crypto/`, `can/`, `protocol/`, `simulation/`) are the
reference/simulation layer that the firmware was ported from.

Snapshot: git `main` @ `81dc250` plus uncommitted working-tree changes, as
present on disk on 2026-10-07.

---

## 1. Participants

| Participant | Implementation | Online during authentication? |
|---|---|---|
| Manufacturer Root CA | `provisioning/provision.py`, `provisioning/issue_certificate.py` (Python `cryptography`, P-256) | **No.** It signs once, at provisioning time. |
| Battery (prover) | `hardware/battery/battery.ino`: ESP32 + MCP2515 + ATECC608 | Yes |
| Vehicle / BMS (verifier) | `hardware/vehicle/vehicle.ino`: ESP32 + MCP2515 + ATECC608 | Yes |

## 2. Credentials and keys

| Holder | Credential | Where | Notes |
|---|---|---|---|
| CA | `skCA` (P-256 private key) | provisioning host, `provisioning/out/root_ca_private_key.pem` | A **new CA key pair is generated on every `provision.py` run** (`RootCA()`). The file is git-ignored but sits on disk. |
| Vehicle | `pkCA`, 65-byte SEC1 point | `root_ca_public_key[]` constant compiled into `vehicle.ino` | The vehicle's only trust anchor. |
| Vehicle | `expected_battery_id = "BAT001\0"` | constant in `vehicle.ino` | Hard-coded whitelist of one battery ID. |
| Battery | `skB` | ATECC608 slot 0, generated on-chip (`GENKEY`) | Non-extractable (assumed). |
| Battery | certificate, 150 bytes | `battery_cert_bytes[]` constant in `battery.ino` | Issued for `pk(skB)`. |
| Vehicle | **none** | | The vehicle has no key pair, no certificate and no shared secret. `issue_certificate.py` states this explicitly. Its ATECC608 is used only as an RNG and as the ECDSA verifier. |

There is **no pre-shared symmetric key and no key agreement** anywhere in
the code.

## 3. Certificate (`BattLockCert`, `battlock_protocol.h`; `can/certificate_wire_canonical.py`)

```
offset  len  field
0       7    battery_id        "BAT001\0"
7       8    manufacturer_id   "TESLA\0\0\0"
15      3    issue  (yy-2000, mm, dd)
18      3    expiry (yy-2000, mm, dd)
21      65   battery public key  04||X||Y
86      64   CA signature r||s = ECDSA-P256(skCA, SHA-256(bytes 0..85))
```

The signed part is the 86-byte body (`certificate_signed_data`). The vehicle
rebuilds that same body and computes `SHA-256` with mbedTLS, then verifies
the signature on the ATECC608 (`Verify(external)`) under `pkCA`.

What the vehicle checks (`verify_certificate()`, vehicle.ino:911):

1. `battery_id == expected_battery_id`
2. CA signature over SHA-256(body)

What it does **not** check: manufacturer_id, issue date, expiry date (the
Python `crypto/certs/certificate.py::verify_certificate` *does* check
expiry), or any revocation.

## 4. Message flow on CAN (as implemented)

| # | CAN ID | Dir | Payload | Security-critical? |
|---|---|---|---|---|
| 1 | 0x100 | V→B | empty frame (AUTH_REQUEST, repeated every 500 ms while DISCONNECTED) | no (trigger) |
| 2 | 0x100 | B→V | `"BAT001\0"` (7 B) | compared with the whitelist; not cryptographically protected |
| 3 | 0x104 | B→V | certificate, 150 B, fragmented | **yes** |
| 4 | 0x101 | V→B | nonce `Nv`, 32 B from the ATECC608 RNG (fallback `esp_random()`), fragmented | **yes** |
| 5 | 0x102 | B→V | `σ = ECDSA(skB, SHA-256(Nv))`, raw r‖s 64 B, fragmented | **yes** |
| 6 | 0x103 | V→B | 1 byte: 1 = success, 0 = failure | not protected |
| 7 | 0x105 | V→B | session id: **constant** `AA BB CC DD 01 02 03 04` | not protected, not secret |
| 8 | 0x200–0x202 | B→V | counter (LE u32), SOC, SOH, faults / voltage, current / temperature | not protected (no MAC) |

Transport/framing only (not security-relevant): fragment header
`F0 seq total 00` + 4 payload bytes (`battlock_protocol.h`,
`can/fragmentation.py`), DLC, `FRAGMENT_GAP_MS` pacing, the debounce and
watchdog timers, and the LCD.

## 5. Cryptographic operations

| Operation | Where | Input |
|---|---|---|
| SHA-256 | mbedTLS (`mbedtls_sha256`) on both ESP32s | certificate body; nonce |
| ECDSA-P256 sign | battery ATECC608 `ECCX08.ecSign(slot 0, digest)` | `SHA-256(Nv)` |
| ECDSA-P256 sign | CA, Python `cryptography` | 86-byte certificate body (hashes internally with SHA-256) |
| ECDSA-P256 verify | vehicle ATECC608 `ECCX08.ecdsaVerify` (external key) | cert: `SHA-256(body)` with `pkCA`; challenge: `SHA-256(Nv)` with `cert.public_key` |
| RNG | vehicle ATECC608 `ECCX08.random` (fallback `esp_random`) | 32-byte nonce |

The battery's signed message is **only** `SHA-256(Nv)`. It contains no
vehicle identity, no battery identity, no session id and no timestamp.

## 6. Freshness and replay

* **Handshake:** a fresh 32-byte nonce is generated for every certificate
  that verifies. This is the only freshness mechanism in the handshake.
* **Telemetry:** a plaintext 32-bit counter that must strictly increase
  (`process_status()`). The window is reset at every successful signature
  check (`last_counter = 0; have_counter = false`). The counter is
  unauthenticated, so it stops accidental duplicates, not an attacker.

## 7. Session key

**BattLock establishes no session key.** No ECDH, no KDF and no symmetric
key exist in either firmware or the Python layer. The "session ID" is a
hard-coded 8-byte constant in firmware (`vehicle.ino:2070`) and a random
16-byte hex string in Python (`crypto/auth/session.py`). In both cases it is
sent in clear and never used for any cryptographic operation. "Session-key
secrecy" therefore **cannot** be verified, because there is no key. The models
report this instead of inventing a key.

## 8. Intended security properties (from code and docs) vs. provided

| Property | Intended? | Provided by the design? |
|---|---|---|
| Battery authentication to the vehicle (certificate + proof of possession of `skB`) | yes | yes (specification-level model) |
| Certificate authenticity (CA signature binds id and public key) | yes | yes |
| Replay resistance of the handshake | yes | yes, by the fresh nonce (specification level) |
| Vehicle authentication to the battery (mutual) | not claimed | **no** |
| Session-key establishment / secrecy | not implemented | **n/a** |
| Telemetry authenticity / integrity | implied ("telemetry gated on authentication") | **no**: no MAC, no key |
| Telemetry replay protection | claimed in README | only against non-adversarial duplicates |

## 9. Discrepancies between implementation and documentation

1. **Challenge content.** `readme.md`, `crypto/auth/verifier.py`,
   `simulation/battery_node.py` and the integration orchestrator sign
   `nonce || str(timestamp)`. The firmware and `crypto/crypto_api.py::sign_nonce`
   sign `nonce` only. The timestamp is never checked for freshness by any
   verifier. The models follow the firmware.
2. **Certificate expiry.** The README says "Vehicle verifies … certificate
   expiry date". The Python verifier does; `vehicle.ino` does not.
3. **Session ID.** The README says "Session ID generation". In firmware it
   is a constant ("Temporary demo value").
4. **Software fallback.** `docs/hardware_bringup_report.md` §2.7–2.8 says an
   mbedTLS fallback is "retained" and can override the chip. The current
   `vehicle.ino` has no fallback: ATECC608 verdict only, with mbedTLS kept
   only for the boot self-test.
5. **CAN transport contract.** `docs/can_transport_contract.md` says
   500 kbps, a `seq|len16` fragment header, DER signatures, a JSON
   certificate and a 32-byte session id. The firmware uses 125 kbps, a
   `F0|seq|total|00` header, raw 64-byte r‖s, the 150-byte binary
   certificate and an 8-byte session id.
6. **Context pack.** `context-pack-2026-08-20.md` says "a battery and a
   vehicle each get an ECDSA P-256 keypair". The vehicle has no key pair in
   the protocol.
7. **Replay protection claim.** The README lists "Replay Attacks ✓". This
   holds for the handshake at specification level. It does **not** hold for
   telemetry against an active attacker, and the handshake itself is
   replayable in the firmware (see `results/attack_analysis.md`).

## 10. Firmware dispatch behaviour that matters for security

In `vehicle.ino` `loop()`:

* The **certificate handler (0x104)** runs in every state. It copies the
  frame into the global `cert_raw[]` (line 1832) **before**
  `verify_certificate()` (line 1862). A rejected certificate stays in
  `cert_raw[]`.
* The **signature handler (0x102)** runs in every state. There is no check
  for `STATE_CHALLENGE_SENT` and `nonce_generated` is never consulted. It
  verifies against `cert_raw->public_key` and the global `current_nonce[]`
  (line 2016).
* `current_nonce[]` is static, so it is all zero at boot, and it is never
  cleared after use.
* In `battery.ino`, the nonce handler (0x101) runs in every state and the
  battery signs **any** 32-byte value it receives. That makes it a signing
  oracle for `SHA-256(x)`.

The specification-level models (`battlock.hlpsl`, `battlock.pv`) assume
the intended state-machine order. The firmware-level models
(`battlock_firmware.*`) reproduce the dispatch above.

---

## 11. Protocol v1 (2026-10-07): changes relative to §1–10

§1–10 describe v0. v1 changes:

* **0x101 challenge:** `vehicle_id (9) || nonce (32)`. `vehicle_id` is the
  vehicle ATECC608's factory serial number. v1 introduces it as the
  vehicle identity; the chip already existed, and `vehicle.ino` already
  printed the serial in its boot self-test.
* **0x102 response:** ECDSA-P256 over
  SHA-256(`"BATTLOCK-AUTH-V1" (16) || vehicle_id (9) || battery_id (7) || nonce (32)`).
  The vehicle verifies with its own id, the CA-verified certificate's
  battery id and its own nonce (`battlock_auth_transcript()`).
* **State enforcement (fixes §10):**
  * vehicle: certificate only in HELLO_RECEIVED and committed only after it
    verifies; response only in CHALLENGE_SENT; nonce single-use and cleared
    on every reset;
  * battery: signs once per AUTH_REQUEST, only in HELLO_RECEIVED; accepts
    AUTH_RESULT / SESSION_ID only in order.
* **Unchanged:** certificate format and CA trust chain, the battery ID frame,
  AUTH_RESULT, the constant session ID, telemetry, no session key, and no
  vehicle authentication by the battery.

