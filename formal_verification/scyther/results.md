# Scyther results: BattLock authentication, protocol v0 → v1

Tool: Scyther v1.3.0 (`scyther-macos-arm-v1.3.0`), run on 2026-10-07 with
`--unbounded` (results are identical with the default bound of 5 runs).
Every number below was produced by actually running the tools. Nothing is
estimated.

## 1. Root cause (v0)

In v0 the battery signed only `SHA-256(Nv)`:

```
0x101  V -> B : Nv
0x102  B -> V : ECDSA_skB(SHA-256(Nv))
```

The signed value names neither the vehicle nor the battery. A response the
battery produces for vehicle A's challenge is therefore just as valid for
vehicle B, if B is made to issue the same nonce or if A's nonce is forwarded.

Scyther's v0 counterexample (claim `Niagree`, also `Weakagree` and
`Commit`):

```
Run #1  Alice (Vehicle) expects Bob, sends Nv#1
Run #2  Bob (Battery) believes it is serving vehicle Charlie
        intruder forwards Nv#1 to Bob "from Charlie"; Bob signs {h(Nv#1)}sk(Bob)
        intruder redirects the signature to Alice -> Alice accepts
```

## 2. Fix (v1)

```
0x101  V -> B : vehicle_id (9) || Nv (32)
0x102  B -> V : ECDSA_skB( SHA-256( "BATTLOCK-AUTH-V1" (16) || vehicle_id (9)
                                    || battery_id (7) || Nv (32) ) )
```

* `vehicle_id` is the vehicle ATECC608's factory serial. This is a **new
  protocol field** taken from an **existing** hardware identity. Before v1
  the vehicle had no identity in the protocol.
* The vehicle verifies with **its own** `vehicle_id`, the battery id from
  the **CA-verified** certificate, and the nonce **it** issued, under the
  certified key.

A response made for vehicle A contains A's id, so it fails at vehicle B.
That is the relay from §1. The SPDL is
`{ h(AuthTag, Vehicle, Battery, Nv) }sk(Battery)`.

## 3. Claim results

| Claim | v0 | v1 |
|---|---|---|
| `Alive_V1` | Ok (proof) | Ok (proof) |
| `Weakagree_V2` | **Fail** (relay) | Ok (proof) |
| `Commit_V3` (v1 data: vehicle id, battery id, nonce) | **Fail** (relay) | Ok (proof) |
| `Niagree_V4` | **Fail** (relay) | Ok (proof) |
| `Nisynch_V5` | **Fail** (relay + unbound preamble) | **Fail** (unbound preamble only, see §4) |
| `Secret_V6 / B2 sk(Battery)` | Ok (proof) | Ok (proof) |
| `Secret_V7 / B3 skCA(RootCA)` | Ok (proof) | Ok (proof) |

## 4. The remaining failure: `Nisynch`

v1 counterexample: every message the vehicle receives is linked to the
battery's run, **except** the 7-byte battery-ID frame (`recv_2`). The
intruder supplies that frame itself, because the battery identity is public.

| Diagnostic variant | Nisynch |
|---|---|
| v1 with the battery-ID frame removed | still **Fail**: the constant `AUTH_REQUEST` of another vehicle is redirected to the battery |
| v1 with messages 1–3 excluded from synchronisation (`core`) | **Ok** |
| `core` with a constant instead of a fresh nonce (`core_static_nonce`) | **Fail**: replay |
| two-pass alternative (request = vehicle_id ‖ Nv; response = id ‖ cert ‖ signature) | **Ok** (all claims Ok) |

**Classification: a genuine but non-exploitable protocol property, not a
modelling error.**

* Messages 1–3 (the constant request, the public battery ID and the static
  certificate) are not tied to the session. The vehicle cannot tell whether
  they were sent *in response to its* request.
* They carry nothing secret, and the decision is made on message 5. Under
  the signature, `Niagree` and `Commit` prove agreement on vehicle id,
  battery id and fresh nonce.
* The `core` rows show the challenge-response itself is injective, which
  gives replay resistance.

Full `Nisynch` needs the two-pass redesign. It was validated in Scyther
(last row) but **not implemented**, because it moves the nonce into the
`AUTH_REQUEST` that the vehicle re-sends every 500 ms. That interacts with
the battery's 4 s debounce and the LCD-paced, bench-tuned timing, so it
needs re-validation on hardware.

## 5. Attack tests

"Protocol" = Scyther on the symbolic protocol. "Firmware" = host tests
that compile the real `.ino` files (`hardware/tests/host/`; v0 =
pre-change working-tree sketch, same scenarios).

| Test | Protocol v0 | Protocol v1 | Firmware v0 | Firmware v1 |
|---|---|---|---|---|
| A/G relay: response for vehicle A presented to vehicle B | **attack** (agreement fails) | prevented (agreement Ok; variant `no_vehicle_in_sig` → attack) | **accepted** (T5) | rejected (T5) |
| B replay of old response against a fresh nonce | prevented (`core` Nisynch Ok, `core_static_nonce` attack) | prevented (same) | **accepted** after timeout (T3) and mid-session, which also resets the telemetry replay window (T4) | rejected (T3, T4) |
| B′ second response for an already-used nonce | n/a | n/a | **accepted** (T8) | rejected (T8) |
| C certificate substitution (attacker certificate) | prevented (`no_ca_check` → attack) | prevented (`no_ca_check` → attack) | **accepted**: key from a *rejected* certificate stayed in `cert_raw` (T2) | rejected (T2) |
| C′ public-key substitution | prevented (`cert_no_pk_binding` → attack) | prevented (same) | – | – |
| D battery impersonation without the battery key | prevented (`Alive` Ok) | prevented (`Alive`, `Commit` Ok; `no_sig_check` → attack) | **accepted** via T2 | rejected |
| E response modification (vehicle id / battery id / nonce / signature) | – | prevented (`Niagree`); Python tests flip each field | – | rejected (T8 bad signature; Python `test_modified_fields_rejected`) |
| F MITM transcript alteration | **attack** (Niagree fails) | prevented (Niagree Ok) | – | – |
| response before any challenge | – | – | **accepted** (T6) | rejected (T6) |
| certificate injected mid-session | – | – | **processed** (T7) | ignored (T7) |
| another genuine battery posing as BAT001 | prevented (`no_id_check` → attack) | prevented (same) | – | – |
| CA key leaked | – | `leaked_ca_key` → attack (expected) | – | – |
| vehicle impersonation (battery side) | not provided | **not provided**: no vehicle credential | – | – |

Other variant results: `no_battery_in_sig` still passes all agreement
claims. In Scyther, the battery id in the transcript is redundant, because
the certificate already binds the key to `Battery`. It stays in v1 as
explicit binding and defence in depth: provisioning can certify the same
chip key under a new id (`provision.py --skip-genkey`). The Python test
`test_modified_fields_rejected` shows that a response for BAT001 is rejected
as BAT002.

## 6. Summary table

| Property | Before fix (v0) | After fix (v1) |
|----------|-----------------|----------------|
| Alive | PASS | PASS |
| Weakagree | FAIL | PASS |
| Commit | FAIL | PASS |
| Niagree | FAIL | PASS |
| Nisynch | FAIL | FAIL: unbound, session-independent preamble (§4); PASS for the challenge-response core and for the two-pass alternative |
| Battery key secrecy | PASS | PASS |
| Root CA key secrecy | PASS | PASS |
| Session key secrecy | N/A: no session key | N/A: no session key |
| Replay resistance | Protocol: provided by the nonce. Firmware: **vulnerable** (T3, T4, T8) | Protocol: PASS (`core` Nisynch). Firmware: rejected |
| Relay resistance (wrong vehicle) | FAIL | PASS |
| Battery impersonation | Protocol: PASS. Firmware: **vulnerable** (T2 bypass) | PASS / rejected |
| Certificate substitution | Protocol: PASS. Firmware: **vulnerable** (T2) | PASS / rejected |
| MITM | FAIL (Niagree) | PASS (Niagree) |

## 7. Commands

```bash
scyther-mac --unbounded formal_verification/scyther/battlock_authentication.spdl
python3 formal_verification/scyther/sanity_checks.py /path/to/scyther-mac
hardware/tests/host/run_host_tests.sh
V0_VEHICLE=/path/to/v0/vehicle.ino hardware/tests/host/run_host_tests.sh
python -m pytest crypto/tests/test_auth_transcript.py
arduino-cli compile --fqbn esp32:esp32:esp32doit-devkit-v1 hardware/battery
arduino-cli compile --fqbn esp32:esp32:esp32doit-devkit-v1 hardware/vehicle
```

## 8. Interpretation

Scyther verifies the **symbolic** v1 authentication protocol under a
Dolev-Yao attacker, perfect cryptography, and secret CA and battery keys.
It does **not** verify the firmware. The host tests check the firmware's
message ordering and acceptance logic with a stand-in for ECDSA. Neither
covers:

* CAN framing robustness;
* buffer handling beyond these scenarios;
* ATECC608 API behaviour or key protection;
* the quality of the nonce RNG;
* timing on real hardware (v1 has not been flashed yet).

v1 also does not stop a relay of a vehicle's *own* session to a genuine
battery somewhere else (mafia fraud). Identity binding only stops a response
being redirected to a different verifier. Physical proximity would need
distance bounding.
