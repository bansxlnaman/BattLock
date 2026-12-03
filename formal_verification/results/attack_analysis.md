# Attack analysis

Each scenario below lists the model that covers it, the result, and *why*
the attack is or is not prevented. ProVerif results were obtained on
2026-10-07 (see `proverif_results.md`). The AVISPA models are written but
**have not been run** (see `avispa_results.md`). The AVISPA column
therefore states the *expected* verdict, not an observed one.

## Requested scenarios (specification-level protocol)

| # | Scenario | Model / query | ProVerif | Prevented? Why |
|---|---|---|---|---|
| 1 | Forged battery certificate | `battlock.pv` Q2; mutants `no_ca_check`, `leaked_ca_key` | Q2 true; mutants false | **Yes.** The vehicle verifies the CA's ECDSA signature over SHA-256 of the whole 86-byte body. Without `skCA` no new certificate can be made. |
| 2 | Modified battery identity | Q2, Q6; mutant `no_id_check` | true / mutant false | **Yes.** battery_id is inside the signed body *and* is compared with `expected_battery_id`. Without the comparison, a compromised genuine battery `BATX` is accepted as BAT001 (mutant). |
| 3 | Modified / substituted public key | Q2, Q6; mutant `cert_no_pk_binding` | true / mutant false | **Yes.** The public key is inside the signed body. If it were not, the attacker could re-use BAT001's CA signature with its own key (mutant). |
| 4 | Replay of an old nonce | Q4, Q5; mutant `static_nonce` | true / mutant false | **Yes**, because a fresh 32-byte nonce is drawn for each handshake. |
| 5 | Replay of an old authentication response | Q4 | true | **Yes.** The signature covers `SHA-256(Nv)` with a fresh `Nv`, so an old signature does not verify. |
| 6 | MITM modification of handshake messages | Q2–Q6 | true | **Yes**, for the certificate and the signature. **No** for 0x103/0x105, which carry no protection (row 8). |
| 7 | Fake battery without CA signature | Q2, Q6; mutant `no_ca_check` | true | **Yes.** |
| 8 | Fake vehicle | Q7 | **false** | **No.** The vehicle has no credential, so the battery cannot authenticate it. A rogue node can make the battery enter ACTIVE_SESSION and stream telemetry, and can use it as a signing oracle (row 11). |
| 9 | Session-key disclosure | Q9 | **false** | **Not applicable.** No session key exists, and the session ID is a public constant. |
| 10 | Message substitution (telemetry) | Q8 | **false** | **No.** Status frames have no MAC. The counter is plaintext, so the attacker picks a larger value. |
| 11 | Relay / verifier binding | `battlock_relay.hlpsl` (AVISPA, expected UNSAFE). Implicit in ProVerif: Q3 holds but names no vehicle. | – | **No.** The battery signs `SHA-256(Nv)`, and `Nv` names neither party. A relay can forward a vehicle's challenge to a genuine battery elsewhere, so a counterfeit pack can authenticate "through" a genuine one. This is inherent to unilateral challenge-response without distance bounding. |
| 12 | Compromised battery key | mutant `leaked_battery_key` | false | **No** (expected): the secure-element assumption carries all the weight. |

## A. Implementation-level attacks found in the firmware model

These do **not** come from the protocol design. They come from how
`vehicle.ino` dispatches CAN frames. They were found by
`battlock_firmware.pv` and then confirmed by hand against the source.
**They have not been tested on hardware.**

### A1. Authentication without a CA-certified key (CA bypass)

Relevant code (`hardware/vehicle/vehicle.ino`):

* the 0x104 handler copies the frame into the global `cert_raw` (≈ line 1832)
  *before* `verify_certificate(cert)` (≈ line 1862). On failure it only sets
  `state = STATE_DISCONNECTED`, so `cert_raw` keeps the rejected certificate;
* the 0x102 handler (≈ line 1957) has **no state check** and calls
  `verify_signature(current_nonce, received_signature, cert->public_key)`
  with `cert = (BattLockCert *)cert_raw` (≈ line 2016);
* `current_nonce` is `static`, so it is all zero at boot, and it is never
  cleared (`nonce_generated` is written but never read).

Attack (no genuine battery needed, works right after the vehicle boots):

```
attacker: generate P-256 key pair (skA, pkA)
attacker -> 0x104 : 150 bytes = "BAT001\0" | any | any | any | 04||pkA | 64 junk bytes
                    vehicle: memcpy(cert_raw); CA check fails -> "CERT REJECTED", DISCONNECTED
attacker -> 0x102 : ECDSA(skA, SHA-256(32 x 0x00))           (or SHA-256(last nonce seen on the bus))
                    vehicle: ATECC608 verifies against cert_raw->public_key = pkA -> OK
vehicle  -> 0x103 : 01 ; 0x105 : session id ; state = ACTIVE_SESSION ; LCD "BAT001 secured"
attacker -> 0x200..0x202 : arbitrary telemetry (accepted)
```

The ProVerif trace (`results/logs/proverif/battlock_firmware.log`, query
Q6) has exactly this shape: `insert CertRaw(a, pk(a_4))` with an
attacker-chosen key, then `VehicleAuthenticated(BAT001, pk(a_4), nv)`. The
model's tables keep every stored value, but the attack also works with the
firmware's single-slot buffers, because the attacker sends the forged
certificate *last*, just before the signature.

The specification-level model proves this cannot happen when the
handlers follow the state machine. This is therefore a gap between the
design and its implementation.

### A2. Replay of a recorded handshake response

Even with A1 fixed (`fw_fix_certraw`, `cert_raw` written only after
verification), the signature handler still accepts in any state against
the *old* `current_nonce`:

* After a session times out (state → DISCONNECTED), replaying the recorded
  0x102 fragments of the last handshake re-authenticates. The vehicle
  reports "SESSION ESTABLISHED" with no battery present.
* During an active session, the same replay resets `last_counter = 0;
  have_counter = false`. This reopens the telemetry replay window, so
  previously recorded status frames are accepted again.
* At boot, before any handshake, `current_nonce` is all zero. The battery
  signs any nonce it receives (0x101 handler, no state check). So an
  attacker can obtain `ECDSA(skB, SHA-256(0^32))` from a genuine battery
  once, and later present the genuine certificate plus that signature to a
  freshly booted vehicle. This lets a counterfeit pack authenticate with no
  genuine battery present (ProVerif Q5 false in `fw_fix_certraw`).

### A3. Battery as a signing oracle

`battery.ino` signs `SHA-256(x)` for **any** 32-byte `x` received on 0x101,
in any state and without limit. Inside BattLock this does not break the
specification-level protocol (ProVerif proves Q3/Q4 with an unbounded
oracle). It does enable A2's precomputation, and it would become a problem
if the same key were ever used to sign anything else (keep `skB`
single-purpose).

### Minimal remediation (recommendation only, not applied)

Applied together, these make the firmware behave like the specification
model:

1. Process 0x102 only when `state == STATE_CHALLENGE_SENT && nonce_generated`.
2. After the signature is checked, whether it passes or fails, clear
   `nonce_generated` and zero `current_nonce`.
3. Verify the certificate from the reassembly buffer, and copy it into
   `cert_raw` only once verification succeeds. Clear `cert_raw` on reset
   and timeout.
4. Process 0x104 only in `STATE_HELLO_RECEIVED`.

Protocol-level gaps (no mutual authentication, unauthenticated telemetry,
no session key, relay) would need protocol changes, for example deriving a
session key (ECDH with a vehicle credential) and adding a MAC to status
frames. Those changes are **outside the scope** of this verification
exercise and are not modelled.
