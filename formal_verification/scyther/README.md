# BattLock authentication: Scyther model (protocol v1)

`battlock_authentication.spdl` is a symbolic model of the **authentication
handshake only** of BattLock, protocol v1: Manufacturer-CA trust → battery
certificate → certificate check → vehicle-bound challenge/response →
authentication result.

The model stops at the authentication result. It does not include the
session-id frame, battery status/telemetry, CAN application traffic or
sensor data.

Results, before/after comparison and attack traces are in `results.md`.
`sanity_checks.py` regenerates and runs every variant used there.

## What was modelled, and from where

The model was traced from `hardware/vehicle/vehicle.ino`,
`hardware/battery/battery.ino`,
`hardware/{battery,vehicle}/battlock_protocol.h` (including
`battlock_auth_transcript()`), `provisioning/provision.py` and
`can/certificate_wire_canonical.py`.

### Participants and identities

| Participant | In the model | Real identity |
|---|---|---|
| Vehicle / BMS (verifier) | role `Vehicle` | 9-byte factory serial number of the vehicle's ATECC608 (unique, read-only), read at boot |
| Battery (prover) | role `Battery` | `battery_id` "BAT001", bound to its public key by the CA certificate |
| Manufacturer Root CA | **not a role.** It signs certificates offline (`provision.py`). Its private key is the `secret` function `skCA`; its public key `pkCA(RootCA)` is the vehicle's trust anchor. | — |

### Authentication sequence (v1)

| # | CAN ID | SPDL | Meaning |
|---|---|---|---|
| 1 | 0x100 | `AuthReq` | vehicle requests identity (empty frame) |
| 2 | 0x100 | `Battery` | battery id; must equal the vehicle's expected id |
| 3 | 0x104 | `Battery, Mfr, Iss, Exp, pk(K), {h(Battery,Mfr,Iss,Exp,pk(K))}skCA(RootCA)` | 150-byte certificate. The vehicle checks the id and the CA signature, and takes the battery key **from** the certificate. |
| 4 | 0x101 | `Vehicle, Nv` | challenge = vehicle_id (9) ‖ fresh nonce (32) |
| 5 | 0x102 | `{h(AuthTag, Vehicle, Battery, Nv)}sk(K)` | battery signs SHA-256("BATTLOCK-AUTH-V1" ‖ vehicle_id ‖ battery_id ‖ nonce). The vehicle rebuilds the transcript from its own id, the certified battery id and its own nonce, and verifies under the certified key. |
| 6 | 0x103 | `AuthOK` | authentication result (unprotected) |

What is **not** in the protocol, and therefore not in the model:

* There is no vehicle key pair or certificate. The battery puts the vehicle
  id into its signature but cannot verify it. Authentication is
  **unilateral: the vehicle authenticates the battery.**
* There is no battery nonce.
* No session key is derived.

### Cryptographic abstractions

| Real | SPDL |
|---|---|
| SHA-256 | `hashfunction h` |
| ECDSA-P256 over a SHA-256 digest (ATECC608) | `{ h(...) }sk(X)`, verified with `pk(X)` |
| Root CA key pair | `inversekeys(pkCA, skCA)`, `secret skCA` |
| Battery key (ATECC608 slot 0) | built-in `pk(Battery)` / `sk(Battery)` |
| Fixed-length transcript fields | tuple `(AuthTag, Vehicle, Battery, Nv)`. Scyther tuples are unambiguous; the firmware gets the same property from fixed field lengths. |
| `"BATTLOCK-AUTH-V1"` | public constant `AuthTag` |
| ATECC608 RNG | `fresh Nv: Nonce` |
| CAN bus | Scyther's Dolev-Yao network |

### Assumptions

* **Attacker:** standard Dolev-Yao. It controls the bus and the untrusted
  agent `Eve`.
* **Secrets:** it does not know `skCA` or the key of an honest battery.
* **Message order:** the vehicle processes messages in state-machine order.
  Since v1 the firmware enforces this. The host tests in
  `hardware/tests/host/` check it; Scyther does not.
* **Not modelled:** certificate expiry and revocation (no clock; not
  checked by the firmware).

## Claims

| Claim | Property |
|---|---|
| `V1 Alive` | the expected battery took part |
| `V2 Weakagree` | the battery was running the protocol with *this* vehicle |
| `V3 Commit(Battery, Vehicle, Battery, Nv)` + `B1 Running(Vehicle, Vehicle, Battery, Nv)` | agreement on vehicle id, battery id and nonce |
| `V4 Niagree` | agreement on all message contents |
| `V5 Nisynch` | injective synchronisation of all messages |
| `V6/B2 Secret sk(Battery)` | battery private key secret |
| `V7/B3 Secret skCA(RootCA)` | CA private key secret |

There are no battery-side authentication claims (the battery does not
authenticate the vehicle) and no session-key claim (there is no session
key).

## How to run

Scyther v1.3.0 (<https://github.com/cascremers/scyther/releases>):

```bash
scyther-mac --unbounded battlock_authentication.spdl
python3 sanity_checks.py /path/to/scyther-mac
scyther-mac --unbounded --filter=BattLockAuthentication,V5 -d battlock_authentication.spdl | dot -Tpng > v5.png
```
