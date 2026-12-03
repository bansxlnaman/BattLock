# AVISPA / HLPSL models

| File | What it models | Goals | Expected |
|---|---|---|---|
| `battlock.hlpsl` | The BattLock handshake, with the vehicle following its state machine (spec level) | `authentication_on battery_nv`, `weak_authentication_on battery_cert`, `secrecy_of sec_skb` | SAFE |
| `battlock_firmware.hlpsl` | Same protocol, with the vehicle's CAN dispatch as implemented in `vehicle.ino` | same | UNSAFE |
| `battlock_mutual.hlpsl` | Does the battery authenticate the vehicle? | `weak_authentication_on vehicle_session` | UNSAFE |
| `battlock_telemetry.hlpsl` | Are status frames bound to the authenticated battery? | `weak_authentication_on telemetry` | UNSAFE |
| `battlock_relay.hlpsl` | Is the battery's response bound to a particular verifier? | spec goals + rogue-verifier session | UNSAFE |
| `../mutants/avispa/*.hlpsl` | Baseline with one protection removed | spec goals | UNSAFE (each) |

`battlock.hlpsl` is the only hand-written model. The other models in this
directory are produced by `derive_models.py`, and the mutants by
`../mutants/generate.py`. Each one is a minimal substitution on the
baseline that must match exactly once, so the models cannot drift apart.

**These models have not yet been run** (no AVISPA installation was
available; see `../results/avispa_results.md`).

## Model structure

* **Roles:** `vehicle` (played by V), `battery` (played by B), `session`,
  `environment`. There is no CA role: the CA is offline. Its effect is the
  constant certificate `B.Mid.Isd.Xpd.PKb.{H(B.Mid.Isd.Xpd.PKb)}_inv(PKca)`
  inside the battery, plus `PKca` in the vehicle.
* **Channels:** `channel(dy)`, i.e. a Dolev-Yao intruder in control of the
  CAN bus.
* **Intruder knowledge:** all agent names, `kca`, `kb`, all public
  constants, and a compromised genuine battery `i` (`ki`, `inv(ki)`, and its
  valid CA certificate). It does not know `inv(kb)` or `inv(kca)`.
* **Sessions:** two parallel `session(v,b,...)` instances (two are needed to
  detect replays under `authentication_on`).
* **Goals:**
  * `authentication_on battery_nv`: the battery issues `witness` on the
    nonce it signs; the vehicle issues `request` after verifying the
    signature. This is strong (injective) authentication, so a replay is
    reported as an attack.
  * `weak_authentication_on battery_cert`: the vehicle agrees with the
    battery on the certified public key.
  * `secrecy_of sec_skb`: `inv(PKb)` stays secret.

## Running

See `run_avispa.sh` and `../results/avispa_results.md`.
