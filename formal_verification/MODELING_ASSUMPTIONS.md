# Modeling assumptions and abstractions

Each row has the form **real implementation → formal representation → reason**.
The models check the *protocol logic* under the symbolic (Dolev-Yao,
perfect-cryptography) model. They say nothing about the correctness of the
C/Python code beyond the dispatch behaviour that was explicitly modelled,
nothing about the computational security of P-256/SHA-256, nothing about the
ATECC608's physical tamper resistance, and nothing about the CAN physical
layer.

## 1. Network and attacker

| Real | Model | Reason |
|---|---|---|
| CAN 2.0A bus, 125 kbps, broadcast, no source authentication | AVISPA: `channel(dy)`. ProVerif: one public channel `c`. | CAN has no sender authentication. Any node (or an OBD-II dongle) can read, inject and replay frames. Bus-off/error-frame tricks let it suppress or overwrite frames. The Dolev-Yao intruder captures all of this and is strictly stronger (e.g. it reorders freely). |
| Fragmentation (`F0 seq total 00` + 4 bytes), reassembly, DLC | Not modelled. Each logical message is one term. | Framing carries no secret and no check that affects authentication. The attacker can produce any byte string, hence any reassembled payload. Note: reassembly *robustness* (DoS) is out of scope. |
| Two frames 0x103 (result) + 0x105 (session id) | One term `Ok.Sid` (AVISPA). Two outputs (ProVerif). | The intruder can split and recombine pairs, so it loses nothing. |
| Battery ID frame (0x100) followed by the certificate (0x104) | AVISPA: one output `B.Cert`, two separate vehicle receives. ProVerif: two outputs. | Same reason. |
| Timeouts, debounce, LCD dwell, retry loops | Not modelled | Liveness and robustness only. They do not change what a message means. |

## 2. Cryptography

| Real | Model | Reason |
|---|---|---|
| ECDSA P-256, signing the SHA-256 digest (ATECC608 `Sign`, Python `cryptography`) | `{H(m)}_inv(PK)` (AVISPA). `sign(H(m), sk)` + `verify` destructor + `getmess` (ProVerif). | Symbolic signatures are unforgeable without the private key. The signed digest is public, because ECDSA does not hide its message, so ProVerif's `getmess` gives the attacker `H(m)`. Randomized ECDSA, nonce reuse and malleability (r, −s) are **not** modelled. Malleability does not matter here, because no protocol decision depends on signature uniqueness. |
| ECDSA verify on the vehicle's ATECC608 (`Verify(external)`) | Pattern match on `{H(Nv)}_inv(PKb)` (AVISPA). `verify(...) = true` (ProVerif). | The chip's verdict is final (no software fallback), so this matches the firmware. |
| SHA-256 (mbedTLS) | `hash_func H` / `fun H` | Ideal one-way, collision-free function. |
| P-256 key pair; `public_key || inv(public_key)` | `pk(sk)` / `PK`, `inv(PK)` | Standard. |
| Raw 64-byte r‖s vs. DER | Not distinguished | Encoding only. |
| ATECC608 RNG (`ECCX08.random`), fallback `esp_random()` | Fresh name `new()` / `new nv` | Assumes 32 unpredictable, non-repeating bytes. Whether `esp_random()` is a true RNG depends on the RF subsystem being active, which is an implementation concern outside the model. |

## 3. Manufacturer CA and certificates

| Real | Model | Reason |
|---|---|---|
| CA signs offline in `provision.py`. The vehicle has `root_ca_public_key[]` compiled in. | No CA role. The CA's output is a pre-computed term: the `CertSig` parameter (AVISPA), or computed once in the main process (ProVerif). The vehicle knows `PKca`. The attacker knows `PKca`, never `inv(PKca)`. | The CA does not take part at runtime, and modelling it as an online party would be unrealistic. ProVerif records issuance with `event CAIssued(id, pk)`, so certificate authenticity can be stated as a correspondence. |
| 150-byte `BattLockCert` = id ‖ manufacturer ‖ issue ‖ expiry ‖ pk ‖ sig over SHA-256 of the first 86 bytes | `B.Mid.Iss.Exp.PKb.{H(B.Mid.Iss.Exp.PKb)}_inv(PKca)` / `(tbs(id,mid,iss,exp,pk), sign(H(tbs(...)), skCA))` | Field-for-field the same as the canonical layout, and the hash covers the same fields. |
| The vehicle checks only battery_id and the CA signature | Manufacturer, issue and expiry are matched as **variables** (accepted unchecked) | Follows `verify_certificate()` in vehicle.ino. Expiry and revocation are not modelled because symbolic models have no clock and because the firmware does not check them. |
| Other genuine batteries exist, with their own CA-signed certificates | A **compromised genuine battery** `i` / `BATX`: the attacker holds its private key and its valid certificate | Models key extraction from one pack (or a pack being re-used). It tests that the ID whitelist plus the certificate binding stop that pack from posing as BAT001. |
| One CA key pair per `provision.py` run | One CA key pair | Rotation is a deployment matter. |

## 4. Storage and trust assumptions

| Real | Model | Reason |
|---|---|---|
| `skB` generated inside the ATECC608, slot 0, assumed non-extractable | `inv(kb)` / `skB` unknown to the attacker | Secure-element assumption. The `leaked_battery_key` mutant shows exactly what breaks if it fails. |
| `root_ca_private_key.pem` on the provisioning host | `inv(kca)` / `skCA` unknown to the attacker | Assumes the CA host is trusted. The `leaked_ca_key` mutant shows the consequence. Note that the file *does* exist on disk in `provisioning/out/` (git-ignored). |
| `root_ca_public_key[]` and `expected_battery_id` in vehicle flash | Known to the vehicle, cannot be modified | Assumes firmware integrity (no secure boot is configured in the repo; outside protocol scope). |

## 5. Protocol logic: what is and is not abstracted

| Real | Model | Reason |
|---|---|---|
| Vehicle state machine, *intended* order | Spec models (`battlock.hlpsl`, `battlock.pv`): a strictly sequential vehicle role | This is the protocol as designed and as described by `protocol/state_machine.py`. |
| Vehicle CAN dispatch as *implemented* (handlers not gated on state; `cert_raw[]` written before verification; `current_nonce[]` zero at boot and never invalidated) | Firmware models (`battlock_firmware.*`): AVISPA uses state variables `PKraw` and `Nv` with transitions enabled in any state. ProVerif uses tables `CertRaw` and `CurNonce`, initial value `ZERO_NONCE`. | This keeps the implementation-level behaviour out of the protocol-level claim while still analysing it. **Over-approximation (ProVerif):** `get` may return any value ever stored, not just the latest. Each attack reported was checked by hand to work with the firmware's single-slot semantics (`results/attack_analysis.md`). |
| Battery signs every received nonce, in any state, any number of times | ProVerif: replicated signing oracle `!(in n; out sign(H(n), skB))`, which is exact. AVISPA: one signature per battery session (bounded oracle). | OFMC and CL-AtSe work with a bounded number of sessions. Unbounded oracle access is covered by ProVerif. |
| Battery accepts 0x103/0x105 from anyone | Battery role receives `Ok.Sid` with no check | Faithful. |
| Session id = constant 8 bytes | Public constant `sid` / `SID_CONST` | Faithful. **No session key is invented.** |
| Telemetry: plaintext counter + values, range checks | AVISPA: `Cnt.Tel'`, with `Tel` fresh per battery message. ProVerif: `(CNT, data)`. | Counter monotonicity is a non-cryptographic state check that the attacker can trivially satisfy (it picks a larger counter), so it is not modelled. Range checks are not cryptographic either. |
| Python reference variant: signs `nonce || str(timestamp)` | Not modelled separately | The timestamp is public and never checked for freshness, so symbolically it adds nothing. The firmware signs the nonce only. |
| Battery has no notion of which vehicle challenged it | Battery role parameterised with partner `V` only for the `witness` bookkeeping. In the main AVISPA model, `b` runs only with `v`. | AVISPA's `witness/request` needs a partner name. Whether the battery can bind its response to a particular verifier is tested separately in `battlock_relay.hlpsl` (it cannot). |

## 6. Session bounds

* **AVISPA** (`battlock.hlpsl`): two parallel `v`–`b` sessions, plus the
  intruder's knowledge of a compromised battery `i`. OFMC and CL-AtSe give
  results for this scenario only (bounded verification). SATMC adds a bound
  on the number of steps. TA4SP over-approximates an unbounded number of
  sessions but checks secrecy only.
* **ProVerif**: unbounded replication of vehicles and batteries (sound
  over-approximation via Horn clauses). "true" means proved for any number
  of sessions. "false" comes with a trace that was reconstructed and checked.

## 7. What a "SAFE"/"true" result does and does not mean

It means: *under perfect cryptography, a Dolev-Yao CAN attacker, a secret
`skB` and `skCA`, and the stated state-machine order, the modelled
property holds.*

It does **not** mean:

* that the firmware is free of memory-safety or logic bugs (it is not; see
  the firmware model);
* that the ATECC608 resists physical/side-channel extraction;
* that P-256 ECDSA or SHA-256 are computationally secure (assumed);
* that the CAN bus is available (DoS, bus-off and error-frame attacks are
  out of scope);
* that the battery is physically present (relay attacks are not prevented;
  see `battlock_relay.hlpsl`).
