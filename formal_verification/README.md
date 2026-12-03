# BattLock: formal verification of the authentication protocol

> **Protocol versions.** The ProVerif and AVISPA models and
> `protocol_summary.md` §1–10 describe authentication protocol **v0**, in which
> the battery signs SHA-256(nonce). On 2026-10-07 the firmware moved to **v1**:
> the battery's signature now covers a transcript of tag, vehicle id, battery
> id and nonce, and both state machines enforce message order. Only the
> Scyther model (`scyther/`) has been updated to v1; see `scyther/results.md`.
> The v0 ProVerif/AVISPA results remain valid as an analysis of v0 and of
> the weaknesses that motivated v1. They have **not** been re-run for v1.

This directory contains symbolic (Dolev-Yao) models of the **existing**
BattLock battery-authentication protocol, written for ProVerif and
AVISPA. It does not propose a new protocol. Every message, key and check in
the models is traced to the source code in `protocol_summary.md`.

```
formal_verification/
├── README.md                  this file
├── protocol_summary.md        the protocol as implemented (traced from code)
├── MODELING_ASSUMPTIONS.md    real implementation -> formal model -> reason
├── proverif/
│   ├── battlock.pv            specification-level model (ProVerif 2.05)
│   ├── battlock_firmware.pv   firmware CAN-dispatch model
│   ├── run_proverif.sh
│   └── README.md
├── avispa/
│   ├── battlock.hlpsl         specification-level model (hand-written)
│   ├── derive_models.py       -> battlock_{firmware,mutual,telemetry,relay}.hlpsl
│   ├── battlock_*.hlpsl       derived models
│   ├── run_avispa.sh          OFMC / CL-AtSe / SATMC / TA4SP
│   └── README.md
├── mutants/
│   ├── generate.py            attack sanity checks (one protection removed each)
│   ├── proverif/*.pv
│   └── avispa/*.hlpsl
└── results/
    ├── proverif_results.md    executed, 2026-10-07
    ├── avispa_results.md      NOT YET EXECUTED (see file)
    ├── attack_analysis.md
    └── logs/                  raw tool output
```

## Headline results

**ProVerif 2.05, unbounded sessions, executed.**

* **Specification-level protocol** (vehicle follows its state machine):
  * certificate authenticity, battery authentication (injective agreement
    on battery id, certified key and nonce), replay resistance, nonce origin,
    identity binding, and secrecy of the battery key are **proved**;
  * mutual authentication, telemetry authenticity and session-key secrecy
    are **not provided**. The attacks are found, and they match the design:
    no vehicle credential, no MAC, no session key.
* **Firmware-level model** (`vehicle.ino` dispatch): battery authentication
  **fails**. An attacker can authenticate as BAT001 *without any
  CA-certified key*, because a rejected certificate's public key stays in
  `cert_raw[]` and the signature handler is not gated on state. The
  handshake can also be replayed against the stale or zero `current_nonce[]`.
  See `results/attack_analysis.md` §A. This has **not** been tested on
  hardware.
* All 8 sanity mutants produce the expected attack, which shows the
  positive results are not an artefact of the model.

**AVISPA: models written, not yet executed.** No AVISPA installation was
available. See `results/avispa_results.md` for how to run them and for the
expected verdicts.

## What the results do and do not claim

These are **symbolic protocol-verification** results under the
assumptions in `MODELING_ASSUMPTIONS.md`: perfect cryptography, a secret
`skB` in the ATECC608, a secret `skCA`, and a Dolev-Yao attacker on CAN.
They do **not** establish:

* implementation correctness (in fact, the firmware model finds an
  implementation flaw);
* the computational security of ECDSA-P256 or SHA-256;
* the tamper resistance of the ATECC608;
* CAN availability or physical-layer security;
* resistance to relay (no distance bounding).

Do not write "AVISPA/ProVerif proves BattLock is secure". Write instead,
for example: "ProVerif proves that the BattLock handshake, as specified,
provides injective authentication of the battery to the vehicle under a
Dolev-Yao CAN attacker, assuming secure key storage. Mutual
authentication, telemetry authenticity and session-key establishment are
not provided by the protocol."

## Reproduce

```bash
cd formal_verification
PROVERIF=/path/to/proverif ./proverif/run_proverif.sh
AVISPA_DOCKER=hap231/avispa:arm_bookworm ./avispa/run_avispa.sh   # or local avispa
```
