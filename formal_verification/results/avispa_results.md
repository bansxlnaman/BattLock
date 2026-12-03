# AVISPA results

## Status: NOT YET RUN

The HLPSL models are complete. They have **not** been executed by any
AVISPA back-end, so **no AVISPA verdict exists yet**. Do not cite AVISPA
results in a paper until `avispa/run_avispa.sh` has been run and this file
has been updated with the real output.

Why the models were not run (2026-10-07):

* AVISPA is not installed on this machine. The official site
  (avispa-project.org) no longer serves the AVISPA 1.1 package.
* The Docker images `hap231/avispa` (full AVISPA, ~3.5 GB) and
  `turuani/cl-atse` (CL-AtSe author's image) were found on Docker Hub. Their
  layer downloads stalled in the sandboxed session, and running the pull
  without the sandbox was not permitted in this session. The pull needs to
  be run by the user.

Because the models have never been through the HLPSL parser
(`hlpsl2if`), there could still be syntax errors. The models were written
to avoid known pitfalls: no reserved identifiers (`exp` was renamed `Xpd`),
one `RCV` per transition, and the certificate constant written inside the
battery role. Any parse error should be fixed in `avispa/battlock.hlpsl`;
then re-run `derive_models.py` and `mutants/generate.py`.

## How to run

```bash
# Option A: a local AVISPA 1.1 / SPAN installation with `avispa` on PATH
./avispa/run_avispa.sh

# Option B: Docker (on Apple Silicon, use the arm tag)
docker pull hap231/avispa:arm_bookworm
AVISPA_DOCKER=hap231/avispa:arm_bookworm ./avispa/run_avispa.sh
#   if the image's entry point is not `avispa`, also set e.g.
#   AVISPA_DOCKER_CMD="/opt/avispa/avispa"
```

Individual runs:

```bash
avispa avispa/battlock.hlpsl --ofmc
avispa avispa/battlock.hlpsl --cl-atse
avispa avispa/battlock.hlpsl --satmc
avispa avispa/battlock.hlpsl --ta4sp --level=0     # secrecy goals only
```

Raw output goes to `results/logs/avispa/<model>.<backend>.log`.

## Expected verdicts (to be confirmed)

The expectations come from the same protocol logic that ProVerif has
already analysed (`proverif_results.md`).

| Model | Goal(s) | Expected | Reason |
|---|---|---|---|
| `battlock.hlpsl` | `authentication_on battery_nv`, `weak_authentication_on battery_cert`, `secrecy_of sec_skb` | **SAFE** (OFMC, CL-AtSe, SATMC). TA4SP: secrecy only. | Matches ProVerif Q1–Q6 = true. |
| `battlock_firmware.hlpsl` | as above | **UNSAFE** (`authentication_on battery_nv`) | Matches ProVerif firmware Q3/Q6 = false (CA bypass via `cert_raw`, boot-time zero nonce `n0`). |
| `battlock_mutual.hlpsl` | `weak_authentication_on vehicle_session` | **UNSAFE** | No vehicle credential (ProVerif Q7). |
| `battlock_telemetry.hlpsl` | `weak_authentication_on telemetry` | **UNSAFE** | No MAC (ProVerif Q8). |
| `battlock_relay.hlpsl` | as `battlock.hlpsl` + session `(i,b)` | **UNSAFE** (`authentication_on battery_nv`) | Signature does not name the verifier. |
| mutant `no_ca_check` | spec goals | UNSAFE | |
| mutant `no_sig_check` | spec goals | UNSAFE | |
| mutant `static_nonce` | spec goals | UNSAFE (replay, needs the 2 parallel sessions) | |
| mutant `no_id_check` | spec goals | UNSAFE (compromised `i` accepted as `b`) | |
| mutant `cert_no_pk_binding` | spec goals | UNSAFE | |
| mutant `leaked_battery_key` | spec goals | UNSAFE | |
| mutant `leaked_ca_key` | spec goals | UNSAFE | |

If OFMC or CL-AtSe reports `battlock.hlpsl` as UNSAFE, or reports any mutant
as SAFE, the model needs investigating before any result is used.

## Back-end notes

* **OFMC / CL-AtSe:** the main back-ends. Both handle `authentication_on`
  (strong, replay-detecting), `weak_authentication_on` and `secrecy_of`
  for the bounded scenario (two parallel `v`–`b` sessions plus the
  intruder's compromised battery `i`).
* **SATMC:** bounded model checking (step bound). A "SAFE" result covers only
  that bound.
* **TA4SP:** checks secrecy only (with an over-approximation for an
  unbounded number of sessions). It applies only to `secrecy_of sec_skb` in
  `battlock.hlpsl` and says nothing about authentication. Level 0 gives an
  over-approximation, so "INCONCLUSIVE" is possible and not an error.
* **Firmware model:** its vehicle transitions are enabled in any state, which
  creates loops. OFMC and CL-AtSe are expected to find the attack quickly. A
  SAFE run would instead hit the search or iteration bound, which is why the
  depth/iteration bound should be reported alongside the result.
