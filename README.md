# BattLock

Authenticating an EV battery pack to the vehicle over CAN, so a counterfeit or
swapped pack cannot present itself as genuine.

A battery carries a manufacturer-signed certificate and a private key held inside an
ATECC608B secure element. Before the vehicle will accept any telemetry from it, the
battery must prove possession of that key by signing a fresh, vehicle-bound challenge.
The private key never leaves the chip.

The project exists in three layers, all in this repo:

| Layer | What it is | Where |
|---|---|---|
| **Python reference implementation** | The protocol, crypto, CAN encoding and an in-memory bus. Runnable on a laptop, pytest-covered. | `crypto/` `can/` `protocol/` `integration/` `simulation/` |
| **ESP32 firmware** | The same protocol on real silicon: 2 nodes, MCP2515 CAN, ATECC608B, 16x2 LCD. | `hardware/` |
| **Formal verification** | Dolev-Yao symbolic models of the handshake in ProVerif, Scyther and AVISPA. | `formal_verification/` |

> **Reviewing the formal models?** Start with **[`MENTOR_START_HERE.md`](MENTOR_START_HERE.md)**.
> It explains which models describe which protocol version — this matters, because the
> AVISPA models describe v0 and will legitimately report attacks that v1 already fixed.

---

## Repo map

```
BattLock/
├── MENTOR_START_HERE.md       formal-verification handoff (read first for FV work)
├── README.md                  this file
├── run_battlock.py            end-to-end authentication over the simulated CAN bus
├── run_attacks.py             runs the integrated attack simulation + each attack test
├── requirements.txt
│
├── crypto/                    cryptographic core
│   ├── crypto_utils/            SHA-256, secure RNG, ECDSA P-256, key serialization
│   ├── certs/                   Root CA, certificate issue + verify
│   ├── auth/                    challenge generation, verifier, session creation
│   ├── counters/                message counter, replay protection
│   ├── keys/                    SoftwareKeys / ATECC608 (serial-backed) / KeyManager
│   ├── models/                  Certificate, Battery, BatteryIdentity, AuthResult
│   ├── crypto_api.py            auth_transcript() - Python mirror of the firmware v1 transcript
│   └── tests/
│
├── can/                       CAN protocol layer
│   ├── can_ids.py               single source of truth for arbitration IDs
│   ├── can_message.py           CANMessage
│   ├── encoder.py / decoder.py  per-message encode/decode
│   ├── fragmentation.py         the 0xF0 fragment scheme ACTUALLY used on the wire
│   ├── transport.py             CANBus (in-memory) + a second, legacy fragment scheme
│   ├── status_message.py        BatteryStatus + the A/B/C 8-byte frame split
│   ├── status_collector.py      receiver-side A->B->C round policy
│   ├── certificate_wire_canonical.py   the 150-byte hardware certificate format
│   └── simulation/              CAN-level battery & vehicle nodes (the live path)
│
├── protocol/                  state machine, session manager, message objects
├── integration/               orchestrator (the full run), logging, metrics, config
├── simulation/                object-level battery/vehicle/network (used by tests + benchmarks)
├── attacks/                   11 attack implementations
├── tests/                     63 pytest tests  +  tests/testattack/ standalone demos
├── performance/crypto/        benchmarks and generated graphs
├── provisioning/              one-time ATECC608B provisioning tooling + its output
├── hardware/                  ESP32 Arduino firmware (battery, vehicle, ATECC bridge)
│   └── tests/host/              compiles the real .ino files on a PC against stubs
├── formal_verification/       ProVerif / Scyther / AVISPA models, mutants, results
├── simulink/                  MATLAB/Simulink co-simulation + frame export
├── tools/                     verify_provisioning.py (read-only cert/key check)
└── docs/                      architecture, metrics, transport contract, reports
```

---

## Running it

Python 3.11+ (developed on 3.14). From the repo root:

```
python -m pip install -r requirements.txt
```

### The full authentication run

```
python run_battlock.py
```

Walks the complete handshake over the in-memory CAN bus - Root CA init, battery
provisioning, certificate issue, AUTH_REQUEST -> certificate -> challenge -> signature
-> session - printing each state transition and asserting the state machine reaches
`ACTIVE_SESSION`. Writes `logs/battlock.log` and exports metrics.

### Tests

```
python -m pytest -q          # 63 tests
```

### Attack simulations

```
python run_attacks.py                                   # all of them
PYTHONPATH=. python can/simulation/run_simulation.py    # just the integrated demo
```

Covers replay, injection, suspension, MITM, delay, fuzzing, session hijack, evasion,
certificate tampering (expired / self-signed / field-tampered) and DoS flooding. Each
prints whether the vehicle node detected it.

### Benchmarks and graphs

```
cd performance/crypto
python benchmark_auth.py
python benchmark_message_size.py
python benchmark_replay.py
python benchmark_throughput.py
python benchmark_battery_scalability.py
python make_graphs.py
```

See `docs/METRICS.md` for what these numbers mean - and importantly, what they do not.

### Formal verification

```
cd formal_verification
PROVERIF=/path/to/proverif ./proverif/run_proverif.sh
./avispa/run_avispa.sh
scyther-mac --unbounded scyther/battlock_authentication.spdl
```

ProVerif and Scyther have been run; **AVISPA has not**. See `MENTOR_START_HERE.md`.

### Provisioning sanity check (read-only)

```
python tools/verify_provisioning.py
```

Verifies, in software, that the certificate compiled into `hardware/battery/battery.ino`
is correctly signed by the Root CA key compiled into `hardware/vehicle/vehicle.ino`, and
that the certificate's public key matches the key read off the battery chip at
provisioning time. Touches no hardware and performs no write / lock / genkey operation.

---

## Building and flashing the firmware

The firmware is **Arduino framework** (not ESP-IDF): two sketches plus a shared header.

**Libraries** (Arduino IDE Library Manager):
`mcp_can` (coryjfowler), `ArduinoECCX08`, `LiquidCrystal I2C` (Frank de Brabander).
SHA-256 comes from `mbedtls/sha256.h`, bundled with the ESP32 Arduino core.

```
arduino-cli compile --fqbn esp32:esp32:esp32 hardware/battery
arduino-cli compile --fqbn esp32:esp32:esp32 hardware/vehicle

arduino-cli upload  -p COM5 --fqbn esp32:esp32:esp32 hardware/battery
arduino-cli upload  -p COM6 --fqbn esp32:esp32:esp32 hardware/vehicle

arduino-cli monitor -p COM5 --config baudrate=115200
```

Each sketch must sit in its own folder with `battlock_protocol.h` beside it - that is
already the layout here.

**Host tests** (no boards needed) compile the real `.ino` files on a PC against stubs
for the Arduino / MCP2515 / ATECC608 / LCD / mbedTLS APIs and drive them over a
simulated bus:

```
bash hardware/tests/host/run_host_tests.sh
```

ECDSA is replaced by a deterministic stand-in there, so those tests check protocol and
state-machine logic, not cryptography. SHA-256 is real.

**Wiring and configuration** are in `hardware/README.md`. Defaults: CAN `CS` = GPIO 5,
`INT` = GPIO 4, SPI 23/19/18; I2C `SDA` = 21 / `SCL` = 22 shared by the ATECC608B
(`0x60`) and the LCD backpack (`0x27`); bus at **125 kbps** with an **8 MHz** MCP2515
crystal.

> **Do not re-provision.** The ATECC608B chips are already provisioned and the
> certificate byte arrays in the sketches are real output from that run. Never call
> GenKey on a slot that holds a key, never lock a zone, and never write the config or
> data zone. See "Keys and certificates" in `docs/ARCHITECTURE.md`.

---

## Current status

| Piece | State |
|---|---|
| Python implementation | Working. 63/63 tests pass. |
| Protocol v1 (vehicle-bound signature) | In firmware + Scyther model. **Not yet flashed to boards.** |
| Hardware end-to-end demo | Achieved on **v0**. Currently blocked by an MCP2515 fault on both nodes - `docs/hardware_can_fault_2026-10-21.md`. |
| ProVerif | Run, 2026-10-07. |
| Scyther | Run, 2026-10-07 (v0 -> v1 comparison). |
| AVISPA | Models written, **never executed**. |
| On-silicon timing numbers | Not yet collected - blocked on the hardware fault. |
| Telemetry values | Stubbed constants in firmware until the MATLAB UART link exists. |

---

## Documentation

| Document | Contents |
|---|---|
| [`MENTOR_START_HERE.md`](MENTOR_START_HERE.md) | Formal-verification handoff: model/version matrix, how to run, what we claim |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Entities, block + sequence diagrams, state machine, frame formats, key handling, threat table, limitations |
| [`docs/METRICS.md`](docs/METRICS.md) | Desktop simulation vs on-silicon measurement, kept strictly separate |
| [`docs/can_transport_contract.md`](docs/can_transport_contract.md) | The CAN wire contract (see the staleness note in ARCHITECTURE.md section 6) |
| [`docs/hardware_can_fault_2026-10-21.md`](docs/hardware_can_fault_2026-10-21.md) | Register-level diagnosis of the current MCP2515 failure |
| [`docs/hardware_bringup_report.md`](docs/hardware_bringup_report.md) | The August bring-up: every bug found on silicon and its fix |
| [`docs/monday_demo_guide.md`](docs/monday_demo_guide.md) | Demo runbook |
| [`docs/phase1_crypto_report.md`](docs/phase1_crypto_report.md) | The original Phase-1 crypto module report |
| [`hardware/README.md`](hardware/README.md) | Wiring, libraries, flashing, ATECC608B notes, timing constraints |
| [`formal_verification/README.md`](formal_verification/README.md) | Model inventory and headline results |
| [`formal_verification/MODELING_ASSUMPTIONS.md`](formal_verification/MODELING_ASSUMPTIONS.md) | Implementation -> model -> justification, line by line |

## License

See [`LICENSE`](LICENSE).
