# MCP2515 initialisation fault — 2026-10-21

**Status:** open, being fixed on the bench.
**Affects:** both nodes. No authentication can run until this is resolved.
**Does not affect:** the Python implementation, the formal models, or anything in
`performance/`.

Both ESP32 nodes fail to bring up their MCP2515 CAN controller at boot, and they fail
for **two different reasons**. Diagnosed by reading live serial output from both boards
and tracing the failure against the installed `mcp_can` library source
(coryjfowler fork). No code was changed to produce this diagnosis.

---

## 1. Observed symptoms

Read directly off the boards at 115200 baud. Battery node on COM5, vehicle node on
COM6 (both Silicon Labs CP210x USB-UART bridges).

**COM5 — battery (`battery.ino`):**

```
Entering Configuration Mode Successful!
Setting Baudrate Successful!
Returning to Previous Mode Failure...
Battery: CAN initialization failed
```

**COM6 — vehicle (`vehicle.ino`):**

```
Entering Configuration Mode Failure...
Vehicle: CAN initialization failed
```

Both repeat indefinitely — this is the `while (can.begin(...) != CAN_OK)` retry loop in
`battery.ino` / `vehicle.ino` setup.

---

## 2. What those messages mean at register level

`mcp2515_init()` (`mcp_can.cpp`) runs four steps, each printing one of the lines above:

1. `mcp2515_reset()` — SPI reset instruction.
2. `mcp2515_setCANCTRL_Mode(MODE_CONFIG)` -> *"Entering Configuration Mode ..."*
3. `mcp2515_configRate(canSpeed, canClock)` -> *"Setting Baudrate ..."*
4. `mcp2515_setCANCTRL_Mode(mcpMode)`, where `mcpMode` was set to `MCP_LOOPBACK`
   earlier in the same function -> *"Returning to Previous Mode ..."*

Every mode change goes through `mcp2515_requestNewMode()`: write the mode bits into
`CANCTRL`, read `CANSTAT` back, and fail after a 200 ms poll if the mode bits never
reflect the request.

---

## 3. Battery node (COM5): the MCP2515's crystal is not oscillating

Steps 2 and 3 **pass**, which is the decisive observation. A confirmed `MODE_CONFIG`
entry means the ESP32 successfully wrote `CANCTRL` and read `CANSTAT` back with the
expected value — so **SPI wiring, chip select and power on this board are all working.**

It then fails to *leave* config mode. The MCP2515 resets **into** configuration mode, so
step 2 succeeds off the reset default and needs no CAN clock at all. But exiting config
mode into loopback or normal mode requires the oscillator start-up timer to expire and
the protocol engine to run. **Without a working oscillator the chip cannot leave
configuration mode**, so `CANSTAT` never updates and the poll times out.

"Enters config mode, can never leave it" is the signature of a dead oscillator.

**This is specifically not a wrong-frequency problem.** If the crystal were merely the
wrong value — 16 MHz soldered where the firmware declares `MCP_8MHZ` — the chip would
leave config mode normally and then fail *on the bus* with bit-timing errors. That is
the older, different symptom recorded in `hardware_bringup_report.md` §2.1
(`EFLG=0x0B`, receive-error counters saturating at 500 kbps). What we have now is "not
oscillating at all": a cracked or dead crystal, a bad solder joint on OSC1/OSC2, or
missing/damaged load capacitors.

Also worth noting: `configRate` returning success confirms that `MCP_8MHZ` +
`CAN_125KBPS` is a valid supported combination in this library version, so the firmware
constants are internally consistent.

---

## 4. Vehicle node (COM6): the chip is not answering SPI

Fails at **step 2** — the one step that works off reset defaults and needs no clock. The
ESP32 writes `CANCTRL`, reads `CANSTAT`, and the mode bits never match, which typically
means the read is returning all-ones or all-zeros rather than real register data.

So this is a more fundamental failure than the battery's: **the chip is not responding
over SPI at all.** Candidates, in order:

* `CS` (GPIO 5), `SCK` (18), `MOSI` (23), `MISO` (19) continuity — a swapped MOSI/MISO
  or a CS on the wrong pin produces exactly this.
* Common ground between the ESP32 and the MCP2515/TJA1050 module.
* Module power.

*Uncertainty worth flagging:* on some breakout designs a fully dead oscillator can also
break SPI readback, so a dead crystal is not completely excluded here either. The swap
test in §5 separates the two causes.

---

## 5. Diagnostic plan

1. **Swap the two MCP2515 modules between the two ESP32s.** If a symptom follows the
   module, that module is at fault; if it stays with the board, it is that board's
   wiring. This single test splits both cases at once and should be done first.
2. **Scope or logic-analyse OSC1/OSC2** on each MCP2515 — expect ~8 MHz. A DC reading
   near Vcc/2 on OSC2 is also consistent with oscillation; rail-stuck is not.
3. **Continuity-check COM6's SPI lines** to GPIO 5 / 18 / 23 / 19 plus ground.
4. **Confirm the crystal marking** on each module (8.000 / 16.000 / 20.000) while it is
   open — useful to know even though it does not explain today's symptom.

---

## 6. Side effect: the ATECC608B never initialises

The CAN retry loop sits in `setup()` **before** ATECC608B initialisation in both
sketches. Because `can.begin()` never returns `CAN_OK`, neither board ever reaches it,
so:

* `battery.ino` never runs its identity self-test, which is why no
  `"Battery: identity OK - certificate matches slot-0 key"` line appears;
* `vehicle.ino` never runs `atecc_verify_selftest()` and never reads its
  `vehicle_id` (the ATECC608B serial number).

None of that indicates an ATECC608B problem — those code paths are simply unreachable
while CAN init is failing. The offline equivalent of the battery's identity check can be
run at any time with `python tools/verify_provisioning.py`; both of its checks currently
**pass**.

---

## 7. Deliberately not done

No protocol, timing or pin configuration was changed to work around this. The bitrate
stays at 125 kbps and the oscillator constant stays at `MCP_8MHZ`, both of which the
diagnosis above shows are internally consistent. Changing protocol code to mask a
hardware fault would hide the fault rather than fix it.

A useful follow-up once the boards are healthy: add a read-only diagnostic print of the
MCP2515 error registers (`TEC`, `REC`, `EFLG`) next to the existing
`"CAN initialization failed"` message. Neither sketch currently reports them, which is
why this diagnosis had to be made from the library's own debug output rather than from
the controller's error state.
