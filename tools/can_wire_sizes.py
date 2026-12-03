"""
Report the real CAN wire cost of every BattLock message.

This is not a benchmark and not a simulation -- it is derived directly from the
fragment format in can/fragmentation.py (which the firmware's send_payload()
mirrors), so the frame counts and byte totals are exact.

It exists because performance/crypto/benchmark_message_size.py reports
`len(pickle.dumps(obj))`, which measures Python's object-serialization overhead
and has nothing to do with what goes on a CAN bus. See docs/METRICS.md section
1.4. Cite this script's output as message sizes, not that benchmark's.

Byte totals are CAN *payload* bytes. The identifier, control field, CRC, ACK
slot and stuff bits sit on top of these and roughly triple real bus occupancy.

Usage:
    python tools/can_wire_sizes.py
"""

import os
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from can.can_message import CANMessage
from can.fragmentation import fragment_message

# Payload length of each handshake message, in protocol order.
# Lengths come from battlock_protocol.h / can/certificate_wire_canonical.py.
HANDSHAKE = [
    ("AUTH_REQUEST",        0x100,   0),   # empty frame from the vehicle
    ("battery id",          0x100,   7),   # "BAT001\0"
    ("CERTIFICATE",         0x104, 150),   # canonical wire certificate
    ("CHALLENGE (v1)",      0x101,  41),   # vehicle_id (9) || nonce (32)
    ("SIGNATURE",           0x102,  64),   # raw r||s
    ("AUTH_RESULT",         0x103,   1),   # 0 or 1
    ("SESSION_ID",          0x105,  32),
]

TELEMETRY = [
    ("STATUS_A", 0x200, 8),   # counter, soc, soh, faults, pad
    ("STATUS_B", 0x201, 8),   # voltage, current
    ("STATUS_C", 0x202, 8),   # temperature, pad
]


def wire_cost(arbitration_id, payload_len):
    """Return (frame_count, payload_bytes_on_bus) for one logical message."""
    message = CANMessage(arbitration_id=arbitration_id, data=b"\x00" * payload_len)
    frames = fragment_message(message)
    return len(frames), sum(len(frame.data) for frame in frames)


def report(title, rows):
    print(title)
    print(f"  {'message':<18} {'ID':>6} {'payload':>9} {'frames':>8} {'bus bytes':>11}")
    print("  " + "-" * 56)

    total_frames = total_bytes = 0
    for name, arbitration_id, payload_len in rows:
        frames, nbytes = wire_cost(arbitration_id, payload_len)
        total_frames += frames
        total_bytes += nbytes
        print(f"  {name:<18} {arbitration_id:#06x} {payload_len:>7} B "
              f"{frames:>8} {nbytes:>11}")

    print("  " + "-" * 56)
    print(f"  {'TOTAL':<18} {'':>6} {'':>9} {total_frames:>8} {total_bytes:>11}")
    print()
    return total_frames, total_bytes


def main():
    print("BattLock CAN wire cost (0xF0 fragment scheme: 4-byte header + 4 payload)")
    print()

    frames, nbytes = report("Full v1 authentication handshake", HANDSHAKE)
    report("One telemetry round", TELEMETRY)

    print(f"The certificate alone is {wire_cost(0x104, 150)[0]} of those {frames} "
          f"frames.")
    print("The 4-byte fragment header costs 50% overhead on every fragmented frame,")
    print("which is why a 150-byte certificate needs 302 bytes on the bus.")
    print()
    print("FRAGMENT_GAP_MS = 5 paces outgoing fragments, so the certificate burst")
    print("alone takes at least ~190 ms of wall time regardless of bitrate: on this")
    print("protocol, pacing rather than bandwidth is the dominant cost.")


if __name__ == "__main__":
    main()
