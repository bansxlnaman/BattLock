from can.can_message import CANMessage
from can.transport import CANBus


def test_canbus_large_message_roundtrip():

    original = CANMessage(
        arbitration_id=0x102,
        data=bytes(range(64))
    )

    bus = CANBus()

    bus.send(original)

    # Every physical CAN frame must be <= 8 bytes.
    assert all(len(frame.data) <= 8 for frame in bus.queue)

    # The 64-byte message uses 16 fragments with the current format.
    assert len(bus.queue) == 16

    received = bus.receive()

    assert received is not None
    assert received.arbitration_id == original.arbitration_id
    assert received.data == original.data

    assert bus.receive() is None
