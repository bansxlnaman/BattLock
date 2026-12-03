from can.can_message import CANMessage
from can.fragmentation import (
    fragment_message,
    reassemble_messages,
)


def test_small_message_is_unchanged():

    message = CANMessage(
        arbitration_id=0x100,
        data=b"AUTH"
    )

    fragments = fragment_message(message)

    assert len(fragments) == 1
    assert fragments[0] == message


def test_nonce_fragmentation():

    original = CANMessage(
        arbitration_id=0x101,
        data=bytes(range(32))
    )

    fragments = fragment_message(original)

    assert len(fragments) == 8

    for frame in fragments:
        assert len(frame.data) <= 8

    rebuilt = reassemble_messages(fragments)

    assert rebuilt.arbitration_id == original.arbitration_id
    assert rebuilt.data == original.data


def test_signature_fragmentation():

    original = CANMessage(
        arbitration_id=0x102,
        data=bytes(range(64))
    )

    fragments = fragment_message(original)

    assert len(fragments) == 16

    for frame in fragments:
        assert len(frame.data) <= 8

    rebuilt = reassemble_messages(fragments)

    assert rebuilt.data == original.data


def test_certificate_like_large_message():

    original = CANMessage(
        arbitration_id=0x104,
        data=bytes(range(200))
    )

    fragments = fragment_message(original)

    for frame in fragments:
        assert len(frame.data) <= 8

    rebuilt = reassemble_messages(fragments)

    assert rebuilt.arbitration_id == original.arbitration_id
    assert rebuilt.data == original.data


def test_incomplete_message_rejected():

    original = CANMessage(
        arbitration_id=0x102,
        data=bytes(range(64))
    )

    fragments = fragment_message(original)

    try:
        reassemble_messages(fragments[:-1])
        assert False
    except ValueError:
        assert True
