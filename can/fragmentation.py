from can.can_message import CANMessage


MAX_CAN_DATA = 8

FRAGMENT_MARKER = 0xF0
HEADER_SIZE = 4
MAX_FRAGMENT_PAYLOAD = MAX_CAN_DATA - HEADER_SIZE


def fragment_message(message: CANMessage):
    data = message.data

    if len(data) <= MAX_CAN_DATA:
        return [message]

    payload_size = MAX_FRAGMENT_PAYLOAD
    total_fragments = (
        len(data) + payload_size - 1
    ) // payload_size

    if total_fragments > 255:
        raise ValueError("Message too large for fragmentation")

    fragments = []

    for sequence in range(total_fragments):
        start = sequence * payload_size
        end = start + payload_size

        payload = data[start:end]

        fragment_data = bytes([
            FRAGMENT_MARKER,
            sequence,
            total_fragments,
            0
        ]) + payload

        fragments.append(
            CANMessage(
                arbitration_id=message.arbitration_id,
                data=fragment_data
            )
        )

    return fragments


def is_fragment(message: CANMessage):
    return (
        len(message.data) >= HEADER_SIZE
        and message.data[0] == FRAGMENT_MARKER
    )


def reassemble_messages(fragments):
    if not fragments:
        return None

    if len(fragments) == 1 and not is_fragment(fragments[0]):
        return fragments[0]

    if not all(is_fragment(frame) for frame in fragments):
        raise ValueError("Mixed fragmented and normal CAN frames")

    first = fragments[0]

    total_fragments = first.data[2]

    if total_fragments == 0:
        raise ValueError("Invalid fragment count")

    if len(fragments) != total_fragments:
        raise ValueError(
            f"Incomplete message: expected {total_fragments} "
            f"fragments, received {len(fragments)}"
        )

    ordered = sorted(
        fragments,
        key=lambda frame: frame.data[1]
    )

    for expected_sequence, frame in enumerate(ordered):

        if len(frame.data) > MAX_CAN_DATA:
            raise ValueError("CAN frame exceeds 8-byte limit")

        if frame.arbitration_id != first.arbitration_id:
            raise ValueError("Arbitration ID mismatch")

        if frame.data[1] != expected_sequence:
            raise ValueError("Invalid fragment sequence")

        if frame.data[2] != total_fragments:
            raise ValueError("Fragment count mismatch")

    payload = b"".join(
        frame.data[HEADER_SIZE:]
        for frame in ordered
    )

    return CANMessage(
        arbitration_id=first.arbitration_id,
        data=payload
    )
