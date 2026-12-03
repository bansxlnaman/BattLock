from attacks.replay_attack import ReplayAttack
from attacks.spoofing_attack import SpoofingAttack
from attacks.injection_attack import InjectionAttack
from attacks.suspension_attack import SuspensionAttack
from attacks.dos_attack import DoSAttack


def test_replay_attack():
    attack = ReplayAttack()

    original_message = "BATTERY_STATUS"

    attack.capture(original_message)
    result = attack.replay()

    assert result == original_message


def test_spoofing_attack():
    attack = SpoofingAttack()

    fake_message = attack.create_fake_identity()

    assert fake_message is not None
    assert fake_message.arbitration_id == 0x100
    assert fake_message.data == b"FAKE_BATTERY"


def test_injection_attack():
    attack = InjectionAttack()

    result = attack.inject_fake_status()

    assert result is not None


def test_suspension_attack():
    attack = SuspensionAttack()

    message = "BATTERY_STATUS"
    result = attack.block(message)

    assert result is None


def test_dos_attack():
    attack = DoSAttack()

    messages = attack.flood(1000)

    assert len(messages) == 1000