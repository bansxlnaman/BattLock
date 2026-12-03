from crypto.crypto_utils.signatures import (
    generate_keypair,
    sign_message,
    verify_signature,
    sign_message_raw,
    verify_signature_raw,
)


def test_existing_der_signature_format():

    private_key, public_key = generate_keypair()

    message = b"BattLock test message"

    signature = sign_message(
        private_key,
        message
    )

    assert len(signature) >= 64

    assert verify_signature(
        public_key,
        message,
        signature
    )


def test_battlock_raw_signature_format():

    private_key, public_key = generate_keypair()

    message = b"BattLock test message"

    signature = sign_message_raw(
        private_key,
        message
    )

    assert len(signature) == 64

    assert verify_signature_raw(
        public_key,
        message,
        signature
    )


def test_raw_signature_rejects_modified_message():

    private_key, public_key = generate_keypair()

    signature = sign_message_raw(
        private_key,
        b"original"
    )

    assert not verify_signature_raw(
        public_key,
        b"modified",
        signature
    )