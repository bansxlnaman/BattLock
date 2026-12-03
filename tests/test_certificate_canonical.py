from crypto.certs.root_ca import RootCA
from crypto.certs.certificate import create_certificate
from crypto.crypto_utils.signatures import generate_keypair
from crypto.crypto_utils.key_serialization import serialize_public_key
from crypto.crypto_utils.signatures import sign_message_raw

from can.certificate_wire_canonical import (
    CERT_WIRE_LEN,
    CERT_SIGNED_LEN,
    certificate_signed_data,
    encode_certificate_wire,
    decode_certificate_wire,
    verify_certificate_wire,
)


def test_canonical_certificate_wire():

    root_ca = RootCA()

    battery_private_key, battery_public_key = generate_keypair()

    certificate = create_certificate(
        root_ca=root_ca,
        battery_id="BAT001",
        manufacturer_id="THAPAR",
        battery_public_key=serialize_public_key(
            battery_public_key
        ),
        issue_date="2026-06-01",
        expiry_date="2031-06-01",
    )

    signed_data = certificate_signed_data(
        certificate
    )

    assert len(signed_data) == CERT_SIGNED_LEN
    assert CERT_SIGNED_LEN == 86

    certificate.signature = sign_message_raw(
        root_ca.private_key,
        signed_data
    )

    payload = encode_certificate_wire(
        certificate
    )

    assert len(payload) == CERT_WIRE_LEN
    assert CERT_WIRE_LEN == 150

    decoded = decode_certificate_wire(
        payload
    )

    assert verify_certificate_wire(
        decoded,
        root_ca.public_key
    )


def test_canonical_certificate_rejects_modified_data():

    root_ca = RootCA()

    battery_private_key, battery_public_key = generate_keypair()

    certificate = create_certificate(
        root_ca=root_ca,
        battery_id="BAT001",
        manufacturer_id="THAPAR",
        battery_public_key=serialize_public_key(
            battery_public_key
        ),
        issue_date="2026-06-01",
        expiry_date="2031-06-01",
    )

    signed_data = certificate_signed_data(
        certificate
    )

    certificate.signature = sign_message_raw(
        root_ca.private_key,
        signed_data
    )

    certificate.battery_id = "BAT999"

    assert not verify_certificate_wire(
        certificate,
        root_ca.public_key
    )