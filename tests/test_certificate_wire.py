from crypto.certs.root_ca import RootCA
from crypto.certs.certificate import create_certificate, verify_certificate
from crypto.crypto_utils.signatures import generate_keypair
from crypto.crypto_utils.key_serialization import serialize_public_key

from can.certificate_wire import (
    CERT_WIRE_LEN,
    encode_certificate_wire,
    decode_certificate_wire,
)


def test_certificate_wire_roundtrip():

    root_ca = RootCA()

    private_key, public_key = generate_keypair()

    certificate = create_certificate(
        root_ca=root_ca,
        battery_id="BAT001",
        manufacturer_id="THAPAR",
        battery_public_key=serialize_public_key(public_key),
        issue_date="2026-06-01",
        expiry_date="2031-06-01",
    )

    payload = encode_certificate_wire(certificate)

    assert len(payload) == CERT_WIRE_LEN
    assert CERT_WIRE_LEN == 150

    decoded = decode_certificate_wire(payload)

    assert decoded.battery_id == certificate.battery_id
    assert decoded.manufacturer_id == certificate.manufacturer_id
    assert decoded.public_key == certificate.public_key
    assert decoded.issue_date == certificate.issue_date
    assert decoded.expiry_date == certificate.expiry_date

    assert verify_certificate(
        decoded,
        root_ca.public_key
    )


def test_certificate_wire_is_exactly_150_bytes():

    root_ca = RootCA()

    private_key, public_key = generate_keypair()

    certificate = create_certificate(
        root_ca=root_ca,
        battery_id="BAT001",
        manufacturer_id="THAPAR",
        battery_public_key=serialize_public_key(public_key),
        issue_date="2026-06-01",
        expiry_date="2031-06-01",
    )

    payload = encode_certificate_wire(certificate)

    assert len(payload) == 150
