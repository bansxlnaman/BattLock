from crypto.certs.root_ca import RootCA
from crypto.certs.certificate import create_certificate, verify_certificate
from crypto.crypto_utils.signatures import generate_keypair, sign_message
from crypto.crypto_utils.key_serialization import serialize_public_key
from crypto.auth.challenge import create_challenge
from crypto.auth.verifier import verify_challenge_response
from crypto.auth.session import create_session


def test_end_to_end_authentication():
    # ============================================================
    # 1. MANUFACTURER / ROOT CA
    # ============================================================
    root_ca = RootCA()

    assert root_ca.private_key is not None
    assert root_ca.public_key is not None

    # ============================================================
    # 2. BATTERY KEY PAIR
    # ============================================================
    battery_private_key, battery_public_key = generate_keypair()

    assert battery_private_key is not None
    assert battery_public_key is not None

    # ============================================================
    # 3. BATTERY CERTIFICATE
    # ============================================================
    certificate = create_certificate(
        root_ca=root_ca,
        battery_id="BAT001",
        manufacturer_id="THAPAR",
        battery_public_key=serialize_public_key(battery_public_key),
        issue_date="2026-06-01",
        expiry_date="2031-06-01",
    )

    assert certificate.battery_id == "BAT001"
    assert certificate.manufacturer_id == "THAPAR"
    assert certificate.public_key is not None
    assert certificate.signature is not None

    # ============================================================
    # 4. VEHICLE VERIFIES BATTERY CERTIFICATE
    # ============================================================
    certificate_valid = verify_certificate(
        certificate,
        root_ca.public_key,
    )

    assert certificate_valid is True

    # ============================================================
    # 5. VEHICLE CREATES CHALLENGE
    # ============================================================
    challenge = create_challenge()

    assert challenge.nonce is not None
    assert len(challenge.nonce) == 32
    assert challenge.timestamp > 0

    # ============================================================
    # 6. BATTERY SIGNS CHALLENGE
    # ============================================================
    challenge_data = (
        challenge.nonce
        + str(challenge.timestamp).encode()
    )

    signature = sign_message(
        battery_private_key,
        challenge_data,
    )

    assert signature is not None
    assert len(signature) > 0

    # ============================================================
    # 7. VEHICLE VERIFIES BATTERY SIGNATURE
    # ============================================================
    authentication_valid = verify_challenge_response(
        certificate,
        challenge,
        signature,
    )

    assert authentication_valid is True

    # ============================================================
    # 8. CREATE AUTHENTICATED SESSION
    # ============================================================
    session = create_session(certificate.battery_id)

    assert session is not None
    assert session.battery_id == "BAT001"
    assert session.session_id is not None
    assert len(session.session_id) > 0
