from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_public_key,
    Encoding,
    PublicFormat,
)
from cryptography.exceptions import InvalidSignature

from crypto.models.certificate_model import Certificate


CERT_WIRE_LEN = 150

BATTERY_ID_LEN = 7
MANUFACTURER_ID_LEN = 8
PUBLIC_KEY_LEN = 65
SIGNATURE_LEN = 64

CERT_YEAR_BASE = 2000

# Signed certificate body:
# 7 + 8 + 3 + 3 + 65 = 86 bytes
CERT_SIGNED_LEN = (
    BATTERY_ID_LEN
    + MANUFACTURER_ID_LEN
    + 3
    + 3
    + PUBLIC_KEY_LEN
)


def _fixed_string(value, length):
    data = value.encode("ascii")

    if len(data) >= length:
        raise ValueError(
            f"String '{value}' must be shorter than {length} bytes"
        )

    return data.ljust(length, b"\x00")


def _encode_date(value):
    year, month, day = map(int, value.split("-"))

    encoded_year = year - CERT_YEAR_BASE

    if not 0 <= encoded_year <= 255:
        raise ValueError(
            f"Year {year} cannot be represented in BattLock wire format"
        )

    if not 1 <= month <= 12:
        raise ValueError("Invalid month")

    if not 1 <= day <= 31:
        raise ValueError("Invalid day")

    return bytes([
        encoded_year,
        month,
        day,
    ])


def _decode_date(data):
    encoded_year, month, day = data

    year = CERT_YEAR_BASE + encoded_year

    return f"{year:04d}-{month:02d}-{day:02d}"


def _signature_to_raw(signature):
    if len(signature) == SIGNATURE_LEN:
        return signature

    r, s = decode_dss_signature(signature)

    return (
        r.to_bytes(32, "big") +
        s.to_bytes(32, "big")
    )


def _signature_to_der(signature):
    if len(signature) != SIGNATURE_LEN:
        raise ValueError(
            "Raw certificate signature must be 64 bytes"
        )

    r = int.from_bytes(
        signature[:32],
        "big"
    )

    s = int.from_bytes(
        signature[32:],
        "big"
    )

    return encode_dss_signature(r, s)


def _public_key_to_wire(public_key):
    """
    Convert PEM SubjectPublicKeyInfo to:

        04 || X || Y

    65-byte uncompressed P-256 public key.
    """

    public_key_obj = load_pem_public_key(
        public_key
    )

    wire_key = public_key_obj.public_bytes(
        Encoding.X962,
        PublicFormat.UncompressedPoint
    )

    if len(wire_key) != PUBLIC_KEY_LEN:
        raise ValueError(
            f"Public key must be {PUBLIC_KEY_LEN} bytes"
        )

    return wire_key


def _public_key_from_wire(public_key):
    """
    Convert a 65-byte uncompressed P-256 public key back
    into the PEM SubjectPublicKeyInfo format used by the
    Certificate model.
    """

    if len(public_key) != PUBLIC_KEY_LEN:
        raise ValueError(
            f"Public key must be {PUBLIC_KEY_LEN} bytes"
        )

    public_key_obj = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(),
        public_key
    )

    return public_key_obj.public_bytes(
        Encoding.PEM,
        PublicFormat.SubjectPublicKeyInfo
    )


def certificate_signed_data(certificate):
    """
    Build the canonical 86-byte certificate data that is signed
    by the Root CA for the hardware certificate format.

    Layout:

        7   battery ID
        8   manufacturer ID
        3   issue date
        3   expiry date
        65  P-256 public key

        Total = 86 bytes

    The signature itself is NOT included.
    """

    battery_id = _fixed_string(
        certificate.battery_id,
        BATTERY_ID_LEN
    )

    manufacturer_id = _fixed_string(
        certificate.manufacturer_id,
        MANUFACTURER_ID_LEN
    )

    issue_date = _encode_date(
        certificate.issue_date
    )

    expiry_date = _encode_date(
        certificate.expiry_date
    )

    public_key = _public_key_to_wire(
        certificate.public_key
    )

    payload = (
        battery_id
        + manufacturer_id
        + issue_date
        + expiry_date
        + public_key
    )

    if len(payload) != CERT_SIGNED_LEN:
        raise AssertionError(
            f"Invalid certificate signed-data length: {len(payload)}"
        )

    return payload


def encode_certificate_wire(certificate):
    """
    Encode a Certificate into BattLock's 150-byte hardware format.

    Layout:

        7   battery ID
        8   manufacturer ID
        3   issue date
        3   expiry date
        65  public key
        64  r || s signature

        Total = 150 bytes
    """

    signed_data = certificate_signed_data(certificate)

    signature = _signature_to_raw(
        certificate.signature
    )

    payload = signed_data + signature

    if len(payload) != CERT_WIRE_LEN:
        raise AssertionError(
            f"Invalid certificate wire length: {len(payload)}"
        )

    return payload


def decode_certificate_wire(payload):
    """
    Decode the 150-byte BattLock hardware certificate
    back into the existing Certificate model.
    """

    if len(payload) != CERT_WIRE_LEN:
        raise ValueError(
            f"Certificate must be {CERT_WIRE_LEN} bytes"
        )

    offset = 0

    battery_id_raw = payload[
        offset:offset + BATTERY_ID_LEN
    ]
    offset += BATTERY_ID_LEN

    manufacturer_id_raw = payload[
        offset:offset + MANUFACTURER_ID_LEN
    ]
    offset += MANUFACTURER_ID_LEN

    issue_date_raw = payload[
        offset:offset + 3
    ]
    offset += 3

    expiry_date_raw = payload[
        offset:offset + 3
    ]
    offset += 3

    public_key_raw = payload[
        offset:offset + PUBLIC_KEY_LEN
    ]
    offset += PUBLIC_KEY_LEN

    signature_raw = payload[
        offset:offset + SIGNATURE_LEN
    ]

    battery_id = battery_id_raw.rstrip(
        b"\x00"
    ).decode("ascii")

    manufacturer_id = manufacturer_id_raw.rstrip(
        b"\x00"
    ).decode("ascii")

    public_key = _public_key_from_wire(
        public_key_raw
    )

    signature = _signature_to_der(
        signature_raw
    )

    return Certificate(
        battery_id=battery_id,
        manufacturer_id=manufacturer_id,
        public_key=public_key,
        issue_date=_decode_date(issue_date_raw),
        expiry_date=_decode_date(expiry_date_raw),
        signature=signature,
    )


def verify_certificate_wire(certificate, root_ca_public_key):
    """
    Verify a hardware-format certificate using the canonical
    86-byte signed data and the certificate's 64-byte r||s
    signature representation.

    root_ca_public_key is a cryptography EC public-key object.
    """

    if root_ca_public_key is None:
        return False

    signed_data = certificate_signed_data(
        certificate
    )

    raw_signature = _signature_to_raw(
        certificate.signature
    )

    r = int.from_bytes(
        raw_signature[:32],
        "big"
    )

    s = int.from_bytes(
        raw_signature[32:],
        "big"
    )

    der_signature = encode_dss_signature(
        r,
        s
    )

    try:
        root_ca_public_key.verify(
            der_signature,
            signed_data,
            ec.ECDSA(
                __import__(
                    "cryptography.hazmat.primitives.hashes",
                    fromlist=["hashes"]
                ).SHA256()
            )
        )

        return True

    except (InvalidSignature, ValueError, TypeError):
        return False