"""
Read-only provisioning sanity check.

Confirms that the credentials compiled into the two firmware sketches are
mutually consistent, without touching hardware and without performing a single
write, lock or key-generation operation on any ATECC608B.

Two checks, both of which must pass before an authentication run can possibly
succeed on silicon:

  CHECK 1  The 150-byte certificate in hardware/battery/battery.ino is validly
           signed by the Root CA whose public key is compiled into
           hardware/vehicle/vehicle.ino.

           This is the same ECDSA-P256/SHA-256 verification the vehicle does on
           its ATECC608B (Verify, external-public-key mode) at protocol step 3.
           Verification needs only the CA's PUBLIC key -- no private key is
           used on the verifying side. If this fails, the two sketches were
           pasted from different provisioning runs and every certificate check
           on the bus will fail.

  CHECK 2  The public key inside that certificate matches the battery chip's
           slot-0 public key as recorded at provisioning time in
           provisioning/out/battery_public_key.pem (read off the chip by
           provisioning/provision.py via the atecc_bridge serial bridge).

           If this fails, the certificate is genuine but was issued for a
           DIFFERENT key than the one in the chip -- so the certificate check
           passes on the bus while the challenge signature can never verify.
           That exact mismatch cost a full day of hardware bring-up in
           August 2026; see docs/hardware_bringup_report.md section 2.5.

Scope and limits:

  * CHECK 2 compares against the key RECORDED at provisioning time. It does not
    re-query the live chip. battery.ino already performs the live equivalent at
    every boot (its identity self-test) and prints "identity OK - certificate
    matches slot-0 key" or a loud mismatch warning.
  * Nothing here regenerates, overwrites or re-provisions anything. If a check
    fails, STOP and investigate -- do not "fix" it by re-provisioning, which
    would replace the private key inside the chip and invalidate the
    certificate permanently.

Usage:
    python tools/verify_provisioning.py
"""

import os
import re
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_pem_public_key,
)

from can.certificate_wire_canonical import (
    CERT_WIRE_LEN,
    PUBLIC_KEY_LEN,
    decode_certificate_wire,
    verify_certificate_wire,
)

BATTERY_INO = os.path.join(REPO_ROOT, "hardware", "battery", "battery.ino")
VEHICLE_INO = os.path.join(REPO_ROOT, "hardware", "vehicle", "vehicle.ino")
CHIP_PUBKEY_PEM = os.path.join(
    REPO_ROOT, "provisioning", "out", "battery_public_key.pem"
)

# The certificate's public key sits at offset 21 and starts with the 0x04 SEC1
# prefix (see docs/ARCHITECTURE.md section 7).
CERT_PUBKEY_OFFSET = 21


def extract_c_array(path, name):
    """Pull a `static const uint8_t <name>[N] = { 0x.., ... };` array out of a
    C/C++ source file and return it as bytes.

    Parsing the real .ino files rather than hard-coding the bytes means this
    check always reflects what is actually compiled into the firmware.
    """
    with open(path, encoding="utf-8", errors="replace") as handle:
        source = handle.read()

    match = re.search(
        r"\b" + re.escape(name) + r"\s*\[[^\]]*\]\s*=\s*\{(.*?)\}\s*;",
        source,
        re.DOTALL,
    )
    if match is None:
        raise SystemExit(f"ERROR: could not find array '{name}' in {path}")

    body = re.sub(r"/\*.*?\*/", "", match.group(1), flags=re.DOTALL)
    body = re.sub(r"//[^\n]*", "", body)

    values = [tok for tok in re.split(r"[,\s]+", body.strip()) if tok]
    try:
        return bytes(int(tok, 0) for tok in values)
    except ValueError as exc:
        raise SystemExit(f"ERROR: non-numeric byte in '{name}' in {path}: {exc}")


def public_key_to_wire(key):
    """P-256 public key object -> 65-byte SEC1 uncompressed 0x04 || X || Y."""
    return key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def main():
    print("BattLock provisioning sanity check (read-only)")
    print("=" * 62)

    cert_bytes = extract_c_array(BATTERY_INO, "battery_cert_bytes")
    root_ca_wire = extract_c_array(VEHICLE_INO, "root_ca_public_key")

    print(f"battery.ino  battery_cert_bytes : {len(cert_bytes)} bytes")
    print(f"vehicle.ino  root_ca_public_key : {len(root_ca_wire)} bytes")

    if len(cert_bytes) != CERT_WIRE_LEN:
        raise SystemExit(
            f"ERROR: certificate is {len(cert_bytes)} bytes, expected {CERT_WIRE_LEN}"
        )
    if len(root_ca_wire) != PUBLIC_KEY_LEN:
        raise SystemExit(
            f"ERROR: Root CA key is {len(root_ca_wire)} bytes, expected {PUBLIC_KEY_LEN}"
        )

    if not any(cert_bytes):
        raise SystemExit(
            "ERROR: battery_cert_bytes is all zero -- battery.ino is UNPROVISIONED."
        )
    if not any(root_ca_wire):
        raise SystemExit(
            "ERROR: root_ca_public_key is all zero -- vehicle.ino is UNPROVISIONED."
        )

    certificate = decode_certificate_wire(cert_bytes)
    print()
    print("Decoded certificate")
    print(f"  battery id      : {certificate.battery_id}")
    print(f"  manufacturer id : {certificate.manufacturer_id}")
    print(f"  issued          : {certificate.issue_date}")
    print(f"  expires         : {certificate.expiry_date}")

    root_ca_key = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), root_ca_wire
    )

    # --- CHECK 1 ------------------------------------------------------------
    check1 = verify_certificate_wire(certificate, root_ca_key)
    print()
    print("CHECK 1  certificate signature vs vehicle.ino's Root CA public key")
    print(f"         ECDSA-P256 / SHA-256 over the 86-byte body ... "
          f"{'PASS' if check1 else 'FAIL'}")

    # --- CHECK 2 ------------------------------------------------------------
    cert_pubkey = cert_bytes[CERT_PUBKEY_OFFSET:CERT_PUBKEY_OFFSET + PUBLIC_KEY_LEN]

    check2 = None
    if not os.path.exists(CHIP_PUBKEY_PEM):
        print()
        print("CHECK 2  SKIPPED -- provisioning/out/battery_public_key.pem not found")
    else:
        with open(CHIP_PUBKEY_PEM, "rb") as handle:
            chip_pubkey = public_key_to_wire(load_pem_public_key(handle.read()))

        check2 = cert_pubkey == chip_pubkey
        print()
        print("CHECK 2  certificate public key vs battery chip's slot-0 key")
        print(f"         certificate : {cert_pubkey.hex()}")
        print(f"         chip (prov) : {chip_pubkey.hex()}")
        print(f"         ... {'PASS' if check2 else 'FAIL'}")

    print()
    print("=" * 62)
    if check1 and check2 is not False:
        print("RESULT: credentials are consistent.")
        if check2 is None:
            print("        (CHECK 2 skipped -- see above)")
        print()
        print("Note: CHECK 2 compares the key recorded at provisioning time, not")
        print("      the live chip. battery.ino re-checks the live chip at every")
        print("      boot and prints 'identity OK' or a mismatch warning.")
        return 0

    print("RESULT: FAILED -- do NOT re-provision to 'fix' this.")
    print()
    if not check1:
        print("  CHECK 1 failed: battery.ino's certificate and vehicle.ino's Root CA")
        print("  key are not from the same provisioning run. Re-paste both .h files")
        print("  from provisioning/out/ together, from one run.")
    if check2 is False:
        print("  CHECK 2 failed: the certificate was issued for a different key than")
        print("  the one in the chip. The certificate check will pass on the bus")
        print("  while the challenge signature can never verify. Re-issue a")
        print("  certificate for the EXISTING key with:")
        print("      python provisioning/provision.py --port COMx --skip-genkey")
        print("  The --skip-genkey flag is essential: without it the chip's private")
        print("  key is replaced.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
