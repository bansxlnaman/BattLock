"""
BattLock authentication protocol v1: transcript-bound battery response.

These tests exercise the real ECDSA-P256 code and cover:
  * the exact transcript layout, cross-checked byte-for-byte against the
    firmware's battlock_auth_transcript() (compiled from
    hardware/vehicle/battlock_protocol.h with the host C compiler);
  * the relay / wrong-vehicle attack that v0 allowed and v1 must stop;
  * replay, battery-id / nonce / signature modification, key substitution;
  * equivalence of the ATECC608 path (sign SHA-256(transcript) as a raw
    digest, as battery.ino does) and the software path.
"""

import os
import shutil
import subprocess
import tempfile

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from crypto import crypto_api
from crypto.crypto_utils.hashing import sha256
from crypto.crypto_utils.key_serialization import serialize_public_key
from crypto.crypto_utils.signatures import der_to_raw, raw_to_der
from crypto.keys.atecc608 import ATECC608
from crypto.keys.key_manager import KeyManager

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

VEHICLE_A = bytes.fromhex("0123a1b2c3d4e5f6ee")   # ATECC608-style serials
VEHICLE_B = bytes.fromhex("0123010203040506ee")
BAT001 = crypto_api.encode_battery_id("BAT001")
BAT002 = crypto_api.encode_battery_id("BAT002")


@pytest.fixture
def battery():
    km = KeyManager(use_hardware=False)
    return km, serialize_public_key(km.get_public_key())


# ---------------------------------------------------------------------
# Transcript layout
# ---------------------------------------------------------------------

def test_transcript_layout():
    nonce = bytes(range(32))
    t = crypto_api.auth_transcript(VEHICLE_A, BAT001, nonce)
    assert len(t) == crypto_api.AUTH_TRANSCRIPT_LEN == 64
    assert t[0:16] == b"BATTLOCK-AUTH-V1"
    assert t[16:25] == VEHICLE_A
    assert t[25:32] == b"BAT001\x00"
    assert t[32:64] == nonce


@pytest.mark.parametrize("vid,bid,nonce", [
    (VEHICLE_A[:8], BAT001, bytes(32)),
    (VEHICLE_A, BAT001[:6], bytes(32)),
    (VEHICLE_A, BAT001, bytes(31)),
])
def test_transcript_rejects_wrong_field_lengths(vid, bid, nonce):
    with pytest.raises(ValueError):
        crypto_api.auth_transcript(vid, bid, nonce)


def test_transcript_matches_firmware_header():
    """Compile the firmware's battlock_auth_transcript() and compare bytes."""
    cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
    if cc is None:
        pytest.skip("no host C compiler")
    header_dir = os.path.join(REPO, "hardware", "vehicle")
    nonce = bytes((7 * i + 3) & 0xFF for i in range(32))
    src = r"""
#include <stdio.h>
#include "battlock_protocol.h"
int main(void) {
    const uint8_t vid[9] = {%s};
    const uint8_t bid[7] = {%s};
    const uint8_t n[32] = {%s};
    uint8_t out[BATTLOCK_AUTH_TRANSCRIPT_LEN];
    battlock_auth_transcript(out, vid, bid, n);
    for (int i = 0; i < BATTLOCK_AUTH_TRANSCRIPT_LEN; i++) printf("%%02x", out[i]);
    return 0;
}
""" % tuple(",".join(str(b) for b in x) for x in (VEHICLE_A, BAT001, nonce))
    with tempfile.TemporaryDirectory() as d:
        c_file = os.path.join(d, "t.c")
        exe = os.path.join(d, "t")
        with open(c_file, "w") as f:
            f.write(src)
        subprocess.run([cc, "-std=c11", "-Wall", "-Werror", "-I", header_dir,
                        c_file, "-o", exe], check=True)
        out = subprocess.run([exe], check=True, capture_output=True, text=True).stdout
    assert bytes.fromhex(out) == crypto_api.auth_transcript(VEHICLE_A, BAT001, nonce)


def test_both_firmware_headers_agree():
    def body(path):
        with open(path) as f:
            text = f.read()
        return text[:text.rindex("#endif")]
    assert body(os.path.join(REPO, "hardware", "battery", "battlock_protocol.h")) == \
        body(os.path.join(REPO, "hardware", "vehicle", "battlock_protocol.h"))


# ---------------------------------------------------------------------
# Honest run
# ---------------------------------------------------------------------

def test_honest_response_accepted(battery):
    km, pub = battery
    nonce = crypto_api.generate_nonce()
    sig = crypto_api.sign_auth_response(VEHICLE_A, BAT001, nonce, km)
    assert len(sig) == 64
    assert crypto_api.verify_auth_response(VEHICLE_A, BAT001, nonce, sig, pub)


# ---------------------------------------------------------------------
# A / G. Relay to a different vehicle (the v0 vulnerability)
# ---------------------------------------------------------------------

def test_v0_response_was_relayable(battery):
    """Regression baseline: v0 signed only SHA-256(nonce)."""
    km, pub = battery
    nonce = crypto_api.generate_nonce()
    v0_sig = crypto_api.sign_nonce(nonce, km)
    # Vehicle A issued nonce; the response verifies for ANY vehicle that
    # is made to check the same nonce -- nothing names the verifier.
    assert crypto_api.verify_signature(nonce, v0_sig, pub)


def test_v1_response_for_vehicle_a_rejected_by_vehicle_b(battery):
    km, pub = battery
    nonce = crypto_api.generate_nonce()
    sig_for_a = crypto_api.sign_auth_response(VEHICLE_A, BAT001, nonce, km)
    # Attacker relays A's challenge and the battery's answer to vehicle B.
    # B verifies with ITS OWN id: rejected even with the identical nonce.
    assert not crypto_api.verify_auth_response(VEHICLE_B, BAT001, nonce, sig_for_a, pub)
    assert crypto_api.verify_auth_response(VEHICLE_A, BAT001, nonce, sig_for_a, pub)


def test_v0_signature_not_accepted_by_v1_verifier(battery):
    km, pub = battery
    nonce = crypto_api.generate_nonce()
    v0_sig = crypto_api.sign_nonce(nonce, km)
    assert not crypto_api.verify_auth_response(VEHICLE_A, BAT001, nonce, v0_sig, pub)


# ---------------------------------------------------------------------
# B. Replay
# ---------------------------------------------------------------------

def test_old_response_rejected_for_fresh_nonce(battery):
    km, pub = battery
    old_nonce = crypto_api.generate_nonce()
    old_sig = crypto_api.sign_auth_response(VEHICLE_A, BAT001, old_nonce, km)
    fresh_nonce = crypto_api.generate_nonce()
    assert not crypto_api.verify_auth_response(VEHICLE_A, BAT001, fresh_nonce, old_sig, pub)


# ---------------------------------------------------------------------
# E / F. Modification of transcript fields or signature
# ---------------------------------------------------------------------

def test_modified_fields_rejected(battery):
    km, pub = battery
    nonce = crypto_api.generate_nonce()
    sig = crypto_api.sign_auth_response(VEHICLE_A, BAT001, nonce, km)

    flipped_nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
    flipped_vid = bytes([VEHICLE_A[0] ^ 1]) + VEHICLE_A[1:]
    flipped_sig = bytes([sig[0] ^ 1]) + sig[1:]

    assert not crypto_api.verify_auth_response(flipped_vid, BAT001, nonce, sig, pub)
    assert not crypto_api.verify_auth_response(VEHICLE_A, BAT002, nonce, sig, pub)
    assert not crypto_api.verify_auth_response(VEHICLE_A, BAT001, flipped_nonce, sig, pub)
    assert not crypto_api.verify_auth_response(VEHICLE_A, BAT001, nonce, flipped_sig, pub)


# ---------------------------------------------------------------------
# C / D. Key substitution / impersonation without the battery key
# ---------------------------------------------------------------------

def test_response_from_other_key_rejected(battery):
    _, genuine_pub = battery
    attacker = KeyManager(use_hardware=False)
    nonce = crypto_api.generate_nonce()
    forged = crypto_api.sign_auth_response(VEHICLE_A, BAT001, nonce, attacker)
    # Vehicle checks under the CA-certified key, not the attacker's.
    assert not crypto_api.verify_auth_response(VEHICLE_A, BAT001, nonce, forged, genuine_pub)


# ---------------------------------------------------------------------
# Hardware path equivalence (ATECC608 signs the raw SHA-256 digest)
# ---------------------------------------------------------------------

class _DigestSigner(ATECC608):
    """Stands in for the ATECC608: signs a 32-byte digest as-is."""

    def __init__(self):
        super().__init__(port=None)
        self._key = ec.generate_private_key(ec.SECP256R1())
        self.connected = True

    def sign(self, data):
        assert len(data) == 32
        return der_to_raw(self._key.sign(data, ec.ECDSA(Prehashed(hashes.SHA256()))))

    def get_public_key(self):
        return self._key.public_key()


def test_hardware_digest_path_interoperates():
    km = KeyManager.__new__(KeyManager)
    km.provider = _DigestSigner()
    pub = serialize_public_key(km.get_public_key())
    nonce = crypto_api.generate_nonce()
    sig = crypto_api.sign_auth_response(VEHICLE_A, BAT001, nonce, km)
    assert crypto_api.verify_auth_response(VEHICLE_A, BAT001, nonce, sig, pub)
    assert not crypto_api.verify_auth_response(VEHICLE_B, BAT001, nonce, sig, pub)
    # and it is a signature over exactly SHA-256(transcript)
    km.get_public_key().verify(
        raw_to_der(sig),
        sha256(crypto_api.auth_transcript(VEHICLE_A, BAT001, nonce)),
        ec.ECDSA(Prehashed(hashes.SHA256())),
    )
