#include <SPI.h>

#include <mcp_can.h>
#include <Wire.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/ecp.h>
#include <mbedtls/bignum.h>
#include <esp_system.h>
#include <ArduinoECCX08.h>
#include <LiquidCrystal_I2C.h>

#include "battlock_protocol.h"


// ============================================================
// Hardware configuration
// ============================================================

#define CAN_CS_PIN   5
#define CAN_INT_PIN  4
/*
 * 125 kbps. Bench-verified: at CAN_500KBPS this bus errors out
 * (REC saturates, EFLG=0x0B, no frame ever ACKed); at 125 kbps it
 * runs clean with TEC=REC=0. Must match battery.ino.
 */
#define CAN_BAUD     CAN_125KBPS

#define LCD_I2C_ADDR 0x27
#define LCD_COLS     16
#define LCD_ROWS     2

/*
 * I2C buffer size - REQUIRED for ATECC608 hardware verification.
 *
 * ArduinoECCX08 sends the ATECC608 Verify(External) command as a single
 * 136-byte I2C write:
 *
 *     0x03 word address (1) + count (1) + opcode 0x45 (1) +
 *     param1 0x02 (1) + param2 0x0004 (2) +
 *     signature (64) + public key (64) + CRC (2)      = 136
 *
 * The ESP32 core's Wire class defaults to a 128-byte TX buffer
 * (I2C_BUFFER_LENGTH in Wire.h). TwoWire::write() silently discards
 * everything past it, ECCX08Class::sendCommand() ignores the short
 * return value, and endTransmission() still reports success. The chip
 * therefore receives a packet declaring 135 bytes when only 127
 * arrive - the last 6 bytes of the public key's Y coordinate and both
 * CRC bytes are gone - so it fails its CRC check and Verify returns an
 * error for ANY key, digest and signature.
 *
 * Every other ECCX08 command carries at most 32 data bytes (a 40-byte
 * packet): Nonce, Sign, Random, GenKey, Read. Verify(External) is the
 * only command in the library that exceeds 128 bytes, which is exactly
 * why signing and the RNG always worked and only ecdsaVerify() failed.
 *
 * Must be set before ANYTHING calls Wire.begin() - lcd.init() does.
 */
#define BATTLOCK_I2C_BUFFER_BYTES 256

/*
 * ATECC608 verification self-test (see atecc_verify_selftest()).
 *
 * Diagnostic only. Set to 0 to remove it from the build entirely; it
 * costs a few hundred bytes of flash and ~120 ms at boot.
 */
#define BATTLOCK_ATECC_SELFTEST 1

/*
 * How many times to try waking the ATECC608 at boot before giving up
 * and falling back to software verification.
 */
#define ATECC_BEGIN_ATTEMPTS 8

/*
 * Gap between wake attempts. Eight attempts at this spacing span well
 * over the chip's ~1.3 s sleep watchdog. See the loop in setup().
 */
#define ATECC_BEGIN_RETRY_MS 250

/*
 * Safe I2C speed for the PCF8574 LCD backpack. See lcd_line().
 */
#define LCD_I2C_CLOCK_HZ 100000

/*
 * How long each protocol step stays on the LCD so it can be read.
 * Must match battery.ino, which sizes its pre-certificate wait
 * against this value.
 */
#define LCD_STEP_MS  700

MCP_CAN can(CAN_CS_PIN);

// ATECC608A: the official ArduinoECCX08 library exposes a
// ready-made global instance, ECCX08, on the default I2C
// address (0x60) / default Wire bus (SDA=21, SCL=22 on ESP32).

// 16x2 LCD (I2C backpack), shares the SDA/SCL bus with the ATECC608A.
LiquidCrystal_I2C lcd(LCD_I2C_ADDR, LCD_COLS, LCD_ROWS);


// ============================================================
// Vehicle state
// ============================================================

static BattLockState state =
    STATE_DISCONNECTED;

/*
 * Whether the ATECC608 woke up and can be used for verification.
 * When false, verification falls back to mbedTLS in software.
 */
static bool atecc_available = false;


// ============================================================
// Certificate / authentication data
// ============================================================

static uint8_t cert_raw[BATTLOCK_CERT_LEN];

static uint8_t received_signature[BATTLOCK_SIG_LEN];

static uint8_t current_nonce[BATTLOCK_NONCE_LEN];

static bool certificate_received = false;

static bool nonce_generated = false;

/*
 * Vehicle identity: the 9-byte factory serial number of this vehicle's
 * ATECC608, read once at boot. It is sent with every challenge and is
 * part of the transcript the battery signs, so a battery response made
 * for a different vehicle does not verify here. See battlock_protocol.h.
 */

static uint8_t vehicle_id[BATTLOCK_VEHICLE_ID_LEN];

static bool vehicle_id_valid = false;

/*
 * Multi-frame reassembly buffers. File scope (not function-local
 * statics) so that a handshake reset also discards half-received data.
 */

static BattLockReassembly certificate_reassembly;

static BattLockReassembly signature_reassembly;

static const uint8_t expected_battery_id[BATTLOCK_BAT_ID_LEN] = {
    'B','A','T','0','0','1','\0'
};

static unsigned long last_session_activity = 0;

/*
 * Telemetry arrives roughly every 500 ms, so five seconds of silence is
 * ten missed frames — an unambiguous sign the battery is gone. Kept
 * short so a returning battery re-authenticates promptly instead of the
 * display sitting on a stale "SESSION ACTIVE".
 */

#define SESSION_TIMEOUT_MS 5000

/*
 * Handshake watchdog.
 *
 * Every step between HELLO_RECEIVED and ACTIVE_SESSION depends on a
 * multi-frame reassembly completing. If any fragment is lost the
 * reassembly silently resets and the peer never resends, which would
 * otherwise strand the vehicle in an intermediate state forever with
 * no path back to DISCONNECTED (where it re-sends AUTH_REQUEST).
 * Fall back to DISCONNECTED so the handshake restarts.
 */

/*
 * Generous enough to cover the deliberate LCD_STEP_MS dwells that pace
 * the handshake for the display (roughly 5 s of steps end to end), while
 * still recovering from a genuinely stalled exchange.
 */

#define HANDSHAKE_TIMEOUT_MS 12000

static unsigned long handshake_started = 0;


/*
 * The challenge is single-use: forget the nonce as soon as one
 * signature has been checked against it, whatever the outcome, and
 * whenever the handshake is abandoned. A recorded response therefore
 * never meets the nonce it was made for again.
 */

static void invalidate_challenge() {

    memset(current_nonce, 0, sizeof(current_nonce));

    nonce_generated = false;
}


/*
 * Return to DISCONNECTED and discard every piece of handshake state:
 * the stored certificate, the challenge and any partial reassembly.
 * Nothing from an abandoned attempt can be used by a later one.
 */

static void reset_handshake() {

    state =
        STATE_DISCONNECTED;

    handshake_started = 0;

    memset(cert_raw, 0, sizeof(cert_raw));

    certificate_received = false;

    invalidate_challenge();

    battlock_reassembly_init(&certificate_reassembly);

    battlock_reassembly_init(&signature_reassembly);
}

// ============================================================
// Manufacturer root CA public key
// ============================================================
//
// IMPORTANT:
// This is a placeholder (all-zero = unprovisioned). Run
// provisioning/provision.py, then paste the generated 65-byte
// array from provisioning/out/root_ca_public_key.h here. It must
// be the wire-format public key of the SAME root CA keypair that
// signed battery_cert in battery.ino, or every certificate check
// will fail.
// ============================================================

static const uint8_t root_ca_public_key[65] = {
    0x04, 0x98, 0x2a, 0x35, 0x31, 0xf7, 0xff, 0x23, 0xbf, 0x06, 0xbe, 0xdc,
    0xe7, 0x6f, 0x9e, 0xc5, 0x22, 0x95, 0x36, 0x7a, 0x7f, 0x98, 0x7a, 0x85,
    0xc8, 0x31, 0x12, 0x75, 0xae, 0x20, 0x99, 0x07, 0xd8, 0x0a, 0xe3, 0xd6,
    0x9e, 0xfe, 0xe1, 0x1c, 0x49, 0x82, 0xa9, 0x0f, 0x22, 0x1f, 0x5c, 0x38,
    0xc1, 0xf3, 0x65, 0xc1, 0x8c, 0x1a, 0x88, 0xb6, 0x46, 0xce, 0xc0, 0xbf,
    0x7a, 0x78, 0x78, 0x63, 0xf3
};

static bool is_root_ca_key_provisioned() {

    for (size_t i = 0; i < sizeof(root_ca_public_key); i++) {

        if (root_ca_public_key[i] != 0) {
            return true;
        }
    }

    return false;
}


// ============================================================
// LCD helper
// ============================================================
//
// Overwrites one row with LCD_COLS characters (space-padded) so
// stale characters from a longer previous string never linger.
// ============================================================

static void lcd_line(
    uint8_t row,
    const char *text
) {

    /*
     * Drop the bus to 100 kHz for the LCD.
     *
     * ArduinoECCX08 raises the I2C clock to 400 kHz after each wake and
     * leaves it there, while LiquidCrystal_I2C never sets a clock of
     * its own — it simply inherits whatever the ATECC left behind.
     * PCF8574 backpacks are typically only rated for 100 kHz, so the
     * display garbles and the shared bus is left in a state that makes
     * the ATECC's next wake intermittently fail. Each device now
     * selects its own safe speed.
     */

    Wire.setClock(LCD_I2C_CLOCK_HZ);

    lcd.setCursor(0, row);

    char padded[LCD_COLS + 1];

    size_t i = 0;

    for (; i < LCD_COLS && text[i] != '\0'; i++) {
        padded[i] = text[i];
    }

    for (; i < LCD_COLS; i++) {
        padded[i] = ' ';
    }

    padded[LCD_COLS] = '\0';

    lcd.print(padded);
}


// ============================================================
// Protocol step display
// ============================================================
//
// Steps such as "certificate verified" complete in tens of
// milliseconds, far too fast to read, so each is held on screen for
// LCD_STEP_MS.
//
// IMPORTANT: only call this when this node is the next one to transmit,
// or while the peer is known to be busy. A 16-character I2C write blocks
// for roughly 10 ms and the dwell blocks for longer; with only two
// MCP2515 RX buffers and no retransmission in the protocol, doing this
// while the peer is mid-burst loses fragments and fails reassembly.
// ============================================================

static void lcd_step(
    const char *row0,
    const char *row1
) {

    lcd_line(0, row0);
    lcd_line(1, row1);

    delay(LCD_STEP_MS);
}


// ============================================================
// CAN helper
// ============================================================

static bool can_send(
    uint32_t id,
    const uint8_t *data,
    uint8_t len
) {

    if (len > CAN_DATA_LEN) {
        return false;
    }

    return (
        can.sendMsgBuf(
            id,
            0,
            len,
            (uint8_t *)data
        ) == CAN_OK
    );
}


// ============================================================
// Fragmented payload transmission
// ============================================================

static bool send_payload(
    uint32_t id,
    const uint8_t *payload,
    uint16_t length
) {

    if (payload == nullptr) {
        return false;
    }


    if (length > TRANSPORT_MAX) {
        return false;
    }

    /*
     * Messages that fit in one CAN frame are sent normally.
     * This matches can/fragmentation.py and battery.ino.
     */

    if (length <= CAN_DATA_LEN) {

        return can_send(
            id,
            payload,
            length
        );
    }

    uint16_t fragments =
        battlock_fragment_count(length);

    if (fragments > 255) {
        return false;
    }

    uint8_t frame[CAN_DATA_LEN];

    uint16_t offset = 0;

    for (
        uint16_t seq = 0;
        seq < fragments;
        seq++
    ) {

        memset(
            frame,
            0,
            sizeof(frame)
        );

        /*
         * Fragment header:
         *
         * byte 0 = marker
         * byte 1 = sequence
         * byte 2 = total fragments
         * byte 3 = reserved
         */

        frame[0] =
            FRAGMENT_MARKER;

        frame[1] =
            (uint8_t)seq;

        frame[2] =
            (uint8_t)fragments;

        frame[3] =
            0;

        /*
         * Copy up to 4 payload bytes.
         */

        uint16_t remaining =
            length - offset;

        uint8_t chunk =
            (remaining < FRAG_DATA_BYTES)
            ? remaining
            : FRAG_DATA_BYTES;

        memcpy(
            &frame[FRAG_HEADER_BYTES],
            &payload[offset],
            chunk
        );

        /*
         * Send exactly the bytes used by this fragment, so the
         * receiver's dlc-based chunk size is correct even for a
         * partial final fragment.
         */

        if (!can_send(
            id,
            frame,
            FRAG_HEADER_BYTES + chunk
        )) {
            return false;
        }

        offset += chunk;

        /*
         * Pace fragments so the receiver's two MCP2515 RX buffers do
         * not overflow. See FRAGMENT_GAP_MS in battlock_protocol.h.
         */

        delay(FRAGMENT_GAP_MS);
    }

    return offset == length;
}


// ============================================================
// Generate nonce
// ============================================================
//
// TEMPORARY hardware-test implementation.
//
// Later replace this with the Crypto team's secure nonce
// generation function.
// ============================================================

static bool generate_nonce() {

    /*
     * ArduinoECCX08's random() fills a buffer straight from the
     * ATECC608A's hardware RNG.
     */

    if (
        !ECCX08.random(
            current_nonce,
            BATTLOCK_NONCE_LEN
        )
    ) {

        /*
         * Fall back to the ESP32's hardware RNG. esp_random() is a true
         * hardware RNG once RF is active, and the nonce only needs to be
         * unpredictable and non-repeating to defeat replay.
         */

        Serial.println(
            "Vehicle: ATECC RNG failed - using ESP32 hardware RNG"
        );

        for (
            size_t i = 0;
            i < BATTLOCK_NONCE_LEN;
            i += 4
        ) {

            uint32_t word = esp_random();

            memcpy(
                &current_nonce[i],
                &word,
                4
            );
        }
    }


    nonce_generated = true;

    return true;
}


// ============================================================
// ECDSA P-256 verification (hardware, ATECC608)
// ============================================================
//
// Runs the ATECC608's Verify command in EXTERNAL mode (Verify opcode
// 0x45, param1 = 0x02, param2 = 0x0004 = P-256), which takes the public
// key in the command itself. It uses no slot and no stored key, so no
// slot or configuration-zone setting affects it - only the I2C buffer
// size does, see BATTLOCK_I2C_BUFFER_BYTES.
//
// ArduinoECCX08's ecdsaVerify() is Nonce(pass-through, loads the digest
// into TempKey) followed by Verify(external). TempKey survives the
// Idle/Wake the library does between the two, which is the same
// sequence ecSign() uses on the battery side.
//
//   digest     - 32-byte SHA-256 digest of the signed data
//   signature  - 64-byte raw r || s, big-endian
//   public_key - 65-byte uncompressed SEC1 point (0x04 || X || Y)
//
// The chip wants the RAW 64-byte X || Y, so the 0x04 prefix is skipped.
// Passing the 65-byte array straight through shifts the whole key one
// byte and drops the last byte of Y - it will never verify.
// ============================================================

static bool atecc_ecdsa_verify_p256(
    const uint8_t *digest,
    const uint8_t *signature,
    const uint8_t *public_key
) {

    if (
        digest == nullptr ||
        signature == nullptr ||
        public_key == nullptr
    ) {
        return false;
    }

    if (public_key[0] != 0x04) {

        Serial.println(
            "Vehicle: public key is not an uncompressed SEC1 point"
        );

        return false;
    }

    /*
     * No chip, no authentication.
     *
     * Verifying in software instead would be safe in itself - this side
     * handles only public keys - but it would mean a vehicle whose
     * secure element never woke still authenticates batteries, and says
     * nothing about it. The wake is retried several times at boot (see
     * ATECC_BEGIN_ATTEMPTS); if it still failed, the vehicle has no
     * working verifier and must say so rather than quietly substituting
     * one.
     */

    if (!atecc_available) {

        Serial.println(
            "Vehicle: ATECC608 unavailable - cannot verify"
        );

        return false;
    }


    /*
     * The chip's verdict is final. ECDSA verification is deterministic,
     * so a rejection here means the signature does not match the key
     * and the digest - which is exactly what this protocol exists to
     * detect. Second-guessing it in software would make the secure
     * element advisory and hand the decision back to the host.
     */

    return ECCX08.ecdsaVerify(
        digest,
        signature,
        &public_key[1]
    ) == 1;
}


// ============================================================
// Authentication response verification (protocol v1)
// ============================================================
//
// The battery signs SHA-256 of the 64-byte transcript
//
//     "BATTLOCK-AUTH-V1" || vehicle_id || battery_id || nonce
//
// (battlock_auth_transcript() in battlock_protocol.h). The vehicle
// rebuilds it from values it already holds - ITS OWN vehicle_id, the
// battery_id from the CA-verified certificate, and the nonce it issued -
// never from anything in the response, and verifies the signature under
// the certified public key.
//
// v0 verified SHA-256(nonce) only, so a response the battery produced
// for another vehicle's challenge verified here too.
// ============================================================

static bool verify_auth_response(
    const uint8_t *battery_id,
    const uint8_t *nonce,
    const uint8_t *signature,
    const uint8_t *public_key
) {

    if (
        battery_id == nullptr ||
        nonce == nullptr ||
        signature == nullptr ||
        public_key == nullptr
    ) {

        return false;
    }

    if (!vehicle_id_valid) {

        Serial.println(
            "Vehicle: no vehicle id (ATECC serial) - cannot verify"
        );

        return false;
    }


    uint8_t transcript[BATTLOCK_AUTH_TRANSCRIPT_LEN];

    battlock_auth_transcript(
        transcript,
        vehicle_id,
        battery_id,
        nonce
    );


    uint8_t digest[32];

    mbedtls_sha256(
        transcript,
        BATTLOCK_AUTH_TRANSCRIPT_LEN,
        digest,
        0
    );


    /*
     * The certificate carries the public key in the 65-byte
     * uncompressed SEC1 form (0x04 || X || Y). atecc_ecdsa_verify_p256()
     * strips the prefix for the chip, which wants raw X || Y.
     */

    return atecc_ecdsa_verify_p256(
        digest,
        signature,
        public_key
    );
}


// ============================================================
// ECDSA P-256 verification (software, mbedTLS)  [diagnostic only]
// ============================================================
//
// NOT part of the protocol. The protocol verifies on the ATECC608 and
// takes its verdict as final (atecc_ecdsa_verify_p256 above); nothing
// in the authentication path calls this.
//
// It exists only as the independent reference that the boot self-test
// checks the chip against, so a chip that disagrees with the
// mathematics is caught at startup instead of showing up later as an
// unexplained "Signature REJECTED". It lives inside the self-test guard
// so that turning the self-test off removes it from the build too.
//
//   digest     - 32-byte SHA-256 digest of the signed data
//   signature  - 64-byte raw r || s, big-endian
//   public_key - 65-byte uncompressed SEC1 point (0x04 || X || Y)
// ============================================================

#if BATTLOCK_ATECC_SELFTEST

static bool sw_ecdsa_verify_p256(
    const uint8_t *digest,
    const uint8_t *signature,
    const uint8_t *public_key
) {

    if (
        digest == nullptr ||
        signature == nullptr ||
        public_key == nullptr
    ) {
        return false;
    }

    mbedtls_ecp_group grp;
    mbedtls_ecp_point Q;
    mbedtls_mpi r;
    mbedtls_mpi s;

    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&Q);
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);

    bool ok = false;

    do {
        if (mbedtls_ecp_group_load(
                &grp,
                MBEDTLS_ECP_DP_SECP256R1) != 0) {
            break;
        }

        if (mbedtls_ecp_point_read_binary(
                &grp,
                &Q,
                public_key,
                65) != 0) {
            break;
        }

        if (mbedtls_ecp_check_pubkey(&grp, &Q) != 0) {
            break;
        }

        if (mbedtls_mpi_read_binary(&r, &signature[0], 32) != 0) {
            break;
        }

        if (mbedtls_mpi_read_binary(&s, &signature[32], 32) != 0) {
            break;
        }

        ok = (mbedtls_ecdsa_verify(
                  &grp,
                  digest,
                  32,
                  &Q,
                  &r,
                  &s) == 0);

    } while (0);

    mbedtls_mpi_free(&s);
    mbedtls_mpi_free(&r);
    mbedtls_ecp_point_free(&Q);
    mbedtls_ecp_group_free(&grp);

    return ok;
}


// ============================================================
// ATECC608 verification self-test  (diagnostic)
// ============================================================
//
// One known-good P-256 test vector, verified with Python before it was
// pasted here (see the generator note below), pushed through BOTH
// verifiers. It isolates the six things that can break ATECC608
// verification, without involving CAN, the battery, or provisioning:
//
//   mbedTLS PASS + chip PASS   -> the whole verify path is healthy
//   mbedTLS PASS + chip FAIL   -> chip/I2C/library, not the crypto:
//                                 almost always the I2C TX buffer
//                                 (BATTLOCK_I2C_BUFFER_BYTES) truncating
//                                 the 136-byte Verify command
//   mbedTLS FAIL               -> the vector itself is corrupt (bad
//                                 paste), nothing to do with the chip
//   negative case PASSes       -> the chip is not actually checking
//                                 anything; treat every result as void
//
// Vector: digest = SHA-256("BattLock ATECC608 verify self-test v1"),
// signed by a fixed P-256 key, low-s normalised, independently checked
// with python-cryptography. It is PUBLIC test data - no secret here.
//
// Set BATTLOCK_ATECC_SELFTEST to 0 to compile all of this out.
// ============================================================

static const uint8_t selftest_digest[32] = {
    0x9e, 0x7f, 0x58, 0xf6, 0x5d, 0x04, 0x6c, 0x58, 0x3a, 0xca, 0xcd, 0x4d,
    0xbd, 0x7b, 0x77, 0xb9, 0x32, 0xf2, 0x9c, 0xab, 0x4b, 0x72, 0xda, 0xf1,
    0x44, 0xe4, 0x55, 0x34, 0x2f, 0x6f, 0x79, 0xe8
};

// 65-byte SEC1 form (0x04 || X || Y), same shape as every public key in
// the protocol, so the self-test exercises the prefix handling too.
static const uint8_t selftest_pubkey[65] = {
    0x04,
    0xd5, 0x79, 0xfd, 0x6c, 0xd1, 0xde, 0x2c, 0xd0, 0xc2, 0x23, 0xdb, 0x01,
    0x1c, 0x2b, 0xe8, 0x1a, 0xae, 0xca, 0x6e, 0xcc, 0x80, 0x10, 0xb9, 0xde,
    0x24, 0x2e, 0xc2, 0xc8, 0x2d, 0x64, 0x1e, 0xd3, 0x2a, 0xd8, 0xa8, 0x7d,
    0x5c, 0x63, 0xb4, 0x5d, 0x58, 0x12, 0x5c, 0xc6, 0xea, 0x31, 0xd3, 0xcf,
    0x9e, 0x5d, 0xb1, 0x7c, 0xe7, 0xc7, 0x25, 0x48, 0xad, 0x7c, 0x03, 0xc5,
    0x82, 0x1e, 0x40, 0x9f
};

static const uint8_t selftest_signature[64] = {
    0x29, 0x8c, 0x51, 0xf7, 0xa3, 0xb6, 0x5e, 0x92, 0x57, 0x68, 0x93, 0xfa,
    0xb7, 0x78, 0xf9, 0x30, 0x25, 0x7a, 0xe1, 0x9d, 0x54, 0xc4, 0x3f, 0xf6,
    0x72, 0x8c, 0x9b, 0xc8, 0x7d, 0xb9, 0xd2, 0xd0, 0x42, 0x05, 0x3a, 0x0c,
    0x97, 0x0c, 0xd1, 0x0e, 0xba, 0x40, 0xb9, 0xe8, 0xd6, 0x71, 0x7c, 0xff,
    0x00, 0xf6, 0xb8, 0x1e, 0x6d, 0xa9, 0xf7, 0xe3, 0x74, 0x3e, 0x09, 0x56,
    0x54, 0x5e, 0x1b, 0x42
};


static bool atecc_verify_selftest() {

    Serial.println(
        "Vehicle: --- ATECC608 verify self-test ---"
    );


    /*
     * Chip identity and lock state. locked() says nothing about whether
     * Verify(external) works - it needs no slot - but a chip that
     * answers here is a chip that is talking on I2C at all.
     */

    Serial.print("Vehicle:   serial number = ");
    Serial.println(ECCX08.serialNumber());

    Serial.print("Vehicle:   config/data zones locked = ");
    Serial.println(ECCX08.locked() ? "yes" : "no");


    /*
     * Software reference first. If this fails the vector was pasted
     * wrong and nothing below means anything.
     */

    bool sw_ok = sw_ecdsa_verify_p256(
        selftest_digest,
        selftest_signature,
        selftest_pubkey
    );

    Serial.print("Vehicle:   mbedTLS reference  = ");
    Serial.println(sw_ok ? "PASS" : "FAIL");

    if (!sw_ok) {

        Serial.println(
            "Vehicle:   self-test vector is corrupt - fix the vector, "
            "the chip is not at fault"
        );

        return false;
    }


    /*
     * Same three buffers, byte for byte, through the ATECC608.
     */

    bool hw_ok = atecc_ecdsa_verify_p256(
        selftest_digest,
        selftest_signature,
        selftest_pubkey
    );

    Serial.print("Vehicle:   ATECC608 verify   = ");
    Serial.println(hw_ok ? "PASS" : "FAIL");


    /*
     * Negative case: flip one bit of r. A chip that "passes" this is
     * not verifying at all.
     */

    uint8_t bad_signature[64];

    memcpy(bad_signature, selftest_signature, sizeof(bad_signature));

    bad_signature[0] ^= 0x01;

    bool hw_reject = !atecc_ecdsa_verify_p256(
        selftest_digest,
        bad_signature,
        selftest_pubkey
    );

    Serial.print("Vehicle:   ATECC608 rejects tampered sig = ");
    Serial.println(hw_reject ? "PASS" : "FAIL");


    if (hw_ok && hw_reject) {

        Serial.println(
            "Vehicle: --- ATECC608 hardware verification OK ---"
        );

        return true;
    }

    if (!hw_ok) {

        Serial.println(
            "Vehicle:   chip rejected a signature mbedTLS accepts."
        );

        Serial.print(
            "Vehicle:   I2C buffer = "
        );

        Serial.print(BATTLOCK_I2C_BUFFER_BYTES);

        Serial.println(
            " bytes; Verify(external) needs >= 136."
        );
    }

    Serial.println(
        "Vehicle: --- ATECC608 SELF-TEST FAILED ---"
    );

    return false;
}

#endif  /* BATTLOCK_ATECC_SELFTEST */


// ============================================================
// Diagnostics
// ============================================================

static void print_hex(
    const char *label,
    const uint8_t *data,
    size_t len
) {

    Serial.print(label);

    for (size_t i = 0; i < len; i++) {

        if (data[i] < 0x10) {
            Serial.print("0");
        }

        Serial.print(data[i], HEX);
    }

    Serial.println();
}


// ============================================================
// Certificate verification
// ============================================================

static bool verify_certificate(
    const BattLockCert *cert
) {

    if (cert == nullptr) {
        return false;
    }

    if (
        memcmp(
            cert->battery_id,
            expected_battery_id,
            BATTLOCK_BAT_ID_LEN
        ) != 0
    ) {

        Serial.println(
            "Vehicle: Certificate Battery ID mismatch"
        );

        return false;
    }


    /*
     * Certificate signed data (canonical order).
     *
     * MUST match, byte-for-byte, the order the Root CA signs in
     * can/certificate_wire_canonical.py::certificate_signed_data
     * and the field order of BattLockCert in battlock_protocol.h:
     *
     *   Battery ID       (7)
     *   Manufacturer ID  (8)
     *   Issue date       (3)
     *   Expiry date      (3)
     *   Public key       (65)
     *
     * The public key comes AFTER the dates. Any other order makes
     * the SHA-256 digest differ from what was signed and the
     * certificate is rejected even though it is valid.
     */

    uint8_t message[
        BATTLOCK_BAT_ID_LEN +
        8 +
        3 +
        3 +
        65
    ];


    uint16_t offset = 0;


    memcpy(
        &message[offset],
        cert->battery_id,
        BATTLOCK_BAT_ID_LEN
    );

    offset +=
        BATTLOCK_BAT_ID_LEN;


    memcpy(
        &message[offset],
        cert->manufacturer_id,
        8
    );

    offset += 8;


    message[offset++] =
        cert->issue_year;

    message[offset++] =
        cert->issue_month;

    message[offset++] =
        cert->issue_day;

    message[offset++] =
        cert->expiry_year;

    message[offset++] =
        cert->expiry_month;

    message[offset++] =
        cert->expiry_day;


    memcpy(
        &message[offset],
        cert->public_key,
        65
    );

    offset += 65;


    /*
     * Hash certificate data.
     */

    uint8_t digest[32];

    mbedtls_sha256(
        message,
        offset,
        digest,
        0
    );


    /*
     * Certificate identity, useful when diagnosing a rejected battery:
     * a differing digest means the bytes arrived corrupted, while a
     * correct digest that still fails verification means the
     * certificate was not issued by this root CA.
     */

    print_hex("Vehicle: cert pubkey = ", cert->public_key, 8);


    /*
     * Verify manufacturer signature
     * using root CA public key.
     */

    /*
     * root_ca_public_key is the 65-byte 0x04 || X || Y wire form
     * emitted by provisioning/provision.py.
     */

    return atecc_ecdsa_verify_p256(
        digest,
        cert->signature,
        root_ca_public_key
    );
}


// ============================================================
// Battery status reception
// ============================================================

static uint32_t received_counter = 0;

static uint8_t received_soc = 0;

static uint8_t received_soh = 0;

static uint8_t received_faults = 0;

static float received_voltage = 0.0f;

static float received_current = 0.0f;

static float received_temperature = 0.0f;

static bool status_a_received = false;

static bool status_b_received = false;

static bool status_c_received = false;

/*
 * Replay high-water mark.
 *
 * Reset when a new session is established: the battery restarts its
 * counter at 0 on power-up, so a stale mark from a previous session
 * would reject a legitimately re-authenticated battery. Replay
 * protection is a within-session property, and each session is gated
 * by a fresh nonce and signature check.
 */

static uint32_t last_counter = 0;

/*
 * The battery's first telemetry message of a session carries counter 0,
 * so there is no value of last_counter that both accepts it and rejects
 * a replay. Track whether any counter has been seen yet instead: accept
 * the first, then require strictly increasing.
 */

static bool have_counter = false;


// ============================================================
// Status frame A
// ============================================================

static void handle_status_a(
    const uint8_t *data
) {

    received_counter =
        (uint32_t)data[0] |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) |
        ((uint32_t)data[3] << 24);


    received_soc =
        data[4];

    received_soh =
        data[5];

    received_faults =
        data[6];


    status_a_received = true;
}


// ============================================================
// Status frame B
// ============================================================

static void handle_status_b(
    const uint8_t *data
) {

    memcpy(
        &received_voltage,
        &data[0],
        sizeof(float)
    );


    memcpy(
        &received_current,
        &data[4],
        sizeof(float)
    );


    status_b_received = true;
}


// ============================================================
// Status frame C
// ============================================================

static void handle_status_c(
    const uint8_t *data
) {

    memcpy(
        &received_temperature,
        &data[0],
        sizeof(float)
    );


    status_c_received = true;
}


// ============================================================
// Validate and display complete status
// ============================================================

static void process_status() {

    if (
        !status_a_received ||
        !status_b_received ||
        !status_c_received
    ) {

        return;
    }


    // --------------------------------------------------------
    // Replay protection
    // --------------------------------------------------------

    if (
        have_counter &&
        received_counter <= last_counter
    ) {

        Serial.println(
            "Vehicle: REPLAY ATTACK DETECTED"
        );

        lcd_line(0, "!! REPLAY ATTACK");
        lcd_line(1, "message rejected");

        status_a_received = false;
        status_b_received = false;
        status_c_received = false;

        return;
    }


    // --------------------------------------------------------
    // Injection protection
    // --------------------------------------------------------

    if (
        received_voltage < 0 ||
        received_voltage > 100 ||
        received_current < -500 ||
        received_current > 500 ||
        received_temperature < -50 ||
        received_temperature > 150 ||
        received_soc > 100 ||
        received_soh > 100
    ) {

        Serial.println(
            "Vehicle: INJECTION ATTACK DETECTED"
        );

        lcd_line(0, "!! INJECTION");
        lcd_line(1, "message rejected");

        status_a_received = false;
        status_b_received = false;
        status_c_received = false;

        return;
    }


    // --------------------------------------------------------
    // Accept status
    // --------------------------------------------------------

    last_counter =
        received_counter;

    have_counter = true;


    Serial.println();
    Serial.println(
        "========== BATTERY STATUS =========="
    );


    Serial.print(
        "Counter: "
    );

    Serial.println(
        (unsigned long)received_counter
    );


    Serial.print(
        "Voltage: "
    );

    Serial.print(
        received_voltage
    );

    Serial.println(
        " V"
    );


    Serial.print(
        "Current: "
    );

    Serial.print(
        received_current
    );

    Serial.println(
        " A"
    );


    Serial.print(
        "Temperature: "
    );

    Serial.print(
        received_temperature
    );

    Serial.println(
        " C"
    );


    Serial.print(
        "SOC: "
    );

    Serial.print(
        received_soc
    );

    Serial.println(
        "%"
    );


    Serial.print(
        "SOH: "
    );

    Serial.print(
        received_soh
    );

    Serial.println(
        "%"
    );


    Serial.print(
        "Fault Flags: "
    );

    Serial.println(
        received_faults
    );


    Serial.println(
        "===================================="
    );


    // --------------------------------------------------------
    // The LCD deliberately keeps showing "SESSION ACTIVE" rather than
    // live telemetry — the display narrates the security protocol, and
    // the readings go to the serial log instead. Attack alerts above
    // are the only thing allowed to replace it.
    // --------------------------------------------------------


    status_a_received = false;
    status_b_received = false;
    status_c_received = false;
}


// ============================================================
// SETUP
// ============================================================

void setup() {

    Serial.begin(115200);


    /*
     * Grow the I2C buffers BEFORE any Wire user starts the bus.
     *
     * lcd.init() and ECCX08.begin() both call Wire.begin(), and the
     * buffers are allocated there. The ATECC608 Verify(external)
     * command is a 136-byte write that the stock 128-byte buffer
     * silently truncates - see BATTLOCK_I2C_BUFFER_BYTES.
     */

    Wire.setBufferSize(BATTLOCK_I2C_BUFFER_BYTES);


    /*
     * Initialize LCD.
     */

    lcd.init();
    lcd.backlight();

    lcd_line(0, "BattLock Vehicle");
    lcd_line(1, "Booting...");


    /*
     * Initialize CAN.
     */

    while (
        can.begin(MCP_ANY, CAN_BAUD, MCP_8MHZ) != CAN_OK
    ) {

        Serial.println(
            "Vehicle: CAN initialization failed"
        );

        lcd_line(1, "CAN FAIL - retry");

        delay(500);
    }


    can.setMode(MCP_NORMAL);


    Serial.println(
        "Vehicle: CAN ready"
    );

    lcd_line(1, "CAN ready");


    /*
     * Initialize ATECC608A.
     */

    Wire.begin();

    /*
     * Retry the wake.
     *
     * The ATECC's wake sequence is timing-sensitive and shares the bus
     * with the LCD, so a single begin() immediately after boot
     * intermittently fails on otherwise healthy hardware. A one-shot
     * check would leave the chip unusable for the whole run and make
     * every battery look rejected, so give it several attempts.
     */

    for (
        int attempt = 1;
        attempt <= ATECC_BEGIN_ATTEMPTS && !atecc_available;
        attempt++
    ) {

        /*
         * The wake pulse must be sent at 100 kHz; make sure a previous
         * LCD write or ATECC session did not leave the bus elsewhere.
         */

        Wire.setClock(100000);

        /*
         * Wait between attempts so the retries span more than the
         * chip's ~1.3 s sleep watchdog.
         *
         * The ATECC only answers a wake pulse with 0x11 when it is
         * asleep. A warm ESP32 reset (uploading, or the auto-reset on
         * opening the serial port) does not power-cycle the chip, so it
         * can still be awake from before the reboot and ignore every
         * wake until its watchdog fires. Retrying across that window
         * lets it recover without needing the board unplugged.
         */

        delay(ATECC_BEGIN_RETRY_MS);

        if (ECCX08.begin()) {

            atecc_available = true;

        } else {

            Serial.print(
                "Vehicle: ATECC608A wake attempt "
            );

            Serial.print(attempt);

            Serial.println(" failed");

            delay(ATECC_BEGIN_RETRY_MS);
        }
    }

    if (
        atecc_available
    ) {

        Serial.println(
            "Vehicle: ATECC608A ready"
        );

        lcd_line(1, "ATECC608A ready");


        /*
         * Vehicle identity = the chip's 9-byte factory serial number
         * (ECCX08.serialNumber() reads config-zone bytes 0-3, 8-11, 12;
         * the first 9 are the serial). Without it no challenge can be
         * issued, so authentication is refused rather than run with a
         * made-up identity.
         */

        {
            byte sn[12];

            if (ECCX08.serialNumber(sn, sizeof(sn))) {

                memcpy(vehicle_id, sn, BATTLOCK_VEHICLE_ID_LEN);

                vehicle_id_valid = true;

                print_hex(
                    "Vehicle: vehicle id (ATECC608 serial) = ",
                    vehicle_id,
                    BATTLOCK_VEHICLE_ID_LEN
                );

            } else {

                Serial.println(
                    "Vehicle: could not read ATECC608 serial - "
                    "authentication disabled"
                );

                lcd_line(0, "NO VEHICLE ID");
                lcd_line(1, "auth disabled");
            }
        }


#if BATTLOCK_ATECC_SELFTEST

        /*
         * Prove hardware verification works before the first battery
         * ever connects, so a chip/I2C problem is never mistaken for a
         * rejected battery.
         */

        if (atecc_verify_selftest()) {

            lcd_line(1, "ATECC verify OK");

        } else {

            lcd_line(0, "ATECC VERIFY BAD");
            lcd_line(1, "see serial log");
        }

#endif

    } else {

        Serial.println(
            "Vehicle: ATECC608A NOT FOUND"
        );

        lcd_line(1, "ATECC NOT FOUND");
    }


    reset_handshake();


    if (!is_root_ca_key_provisioned()) {

        Serial.println(
            "Vehicle: WARNING - root_ca_public_key is unprovisioned (all zero)."
        );

        Serial.println(
            "Vehicle: run provisioning/provision.py, then paste the"
        );

        Serial.println(
            "Vehicle: generated root_ca_public_key.h array into this file."
        );

        lcd_line(0, "WARN: no root CA");
        lcd_line(1, "run provision.py");
    }


    Serial.println(
        "Vehicle: Ready"
    );

    lcd_line(0, "VEHICLE READY");
    lcd_line(1, "Waiting battery");
}


// ============================================================
// LOOP
// ============================================================

void loop() {

    /*
     * --------------------------------------------------------
     * Session liveness.
     *
     * Checked here rather than in the receive path: a battery that has
     * been unplugged or reset stops transmitting entirely, so the only
     * place this can be noticed is code that runs even when no frame
     * arrives. Dropping to DISCONNECTED resumes sending AUTH_REQUEST,
     * which lets a returning battery re-authenticate.
     * --------------------------------------------------------
     */

    if (
        state == STATE_ACTIVE_SESSION &&
        millis() - last_session_activity > SESSION_TIMEOUT_MS
    ) {

        Serial.println(
            "Vehicle: SESSION TIMEOUT"
        );

        lcd_line(0, "SESSION TIMEOUT");
        lcd_line(1, "Waiting battery");

        reset_handshake();
    }


    /*
     * --------------------------------------------------------
     * If disconnected, request battery identity.
     * --------------------------------------------------------
     */

    if (
        state == STATE_DISCONNECTED
    ) {

        /*
         * Empty AUTH_REQUEST.
         */

        uint8_t empty_frame[1] = {0};

        static unsigned long last_auth_request = 0;


        if (
            millis() - last_auth_request > 500
        ) {

            if (!can_send(
                CAN_ID_AUTH_REQUEST,
                empty_frame,
                0
            )) {

                /*
                 * sendMsgBuf times out when no other node ACKs the
                 * frame — usually a wiring / termination / bitrate
                 * problem, so say so instead of failing silently.
                 */

                Serial.println(
                    "Vehicle: AUTH_REQUEST send FAILED (no ACK on bus?)"
                );
            }

            last_auth_request =
                millis();
        }
    }

    else if (
        state != STATE_ACTIVE_SESSION &&
        handshake_started != 0 &&
        millis() - handshake_started > HANDSHAKE_TIMEOUT_MS
    ) {

        /*
         * Stuck part-way through the handshake (a dropped fragment).
         * Restart from DISCONNECTED rather than waiting forever.
         */

        Serial.println(
            "Vehicle: handshake timeout - restarting"
        );

        lcd_line(0, "HANDSHAKE FAILED");
        lcd_line(1, "Retrying auth...");

        reset_handshake();
    }


    /*
     * --------------------------------------------------------
     * Receive CAN message.
     *
     * checkReceive() returns CAN_MSGAVAIL (3) or CAN_NOMSG (4) —
     * both non-zero, so it must be compared against CAN_MSGAVAIL,
     * never used as a plain boolean.
     * --------------------------------------------------------
     */

    if (
        can.checkReceive() != CAN_MSGAVAIL
    ) {

        /*
         * Poll fast. The MCP2515 only has two RX buffers, so this must
         * stay well under the sender's FRAGMENT_GAP_MS pacing or
         * fragments are lost and reassembly fails.
         */

        delay(1);

        return;
    }


    long unsigned int id = 0;

    uint8_t len = 0;

    uint8_t data[
        CAN_DATA_LEN
    ] = {0};


    if (
        can.readMsgBuf(
            &id,
            &len,
            data
        ) != CAN_OK
    ) {

        return;
    }


    /*
     * --------------------------------------------------------
     * Battery ID response
     * --------------------------------------------------------
     */

    if (
        id == CAN_ID_AUTH_REQUEST &&
        len == BATTLOCK_BAT_ID_LEN
        ) {

            /*
             * Only start a handshake from the states that expect one.
             *
             * A duplicate identity frame can still be in flight after
             * the exchange has moved on (the battery may service a
             * queued AUTH_REQUEST while this node is already waiting
             * for a signature). Acting on it would reset the state
             * machine mid-handshake and strand a session that was
             * about to succeed. If the battery really did restart, the
             * handshake and session watchdogs return this node to
             * DISCONNECTED, where the next identity frame is accepted.
             */

            if (
                state != STATE_DISCONNECTED &&
                state != STATE_HELLO_RECEIVED
            ) {
                return;
            }

            if (
                memcmp(
                    data,
                    expected_battery_id,
                    BATTLOCK_BAT_ID_LEN
                ) != 0
            ) {

                Serial.println(
                    "Vehicle: UNKNOWN BATTERY"
                );

                lcd_line(0, "UNKNOWN BATTERY");
                lcd_line(1, "Rejected");

                reset_handshake();

                return;
            }


            Serial.println(
                "Vehicle: Battery ID VERIFIED"
            );

            /*
             * Safe to dwell: the battery waits out this step (plus
             * margin) before starting its certificate burst. See the
             * matching comment in battery.ino.
             */

            lcd_step("BAT001 FOUND", "ID verified");


            state =
                STATE_HELLO_RECEIVED;

            handshake_started =
                millis();


            return;
        }


    /*
     * --------------------------------------------------------
     * Certificate
     * --------------------------------------------------------
     */

    if (
        id == CAN_ID_CERTIFICATE
    ) {

        /*
         * A certificate is only expected right after the battery's
         * identity frame (HELLO_RECEIVED). In any other state it is
         * dropped - in v0 it was processed in every state and could
         * overwrite the stored certificate mid-session.
         */

        if (state != STATE_HELLO_RECEIVED) {

            battlock_reassembly_init(
                &certificate_reassembly
            );

            return;
        }


        if (
            battlock_reassembly_feed(
                &certificate_reassembly,
                data,
                len
            )
        ) {

            if (
                certificate_reassembly.len ==
                BATTLOCK_CERT_LEN
            ) {

                /*
                 * Verify a candidate copy. Only a certificate that
                 * passes verify_certificate() is committed to cert_raw,
                 * whose public key the signature check uses. In v0 the
                 * received bytes were copied into cert_raw BEFORE
                 * verification and a rejected certificate's key stayed
                 * there - usable by the (then ungated) signature
                 * handler: an authentication bypass.
                 */

                static uint8_t cert_candidate[BATTLOCK_CERT_LEN];

                memcpy(
                    cert_candidate,
                    certificate_reassembly.buffer,
                    BATTLOCK_CERT_LEN
                );


                BattLockCert *cert =
                    (BattLockCert *)cert_candidate;


                Serial.println(
                    "Vehicle: Certificate received"
                );


                /*
                 * Safe to dwell from here until the nonce is sent: the
                 * battery has finished transmitting and is idle waiting
                 * for the challenge, so nothing is inbound.
                 */

                lcd_step("CERT RECEIVED", "Checking CA sig");


                /*
                 * Verify certificate.
                 */

                if (
                    verify_certificate(cert)
                ) {

                    memcpy(
                        cert_raw,
                        cert_candidate,
                        BATTLOCK_CERT_LEN
                    );

                    certificate_received =
                        true;

                    state =
                        STATE_CERT_VERIFIED;


                    Serial.println(
                        "Vehicle: Certificate VERIFIED"
                    );

                    lcd_step("CERT VERIFIED", "Genuine battery");

                    lcd_step("SENDING NONCE", "Random challenge");


                    /*
                     * Generate challenge.
                     */

                    if (
                        !vehicle_id_valid ||
                        !generate_nonce()
                    ) {

                        Serial.println(
                            "Vehicle: cannot issue challenge "
                            "(no vehicle id or nonce)"
                        );

                        reset_handshake();
                        return;
                    }


                    /*
                     * Send the challenge: vehicle_id || nonce.
                     *
                     * The vehicle id tells the battery whom it is
                     * answering; the battery signs it into the
                     * transcript.
                     */

                    uint8_t challenge[BATTLOCK_CHALLENGE_LEN];

                    memcpy(
                        &challenge[0],
                        vehicle_id,
                        BATTLOCK_VEHICLE_ID_LEN
                    );

                    memcpy(
                        &challenge[BATTLOCK_VEHICLE_ID_LEN],
                        current_nonce,
                        BATTLOCK_NONCE_LEN
                    );

                    send_payload(
                        CAN_ID_NONCE,
                        challenge,
                        BATTLOCK_CHALLENGE_LEN
                    );


                    state =
                        STATE_CHALLENGE_SENT;


                    Serial.println(
                        "Vehicle: Nonce sent"
                    );


                    /*
                     * No dwell: the battery's signature follows, so the
                     * vehicle must go straight back to polling.
                     */

                    lcd_line(0, "CHALLENGE SENT");
                    lcd_line(1, "Awaiting sig...");

                } else {

                    Serial.println(
                        "Vehicle: Certificate REJECTED"
                    );

                    lcd_line(0, "CERT REJECTED");
                    lcd_line(1, "Not genuine!");


                    reset_handshake();
                }
            }


            battlock_reassembly_init(
                &certificate_reassembly
            );
        }


        return;
    }


    /*
     * --------------------------------------------------------
     * Signature
     * --------------------------------------------------------
     */

    if (
        id == CAN_ID_SIGNATURE
    ) {

        /*
         * A response is only accepted while a challenge is outstanding
         * for a certificate that passed verification. In v0 this handler
         * ran in every state against the never-cleared current_nonce, so
         * a recorded response re-authenticated after a timeout and reset
         * the telemetry replay window mid-session.
         */

        if (
            state != STATE_CHALLENGE_SENT ||
            !nonce_generated ||
            !certificate_received
        ) {

            battlock_reassembly_init(
                &signature_reassembly
            );

            return;
        }

        if (
            battlock_reassembly_feed(
                &signature_reassembly,
                data,
                len
            )
        ) {

            if (
                signature_reassembly.len ==
                BATTLOCK_SIG_LEN
            ) {

                memcpy(
                    received_signature,
                    signature_reassembly.buffer,
                    BATTLOCK_SIG_LEN
                );


                BattLockCert *cert =
                    (BattLockCert *)cert_raw;


                Serial.println(
                    "Vehicle: Signature received"
                );


                /*
                 * Safe to dwell: the battery has finished transmitting
                 * and is waiting for the auth result.
                 */

                lcd_step("SIG RECEIVED", "Verifying...");


                /*
                 * Verify the signature over the v1 transcript built
                 * from this vehicle's id, the CA-certified battery id
                 * and the nonce this vehicle issued.
                 */

                bool response_ok =
                    verify_auth_response(
                        cert->battery_id,
                        current_nonce,
                        received_signature,
                        cert->public_key
                    );


                /*
                 * Single use: the nonce is spent on this one check,
                 * whether it passed or failed.
                 */

                invalidate_challenge();


                if (response_ok) {

                    Serial.println(
                        "Vehicle: Signature VERIFIED"
                    );


                    /*
                     * Safe to dwell: the vehicle owes the battery an
                     * auth result and a session ID, so it is the next
                     * transmitter and nothing is inbound.
                     */

                    lcd_step("SIG VERIFIED", "Key proven");


                    /*
                     * Authentication successful.
                     */

                    uint8_t result =
                        1;


                    can_send(
                        CAN_ID_AUTH_RESULT,
                        &result,
                        1
                    );


                    state =
                        STATE_AUTHENTICATED;


                    Serial.println(
                        "Vehicle: AUTHENTICATION SUCCESS"
                    );

                    lcd_step("AUTHENTICATED", "Issuing session");


                    /*
                     * Create session ID.
                     *
                     * Temporary demo value.
                     * Replace with Crypto team's Session_ID.
                     */

                    uint8_t session_id[8] = {
                        0xAA,
                        0xBB,
                        0xCC,
                        0xDD,
                        0x01,
                        0x02,
                        0x03,
                        0x04
                    };


                    can_send(
                        CAN_ID_SESSION_ID,
                        session_id,
                        8
                    );


                    state =
                        STATE_ACTIVE_SESSION;

                    handshake_started = 0;

                    /*
                     * Fresh session: restart the replay window so a
                     * rebooted battery is not mistaken for a replay.
                     */

                    last_counter = 0;

                    have_counter = false;

                    status_a_received = false;
                    status_b_received = false;
                    status_c_received = false;

                    last_session_activity =
                        millis();

                    Serial.println(
                        "Vehicle: SESSION ESTABLISHED"
                    );


                    /*
                     * Final state. This stays on the display for the
                     * rest of the session — telemetry deliberately does
                     * not overwrite it.
                     */

                    lcd_line(0, "SESSION ACTIVE");
                    lcd_line(1, "BAT001 secured");

                } else {

                    uint8_t result =
                        0;


                    can_send(
                        CAN_ID_AUTH_RESULT,
                        &result,
                        1
                    );


                    reset_handshake();


                    Serial.println(
                        "Vehicle: Signature REJECTED"
                    );

                    lcd_line(0, "SIG REJECTED");
                    lcd_line(1, "Auth failed!");
                }
            }


            battlock_reassembly_init(
                &signature_reassembly
            );
        }


        return;
    }


    /*
     * --------------------------------------------------------
     * Runtime battery status
     * --------------------------------------------------------
     */

    if (
        state == STATE_ACTIVE_SESSION
    ) {

        /*
         * Refresh the liveness timer only for real telemetry, not for
         * any frame that happens to arrive. The timeout itself is
         * checked at the top of loop(), because a battery that has gone
         * away sends nothing at all — a check placed here could never
         * fire, since reaching this point already proves a frame just
         * arrived.
         */

        if (
            id == CAN_ID_BATTERY_STATUS &&
            len >= 7
        ) {

            handle_status_a(data);

            last_session_activity = millis();

        }

        else if (
            id == CAN_ID_BATTERY_STATUS_B &&
            len >= 8
        ) {

            handle_status_b(data);

            last_session_activity = millis();

        }

        else if (
            id == CAN_ID_BATTERY_STATUS_C &&
            len >= 4
        ) {

            handle_status_c(data);

            last_session_activity = millis();

        }


        process_status();
    }
}