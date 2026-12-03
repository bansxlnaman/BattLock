#ifndef BATTLOCK_PROTOCOL_H
#define BATTLOCK_PROTOCOL_H

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

/*
 * ============================================================
 * BattLock CAN Protocol
 * ============================================================
 *
 * 0x100 : Authentication request / Battery ID
 * 0x101 : Challenge = vehicle id (9) || nonce (32)
 * 0x102 : Signature
 * 0x103 : Authentication result
 * 0x104 : Certificate
 * 0x105 : Session ID
 *
 * 0x200 : Battery status A
 * 0x201 : Battery status B
 * 0x202 : Battery status C
 */

#define CAN_ID_AUTH_REQUEST    0x100
#define CAN_ID_NONCE           0x101
#define CAN_ID_SIGNATURE       0x102
#define CAN_ID_AUTH_RESULT     0x103
#define CAN_ID_CERTIFICATE     0x104
#define CAN_ID_SESSION_ID      0x105

#define CAN_ID_BATTERY_STATUS  0x200
#define CAN_ID_BATTERY_STATUS_B 0x201
#define CAN_ID_BATTERY_STATUS_C 0x202

#define CAN_DATA_LEN            8

/*
 * Crypto fields
 */
#define BATTLOCK_NONCE_LEN     32
#define BATTLOCK_SIG_LEN       64

/*
 * BAT001 + '\0'
 */
#define BATTLOCK_BAT_ID_LEN    7

/*
 * Vehicle identity = the 9-byte factory serial number of the vehicle's
 * ATECC608 (configuration zone bytes 0-3 and 8-12, read with
 * ECCX08.serialNumber()). It is unique per chip and cannot be changed,
 * so no two vehicles share it - unlike a constant compiled into the
 * firmware, which every vehicle flashed with the same image would share.
 */
#define BATTLOCK_VEHICLE_ID_LEN  9

/*
 * Challenge (CAN 0x101, vehicle -> battery):
 *
 *     vehicle_id (9) || nonce (32)          = 41 bytes, fragmented
 */
#define BATTLOCK_CHALLENGE_LEN \
    (BATTLOCK_VEHICLE_ID_LEN + BATTLOCK_NONCE_LEN)

/*
 * Authentication transcript (protocol v1).
 *
 * The battery signs, and the vehicle verifies, ECDSA-P256 over
 * SHA-256 of this fixed-layout 64-byte string:
 *
 *     offset len  field
 *     0      16   domain tag "BATTLOCK-AUTH-V1" (ASCII, no terminator)
 *     16     9    vehicle_id   (ATECC608 serial of the challenging vehicle)
 *     25     7    battery_id   ("BAT001\0", same bytes as the certificate)
 *     32     32   nonce        (fresh, from the vehicle)
 *
 * Every field has a fixed length, so the encoding is unambiguous.
 * Binding vehicle_id means a response produced for one vehicle does not
 * verify on another; binding battery_id ties the response to the
 * certified identity; the nonce makes it fresh; the tag keeps these
 * signatures from being valid for any other use of the battery key.
 *
 * Protocol v0 signed SHA-256(nonce) only, which bound neither identity.
 */
#define BATTLOCK_AUTH_TAG             "BATTLOCK-AUTH-V1"
#define BATTLOCK_AUTH_TAG_LEN         16
#define BATTLOCK_AUTH_TRANSCRIPT_LEN  \
    (BATTLOCK_AUTH_TAG_LEN + BATTLOCK_VEHICLE_ID_LEN + \
     BATTLOCK_BAT_ID_LEN + BATTLOCK_NONCE_LEN)

#ifdef __cplusplus
static_assert(sizeof(BATTLOCK_AUTH_TAG) - 1 == BATTLOCK_AUTH_TAG_LEN,
              "BATTLOCK_AUTH_TAG length");
static_assert(BATTLOCK_AUTH_TRANSCRIPT_LEN == 64,
              "BattLock v1 transcript is 64 bytes");
#else
_Static_assert(sizeof(BATTLOCK_AUTH_TAG) - 1 == BATTLOCK_AUTH_TAG_LEN,
               "BATTLOCK_AUTH_TAG length");
_Static_assert(BATTLOCK_AUTH_TRANSCRIPT_LEN == 64,
               "BattLock v1 transcript is 64 bytes");
#endif

/*
 * Certificate:
 *
 * Battery ID       = 7
 * Manufacturer ID  = 8
 * Dates             = 6
 * Public key        = 65
 * Signature         = 64
 *
 * Total = 150 bytes
 */
#define BATTLOCK_CERT_LEN      150

#define TRANSPORT_MAX          512

/*
 * ============================================================
 * Authentication state machine
 * ============================================================
 */

typedef enum {

    STATE_DISCONNECTED = 0,
    STATE_HELLO_RECEIVED,
    STATE_CERT_VERIFIED,
    STATE_CHALLENGE_SENT,
    STATE_AUTHENTICATED,
    STATE_ACTIVE_SESSION

} BattLockState;


/*
 * ============================================================
 * Certificate
 * ============================================================
 */

typedef struct __attribute__((packed)) {

    uint8_t battery_id[BATTLOCK_BAT_ID_LEN];

    uint8_t manufacturer_id[8];

    uint8_t issue_year;
    uint8_t issue_month;
    uint8_t issue_day;

    uint8_t expiry_year;
    uint8_t expiry_month;
    uint8_t expiry_day;

    uint8_t public_key[65];

    uint8_t signature[64];

} BattLockCert;


/*
 * ============================================================
 * Battery Status
 * ============================================================
 */

typedef struct {

    uint32_t counter;

    float voltage;
    float current;
    float temperature;

    uint8_t soc;
    uint8_t soh;
    uint8_t fault_flags;

} BattLockStatus;


/*
 * ============================================================
 * Fragmentation
 * ============================================================
 *
 * Matches can/fragmentation.py
 *
 * byte 0 = FRAGMENT_MARKER
 * byte 1 = sequence number
 * byte 2 = total number of fragments
 * byte 3 = reserved
 * byte 4-7 = payload
 *
 * Header = 4 bytes
 * Payload per fragment = 4 bytes
 */

#define FRAGMENT_MARKER       0xF0

#define FRAG_HEADER_BYTES     4
#define FRAG_DATA_BYTES       4

/*
 * Inter-fragment pacing (milliseconds). The MCP2515 has only two RX
 * buffers; sending fragments faster than the receiver drains them drops
 * frames and fails reassembly. Increase if fragments are still lost.
 */
#define FRAGMENT_GAP_MS       5


typedef struct {

    uint8_t buffer[TRANSPORT_MAX];

    uint16_t len;
    uint16_t total;

    uint8_t expected_seq;
    uint8_t total_fragments;

    bool complete;

} BattLockReassembly;


/*
 * Initialize reassembly.
 */

static inline void battlock_reassembly_init(
    BattLockReassembly *r
) {

    memset(r->buffer, 0, sizeof(r->buffer));

    r->len = 0;
    r->total = 0;

    r->expected_seq = 0;
    r->total_fragments = 0;

    r->complete = false;
}


/*
 * Check whether a CAN frame is a BattLock fragment.
 */

static inline bool battlock_is_fragment(
    const uint8_t *data,
    uint8_t dlc
) {

    if (
        data == NULL ||
        dlc < FRAG_HEADER_BYTES
    ) {
        return false;
    }

    return data[0] == FRAGMENT_MARKER;
}


/*
 * Receive a fragment.
 */

static inline bool battlock_reassembly_feed(
    BattLockReassembly *r,
    const uint8_t *data,
    uint8_t dlc
) {

    if (
        r == NULL ||
        data == NULL ||
        dlc < FRAG_HEADER_BYTES
    ) {
        return false;
    }

    if (dlc > CAN_DATA_LEN) {
        return false;
    }

    /*
     * Verify marker.
     */

    if (data[0] != FRAGMENT_MARKER) {
        return false;
    }

    uint8_t sequence = data[1];
    uint8_t total_fragments = data[2];

    if (total_fragments == 0) {
        return false;
    }

    /*
     * Start of a new fragmented message.
     */

    if (sequence == 0) {

        battlock_reassembly_init(r);

        r->total_fragments =
            total_fragments;

        r->expected_seq = 0;
    }

    /*
     * Verify fragment count.
     */

    if (
        r->total_fragments !=
        total_fragments
    ) {
        return false;
    }

    /*
     * Verify sequence.
     */

    if (
        sequence !=
        r->expected_seq
    ) {
        return false;
    }

    /*
     * Extract payload.
     */

    uint8_t chunk =
        dlc - FRAG_HEADER_BYTES;

    if (
        (uint16_t)r->len + chunk >
        TRANSPORT_MAX
    ) {
        return false;
    }

    memcpy(
        &r->buffer[r->len],
        &data[FRAG_HEADER_BYTES],
        chunk
    );

    r->len += chunk;

    r->expected_seq++;

    /*
     * Final fragment.
     */

    if (
        sequence ==
        total_fragments - 1
    ) {

        r->total = r->len;

        r->complete = true;

        return true;
    }

    return false;
}


/*
 * Calculate number of fragments.
 *
 * Python uses 4 payload bytes per fragment.
 */

static inline uint16_t battlock_fragment_count(
    uint16_t len
) {

    if (len == 0) {
        return 0;
    }

    return (
        len + FRAG_DATA_BYTES - 1
    ) / FRAG_DATA_BYTES;
}

/*
 * ============================================================
 * Authentication transcript
 * ============================================================
 *
 * Builds the 64-byte transcript described above. Both sides MUST use
 * this function so they hash exactly the same bytes.
 * Mirrors crypto/crypto_api.py::auth_transcript().
 */

static inline void battlock_auth_transcript(
    uint8_t out[BATTLOCK_AUTH_TRANSCRIPT_LEN],
    const uint8_t vehicle_id[BATTLOCK_VEHICLE_ID_LEN],
    const uint8_t battery_id[BATTLOCK_BAT_ID_LEN],
    const uint8_t nonce[BATTLOCK_NONCE_LEN]
) {

    uint16_t offset = 0;

    memcpy(&out[offset], BATTLOCK_AUTH_TAG, BATTLOCK_AUTH_TAG_LEN);
    offset += BATTLOCK_AUTH_TAG_LEN;

    memcpy(&out[offset], vehicle_id, BATTLOCK_VEHICLE_ID_LEN);
    offset += BATTLOCK_VEHICLE_ID_LEN;

    memcpy(&out[offset], battery_id, BATTLOCK_BAT_ID_LEN);
    offset += BATTLOCK_BAT_ID_LEN;

    memcpy(&out[offset], nonce, BATTLOCK_NONCE_LEN);
}

#endif /* BATTLOCK_PROTOCOL_H */