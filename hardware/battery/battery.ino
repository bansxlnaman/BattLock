#include <SPI.h>
#include <mcp_can.h>
#include <Wire.h>
#include <ArduinoECCX08.h>
#include <mbedtls/sha256.h>
#include <LiquidCrystal_I2C.h>
#include "battlock_protocol.h"


/*
 * ============================================================
 * Hardware configuration
 * ============================================================
 */

#define CAN_CS_PIN     5
#define CAN_INT_PIN    4

/*
 * 125 kbps. Bench-verified: at CAN_500KBPS this bus errors out
 * (REC saturates, EFLG=0x0B, no frame ever ACKed); at 125 kbps it
 * runs clean with TEC=REC=0. Must match vehicle.ino.
 */
#define CAN_BAUD       CAN_125KBPS

#define LCD_I2C_ADDR   0x27
#define LCD_COLS       16
#define LCD_ROWS       2

/*
 * How long each protocol step stays on the LCD so it can be read.
 */
#define LCD_STEP_MS    700

/*
 * Ignore repeat AUTH_REQUESTs for this long after servicing one.
 *
 * Must comfortably exceed the vehicle's 500 ms re-request interval and
 * the time this node spends displaying steps and sending the
 * certificate, but stay short enough that a genuine re-authentication
 * later is not blocked.
 */
#define AUTH_REQUEST_DEBOUNCE_MS 4000

/*
 * Safe I2C speed for the PCF8574 LCD backpack. See lcd_line().
 */
#define LCD_I2C_CLOCK_HZ 100000


/*
 * MCP2515
 */

MCP_CAN can(CAN_CS_PIN);


/*
 * ATECC608A
 *
 * Uses the official Arduino ArduinoECCX08 library. The global
 * ECCX08 instance talks to the default I2C address (0x60) on
 * the default Wire bus (SDA=21 / SCL=22 on the ESP32).
 */


/*
 * 16x2 LCD (I2C backpack)
 *
 * Shares the SDA/SCL bus with the ATECC608A. If the display
 * doesn't come up, run an I2C scanner sketch - common backpack
 * addresses are 0x27 and 0x3F.
 */

LiquidCrystal_I2C lcd(LCD_I2C_ADDR, LCD_COLS, LCD_ROWS);

/*
 * ============================================================
 * Battery identity
 * ============================================================
 */

static const char BATTERY_ID[BATTLOCK_BAT_ID_LEN] =
    "BAT001";


/*
 * Certificate
 *
 * IMPORTANT:
 * This is a placeholder (all-zero = unprovisioned). Run
 * provisioning/provision.py against this chip, then paste the contents
 * of the generated provisioning/out/battery_cert.h here (it defines
 * this same array name and length).
 */

static const uint8_t battery_cert_bytes[BATTLOCK_CERT_LEN] = {
    0x42, 0x41, 0x54, 0x30, 0x30, 0x31, 0x00, 0x54, 0x45, 0x53, 0x4c, 0x41,
    0x00, 0x00, 0x00, 0x1a, 0x08, 0x15, 0x1f, 0x08, 0x14, 0x04, 0x54, 0x6d,
    0x18, 0x31, 0xa7, 0x6b, 0x55, 0x56, 0x68, 0x01, 0x2a, 0x76, 0x0a, 0x63,
    0xd7, 0xf9, 0x81, 0xa1, 0x5b, 0x8c, 0x32, 0xbd, 0x61, 0xac, 0x83, 0x46,
    0xb3, 0x28, 0x55, 0xb8, 0x46, 0x22, 0xed, 0x08, 0x33, 0x48, 0x81, 0xff,
    0x5c, 0xc9, 0x34, 0x41, 0xb7, 0x81, 0xc8, 0x8a, 0x24, 0xf2, 0xb3, 0x77,
    0xc6, 0xd6, 0xc0, 0x66, 0x46, 0x95, 0x3c, 0x8d, 0x67, 0x89, 0x8a, 0xda,
    0xa8, 0x1e, 0x76, 0x4c, 0x30, 0xa6, 0xd2, 0xd9, 0xad, 0x96, 0x99, 0x82,
    0x88, 0x64, 0x28, 0x58, 0x40, 0x43, 0xd0, 0x45, 0x9c, 0x21, 0x1f, 0x1e,
    0xee, 0xf3, 0x3f, 0xcf, 0x0c, 0xc6, 0x94, 0x4c, 0x98, 0x6e, 0x17, 0x7b,
    0x9c, 0x07, 0x8d, 0xfb, 0x75, 0xf2, 0xb4, 0xb1, 0x52, 0xa0, 0xef, 0x79,
    0xfb, 0xfe, 0xfc, 0x3f, 0x62, 0xcc, 0x5e, 0x8f, 0x2c, 0x7f, 0xf9, 0xae,
    0xcb, 0x58, 0x5c, 0xd9, 0x9e, 0xef
};


/*
 * Battery private key slot
 */

static const uint8_t KEY_SLOT = 0;


/*
 * ============================================================
 * LCD helper
 * ============================================================
 *
 * Overwrites one row with LCD_COLS characters (space-padded) so
 * stale characters from a longer previous string never linger.
 */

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


/*
 * Show one protocol step on both rows.
 *
 * Steps such as "certificate sent" complete in a few milliseconds, far
 * too fast to read, so each one is held on screen for LCD_STEP_MS.
 *
 * IMPORTANT: only call this when this node is the next one to transmit,
 * or while the peer is known to be busy. A 16-character I2C write blocks
 * for roughly 10 ms and the dwell blocks for longer; with only two
 * MCP2515 RX buffers and no retransmission in the protocol, doing this
 * while the peer is mid-burst loses fragments and fails reassembly.
 */

static void lcd_step(
    const char *row0,
    const char *row1
) {

    lcd_line(0, row0);
    lcd_line(1, row1);

    delay(LCD_STEP_MS);
}


/*
 * ============================================================
 * Provisioning guard
 * ============================================================
 *
 * battery_cert_bytes is a compile-time constant. If it was never
 * replaced with real provisioning output it is still all-zero, and
 * every authentication attempt will fail certificate verification on
 * the vehicle side. Warn loudly at boot instead of failing silently.
 */

static bool is_certificate_provisioned() {

    for (size_t i = 0; i < BATTLOCK_CERT_LEN; i++) {

        if (battery_cert_bytes[i] != 0) {
            return true;
        }
    }

    return false;
}


/*
 * ============================================================
 * Runtime state
 * ============================================================
 */

static BattLockState state =
    STATE_DISCONNECTED;


/*
 * Authentication data
 */

static uint8_t challenge_nonce[BATTLOCK_NONCE_LEN];

/*
 * Identity of the vehicle that sent the current challenge (its ATECC608
 * serial number, carried in the challenge frame). It goes into the signed
 * transcript so the response is only valid for that vehicle.
 *
 * NOTE: the battery cannot verify this value - the vehicle has no
 * credential. It is bound, not authenticated: the protocol authenticates
 * the battery to the vehicle, not the vehicle to the battery.
 */
static uint8_t challenge_vehicle_id[BATTLOCK_VEHICLE_ID_LEN];

static bool has_challenge = false;


/*
 * Message counter
 */

static uint32_t message_counter = 0;


/*
 * Reassembly buffers
 */

static BattLockReassembly nonce_reassembly;

static BattLockReassembly session_reassembly;


/*
 * ============================================================
 * CAN SEND
 * ============================================================
 */

static bool can_send(
    uint32_t id,
    const uint8_t *data,
    uint8_t len
) {

    if (len > CAN_DATA_LEN) {
        return false;
    }

    return
        can.sendMsgBuf(
            id,
            0,
            len,
            (uint8_t *)data
        ) == CAN_OK;
}


/*
 * ============================================================
 * Fragmented CAN transmission
 * ============================================================
 */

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
     * This matches can/fragmentation.py.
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
         * Send exactly the bytes used by this
         * fragment.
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
         * The MCP2515 only has two RX buffers, and the receiver polls
         * one frame per loop with SHA-256/ECDSA work in between. Pace
         * the fragments so its buffers don't overflow and drop frames
         * (which would reset reassembly and fail authentication).
         * Tune FRAGMENT_GAP_MS if you still see dropped fragments.
         */

        delay(FRAGMENT_GAP_MS);
    }

    return offset == length;
}


/*
 * ============================================================
 * Sign authentication transcript
 * ============================================================
 *
 * Signs SHA-256(transcript), where the transcript binds the domain tag,
 * the challenging vehicle's id, this battery's id and the vehicle's
 * nonce (see battlock_auth_transcript() in battlock_protocol.h).
 *
 * Protocol v0 signed SHA-256(nonce) alone. That response named neither
 * vehicle nor battery, so a response produced for one vehicle verified
 * on another (relay to a different verifier).
 */

static bool sign_auth_response(
    const uint8_t *vehicle_id,
    const uint8_t *nonce,
    uint8_t *signature
) {

    if (
        vehicle_id == nullptr ||
        nonce == nullptr ||
        signature == nullptr
    ) {
        return false;
    }

    uint8_t transcript[BATTLOCK_AUTH_TRANSCRIPT_LEN];

    battlock_auth_transcript(
        transcript,
        vehicle_id,
        (const uint8_t *)BATTERY_ID,
        nonce
    );

    uint8_t digest[32];

    mbedtls_sha256(
        transcript,
        BATTLOCK_AUTH_TRANSCRIPT_LEN,
        digest,
        0
    );

    return ECCX08.ecSign(
        KEY_SLOT,
        digest,
        signature
    );
}


/*
 * ============================================================
 * Load Battery public key
 * ============================================================
 *
 * ATECC608A returns the P-256 public key as:
 *
 *     X (32 bytes) || Y (32 bytes)
 *
 * BattLock certificate format requires:
 *
 *     04 || X || Y
 *
 * which is the 65-byte uncompressed EC point format.
 */

static bool load_battery_public_key(
    uint8_t *public_key
) {

    if (public_key == nullptr) {
        return false;
    }

    public_key[0] = 0x04;

    return ECCX08.generatePublicKey(
        KEY_SLOT,
        &public_key[1]
    );
}


/*
 * ============================================================
 * Send certificate
 * ============================================================
 */

static void send_certificate() {

    uint8_t raw_certificate[
        BATTLOCK_CERT_LEN
    ];


    memcpy(
        raw_certificate,
        battery_cert_bytes,
        BATTLOCK_CERT_LEN
    );


    if (send_payload(
        CAN_ID_CERTIFICATE,
        raw_certificate,
        BATTLOCK_CERT_LEN
    )) {

        Serial.println(
            "Battery: Certificate sent"
        );

    } else {

        Serial.println(
            "Battery: Certificate send failed"
        );
    }
}


/*
 * ============================================================
 * Send battery status
 * ============================================================
 */

static void send_status() {

    uint32_t counter =
        message_counter++;


    /*
     * --------------------------------------------------------
     * Frame A
     * 0x200
     *
     * Counter | SOC | SOH | Fault
     * --------------------------------------------------------
     */

    uint8_t frame_a[8] = {0};


    frame_a[0] =
        counter & 0xFF;

    frame_a[1] =
        (counter >> 8) & 0xFF;

    frame_a[2] =
        (counter >> 16) & 0xFF;

    frame_a[3] =
        (counter >> 24) & 0xFF;


    frame_a[4] = 85;     // SOC
    frame_a[5] = 98;     // SOH
    frame_a[6] = 0;      // Fault flags
    frame_a[7] = 0;      // Reserved


    /*
     * --------------------------------------------------------
     * Frame B
     * 0x201
     *
     * Voltage | Current
     * --------------------------------------------------------
     */

    float voltage =
        51.2f;

    float current =
        12.4f;


    uint8_t frame_b[8];


    memcpy(
        &frame_b[0],
        &voltage,
        sizeof(float)
    );

    memcpy(
        &frame_b[4],
        &current,
        sizeof(float)
    );


    /*
     * --------------------------------------------------------
     * Frame C
     * 0x202
     *
     * Temperature
     * --------------------------------------------------------
     */

    float temperature =
        30.0f;


    uint8_t frame_c[8] = {0};


    memcpy(
        &frame_c[0],
        &temperature,
        sizeof(float)
    );


    can_send(
        CAN_ID_BATTERY_STATUS,
        frame_a,
        8
    );


    can_send(
        CAN_ID_BATTERY_STATUS_B,
        frame_b,
        8
    );


    can_send(
        CAN_ID_BATTERY_STATUS_C,
        frame_c,
        8
    );


    /*
     * The LCD deliberately keeps showing the final handshake result
     * ("SESSION ACTIVE") rather than live telemetry — the display is
     * there to narrate the security protocol, not the battery readings,
     * which go to the vehicle over CAN and to the serial log.
     */
}


/*
 * ============================================================
 * SETUP
 * ============================================================
 */

void setup() {

    Serial.begin(115200);


    /*
     * Initialize LCD
     */

    lcd.init();
    lcd.backlight();

    lcd_line(0, "BattLock BAT001");
    lcd_line(1, "Booting...");


    /*
     * Initialize MCP2515
     */

    while (
        can.begin(MCP_ANY, CAN_BAUD, MCP_8MHZ) != CAN_OK
    ) {
        Serial.println(
            "Battery: CAN initialization failed"
        );

        lcd_line(1, "CAN FAIL - retry");

        delay(500);
    }


    can.setMode(MCP_NORMAL);


    Serial.println(
        "Battery: CAN ready"
    );

    lcd_line(1, "CAN ready");


    /*
     * Initialize ATECC608A
     */

    Wire.begin();

    if (ECCX08.begin()) {

        Serial.println(
            "Battery: ATECC608A ready"
        );

        lcd_line(1, "ATECC608A ready");

    } else {

        Serial.println(
            "Battery: ATECC608A NOT FOUND"
        );

        lcd_line(1, "ATECC NOT FOUND");
    }


    /*
     * Identity self-test.
     *
     * The battery signs with the private key in slot KEY_SLOT, and the
     * vehicle verifies using the public key embedded in the certificate.
     * If the chip's slot-0 key is not the one that was certified (for
     * example the certificate came from a different chip or the key was
     * regenerated after issuance), every signature is rejected even
     * though both sides are behaving correctly. Print both so a mismatch
     * is obvious.
     */

    {
        uint8_t slot_pub[64];

        if (ECCX08.generatePublicKey(KEY_SLOT, slot_pub)) {

            /*
             * The certificate's public key sits at offset 21, starting
             * with the 0x04 SEC1 prefix, so the raw X||Y begins at 22.
             */

            if (memcmp(
                    slot_pub,
                    &battery_cert_bytes[22],
                    64) == 0) {

                Serial.println(
                    "Battery: identity OK - certificate matches slot-0 key"
                );

            } else {

                Serial.println(
                    "Battery: ERROR - certificate does NOT match slot-0 key."
                );

                Serial.println(
                    "Battery: this certificate was issued for a different key;"
                );

                Serial.println(
                    "Battery: re-run provisioning/provision.py --skip-genkey"
                );

                lcd_line(0, "CERT/KEY MISMATCH");
                lcd_line(1, "re-provision");
            }

        } else {

            Serial.println(
                "Battery: generatePublicKey(slot0) FAILED"
            );
        }
    }


    /*
     * Initialize reassembly
     */

    battlock_reassembly_init(
        &nonce_reassembly
    );


    battlock_reassembly_init(
        &session_reassembly
    );


    state =
        STATE_DISCONNECTED;


    if (!is_certificate_provisioned()) {

        Serial.println(
            "Battery: WARNING - battery_cert_bytes is unprovisioned (all zero)."
        );

        Serial.println(
            "Battery: run provisioning/provision.py, then paste the"
        );

        Serial.println(
            "Battery: generated provisioning/out/battery_cert.h into this file."
        );

        lcd_line(0, "WARN: no cert");
        lcd_line(1, "run provision.py");
    }


    Serial.println(
        "Battery: Ready"
    );

    lcd_line(0, "BAT001 READY");
    lcd_line(1, "Waiting vehicle");
}


/*
 * ============================================================
 * LOOP
 * ============================================================
 */

void loop() {


    /*
     * --------------------------------------------------------
     * Receive CAN message
     * --------------------------------------------------------
     */

    /*
     * checkReceive() returns CAN_MSGAVAIL (3) or CAN_NOMSG (4) —
     * both non-zero, so it must be compared against CAN_MSGAVAIL,
     * never used as a plain boolean.
     */

    if (can.checkReceive() == CAN_MSGAVAIL) {

        long unsigned int id = 0;

        uint8_t len = 0;

        uint8_t data[CAN_DATA_LEN] = {0};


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
         * ----------------------------------------------------
         * Authentication request
         * ----------------------------------------------------
         */

        if (
            id == CAN_ID_AUTH_REQUEST
        ) {

            /*
             * Vehicle sends empty request.
             */

            if (len == 0) {

                /*
                 * Debounce duplicate requests.
                 *
                 * The vehicle re-sends AUTH_REQUEST every 500 ms while
                 * it is disconnected, so more than one can queue up in
                 * the MCP2515's two RX buffers while this node is busy
                 * displaying steps and transmitting the certificate.
                 * Servicing the extra copy sends a second identity and
                 * certificate mid-handshake, which desynchronizes the
                 * vehicle's state machine. Answer the first request and
                 * ignore repeats until the exchange has had time to
                 * finish or fail.
                 */

                static unsigned long last_auth_service = 0;

                if (
                    last_auth_service != 0 &&
                    millis() - last_auth_service < AUTH_REQUEST_DEBOUNCE_MS
                ) {
                    return;
                }

                last_auth_service = millis();


                Serial.println(
                    "Battery: AUTH_REQUEST received"
                );

                lcd_step("AUTH REQUEST", "Sending ID...");


                /*
                 * Respond with Battery ID.
                 */

                can_send(
                    CAN_ID_AUTH_REQUEST,
                    (uint8_t *)BATTERY_ID,
                    BATTLOCK_BAT_ID_LEN
                );


                /*
                 * Let the vehicle finish handling the ID frame before
                 * starting the certificate burst.
                 *
                 * The vehicle displays its own "ID verified" step on
                 * receipt, and a 16-character I2C write blocks for
                 * ~10 ms on top of that dwell. With only two MCP2515 RX
                 * buffers, fragments sent during that window are
                 * dropped, which desynchronizes expected_seq and fails
                 * reassembly for good (there is no retransmission in
                 * this protocol).
                 *
                 * This wait must therefore stay comfortably longer than
                 * the vehicle's LCD_STEP_MS. Both sketches use the same
                 * value, so one step plus margin is enough.
                 */

                lcd_step("CERT STORED", "Sending cert...");

                delay(LCD_STEP_MS / 2);


                /*
                 * Send certificate.
                 */

                send_certificate();


                /*
                 * No dwell here: the battery is now a receiver waiting
                 * for the vehicle's nonce, so it must return to polling
                 * immediately.
                 */

                lcd_line(0, "CERT SENT");
                lcd_line(1, "Awaiting nonce");


                /*
                 * New handshake: forget any half-received or unsigned
                 * challenge from an earlier one.
                 */

                has_challenge =
                    false;

                battlock_reassembly_init(
                    &nonce_reassembly
                );


                state =
                    STATE_HELLO_RECEIVED;
            }
        }


        /*
         * ----------------------------------------------------
         * Challenge: vehicle_id (9) || nonce (32)
         * ----------------------------------------------------
         *
         * Accepted only in HELLO_RECEIVED, i.e. after this node has
         * answered an AUTH_REQUEST with its identity and certificate,
         * and only once per request: the state moves on to
         * CHALLENGE_SENT, where further challenges are ignored until a
         * new AUTH_REQUEST. (v0 signed any nonce in any state.)
         */

        else if (
            id == CAN_ID_NONCE
        ) {

            if (state != STATE_HELLO_RECEIVED) {

                battlock_reassembly_init(
                    &nonce_reassembly
                );

                return;
            }

            if (
                battlock_reassembly_feed(
                    &nonce_reassembly,
                    data,
                    len
                )
            ) {

                if (
                    nonce_reassembly.len ==
                    BATTLOCK_CHALLENGE_LEN
                ) {

                    memcpy(
                        challenge_vehicle_id,
                        &nonce_reassembly.buffer[0],
                        BATTLOCK_VEHICLE_ID_LEN
                    );

                    memcpy(
                        challenge_nonce,
                        &nonce_reassembly.buffer[BATTLOCK_VEHICLE_ID_LEN],
                        BATTLOCK_NONCE_LEN
                    );


                    has_challenge =
                        true;


                    state =
                        STATE_CHALLENGE_SENT;


                    Serial.println(
                        "Battery: Challenge received"
                    );


                    /*
                     * Safe to dwell: the battery is the next
                     * transmitter (it owes the vehicle a signature),
                     * so nothing is inbound during this window.
                     */

                    lcd_step("CHALLENGE RECVD", "Signing nonce...");

                } else {

                    Serial.println(
                        "Battery: Challenge has wrong length - ignored"
                    );
                }


                battlock_reassembly_init(
                    &nonce_reassembly
                );
            }
        }


        /*
         * ----------------------------------------------------
         * Authentication result
         * ----------------------------------------------------
         */

        else if (
            id == CAN_ID_AUTH_RESULT
        ) {

            /*
             * Only meaningful once this node has sent its signature.
             * The frame is not authenticated (the vehicle has no
             * credential); this check only keeps the state machine in
             * order.
             */

            if (
                state != STATE_CHALLENGE_SENT ||
                has_challenge
            ) {
                return;
            }

            if (
                len >= 1 &&
                data[0] == 1
            ) {

                state =
                    STATE_AUTHENTICATED;


                Serial.println(
                    "Battery: Authentication SUCCESS"
                );


                /*
                 * No dwell: the vehicle's session ID frame follows
                 * immediately, so stay responsive.
                 */

                lcd_line(0, "AUTHENTICATED");
                lcd_line(1, "Vehicle accepted");

            } else {

                state =
                    STATE_DISCONNECTED;


                Serial.println(
                    "Battery: Authentication FAILED"
                );

                lcd_line(0, "AUTH FAILED");
                lcd_line(1, "Rejected");
            }
        }


        /*
         * ----------------------------------------------------
         * Session ID
         * ----------------------------------------------------
         */

        else if (
            id == CAN_ID_SESSION_ID
        ) {

            if (state != STATE_AUTHENTICATED) {
                return;
            }

            state =
                STATE_ACTIVE_SESSION;


            Serial.println(
                "Battery: Session established"
            );


            /*
             * Final state. This stays on the display for the rest of
             * the session — telemetry deliberately does not overwrite
             * it.
             */

            lcd_line(0, "SESSION ACTIVE");
            lcd_line(1, "BAT001 secured");
        }
    }


    /*
     * --------------------------------------------------------
     * Sign authentication transcript (once per challenge)
     * --------------------------------------------------------
     */

    if (
        has_challenge &&
        state == STATE_CHALLENGE_SENT
    ) {

        uint8_t signature[
            BATTLOCK_SIG_LEN
        ];


        bool signed_ok =
            sign_auth_response(
                challenge_vehicle_id,
                challenge_nonce,
                signature
            );


        /*
         * One signature per challenge, whatever the outcome; a failed
         * signing attempt is not retried in a loop.
         */

        has_challenge =
            false;

        memset(challenge_nonce, 0, sizeof(challenge_nonce));

        memset(challenge_vehicle_id, 0, sizeof(challenge_vehicle_id));


        if (signed_ok) {

            send_payload(
                CAN_ID_SIGNATURE,
                signature,
                BATTLOCK_SIG_LEN
            );


            Serial.println(
                "Battery: Signature sent"
            );


            /*
             * No dwell: the vehicle's auth result comes back next.
             */

            lcd_line(0, "SIGNATURE SENT");
            lcd_line(1, "Awaiting result");

        } else {

            Serial.println(
                "Battery: Signature FAILED"
            );

            state =
                STATE_DISCONNECTED;

            lcd_line(0, "SIGNING FAILED");
            lcd_line(1, "ATECC error");
        }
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
         * Send telemetry on a timer rather than blocking the loop for
         * half a second — a delay() here would stall CAN polling and
         * drop incoming frames.
         */

        static unsigned long last_status = 0;

        if (millis() - last_status >= 500) {

            send_status();

            last_status = millis();
        }
    }


    /*
     * Poll fast. The MCP2515 only has two RX buffers, so the loop must
     * drain them quicker than the sender's FRAGMENT_GAP_MS pacing or
     * fragments are lost and reassembly fails.
     */

    delay(1);
}