/*
 * BattLock ATECC608B serial bridge (runs on the BATTERY ESP32, COM5).
 *
 * Lets the laptop's Python crypto API drive the real secure element over
 * USB serial. This is a provisioning/test tool — NOT vehicle.ino /
 * battery.ino — so it stays in the Crypto/Security Lead's lane.
 *
 * Protocol (ASCII, one command per line, 115200 baud):
 *   PING                                  -> PONG
 *   SIGN <64-hex-chars>                   -> SIG:<128 hex> (raw R||S, 64 B)
 *   PUBKEY                                -> PUB:<128 hex> (64 B)
 *   GENKEY                                -> OK (creates new keypair in slot 0)
 *   VERIFY <64-hex msg> <128-hex sig> <128-hex pub>
 *                                           -> VERIFY:1 or VERIFY:0
 *
 * Uses the official ArduinoECCX08 library (same as hardware/battery/battery.ino
 * and hardware/vehicle/vehicle.ino) against an ATECC608B on the default
 * I2C address (0x60), I2C on SDA=21 / SCL=22.
 */

#include <Wire.h>
#include <ArduinoECCX08.h>

#define KEY_SLOT 0

/*
 * I2C buffer size - REQUIRED for the VERIFY command.
 *
 * ArduinoECCX08 sends ATECC608 Verify(external) as a single 136-byte
 * I2C write (word address + count + opcode + param1 + param2 +
 * 64-byte signature + 64-byte public key + CRC). The ESP32 core's Wire
 * class defaults to a 128-byte TX buffer and silently drops the rest,
 * while sendCommand() ignores the short write and endTransmission()
 * still reports success - so the chip gets a packet that fails CRC and
 * VERIFY always answers 0, whatever it is given.
 *
 * SIGN / PUBKEY / GENKEY all fit in 40 bytes, which is why only VERIFY
 * was ever broken. Must be set before Wire.begin().
 */
#define BATTLOCK_I2C_BUFFER_BYTES 256

static uint8_t hexNibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0xFF;
}

static bool hexToBytes(const String &hex, uint8_t *out, size_t outLen) {
    if (hex.length() != outLen * 2) return false;
    for (size_t i = 0; i < outLen; i++) {
        uint8_t hi = hexNibble(hex[2 * i]);
        uint8_t lo = hexNibble(hex[2 * i + 1]);
        if (hi == 0xFF || lo == 0xFF) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void printHex(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (data[i] < 0x10) Serial.print('0');
        Serial.print(data[i], HEX);
    }
}

static void sendError(const char *msg) {
    Serial.print("ERR:");
    Serial.println(msg);
}

void setup() {
    Serial.begin(115200);
    while (!Serial) { ; }

    Wire.setBufferSize(BATTLOCK_I2C_BUFFER_BYTES);
    Wire.begin();

    if (!ECCX08.begin()) {
        sendError("ATECC608B not detected on I2C");
    }
}

static void handleSign(const String &hexMsg) {
    uint8_t msg[32];
    if (!hexToBytes(hexMsg, msg, 32)) {
        sendError("SIGN needs 64 hex chars (32-byte message)");
        return;
    }
    uint8_t sig[64];
    if (!ECCX08.ecSign(KEY_SLOT, msg, sig)) {
        sendError("ecSign failed");
        return;
    }
    Serial.print("SIG:");
    printHex(sig, 64);
    Serial.println();
}

static void handlePubKey() {
    uint8_t pub[64];
    if (!ECCX08.generatePublicKey(KEY_SLOT, pub)) {
        sendError("generatePublicKey failed");
        return;
    }
    Serial.print("PUB:");
    printHex(pub, 64);
    Serial.println();
}

static void handleGenKey() {
    uint8_t pub[64];
    if (!ECCX08.generatePrivateKey(KEY_SLOT, pub)) {
        sendError("generatePrivateKey failed (slot 0 locked/config?)");
        return;
    }
    Serial.println("OK");
}

static void handleVerify(const String &args) {
    int sp1 = args.indexOf(' ');
    int sp2 = args.indexOf(' ', sp1 + 1);
    if (sp1 < 0 || sp2 < 0) {
        sendError("VERIFY needs: <msg64hex> <sig128hex> <pub128hex>");
        return;
    }
    String msgHex = args.substring(0, sp1);
    String sigHex = args.substring(sp1 + 1, sp2);
    String pubHex = args.substring(sp2 + 1);

    uint8_t msg[32], sig[64], pub[64];
    if (!hexToBytes(msgHex, msg, 32) ||
        !hexToBytes(sigHex, sig, 64) ||
        !hexToBytes(pubHex, pub, 64)) {
        sendError("bad hex lengths");
        return;
    }
    bool ok = ECCX08.ecdsaVerify(msg, sig, pub);
    Serial.print("VERIFY:");
    Serial.println(ok ? 1 : 0);
}

void loop() {
    if (!Serial.available()) return;

    String line = Serial.readStringUntil('\n');
    line.trim();
    if (line.length() == 0) return;

    int sp = line.indexOf(' ');
    String cmd = (sp < 0) ? line : line.substring(0, sp);
    String args = (sp < 0) ? "" : line.substring(sp + 1);

    if (cmd == "PING") {
        Serial.println("PONG");
    } else if (cmd == "SIGN") {
        handleSign(args);
    } else if (cmd == "PUBKEY") {
        handlePubKey();
    } else if (cmd == "GENKEY") {
        handleGenKey();
    } else if (cmd == "VERIFY") {
        handleVerify(args);
    } else {
        sendError("unknown command");
    }
}
