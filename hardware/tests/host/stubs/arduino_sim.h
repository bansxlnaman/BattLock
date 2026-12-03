/*
 * Minimal host-side stand-ins for the Arduino / ESP32 / MCP2515 /
 * ArduinoECCX08 / LiquidCrystal_I2C / mbedTLS APIs used by battery.ino and
 * vehicle.ino, so the REAL sketches can be compiled and driven on a PC.
 *
 * What is simulated:
 *   - time: millis() / delay() advance a simulated clock;
 *   - CAN:  frames the sketch sends go to sim::tx, frames in sim::rx are
 *           delivered one per checkReceive()/readMsgBuf();
 *   - SHA-256: a real implementation (FIPS 180-4);
 *   - ECDSA: replaced by a deterministic stand-in,
 *         sig(digest, pub) = SHA256(digest || pub) || SHA256(pub || digest),
 *     which ecdsaVerify() checks. This keeps the ACCEPT/REJECT logic of the
 *     sketches exact while letting a test decide who can produce which
 *     signature (a test only "signs" for keys its actor owns). It is NOT a
 *     cryptographic model -- that is what the Scyther/ProVerif models are for.
 *
 * Nothing here is used by the firmware build.
 */
#ifndef BATTLOCK_ARDUINO_SIM_H
#define BATTLOCK_ARDUINO_SIM_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <deque>
#include <vector>

typedef uint8_t byte;

#define HEX 16

/* ------------------------------------------------------------------ */
/* Simulation state                                                    */
/* ------------------------------------------------------------------ */

namespace sim {

struct Frame {
    uint32_t id;
    std::vector<uint8_t> data;
};

inline unsigned long &now() { static unsigned long t = 1000; return t; }
inline std::deque<Frame> &rx() { static std::deque<Frame> q; return q; }
inline std::vector<Frame> &tx() { static std::vector<Frame> v; return v; }
inline bool &verbose() { static bool v = getenv("SIM_VERBOSE") != nullptr; return v; }
inline uint32_t &rng() { static uint32_t r = 0x12345678u; return r; }

/* identity of the simulated ATECC608 */
inline uint8_t *serial() { static uint8_t sn[12] = {0x01,0x23,0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0xEE,0,0,0}; return sn; }
inline uint8_t *slot0_pub() { static uint8_t p[64]; return p; }

/* ---------------- SHA-256 (FIPS 180-4) ---------------- */

inline void sha256(const uint8_t *msg, size_t len, uint8_t out[32]) {
    static const uint32_t k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    std::vector<uint8_t> m(msg, msg + len);
    m.push_back(0x80);
    while (m.size() % 64 != 56) m.push_back(0);
    uint64_t bits = (uint64_t)len * 8;
    for (int i = 7; i >= 0; i--) m.push_back((uint8_t)(bits >> (8 * i)));
    auto ror = [](uint32_t x, int n) { return (x >> n) | (x << (32 - n)); };
    for (size_t off = 0; off < m.size(); off += 64) {
        uint32_t w[64];
        for (int i = 0; i < 16; i++)
            w[i] = (m[off+4*i] << 24) | (m[off+4*i+1] << 16) | (m[off+4*i+2] << 8) | m[off+4*i+3];
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = ror(w[i-15],7) ^ ror(w[i-15],18) ^ (w[i-15] >> 3);
            uint32_t s1 = ror(w[i-2],17) ^ ror(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; i++) {
            uint32_t t1 = hh + (ror(e,6)^ror(e,11)^ror(e,25)) + ((e&f)^(~e&g)) + k[i] + w[i];
            uint32_t t2 = (ror(a,2)^ror(a,13)^ror(a,22)) + ((a&b)^(a&c)^(b&c));
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for (int i = 0; i < 8; i++)
        for (int j = 0; j < 4; j++) out[4*i+j] = (uint8_t)(h[i] >> (24 - 8*j));
}

/* Deterministic stand-in for ECDSA(sk_of(pub), digest). See header comment. */
inline void fake_sign(const uint8_t digest[32], const uint8_t pub64[64], uint8_t sig[64]) {
    uint8_t buf[96];
    memcpy(buf, digest, 32); memcpy(buf + 32, pub64, 64);
    sha256(buf, 96, sig);
    memcpy(buf, pub64, 64); memcpy(buf + 64, digest, 32);
    sha256(buf, 96, sig + 32);
}

} // namespace sim

/* ------------------------------------------------------------------ */
/* Arduino core                                                        */
/* ------------------------------------------------------------------ */

inline unsigned long millis() { return sim::now(); }
inline void delay(unsigned long ms) { sim::now() += ms; }

class String {
public:
    std::string s;
    String() {}
    String(const char *c) { if (c) s = c; }
    String(int v, int base) { char b[16]; snprintf(b, sizeof b, base == 16 ? "%x" : "%d", v); s = b; }
    void reserve(size_t) {}
    String &operator+=(const String &o) { s += o.s; return *this; }
    String &operator+=(const char *o) { s += o; return *this; }
    void toUpperCase() { for (auto &ch : s) ch = (char)toupper(ch); }
    const char *c_str() const { return s.c_str(); }
};

class HardwareSerial {
public:
    void begin(unsigned long) {}
    void print(const char *v) { if (sim::verbose()) fputs(v, stdout); }
    void print(const String &v) { print(v.c_str()); }
    void print(int v) { if (sim::verbose()) printf("%d", v); }
    void print(unsigned int v) { if (sim::verbose()) printf("%u", v); }
    void print(long v) { if (sim::verbose()) printf("%ld", v); }
    void print(unsigned long v) { if (sim::verbose()) printf("%lu", v); }
    void print(double v) { if (sim::verbose()) printf("%.2f", v); }
    void print(uint8_t v, int base) { if (sim::verbose()) printf(base == HEX ? "%X" : "%u", v); }
    void println() { print("\n"); }
    template <typename T> void println(T v) { print(v); println(); }
};
inline HardwareSerial Serial;

class TwoWire {
public:
    bool begin() { return true; }
    void setClock(uint32_t) {}
    size_t setBufferSize(size_t n) { return n; }
};
inline TwoWire Wire;

inline uint32_t esp_random() { return sim::rng() = sim::rng() * 1103515245u + 12345u; }

/* ------------------------------------------------------------------ */
/* MCP2515 (mcp_can)                                                   */
/* ------------------------------------------------------------------ */

#define CAN_OK        0
#define CAN_MSGAVAIL  3
#define CAN_NOMSG     4
#define MCP_ANY       0
#define MCP_NORMAL    0
#define MCP_8MHZ      0
#define CAN_125KBPS   0
#define CAN_500KBPS   1

class MCP_CAN {
public:
    explicit MCP_CAN(int) {}
    uint8_t begin(uint8_t, uint8_t, uint8_t) { return CAN_OK; }
    uint8_t setMode(uint8_t) { return CAN_OK; }
    uint8_t checkReceive() { return sim::rx().empty() ? CAN_NOMSG : CAN_MSGAVAIL; }
    uint8_t readMsgBuf(unsigned long *id, uint8_t *len, uint8_t *buf) {
        if (sim::rx().empty()) return 1;
        sim::Frame f = sim::rx().front(); sim::rx().pop_front();
        *id = f.id; *len = (uint8_t)f.data.size();
        memcpy(buf, f.data.data(), f.data.size());
        return CAN_OK;
    }
    uint8_t sendMsgBuf(unsigned long id, uint8_t, uint8_t len, uint8_t *buf) {
        sim::tx().push_back({(uint32_t)id, std::vector<uint8_t>(buf, buf + len)});
        return CAN_OK;
    }
};

/* ------------------------------------------------------------------ */
/* LiquidCrystal_I2C                                                   */
/* ------------------------------------------------------------------ */

class LiquidCrystal_I2C {
public:
    LiquidCrystal_I2C(uint8_t, uint8_t, uint8_t) {}
    void init() {}
    void backlight() {}
    void setCursor(uint8_t, uint8_t) {}
    void print(const char *) {}
};

/* ------------------------------------------------------------------ */
/* ArduinoECCX08                                                       */
/* ------------------------------------------------------------------ */

class ECCX08Class {
public:
    int begin() { return 1; }
    int locked() { return 1; }
    int random(byte data[], size_t length) {
        for (size_t i = 0; i < length; i++) data[i] = (byte)(esp_random() >> 24);
        return 1;
    }
    int serialNumber(byte sn[], size_t length = 12) {
        if (length < 12) return 0;
        memcpy(sn, sim::serial(), 12);
        return 1;
    }
    String serialNumber() { return String("SIM"); }
    int generatePublicKey(int, byte pub[]) { memcpy(pub, sim::slot0_pub(), 64); return 1; }
    int ecSign(int, const byte digest[], byte sig[]) {
        sim::fake_sign(digest, sim::slot0_pub(), sig);
        return 1;
    }
    int ecdsaVerify(const byte digest[], const byte sig[], const byte pub[]) {
        uint8_t expect[64];
        sim::fake_sign(digest, pub, expect);
        return memcmp(expect, sig, 64) == 0 ? 1 : 0;
    }
};
inline ECCX08Class ECCX08;

/* ------------------------------------------------------------------ */
/* mbedTLS                                                             */
/* ------------------------------------------------------------------ */

inline int mbedtls_sha256(const unsigned char *in, size_t len, unsigned char out[32], int) {
    sim::sha256(in, len, out);
    return 0;
}

/* The ECDSA routines are only used by vehicle.ino's diagnostic boot
 * self-test; they report failure so the self-test is skipped. */
typedef struct { int x; } mbedtls_ecp_group;
typedef struct { int x; } mbedtls_ecp_point;
typedef struct { int x; } mbedtls_mpi;
#define MBEDTLS_ECP_DP_SECP256R1 0
inline void mbedtls_ecp_group_init(mbedtls_ecp_group *) {}
inline void mbedtls_ecp_group_free(mbedtls_ecp_group *) {}
inline int  mbedtls_ecp_group_load(mbedtls_ecp_group *, int) { return -1; }
inline void mbedtls_ecp_point_init(mbedtls_ecp_point *) {}
inline void mbedtls_ecp_point_free(mbedtls_ecp_point *) {}
inline int  mbedtls_ecp_point_read_binary(mbedtls_ecp_group *, mbedtls_ecp_point *, const unsigned char *, size_t) { return -1; }
inline int  mbedtls_ecp_check_pubkey(mbedtls_ecp_group *, mbedtls_ecp_point *) { return -1; }
inline void mbedtls_mpi_init(mbedtls_mpi *) {}
inline void mbedtls_mpi_free(mbedtls_mpi *) {}
inline int  mbedtls_mpi_read_binary(mbedtls_mpi *, const unsigned char *, size_t) { return -1; }
inline int  mbedtls_ecdsa_verify(mbedtls_ecp_group *, const unsigned char *, size_t,
                                 mbedtls_ecp_point *, mbedtls_mpi *, mbedtls_mpi *) { return -1; }

#endif
