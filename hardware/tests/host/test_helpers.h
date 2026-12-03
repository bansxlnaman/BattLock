/* Shared helpers for the host-side sketch tests. Include AFTER the sketch. */
#ifndef BATTLOCK_TEST_HELPERS_H
#define BATTLOCK_TEST_HELPERS_H

#include <stdio.h>
#include <vector>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond, msg) do {                                              \
    g_checks++;                                                            \
    if (!(cond)) { g_failures++; printf("    FAIL: %s  (%s:%d)\n", msg, __FILE__, __LINE__); } \
    else { printf("    ok:   %s\n", msg); }                                \
} while (0)

typedef std::vector<uint8_t> Bytes;

/* Queue a logical message for the sketch, fragmented exactly like
 * send_payload() / can/fragmentation.py. */
static void feed(uint32_t id, const Bytes &payload) {
    if (payload.size() <= CAN_DATA_LEN) {
        sim::rx().push_back({id, payload});
        return;
    }
    size_t total = (payload.size() + FRAG_DATA_BYTES - 1) / FRAG_DATA_BYTES;
    for (size_t seq = 0, off = 0; seq < total; seq++) {
        size_t chunk = payload.size() - off < FRAG_DATA_BYTES ? payload.size() - off : FRAG_DATA_BYTES;
        Bytes f = {FRAGMENT_MARKER, (uint8_t)seq, (uint8_t)total, 0};
        f.insert(f.end(), payload.begin() + off, payload.begin() + off + chunk);
        sim::rx().push_back({id, f});
        off += chunk;
    }
}

static void run(int iterations) {
    for (int i = 0; i < iterations; i++) loop();
}

/* Drain rx and keep looping a bit so the sketch finishes its reaction. */
static void settle() {
    int guard = 0;
    while (!sim::rx().empty() && guard++ < 10000) loop();
    run(20);
}

/* Reassemble the most recent logical message the sketch sent on `id`
 * since tx index `from`. Returns empty if none. */
static Bytes last_sent(uint32_t id, size_t from = 0) {
    Bytes out;
    std::vector<sim::Frame> frames;
    for (size_t i = from; i < sim::tx().size(); i++)
        if (sim::tx()[i].id == id) frames.push_back(sim::tx()[i]);
    if (frames.empty()) return out;
    const sim::Frame &last = frames.back();
    if (last.data.size() < FRAG_HEADER_BYTES || last.data[0] != FRAGMENT_MARKER) return last.data;
    /* walk back to the start of this fragmented message */
    size_t total = last.data[2];
    if (frames.size() < total) return out;
    for (size_t k = frames.size() - total; k < frames.size(); k++)
        out.insert(out.end(), frames[k].data.begin() + FRAG_HEADER_BYTES, frames[k].data.end());
    return out;
}

static int count_sent(uint32_t id, size_t from, int first_byte = -1) {
    int n = 0;
    for (size_t i = from; i < sim::tx().size(); i++)
        if (sim::tx()[i].id == id && (first_byte < 0 ||
            (!sim::tx()[i].data.empty() && sim::tx()[i].data[0] == first_byte)))
            n++;
    return n;
}

static Bytes digest_of(const Bytes &m) {
    Bytes d(32);
    sim::sha256(m.data(), m.size(), d.data());
    return d;
}

static Bytes fake_sig(const Bytes &digest, const uint8_t *pub64) {
    Bytes s(64);
    sim::fake_sign(digest.data(), pub64, s.data());
    return s;
}

static Bytes transcript(const Bytes &vid, const Bytes &bid, const Bytes &nonce) {
    Bytes t(BATTLOCK_AUTH_TRANSCRIPT_LEN);
    battlock_auth_transcript(t.data(), vid.data(), bid.data(), nonce.data());
    return t;
}

static const Bytes BAT001 = {'B','A','T','0','0','1',0};

#endif
