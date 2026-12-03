/*
 * Host-side tests of hardware/vehicle/vehicle.ino (the real sketch,
 * compiled against stubs/arduino_sim.h). See run_host_tests.sh.
 *
 * The test plays the battery and the attacker on a simulated CAN bus and
 * checks what the vehicle accepts.
 *
 * Build with -DBATTLOCK_V0 to run the same scenarios against the
 * protocol-v0 sketch (32-byte challenge, SHA-256(nonce) signature); the
 * attack scenarios then report whether the attack was ACCEPTED instead of
 * failing the build. That mode is how the original weaknesses were
 * reproduced; the default mode is the regression test for v1.
 */

#ifndef VEHICLE_SKETCH
#define VEHICLE_SKETCH "../../vehicle/vehicle.ino"
#endif
#include VEHICLE_SKETCH
#include "test_helpers.h"

static uint8_t BATTERY_PUB[64];
static uint8_t ATTACKER_PUB[64];
static Bytes g_last_nonce_on_bus(32, 0);   /* current_nonce[] is zero at boot */
static Bytes g_vehicle_id;                  /* learned from challenges on the bus */

static Bytes make_cert(const Bytes &bid, const uint8_t *pub64, bool ca_signed) {
    Bytes body = bid;
    const uint8_t mfr[8] = {'T','E','S','L','A',0,0,0};
    body.insert(body.end(), mfr, mfr + 8);
    const uint8_t dates[6] = {26, 8, 21, 31, 8, 20};
    body.insert(body.end(), dates, dates + 6);
    body.push_back(0x04);
    body.insert(body.end(), pub64, pub64 + 64);
    Bytes sig = ca_signed ? fake_sig(digest_of(body), &root_ca_public_key[1]) : Bytes(64, 0x5A);
    body.insert(body.end(), sig.begin(), sig.end());
    return body;
}

/* Parse a challenge seen on 0x101 (v1: vid||nonce, v0: nonce). */
static void observe_challenge(const Bytes &ch) {
    if (ch.size() == BATTLOCK_CHALLENGE_LEN) {
        g_vehicle_id.assign(ch.begin(), ch.begin() + BATTLOCK_VEHICLE_ID_LEN);
        g_last_nonce_on_bus.assign(ch.begin() + BATTLOCK_VEHICLE_ID_LEN, ch.end());
    } else if (ch.size() == BATTLOCK_NONCE_LEN) {
        g_last_nonce_on_bus = ch;
    }
}

/* What a key holder signs for (vehicle id, nonce) under the sketch's protocol. */
static Bytes response(const uint8_t *pub64, const Bytes &vid, const Bytes &nonce) {
#ifdef BATTLOCK_V0
    (void)vid;
    return fake_sig(digest_of(nonce), pub64);
#else
    return fake_sig(digest_of(transcript(vid, BAT001, nonce)), pub64);
#endif
}

static void fresh_boot() {
    sim::rx().clear();
    sim::tx().clear();
    setup();
    run(3);
}

static void timeout_session() {
    sim::now() += SESSION_TIMEOUT_MS + 1000;
    run(3);
}

/* ID frame + certificate; returns the challenge the vehicle sent (or empty). */
static Bytes present_identity(const Bytes &cert) {
    size_t mark = sim::tx().size();
    feed(CAN_ID_AUTH_REQUEST, BAT001);
    settle();
    feed(CAN_ID_CERTIFICATE, cert);
    settle();
    Bytes ch = last_sent(CAN_ID_NONCE, mark);
    if (!ch.empty()) observe_challenge(ch);
    return ch;
}

static bool accepted_since(size_t mark) {
    return count_sent(CAN_ID_AUTH_RESULT, mark, 1) > 0;
}

/* Full honest handshake; returns the battery's response bytes. */
static Bytes honest_session() {
    Bytes ch = present_identity(make_cert(BAT001, BATTERY_PUB, true));
    Bytes vid = g_vehicle_id, nonce = g_last_nonce_on_bus;
    Bytes sig = response(BATTERY_PUB, vid, nonce);
    feed(CAN_ID_SIGNATURE, sig);
    settle();
    return sig;
}

/* In v1 mode an accepted attack is a failure; in v0 mode it is reported. */
static void attack_result(const char *name, bool accepted) {
    g_checks++;
#ifdef BATTLOCK_V0
    printf("    %s: %s\n", accepted ? "ATTACK ACCEPTED" : "attack rejected", name);
#else
    if (accepted) {
        g_failures++;
        printf("    FAIL: ATTACK ACCEPTED: %s\n", name);
    } else {
        printf("    ok:   attack rejected: %s\n", name);
    }
#endif
}

int main() {
    for (int i = 0; i < 64; i++) { BATTERY_PUB[i] = (uint8_t)(0xB0 + i); ATTACKER_PUB[i] = (uint8_t)(0xA0 + i); }

#ifdef BATTLOCK_V0
    printf("vehicle.ino host tests -- PROTOCOL v0 sketch\n");
#else
    printf("vehicle.ino host tests -- protocol v1\n");
#endif

    /* ------------------------------------------------------------ */
    printf("T1 honest handshake\n");
    fresh_boot();
    {
        size_t mark = sim::tx().size();
        honest_session();
        CHECK(accepted_since(mark), "genuine battery accepted (AUTH_RESULT=1)");
        CHECK(state == STATE_ACTIVE_SESSION, "vehicle in ACTIVE_SESSION");
#ifndef BATTLOCK_V0
        CHECK(g_vehicle_id == Bytes(sim::serial(), sim::serial() + 9),
              "challenge carries the vehicle's ATECC608 serial as vehicle id");
        CHECK(!nonce_generated, "nonce invalidated after use");
#endif
    }

    /* ------------------------------------------------------------ */
    printf("T2 CA bypass: rejected certificate's key, then attacker signature\n");
    fresh_boot();
    honest_session();               /* attacker observes one genuine handshake */
    timeout_session();              /* battery gone -> DISCONNECTED */
    {
        size_t mark = sim::tx().size();
        feed(CAN_ID_AUTH_REQUEST, BAT001);
        settle();
        feed(CAN_ID_CERTIFICATE, make_cert(BAT001, ATTACKER_PUB, false));   /* not CA-signed */
        settle();
        feed(CAN_ID_SIGNATURE, response(ATTACKER_PUB, g_vehicle_id, g_last_nonce_on_bus));
        settle();
        attack_result("attacker key from a rejected certificate", accepted_since(mark));
    }

    /* ------------------------------------------------------------ */
    printf("T3 replay of a recorded response after the session timed out\n");
    fresh_boot();
    {
        Bytes recorded = honest_session();
        timeout_session();
        size_t mark = sim::tx().size();
        feed(CAN_ID_SIGNATURE, recorded);
        settle();
        attack_result("recorded response after timeout", accepted_since(mark));
    }

    /* ------------------------------------------------------------ */
    printf("T4 replay of a recorded response during an active session\n");
    fresh_boot();
    {
        Bytes recorded = honest_session();
        size_t mark = sim::tx().size();
        feed(CAN_ID_SIGNATURE, recorded);
        settle();
        attack_result("recorded response during active session",
                      accepted_since(mark));
    }

    /* ------------------------------------------------------------ */
    printf("T5 response produced for a different vehicle (relay)\n");
    fresh_boot();
    {
        present_identity(make_cert(BAT001, BATTERY_PUB, true));
        Bytes other_vehicle = {0x01,0x23,0x01,0x02,0x03,0x04,0x05,0x06,0xEE};
        size_t mark = sim::tx().size();
        /* The genuine battery answered vehicle B's challenge carrying this
         * same nonce; the attacker forwards that answer to us. */
        feed(CAN_ID_SIGNATURE, response(BATTERY_PUB, other_vehicle, g_last_nonce_on_bus));
        settle();
        attack_result("response made for another vehicle (relay)", accepted_since(mark));
    }

    /* ------------------------------------------------------------ */
    printf("T6 response before any challenge was issued\n");
    fresh_boot();
    {
        honest_session();
        timeout_session();
        feed(CAN_ID_AUTH_REQUEST, BAT001);       /* HELLO_RECEIVED, no certificate yet */
        settle();
        size_t mark = sim::tx().size();
        feed(CAN_ID_SIGNATURE, response(BATTERY_PUB, g_vehicle_id, g_last_nonce_on_bus));
        settle();
        attack_result("response with no outstanding challenge", accepted_since(mark));
    }

    /* ------------------------------------------------------------ */
    printf("T7 certificate injected during an active session\n");
    fresh_boot();
    {
        honest_session();
        size_t mark = sim::tx().size();
        feed(CAN_ID_CERTIFICATE, make_cert(BAT001, BATTERY_PUB, true));
        settle();
        attack_result("certificate outside HELLO_RECEIVED",
                      count_sent(CAN_ID_NONCE, mark) > 0);
    }

    /* ------------------------------------------------------------ */
    printf("T8 nonce is single-use (bad response, then the right one)\n");
    fresh_boot();
    {
        present_identity(make_cert(BAT001, BATTERY_PUB, true));
        Bytes good = response(BATTERY_PUB, g_vehicle_id, g_last_nonce_on_bus);
        Bytes bad = good; bad[0] ^= 1;
        feed(CAN_ID_SIGNATURE, bad);
        settle();
        size_t mark = sim::tx().size();
        feed(CAN_ID_SIGNATURE, good);
        settle();
        attack_result("second response for a spent nonce", accepted_since(mark));
    }

    /* ------------------------------------------------------------ */
    printf("T9 fresh challenge per handshake\n");
    fresh_boot();
    {
        honest_session();
        Bytes n1 = g_last_nonce_on_bus;
        timeout_session();
        honest_session();
        CHECK(g_last_nonce_on_bus != n1, "second handshake used a different nonce");
    }

    printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
