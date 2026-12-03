/*
 * Host-side tests of hardware/battery/battery.ino (the real sketch,
 * compiled against stubs/arduino_sim.h). See run_host_tests.sh.
 *
 * The test plays the vehicle / attacker and checks what the battery signs.
 */

#include "../../battery/battery.ino"
#include "test_helpers.h"

static const Bytes VEHICLE_A = {0x01,0x23,0xA1,0xB2,0xC3,0xD4,0xE5,0xF6,0xEE};
static const Bytes VEHICLE_B = {0x01,0x23,0x01,0x02,0x03,0x04,0x05,0x06,0xEE};

static Bytes challenge(const Bytes &vid, const Bytes &nonce) {
    Bytes c = vid;
    c.insert(c.end(), nonce.begin(), nonce.end());
    return c;
}

static Bytes nonce_of(uint8_t seed) {
    Bytes n(32);
    for (int i = 0; i < 32; i++) n[i] = (uint8_t)(seed + 7 * i);
    return n;
}

static void fresh_boot() {
    sim::rx().clear();
    sim::tx().clear();
    sim::now() += AUTH_REQUEST_DEBOUNCE_MS + 1000;   /* clear any debounce window */
    setup();
    run(3);
}

static void auth_request() {
    sim::now() += AUTH_REQUEST_DEBOUNCE_MS + 1000;
    feed(CAN_ID_AUTH_REQUEST, Bytes());
    settle();
}

static Bytes expected_sig(const Bytes &vid, const Bytes &nonce) {
    return fake_sig(digest_of(transcript(vid, BAT001, nonce)), sim::slot0_pub());
}

int main() {
    /* the chip's slot-0 key is the key in the embedded certificate */
    memcpy(sim::slot0_pub(), &battery_cert_bytes[22], 64);

    printf("battery.ino host tests -- protocol v1\n");

    printf("B1 honest: request, certificate, challenge, transcript signature\n");
    fresh_boot();
    {
        size_t mark = sim::tx().size();
        auth_request();
        CHECK(last_sent(CAN_ID_AUTH_REQUEST, mark) == BAT001, "battery id sent on 0x100");
        CHECK(last_sent(CAN_ID_CERTIFICATE, mark) ==
              Bytes(battery_cert_bytes, battery_cert_bytes + BATTLOCK_CERT_LEN),
              "150-byte certificate sent on 0x104");
        mark = sim::tx().size();
        Bytes n = nonce_of(1);
        feed(CAN_ID_NONCE, challenge(VEHICLE_A, n));
        settle();
        Bytes sig = last_sent(CAN_ID_SIGNATURE, mark);
        CHECK(sig == expected_sig(VEHICLE_A, n),
              "signs SHA-256(\"BATTLOCK-AUTH-V1\" || vehicle_id || BAT001 || nonce)");
        CHECK(sig != expected_sig(VEHICLE_B, n), "signature is specific to the challenging vehicle");
        CHECK(sig != fake_sig(digest_of(n), sim::slot0_pub()), "no longer the v0 SHA-256(nonce) signature");
    }

    printf("B2 challenge without a preceding AUTH_REQUEST\n");
    fresh_boot();
    {
        size_t mark = sim::tx().size();
        feed(CAN_ID_NONCE, challenge(VEHICLE_A, nonce_of(2)));
        settle();
        CHECK(count_sent(CAN_ID_SIGNATURE, mark) == 0, "not signed");
    }

    printf("B3 one signature per request\n");
    fresh_boot();
    {
        auth_request();
        feed(CAN_ID_NONCE, challenge(VEHICLE_A, nonce_of(3)));
        settle();
        size_t mark = sim::tx().size();
        feed(CAN_ID_NONCE, challenge(VEHICLE_A, nonce_of(4)));
        settle();
        CHECK(count_sent(CAN_ID_SIGNATURE, mark) == 0, "second challenge without new request not signed");
        auth_request();
        mark = sim::tx().size();
        feed(CAN_ID_NONCE, challenge(VEHICLE_A, nonce_of(5)));
        settle();
        CHECK(last_sent(CAN_ID_SIGNATURE, mark) == expected_sig(VEHICLE_A, nonce_of(5)),
              "new request -> new challenge signed");
    }

    printf("B4 v0-format challenge (bare 32-byte nonce)\n");
    fresh_boot();
    {
        auth_request();
        size_t mark = sim::tx().size();
        feed(CAN_ID_NONCE, nonce_of(6));
        settle();
        CHECK(count_sent(CAN_ID_SIGNATURE, mark) == 0, "wrong-length challenge not signed");
    }

    printf("B5 result / session frames out of order\n");
    fresh_boot();
    {
        auth_request();
        uint8_t ok = 1;
        feed(CAN_ID_AUTH_RESULT, Bytes(&ok, &ok + 1));      /* before any signature */
        settle();
        CHECK(state == STATE_HELLO_RECEIVED, "AUTH_RESULT before signature ignored");
        feed(CAN_ID_SESSION_ID, Bytes(8, 0xAA));
        settle();
        CHECK(state != STATE_ACTIVE_SESSION, "SESSION_ID before AUTH_RESULT ignored");
        feed(CAN_ID_NONCE, challenge(VEHICLE_A, nonce_of(7)));
        settle();
        feed(CAN_ID_AUTH_RESULT, Bytes(&ok, &ok + 1));
        settle();
        feed(CAN_ID_SESSION_ID, Bytes(8, 0xAA));
        settle();
        CHECK(state == STATE_ACTIVE_SESSION, "in-order result + session id -> ACTIVE_SESSION");
    }

    printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
