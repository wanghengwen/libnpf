/* The approval channel and the recovery code's escrow (npf/approve.h,
 * npf/escrow.h; device-account.md 0.4, 0.6, 0.12). The vectors: CPace's Ya,
 * Yb and ISK from libnpf (fixed scalars); the sid, the two keys, the
 * nonces, messages 2 to 4, and the whole escrow computed apart in Go
 * (x/crypto: blake2b, chacha20poly1305, argon2.IDKey). */
#include <stdlib.h>
#include <string.h>

#include "npf/approve.h"
#include "npf/crypto.h"
#include "npf/escrow.h"
#include "test.h"

#define V_SID "fdecf36e5cc16247a81c17f49ba586d5c4877133fc1cf4d19a8d094a6abf9372"
#define V_KT  "3a1fbfa6bb1319c945f6f6a8f33baceee8178e1cd143bc5cc8dbc4ab78bee855"
#define V_KP  "e63670b6d79627f6fdc14ae1299e70a9f8fbeeb80894d871da26918b1384cf45"
#define V_M1  "017657ad04f3bb9db188fa4d72e6d4b17d5b402eb88fc27b7fd69bc7bc43ff0627"
#define V_M2  "0228e2291512a6143be7edc9ff2dad3083688da3fb4370ed915f4fd0783e7e2401f4875a6d2f026fb83a73ea81e013649f" \
              "48ba141bd6c6fa2f8248a68e5a64ce54d43024287bd704b5c86276cbd65a5fc0"
#define V_M3  "0329585f1814cb8dbde6f8cbe73381478ead12d196cad711b095355bf735f75298d7c9f0df5b5915f1c14c6dfeb5463e50" \
              "db10dd57aeffce641c21e2410d9d325c414e33d5eabcd7e15fea50351ac352f15d059f2d7fd24947794626e0d74195bd2e" \
              "169def36398a56421e24c08eb313339b562b78487b83f52ff274f9f44c75a6a73e079674ab4609280b5f1925bc13f67bfd" \
              "7f2f6777aba08dd8f83c870cf7b3d160f348175c30dae04d"
#define V_M4  "043f9b5e249cec47ed17d7a478aaf1a645"

#define V_AUTH "5ab338dbf717701f6c0a8da5a4b178b89dbac33e254ffc6be546e89f50cf86ed"
#define V_ENC  "1c31cc2961969ea587fa43b9c8f835f5079ee9c9c5e15674de0799c1366e28c9"
#define V_HASH "cdd4b6065c38de41808951087d9e5706a977fb6f4a6c2fb71a6c4472a16ec247"
#define V_BLOB "a0a1a2a3a4a5a6a7a8a9aaab2d8d873025fa367c1059f8af2953132b1d47a242bcf477a87f54ee73271976784c0540dd" \
               "1bda38f556d866ff3345bb99"
#define V_EID  "2c966404917704a92e9a9544401ddbee"

static int eq(const uint8_t *b, size_t n, const char *hex)
{
    uint8_t e[256];
    if (strlen(hex) != 2 * n || n > sizeof e)
        return 0;
    hex2bin(hex, e, n);
    return memcmp(b, e, n) == 0;
}

static void fill(uint8_t *b, size_t n, uint8_t from)
{
    size_t i;
    for (i = 0; i < n; i++)
        b[i] = (uint8_t)(from + i);
}

static uint8_t pdh[32], tdh[32], req[16], ys_p[32], ys_t[32], standby[32];
static npf_approve_grant grant;

static void setup(void)
{
    fill(pdh, 32, 0x10);
    fill(tdh, 32, 0x40);
    fill(req, 16, 0xc0);
    fill(ys_p, 32, 0x70);
    fill(ys_t, 32, 0x90);
    fill(standby, 32, 0xd0);
    grant.type = NPF_APPROVE_TCERT;
    grant.gen = grant.kgen = 1;
    fill(grant.apk, 32, 0xe0);
    fill(grant.cred, NPF_ACCT_CRED_LEN, 0x01);
}

/* the run with the fixed scalars, to message n (P's then T's); 0 all went */
static int run(npf_approve *p, npf_approve *t, const char *pd, const char *td, uint8_t m[4][NPF_APPROVE_MSG_MAX],
               size_t ml[4])
{
    npf_approve_grant g;
    if (npf_approve_p_start(p, pd, 1001, pdh, tdh, req, ys_p, m[0], &ml[0]) < 0)
        return 1;
    if (npf_approve_t_answer(t, td, 1001, pdh, tdh, req, standby, ys_t, m[0], ml[0], m[1], &ml[1]) < 0)
        return 2;
    if (npf_approve_p_open2(p, m[1], ml[1]) < 0)
        return 3;
    if (npf_approve_p_seal3(p, &grant, m[2], &ml[2]) < 0)
        return 4;
    if (npf_approve_t_open3(t, m[2], ml[2], &g, m[3], &ml[3]) < 0)
        return 5;
    if (g.type != grant.type || g.gen != 1 || g.kgen != 1 || memcmp(g.apk, grant.apk, 32) != 0
        || memcmp(g.cred, grant.cred, NPF_ACCT_CRED_LEN) != 0)
        return 6;
    if (npf_approve_p_open4(p, m[3], ml[3]) < 0)
        return 7;
    return 0;
}

static void channel(void)
{
    npf_approve p, t, p2;
    uint8_t m[4][NPF_APPROVE_MSG_MAX], bad[NPF_APPROVE_MSG_MAX], out[NPF_APPROVE_MSG_MAX];
    size_t ml[4], ol;
    npf_approve_grant g;
    char d[NPF_APPROVE_DIGITS + 1];
    int i, r;

    setup();
    r = run(&p, &t, "482913", "482913", m, ml);
    CHECK(r == 0, "the run with the same digits (stopped at %d)", r);
    CHECK(eq(p.sid, 32, V_SID) && eq(t.sid, 32, V_SID), "sid = BLAKE2b-256(npf-approve-v1 | account | P dh | T dh | req)");
    CHECK(eq(p.kt, 32, V_KT) && eq(p.kp, 32, V_KP) && eq(t.kt, 32, V_KT) && eq(t.kp, 32, V_KP),
          "k_t | k_p = BLAKE2b-512(key ISK, npf-approve-keys-v1)");
    CHECK(ml[0] == 33 && ml[1] == 81 && ml[2] == 171 && ml[3] == 17, "the lengths of 0.12: 33, 81, 171, 17");
    CHECK(eq(m[0], ml[0], V_M1), "message 1: 1 | Ya");
    CHECK(eq(m[1], ml[1], V_M2), "message 2: 2 | Yb | AEAD(k_t, nonce 0^4|LE64 2, AD sid|Ya|Yb|2, stand-by key)");
    CHECK(eq(m[2], ml[2], V_M3), "message 3: 3 | AEAD(k_p, type|gen|kgen|apk|cred)");
    CHECK(eq(m[3], ml[3], V_M4), "message 4: 4 | AEAD(k_t, empty)");
    CHECK(memcmp(p.standby, standby, 32) == 0, "P has T's stand-by key");
    CHECK(npf_approve_p_seal3(&p, &grant, out, &ol) < 0 && npf_approve_p_open4(&p, m[3], ml[3]) < 0,
          "message 3 is sealed once, message 4 opened once");
    for (i = 1; i <= 4; i++)
        CHECK(npf_approve_seq(m[i - 1], ml[i - 1]) == i && npf_approve_seq(m[i - 1], ml[i - 1] - 1) == 0,
              "seq %d by its length", i);

    /* wrong digits: P opens nothing, signs nothing; the run is over */
    r = run(&p, &t, "482913", "482914", m, ml);
    CHECK(r == 3, "wrong digits: message 2 does not open (stopped at %d)", r);
    CHECK(p.next == 0 && npf_approve_p_seal3(&p, &grant, out, &ol) < 0, "nothing sealed after it: P signs nothing");
    CHECK(npf_approve_p_open2(&p, m[1], ml[1]) < 0, "one try: the same message 2 again opens nothing");

    /* nothing sealed before message 2 */
    npf_approve_p_start(&p2, "482913", 1001, pdh, tdh, req, ys_p, out, &ol);
    CHECK(npf_approve_p_seal3(&p2, &grant, out, &ol) < 0, "message 3 only after message 2 opened");

    /* tampered messages */
    run(&p, &t, "482913", "482913", m, ml);  /* (fresh messages) */
    npf_approve_p_start(&p, "482913", 1001, pdh, tdh, req, ys_p, m[0], &ml[0]);
    memcpy(bad, m[1], ml[1]);
    bad[40] ^= 1;
    CHECK(npf_approve_p_open2(&p, bad, ml[1]) < 0, "message 2 with a flipped bit: refused, the run over");
    npf_approve_p_start(&p, "482913", 1001, pdh, tdh, req, ys_p, m[0], &ml[0]);
    memcpy(bad, m[1], ml[1]);
    bad[5] ^= 1;
    CHECK(npf_approve_p_open2(&p, bad, ml[1]) < 0, "message 2 with another Yb: refused");
    {
        uint8_t other[16];
        npf_approve q;
        fill(other, 16, 0x30);
        npf_approve_p_start(&q, "482913", 1001, pdh, tdh, other, ys_p, out, &ol);
        CHECK(npf_approve_p_open2(&q, m[1], ml[1]) < 0, "T's message 2 to a run of another record (req): refused");
        npf_approve_p_start(&q, "482913", 1001, pdh, standby, req, ys_p, out, &ol);
        CHECK(npf_approve_p_open2(&q, m[1], ml[1]) < 0, "with another dh_pub for T (the platform's lie): refused");
    }
    npf_approve_p_start(&p, "482913", 1001, pdh, tdh, req, ys_p, m[0], &ml[0]);
    npf_approve_t_answer(&t, "482913", 1001, pdh, tdh, req, standby, ys_t, m[0], ml[0], m[1], &ml[1]);
    npf_approve_p_open2(&p, m[1], ml[1]);
    npf_approve_p_seal3(&p, &grant, m[2], &ml[2]);
    memcpy(bad, m[2], ml[2]);
    bad[100] ^= 1;
    CHECK(npf_approve_t_open3(&t, bad, ml[2], &g, out, &ol) < 0, "message 3 tampered: refused");
    memcpy(bad, m[2], ml[2]);
    bad[0] = 1;
    CHECK(npf_approve_t_open3(&t, bad, ml[2], &g, out, &ol) < 0, "message 3 with another seq: refused");
    CHECK(npf_approve_t_open3(&t, m[2], ml[2], &g, m[3], &ml[3]) == 0, "the real message 3 still opens (T's run goes on)");
    memcpy(bad, m[3], ml[3]);
    bad[ml[3] - 1] ^= 1;
    CHECK(npf_approve_p_open4(&p, bad, ml[3]) < 0 && npf_approve_p_open4(&p, m[3], ml[3]) == 0,
          "message 4 tampered: refused; the real one opens");
    CHECK(npf_approve_t_answer(&t, "482913", 1001, pdh, tdh, req, standby, ys_t, m[1], ml[1], out, &ol) < 0,
          "T answers message 1 only");
    {   /* k_t seals two seqs: different nonces, never the same key stream */
        npf_approve_grant s = grant;
        s.type = 3;
        npf_approve_p_start(&p, "482913", 1001, pdh, tdh, req, ys_p, m[0], &ml[0]);
        npf_approve_t_answer(&t, "482913", 1001, pdh, tdh, req, standby, ys_t, m[0], ml[0], m[1], &ml[1]);
        npf_approve_p_open2(&p, m[1], ml[1]);
        CHECK(npf_approve_p_seal3(&p, &s, out, &ol) < 0, "message 3 of an unknown type: not made");
    }
    npf_approve_wipe(&p);
    npf_approve_wipe(&t);

    CHECK(npf_approve_digits_ok("012345") && !npf_approve_digits_ok("01234") && !npf_approve_digits_ok("0123456")
              && !npf_approve_digits_ok("01234a"), "six decimal digits");
    for (i = 0; i < 20; i++) {
        npf_approve_digits_new(d);
        if (!npf_approve_digits_ok(d))
            break;
    }
    CHECK(i == 20, "new digits are six decimal digits");
}

static void escrow(void)
{
    uint8_t auth[32], enc[32], hash[32], blob[NPF_ESCROW_BLOB], seed[32], back[32], nonce[12], eid[16], a2[32], e2[32];
    uint8_t sk[64], pub[32], pub2[32];
    char code[NPF_RECOVERY_SHOWN], norm[NPF_RECOVERY_LEN + 1];
    int i, ok = 1;

    CHECK(npf_recovery_norm("k7q2 abcd-efgh", norm) == 0 && strcmp(norm, "K7Q2ABCDEFGH") == 0,
          "normalised: spaces and - dropped, upper case");
    CHECK(npf_recovery_norm("K7Q2-ABCD-EFG", norm) < 0 && npf_recovery_norm("K7Q2-ABCD-EFGHJ", norm) < 0
              && npf_recovery_norm("K7Q2-ABCD-EFG0", norm) < 0 && npf_recovery_norm("K7Q2-ABCD-EFGI", norm) < 0
              && npf_recovery_norm("K7Q2-ABCD-EFG1", norm) < 0 && npf_recovery_norm("K7Q2-ABCD-EFGL", norm) < 0
              && npf_recovery_norm("K7Q2-ABCD-EFGO", norm) < 0,
          "12 of the 31 symbols only (no 0 1 I L O)");
    for (i = 0; i < 50 && ok; i++) {
        npf_recovery_new(code);
        ok = strlen(code) == 14 && code[4] == '-' && code[9] == '-' && npf_recovery_norm(code, norm) == 0;
    }
    CHECK(ok, "a new code: XXXX-XXXX-XXXX of the alphabet");

    CHECK(npf_escrow_keys("k7q2 abcd-efgh", 1001, auth, enc) == 0, "Argon2id (64 MiB, 3 passes, 1 lane)");
    CHECK(eq(auth, 32, V_AUTH) && eq(enc, 32, V_ENC), "auth | enc = Argon2id(code, npf-recovery-v1 | LE64 account): Go's");
    npf_escrow_hash(hash, auth);
    CHECK(eq(hash, 32, V_HASH), "hash = BLAKE2b-256(npf-recovery-auth-v1 | auth)");
    fill(seed, 32, 0);
    fill(nonce, 12, 0xa0);
    npf_escrow_seal(blob, enc, seed, 1001, 1, 1, nonce);
    CHECK(eq(blob, NPF_ESCROW_BLOB, V_BLOB), "blob = nonce | AEAD(enc, AD LE64 account | LE32 gen | LE32 kgen, seed)");
    npf_escrow_eid(eid, blob);
    CHECK(eq(eid, 16, V_EID), "eid = BLAKE2b-128(blob)");
    CHECK(npf_escrow_open(back, blob, enc, 1001, 1, 1) == 0 && memcmp(back, seed, 32) == 0, "round trip");
    CHECK(npf_escrow_open(back, blob, enc, 1001, 1, 2) < 0 && npf_escrow_open(back, blob, enc, 1002, 1, 1) < 0
              && npf_escrow_open(back, blob, enc, 1001, 2, 1) < 0, "another account or generation: does not open");
    CHECK(npf_escrow_keys("K7Q2-ABCD-EFGJ", 1001, a2, e2) == 0 && memcmp(a2, auth, 32) != 0
              && npf_escrow_open(back, blob, e2, 1001, 1, 1) < 0, "a wrong code: another auth, the blob does not open");
    CHECK(npf_escrow_keys("K7Q2-ABCD-EFGH", 1002, a2, e2) == 0 && memcmp(a2, auth, 32) != 0,
          "the same code for another account: another auth (the salt)");
    CHECK(npf_escrow_keys("K7Q2-ABCD", 1001, a2, e2) == -1, "not a code: -1");
    npf_escrow_seal(blob, enc, seed, 1001, 1, 1, NULL);
    CHECK(!eq(blob, NPF_ESCROW_BLOB, V_BLOB) && npf_escrow_open(back, blob, enc, 1001, 1, 1) == 0,
          "a random nonce: another blob that opens the same");

    npf_acct_key(sk, pub, seed);
    npf_acct_key(sk, pub2, seed);
    CHECK(memcmp(pub, pub2, 32) == 0 && memcmp(sk + 32, pub, 32) == 0 && memcmp(seed, back, 32) == 0,
          "the account key from its seed (the seed left as it was)");
}

int test_approve(void)
{
    channel();
    escrow();
    return fails;
}
