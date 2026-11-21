/* The callee's state file and its neighbours (POSIX):
 * - a local change (another process writes the file) is read before the
 *   daemon changes the state again: not saved over;
 * - a rewrite in the same second with the same size is seen;
 * - a reload of a file that does not parse keeps the state in force;
 * - at the start, a file that does not parse: its copy (.bak); both: safe
 *   mode (no default authorization), left by a repair or passwd NEW --clear;
 * - a failed write: in force and unsaved until a later save writes it;
 * - an identity seed file that is there but unreadable is not replaced;
 * - a tmp file left in the way (a symlink) is not written through;
 * and who it lets in (device-account.md 2.6, 2.7, 11; security.md D25):
 * - the list holds people: a pairing with the platform's identity for the
 *   caller's key makes or keeps its account's row, by the password an admin
 *   (a member's row replaced by a new one), by a share code a member (the
 *   owner and an admin stay what they are), an assist code the session's
 *   own grant; the code's form (any case, dashes and spaces, no 0 O 1 I L)
 *   and its secret, its uses, expiry, revocation (by hand, by 5 wrong
 *   secrets: the password lock untouched, and the password's lock leaves
 *   the codes), its secret never in state.json; no code offline, 16 at
 *   most; an owner reset, the owner's revocation and a fresh state drop them;
 * - the platform's grants: the owner's account and those on the list, a
 *   hosted client's for the owner only; the account's trust version;
 * - a terminal's verification: the statement and its signature, for the
 *   owner's and an admin's account only, the list unchanged;
 * - the platform's revocations: an account's, one terminal's, a row's;
 * - who administers in a session and who removes whom, by role;
 * - machine to machine: a key alone pairs and calls only while
 *   machine_peers is on; the rows by key of an earlier version are removed
 *   at the start;
 * - a device its user logs in on (by_login): its owner is who the platform
 *   says (taken, changed, cleared, with the share codes of the one before;
 *   not while an owner reset is unanswered, but for the account of a
 *   session the login brought since; not in safe mode), and not so without
 *   the switch. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "npf/callee.h"
#include "npf/cert.h"
#include "npf/conf.h"
#include "npf/crypto.h"
#include "npf/loop.h"
#include "npf/node.h"
#include "npf/out.h"
#include "npf/sys.h"
#include "call_internal.h"
#include "test.h"

/* the password field of the file */
static int file_pw(const char *path, char *out, size_t cap)
{
    char *s, *p, *q;
    long n = npf_file_read(path, &s);
    if (n < 0)
        return -1;
    p = strstr(s, "\"password\":\"");
    q = p ? strchr(p + 12, '"') : NULL;
    if (!q || (size_t)(q - p - 12) >= cap) {
        free(s);
        return -1;
    }
    memcpy(out, p + 12, (size_t)(q - p - 12));
    out[q - p - 12] = 0;
    free(s);
    return 0;
}

/* what another process (npf-device passwd, control off) writes */
static void write_pw(const char *path, const char *pw)
{
    char b[256];
    int n = snprintf(b, sizeof b, "{\"password\":\"%s\",\"paired\":[],\"fails\":0,\"locked_until\":0,"
                                  "\"lock_secs\":0,\"owner_reset_pending\":0,\"revokes\":[]}", pw);
    npf_file_write(path, b, (size_t)n, 0600);
}

/* a state with the admin rows of accounts 500 (row 1) and, role given, 501
 * (row 2), owner 77, and the share code */
static void roles_state(const char *path, const char *role2, const char *code, int64_t uses, int64_t expires)
{
    char b[700], id[8], sec[NPF_SHARE_SECRET], r2[160] = "";
    int n;
    npf_share_parse(code, id, sec);
    if (role2)
        snprintf(r2, sizeof r2, ",{\"id\":2,\"account\":\"501\",\"gen\":1,\"added\":6,\"role\":\"%s\"}", role2);
    n = snprintf(b, sizeof b, "{\"password\":\"the-pw-123\",\"owner\":\"77\",\"row_seq\":2,"
                              "\"paired\":[{\"id\":1,\"account\":\"500\",\"gen\":1,\"added\":5,\"role\":\"admin\"}%s],"
                              "\"shares\":[{\"id\":\"%s\",\"secret\":\"%s\",\"uses\":%lld,\"expires\":%lld}]}",
                 r2, id, sec, (long long)uses, (long long)expires);
    npf_file_write(path, b, (size_t)n, 0600);
}

static void le16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void le32(uint8_t *p, uint32_t v) { le16(p, v & 0xffff); le16(p + 2, v >> 16); }

/* the platform's intermediate (as the login gives it: it may sign
 * credentials) into the node; iss its key */
static void issuer(npf_node *node, npf_identity *iss)
{
    uint8_t seed[32] = {9};
    npf_identity_from_seed(iss, seed);
    memset(node->cert, 0, 164);
    node->cert[0] = 1, node->cert[1] = NPF_CERT_INTERMEDIATE;
    le32(node->cert + 26, 0xffffffffu);
    le16(node->cert + 30, 4);
    node->cert[32] = 5, node->cert[33] = 2, le16(node->cert + 34, NPF_PERM_GRANT);
    memcpy(node->cert + 36, iss->sign_pub, 32);
    node->cert_len = 164;
}

/* a credential (device-account.md 11.1) of kind for caller to callee 123,
 * of account at trust version gen, issued at (0: now), with the challenge
 * of a verification, signed by iss; its length */
static size_t cred_of(uint8_t g[NPF_GRANT_MAX], const npf_identity *iss, int kind, uint64_t account, uint32_t gen,
                      const uint8_t caller[32], uint32_t at, const uint8_t challenge[16])
{
    static const char *const dom[] = {NULL, "npf-grant-v1", "npf-grant-hosted-v1", "npf-grant-ident-v1",
                                      "npf-grant-verify-v1"};
    size_t k = kind == NPF_GRANT_ACCOUNT || kind == NPF_GRANT_IDENT ? 36 : 0, p = 64 + k;
    if (!at)
        at = (uint32_t)time(NULL);
    memset(g, 0, NPF_GRANT_MAX);                /* (kgen 0, apk zeros: no account key yet) */
    g[0] = 2, g[1] = (uint8_t)kind;
    npf_le64(g + 2, 123);
    memcpy(g + 10, caller, 32);
    npf_le64(g + 42, account);
    le32(g + 50, gen);
    le32(g + 54 + k, at);
    le32(g + 58 + k, at + 600);
    if (kind == NPF_GRANT_VERIFY) {
        le16(g + 62, 16);
        memcpy(g + 64, challenge, 16);
        p += 16;
    }
    le32(g + p, (uint32_t)npf_fp(iss->sign_pub));
    p += 4;
    npf_sign2(g + p, iss->sign_sk, dom[kind], strlen(dom[kind]), g, p);
    return p + 64;
}

/* an incoming session of the key pub admitted by auth, for account (0: the
 * key alone); up: established */
static npf_call *in_call(npf_node *n, int auth, uint64_t account, const uint8_t pub[32], int up)
{
    npf_call *c = call_new(n, 0);
    if (!c)
        return NULL;
    c->auth = auth;
    memcpy(c->peer_pub, pub, 32);
    npf_call_account_set(c, account, account ? (uint32_t)time(NULL) : 0);
    if (up) {
        c->keys_ready = 1;
        c->st = CS_UP;
    }
    return c;
}

/* a pairing of the key pub by the password (code NULL) or a share code's
 * secret, showing the credential of kind for account at gen (kind 0: none):
 * the callee's answer (NULL: paired); *out the session (ended by the test) */
static uint32_t pair_at;                /* its credential's time of issue (0: now) */

static const char *pair(npf_callee *d, npf_node *n, const npf_identity *iss, const uint8_t pub[32], const char *code,
                        int kind, uint64_t account, uint32_t gen, npf_call **out)
{
    static const uint8_t ch[16] = {0xc4};
    uint8_t g[NPF_GRANT_MAX];
    size_t gl = kind ? cred_of(g, iss, kind, account, gen, pub, pair_at, ch) : 0;
    npf_call *c = in_call(n, NPF_AUTH_PAKE, 0, pub, 0);
    const char *r = c ? d->ops.paired(n, c, pub, code, kind ? g : NULL, gl, d) : "error";
    if (out)
        *out = c;
    else if (c)
        npf_call_end(c, "test");
    return r;
}

static const npf_paired *arow(const npf_callee *d, uint64_t account) { return npf_callee_account_row(d, account); }
static int is_adm(const npf_callee *d, uint64_t account)
{
    return arow(d, account) && npf_callee_row_admin(arow(d, account));
}

/* The list holds people (device-account.md 2.6, row by row), the share
 * codes and the locks as before */
static void roles_shares(const char *dir)
{
    static npf_callee d, again;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    npf_identity iss;
    char path[256], id[8], s1[NPF_SHARE_SECRET], s2[NPF_SHARE_SECRET], *f = NULL;
    uint8_t seed[32] = {2}, ka[32] = {1}, kb[32] = {2}, kc[32] = {3};
    const char *code = "K7Q2-ABCD-EFGH";
    const char *pw, *r;
    npf_share one = {.uses = 1};
    npf_call *c;
    uint32_t rid;
    int i;
    snprintf(path, sizeof path, "%s/roles-state.json", dir);
    roles_state(path, NULL, code, 2, time(NULL) + 3600);
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw") == 0, "init");
    npf_callee_attach(&d, &node);
    issuer(&node, &iss);
    npf_timer_cancel(loop, d.t_watch);
    d.t_watch = NULL;                       /* (a node offline: nothing goes to the platform) */
    CHECK(d.npaired == 1 && is_adm(&d, 500) && d.paired[0].id == 1 && d.row_seq == 2 && d.nshares == 1, "the state read: an admin's row");
    snprintf(d.paired[0].role, sizeof d.paired[0].role, "Admin");
    CHECK(!is_adm(&d, 500), "a role that is not \"admin\" (\"Admin\"): a member's");
    snprintf(d.paired[0].role, sizeof d.paired[0].role, "admin");

    /* the code's form */
    CHECK(npf_share_parse(code, id, s1) == 0 && strcmp(id, "K7Q2") == 0 && npf_share_parse("k7q2abcd efgh", NULL, s2) == 0
              && strcmp(s1, s2) == 0, "a share code: any case, without dashes, with spaces; its locator");
    CHECK(npf_share_parse("K7Q2-ABCD-EFG0", NULL, NULL) < 0 && npf_share_parse("K7Q2-ABCD-EFGO", NULL, NULL) < 0
              && npf_share_parse("K7Q2-ABCD-EFG1", NULL, NULL) < 0 && npf_share_parse("K7Q2-ABCD-EFGI", NULL, NULL) < 0
              && npf_share_parse("K7Q2-ABCD-EFGL", NULL, NULL) < 0 && npf_share_parse("K7Q2-ABCD-EFG", NULL, NULL) < 0
              && npf_share_parse("K7Q2-ABCD-EFGHJ", NULL, NULL) < 0, "0 O 1 I L, 11 or 13 characters: not a code");
    CHECK(npf_share_parse("K7Q2-ABCD-EFGJ", NULL, s2) == 0 && strcmp(s1, s2) != 0, "another secret, another hash");
    CHECK(npf_callee_password_set(&d, "k7q2-abcd-efgh") == -1, "a password in a code's form is refused");
    CHECK(npf_file_read(path, &f) > 0 && !strstr(f, "ABCD-EFGH") && !strstr(f, "ABCDEFGH"), "state.json: never the code");
    free(f);

    /* a share code and an identity: a member; the owner and an admin stay what they are */
    CHECK((pw = d.ops.password(&node, "K7Q2", &d)) && strcmp(pw, s1) == 0 && !d.ops.password(&node, "ZZZZ", &d)
              && strcmp(d.ops.password(&node, NULL, &d), "the-pw-123") == 0,
          "the pairing secret by locator: the code's, none for another, the password without");
    d.ops.pair_failed(&node, s2, &d);
    CHECK(pair(&d, &node, &iss, kb, s2, NPF_GRANT_IDENT, 501, 1, NULL) && d.shares[0].uses == 2 && d.shares[0].fails == 0
              && d.npaired == 1, "another code with that locator (a newer one): not this code, nothing spent or counted");
    i = d.npaired;
    d.npaired = NPF_MAX_PAIRED;
    CHECK(pair(&d, &node, &iss, kb, s1, NPF_GRANT_IDENT, 501, 1, NULL) && d.shares[0].uses == 2,
          "the list full: refused before a use goes");
    d.npaired = i;
    CHECK(!pair(&d, &node, &iss, kb, s1, NPF_GRANT_IDENT, 501, 3, &c) && arow(&d, 501) && !is_adm(&d, 501)
              && arow(&d, 501)->id >= (uint32_t)time(NULL) - 2 && arow(&d, 501)->gen == 3 && d.shares[0].uses == 1 && npf_call_account(c) == 501
              && npf_callee_as(&d, c, NULL) == NPF_AS_MEMBER,
          "a code with the account's identity: a member's row (a number of now: no smaller than the time, so above any a "
          "device that lost its state gave before), the credential's trust version, a use gone");
    npf_call_end(c, "test");
    CHECK(!pair(&d, &node, &iss, ka, s1, NPF_GRANT_IDENT, 500, 1, NULL) && is_adm(&d, 500) && d.npaired == 2 && d.nshares == 0,
          "an admin by a code: still an admin; the last use: the code gone");
    CHECK(pair(&d, &node, &iss, kc, s1, NPF_GRANT_IDENT, 502, 1, NULL) && d.npaired == 2, "used up: refused");

    /* the password and an identity: an admin (a member's row replaced by a new one) */
    rid = arow(&d, 501)->id;
    CHECK(!pair(&d, &node, &iss, kb, NULL, NPF_GRANT_IDENT, 501, 3, &c) && is_adm(&d, 501) && arow(&d, 501)->id > rid
              && !npf_callee_row(&d, rid) && d.npaired == 2 && npf_callee_as(&d, c, NULL) == NPF_AS_ADMIN,
          "a member pairing with the password: an admin, in a new row (the next number up; the old one is gone)");
    npf_call_end(c, "test");
    rid = arow(&d, 501)->id;
    CHECK(!pair(&d, &node, &iss, kc, NULL, NPF_GRANT_IDENT, 501, 3, NULL) && arow(&d, 501)->id == rid && d.npaired == 2,
          "an admin's other terminal with the password: admitted, the list as it was");
    CHECK(!pair(&d, &node, &iss, ka, NULL, NPF_GRANT_IDENT, 77, 1, &c) && d.npaired == 2 && npf_callee_as(&d, c, NULL) == NPF_AS_OWNER,
          "the owner with the password: admitted, no row for it");
    npf_call_end(c, "test");
    CHECK(!pair(&d, &node, &iss, kc, NULL, NPF_GRANT_IDENT, 502, 1, NULL) && is_adm(&d, 502) && d.npaired == 3,
          "an account not on the list, with the password: a row, an admin");
    CHECK(npf_callee_password_set(&d, "the-pw-456") == 0 && is_adm(&d, 500) && is_adm(&d, 501), "a new password: the admins stay");
    CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && again.npaired == 3
              && npf_callee_row_admin(npf_callee_account_row(&again, 501))
              && npf_callee_account_row(&again, 501)->id == rid && again.row_seq == d.row_seq,
          "the rows, their numbers and roles read again after a restart");
    npf_callee_free(&again);

    /* a credential that is not this pairing's */
    {
        uint8_t g[NPF_GRANT_MAX], other[32] = {0x77};
        size_t gl = cred_of(g, &iss, NPF_GRANT_ACCOUNT, 503, 1, kc, 0, NULL);
        npf_call *x = in_call(&node, NPF_AUTH_PAKE, 0, kc, 0);
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "an account's grant shown as an identity: forbidden");
        gl = cred_of(g, &iss, NPF_GRANT_IDENT, 503, 1, other, 0, NULL);
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "an identity of another key: forbidden");
        gl = cred_of(g, &iss, NPF_GRANT_IDENT, 503, 1, kc, (uint32_t)time(NULL) - 2000, NULL);
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "an identity that expired: forbidden");
        gl = cred_of(g, &iss, NPF_GRANT_IDENT, 503, 1, kc, 0, NULL);
        g[gl - 1] ^= 1;
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "an identity not signed by the platform: forbidden");
        d.hosted_trust = 0;
        gl = cred_of(g, &iss, NPF_GRANT_IDENT, 503, 1, kc, 0, NULL);
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "hosted_trust off: no credential of the platform counts");
        d.hosted_trust = 1;
        npf_call_end(x, "test");
    }

    /* a member's other code: the same expiry joins, another is refused; a temp one is the session's */
    {
        npf_call *x;
        d.nshares = 1;
        memset(&d.shares[0], 0, sizeof d.shares[0]);
        snprintf(d.shares[0].id, sizeof d.shares[0].id, "K7Q2");
        snprintf(d.shares[0].secret, sizeof d.shares[0].secret, "%s", s1);
        d.shares[0].uses = 9;
        d.shares[0].expires = time(NULL) + 600;
        CHECK(!pair(&d, &node, &iss, kb, s1, NPF_GRANT_IDENT, 510, 1, NULL) && arow(&d, 510) && !is_adm(&d, 510)
                  && !arow(&d, 510)->until, "a member by a code without expiry");
        rid = arow(&d, 510)->id;
        CHECK(!pair(&d, &node, &iss, kb, s1, NPF_GRANT_IDENT, 510, 1, NULL) && arow(&d, 510)->id == rid,
              "the same expiry again: joined into its row");
        d.shares[0].member_ttl = 3600;
        CHECK((r = pair(&d, &node, &iss, kb, s1, NPF_GRANT_IDENT, 510, 1, NULL)) && strcmp(r, "already_member") == 0
                  && !arow(&d, 510)->until && d.shares[0].uses == 7, "another expiry: already_member, no use gone");
        d.shares[0].member_ttl = 0;
        d.shares[0].temp = 1;
        i = d.npaired;
        CHECK(!pair(&d, &node, &iss, kc, s1, NPF_GRANT_IDENT, 511, 1, &x) && d.npaired == i && !arow(&d, 511)
                  && npf_call_temp(x) && npf_call_account(x) == 511 && npf_callee_as(&d, x, NULL) == NPF_AS_MEMBER,
              "an assist code (temp): the session's own grant, the list unchanged");
        npf_call_end(x, "test");
        d.nshares = 0;
    }

    /* the locks apart */
    roles_state(path, NULL, code, 5, time(NULL) + 3600);
    npf_callee_refresh(&d);
    for (i = 0; i < 4; i++)
        d.ops.pair_failed(&node, s1, &d);
    CHECK(d.nshares == 1 && d.fails == 0 && !d.ops.locked(&node, &d), "4 wrong secrets: the code stays, no password lock");
    d.ops.pair_failed(&node, s1, &d);
    CHECK(d.nshares == 0 && !d.ops.password(&node, "K7Q2", &d) && !d.ops.locked(&node, &d),
          "the fifth: the code revoked, the password still unlocked");
    roles_state(path, NULL, code, 5, time(NULL) + 3600);
    npf_callee_refresh(&d);
    for (i = 0; i < 5; i++)
        d.ops.pair_failed(&node, NULL, &d);
    CHECK(d.ops.locked(&node, &d) && d.ops.password(&node, "K7Q2", &d), "5 wrong passwords: locked, the code still offered");

    /* expiry, revocation, the limits, unbinding */
    roles_state(path, NULL, code, 5, time(NULL) - 1);
    npf_callee_refresh(&d);
    CHECK(!d.ops.password(&node, "K7Q2", &d) && d.nshares == 0, "expired: gone");
    roles_state(path, NULL, code, 5, time(NULL) + 3600);
    npf_callee_refresh(&d);
    CHECK(npf_callee_share_del(&d, "ZZZZ") == -1 && npf_callee_share_del(&d, "K7Q2") == 0 && d.nshares == 0,
          "revoked by hand; an unknown locator: -1");
    CHECK(npf_callee_share_new(&d, &one, 3600, NULL, NULL) == -3, "offline: no new code (the platform gives the locator)");
    d.nshares = NPF_MAX_SHARES;
    for (i = 0; i < NPF_MAX_SHARES; i++)
        d.shares[i] = (npf_share){.id = "AAAA", .uses = 1, .expires = time(NULL) + 60};
    CHECK(npf_callee_share_new(&d, &one, 3600, NULL, NULL) == -1, "16 active: no more");
    CHECK(npf_callee_owner_reset(&d) == 0 && d.nshares == 0 && npf_callee_share_new(&d, &one, 3600, NULL, NULL) == -3,
          "an owner reset drops them; no owner: the platform decides (a model device may), offline here");
    d.nshares = 1;
    d.shares[0] = (npf_share){.id = "AAAA", .uses = 1, .expires = time(NULL) + 60};
    d.pending_owner = 500;
    memset(d.pending_op, 7, 16);
    d.pending_until = time(NULL) + 60;
    d.ops.bind_committed(&node, 500, d.pending_op, &d);
    CHECK(d.owner == 500 && d.nshares == 0 && !arow(&d, 500), "bound: the codes of no owner gone; the owner is not a row (its admin row goes)");
    roles_state(path, "member", code, 5, time(NULL) + 3600);
    npf_callee_refresh(&d);
    {
        npf_revoke rv = {.account = 78, .before = 1000, .owner = 1};
        d.ops.revoke(&node, &rv, &d);
        CHECK(d.nshares == 1 && d.owner == 77, "another account's revocation: the owner and the codes stay");
        rv.account = 77;
        d.ops.revoke(&node, &rv, &d);
        CHECK(d.nshares == 0 && d.owner == 0 && is_adm(&d, 500) && arow(&d, 501),
              "the owner's revocation: no owner, the codes gone, the others on the list stay");
    }
    roles_state(path, NULL, code, 5, time(NULL) + 3600);
    npf_callee_refresh(&d);
    d.damaged = 1;
    c = in_call(&node, NPF_AUTH_GRANT, 500, ka, 1);
    CHECK(!arow(&d, 500) && npf_callee_as(&d, c, NULL) == NPF_AS_NONE && !d.ops.password(&node, "K7Q2", &d)
              && npf_callee_share_new(&d, &one, 60, NULL, NULL) == -2, "safe mode: nobody is anyone, no code taken or made");
    npf_call_end(c, "test");
    CHECK(npf_callee_fresh(&d, "fresh-pw-123") == 0 && d.nshares == 0 && d.npaired == 0, "a fresh state: no codes");
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* The platform's grants (device-account.md 2.6 row 1): the owner's account
 * and the accounts on the list, a hosted client's for the owner only; an
 * owner reset cuts the old owner off at once and asks the platform
 * (owner_reset_pending), and so does a fresh state leaving safe mode. The
 * account's trust version: a newer one removes its older row, an older one
 * is refused. */
static void grants(const char *dir)
{
    static npf_callee d;
    static npf_node node;
    static const char st[] = "{\"password\":\"pw-123456\",\"owner\":\"77\",\"row_seq\":3,\"paired\":["
                             "{\"id\":1,\"account\":\"500\",\"gen\":2,\"added\":5,\"role\":\"admin\"},"
                             "{\"id\":2,\"account\":\"501\",\"gen\":2,\"added\":5,\"role\":\"member\",\"until\":4102444800},"
                             "{\"id\":3,\"account\":\"502\",\"gen\":2,\"added\":5,\"role\":\"member\",\"until\":1000}]}";
    npf_loop *loop = npf_loop_new();
    npf_identity iss;
    uint8_t nseed[32] = {3}, g[NPF_GRANT_MAX], caller[32] = {0x11};
    char path[256];
    uint64_t acct = 0;
    npf_grant gr;
    size_t gl;
    snprintf(path, sizeof path, "%s/owner-state.json", dir);
    npf_file_write(path, st, sizeof st - 1, 0600);
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, nseed, "default-pw-0") == 0
              && d.owner == 77 && d.npaired == 3, "grants: init");
    npf_callee_attach(&d, &node);
    issuer(&node, &iss);
#define GRANT(kind, account, gen, at) \
    (gl = cred_of(g, &iss, (kind), (account), (gen), caller, (at), (const uint8_t[16]){1}), acct = 0, \
     d.ops.grant_check(&node, g, gl, caller, &acct, &gr, &d))
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 77, 1, 0) == 0 && acct == 77, "the owner's grant taken");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, 0) == 0 && acct == 500 && gr.gen == 2, "an admin's grant taken");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 501, 2, 0) == 0 && acct == 501, "a member's grant taken");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 502, 2, 0) < 0 && d.npaired == 2 && !arow(&d, 502), "an expired member's refused, its row gone");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 555, 1, 0) < 0, "the grant of an account not on the list refused");
    CHECK(GRANT(NPF_GRANT_IDENT, 500, 2, 0) < 0 && GRANT(NPF_GRANT_VERIFY, 500, 2, 0) < 0,
          "an identity or a verification shown as a grant: admits nobody");
    CHECK(GRANT(NPF_GRANT_HOSTED, 77, 1, 0) == 0 && GRANT(NPF_GRANT_HOSTED, 500, 2, 0) < 0,
          "a hosted client's grant: the owner's only, not an admin's");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, (uint32_t)time(NULL) - 1000) < 0 && GRANT(NPF_GRANT_ACCOUNT, 500, 2, (uint32_t)time(NULL) + 400) < 0,
          "a grant expired over 5 minutes ago, or issued over 5 minutes ahead: refused");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, 0) == 0, "(a good one)");
    g[50] ^= 1;
    CHECK(d.ops.grant_check(&node, g, gl, caller, &acct, &gr, &d) < 0, "a grant changed after it was signed (its trust version): refused");
    {
        uint8_t other[32] = {0x12};
        gl = cred_of(g, &iss, NPF_GRANT_ACCOUNT, 500, 2, caller, 0, NULL);
        CHECK(d.ops.grant_check(&node, g, gl, other, &acct, &gr, &d) < 0, "a grant for another caller key: refused");
        d.number = 124;
        CHECK(d.ops.grant_check(&node, g, gl, caller, &acct, &gr, &d) < 0, "a grant for another device (123, shown to 124): refused");
        d.number = 123;
        CHECK(d.ops.grant_check(&node, g, gl, caller, &acct, &gr, &d) == 0, "(taken by the one it names)");
    }
    /* the trust version */
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 1, 0) < 0 && arow(&d, 500), "a grant of an older trust version than the row's: refused, the row stays");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 3, 0) < 0 && !arow(&d, 500),
          "a grant of a newer one (the account reset its trust since): the older row is removed, not admitted");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 77, 9, 0) == 0, "the owner has no row: its version is the platform's to say");
    /* the owner */
    CHECK(npf_callee_owner_reset(&d) == 0 && d.owner == 0 && d.owner_reset_pending && !d.owner_reset_asked,
          "an owner reset: pending, offline (asked once online)");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 77, 1, 0) < 0 && GRANT(NPF_GRANT_HOSTED, 77, 1, 0) < 0, "the old owner's grants refused after the reset");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 501, 2, 0) == 0, "a member's still taken: the list is the device's");
    d.hosted_trust = 0;
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 501, 2, 0) < 0, "hosted_trust off: no grant");
    d.hosted_trust = 1;
    d.owner_reset_pending = 0;
    d.damaged = 1;
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 501, 2, 0) < 0, "safe mode: no grant");
    CHECK(npf_callee_fresh(&d, "fresh-pw-123") == 0 && d.owner_reset_pending, "a fresh state: the platform asked to forget the owner");
#undef GRANT
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* A terminal's verification (device-account.md 2.1, 2.6 row 2, 11.4): the
 * password with the platform's verify credential, for the owner's or an
 * admin's account: the statement signed, a session that carries nothing,
 * the list unchanged */
static void verification(const char *dir)
{
    static npf_callee d;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    npf_identity iss, dev;
    uint8_t seed[32] = {5}, kt[32] = {0x21}, ch[16], g[NPF_GRANT_MAX];
    char path[256];
    const char *code = "K7Q2-ABCD-EFGH", *r;
    char s1[NPF_SHARE_SECRET];
    npf_call *c;
    size_t gl;
    int i;
    for (i = 0; i < 16; i++)
        ch[i] = (uint8_t)(0xa0 + i);
    snprintf(path, sizeof path, "%s/verify-state.json", dir);
    npf_share_parse(code, NULL, s1);
    roles_state(path, "member", code, 5, time(NULL) + 3600);    /* owner 77, admin 500, member 501 */
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw") == 0, "verify: init");
    npf_callee_attach(&d, &node);
    issuer(&node, &iss);
    npf_identity_from_seed(&dev, seed);
#define VERIFY(account, gen, codeval) \
    (gl = cred_of(g, &iss, NPF_GRANT_VERIFY, (account), (gen), kt, 0, ch), c = in_call(&node, NPF_AUTH_PAKE, 0, kt, 0), \
     d.ops.paired(&node, c, kt, (codeval), g, gl, &d))
    d.fails = 3;
    CHECK(!VERIFY(500, 1, NULL) && npf_call_inert(c) && c->statement_len == NPF_STATEMENT_LEN && d.npaired == 2 && d.fails == 0,
          "an admin's terminal with the password and the verify credential: a statement, the list unchanged");
    if (c->statement) {
        const uint8_t *st = c->statement;
        uint32_t t = npf_rd32(st + 69), now = (uint32_t)time(NULL);
        CHECK(st[0] == 1 && npf_rd64(st + 1) == 123 && npf_rd64(st + 9) == 500 && npf_rd32(st + 17) == 1
                  && memcmp(st + 21, kt, 32) == 0 && memcmp(st + 53, ch, 16) == 0 && t + 5 >= now && t <= now + 5,
              "the statement: version, device, account, trust version, the terminal's key, the challenge, the time");
        CHECK(npf_verify2(st + 73, dev.sign_pub, "npf-terminal-v1", 15, st, 73) == 0,
              "signed with the device's identity key under npf-terminal-v1");
        CHECK(npf_verify2(st + 73, dev.sign_pub, "npf-bind-v1", 11, st, 73) != 0 && npf_verify2(st + 73, iss.sign_pub, "npf-terminal-v1", 15, st, 73) != 0,
              "not under another domain, not by another key");
    }
    CHECK(npf_callee_as(&d, c, NULL) == NPF_AS_NONE && !npf_callee_admin_session(&d, c) && npf_call_account(c) == 500,
          "the verification's session is nobody's: no role, no admin rights, whatever its account is here");
    npf_call_end(c, "test");
    CHECK(!VERIFY(77, 7, NULL) && npf_call_inert(c) && npf_rd64(c->statement + 9) == 77 && npf_rd32(c->statement + 17) == 7,
          "the owner's terminal: a statement too, with the credential's trust version");
    npf_call_end(c, "test");
    CHECK((r = VERIFY(501, 1, NULL)) && strcmp(r, "forbidden") == 0 && !npf_call_inert(c) && !is_adm(&d, 501),
          "a member's terminal: forbidden, and not made an admin by the password");
    npf_call_end(c, "test");
    CHECK((r = VERIFY(555, 1, NULL)) && strcmp(r, "forbidden") == 0 && !arow(&d, 555), "an account not on the list: forbidden, no row");
    npf_call_end(c, "test");
    CHECK((r = VERIFY(500, 1, s1)) && strcmp(r, "forbidden") == 0 && !npf_call_inert(c) && d.shares[0].uses == 5,
          "a verify credential with a share code: forbidden, no use gone");
    npf_call_end(c, "test");
    CHECK((r = VERIFY(500, 2, NULL)) && strcmp(r, "forbidden") == 0 && !arow(&d, 500) && !npf_call_inert(c),
          "a verify credential of a newer trust version than the admin's row: the row is void, removed; no statement");
    npf_call_end(c, "test");
#undef VERIFY
    npf_identity_wipe(&dev);
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* The platform's revocations (device-account.md 2.3, 11.7): the account's,
 * one terminal's (by its key), a row's (by its number); and the sessions
 * that end with each */
static void revocations(const char *dir)
{
    static npf_callee d, again;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    npf_identity iss;
    uint8_t seed[32] = {6}, phone[32] = {0x31}, laptop[32] = {0x32}, other[32] = {0x33}, g[NPF_GRANT_MAX];
    char path[256];
    const char *code = "K7Q2-ABCD-EFGH";
    uint32_t now = (uint32_t)time(NULL), rid;
    uint64_t acct;
    npf_grant gr;
    npf_call *cp, *cl, *ct, *co, *cv;
    npf_revoke rv;
    size_t gl;
    int i;
    snprintf(path, sizeof path, "%s/revoke-state.json", dir);
    roles_state(path, "member", code, 5, time(NULL) + 3600);    /* owner 77, admin 500 (row 1), member 501 (row 2) */
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw") == 0, "revoke: init");
    npf_callee_attach(&d, &node);
    issuer(&node, &iss);
#define GRANT(account, key, at) \
    (gl = cred_of(g, &iss, NPF_GRANT_ACCOUNT, (account), 1, (key), (at), NULL), d.ops.grant_check(&node, g, gl, (key), &acct, &gr, &d))
#define OVER(c) (npf_call_state(c) == NPF_CALL_CLOSED)

    /* one terminal: its sessions end however admitted, its older credentials are refused;
     * the row and the account's other terminals stay */
    cp = in_call(&node, NPF_AUTH_GRANT, 500, phone, 1);         /* the phone's, by a grant */
    ct = in_call(&node, NPF_AUTH_PAKE, 500, phone, 1);          /* ... and by an assist code (temp) */
    ct->temp = 1;
    cl = in_call(&node, NPF_AUTH_GRANT, 500, laptop, 1);        /* the laptop's */
    co = in_call(&node, NPF_AUTH_GRANT, 501, other, 1);         /* another account's */
    cv = in_call(&node, NPF_AUTH_GRANT, 501, phone, 1);         /* another account's on the same key (never so: by key and account) */
    rv = (npf_revoke){.account = 500, .before = now + 1, .has_key = 1, .key = npf_fp(phone)};
    d.ops.revoke(&node, &rv, &d);
    CHECK(OVER(cp) && OVER(ct) && !OVER(cl) && !OVER(co) && !OVER(cv),
          "a terminal revoked: its sessions end (the assist code's too), the account's other terminal and the others go on");
    CHECK(arow(&d, 500) && arow(&d, 500)->id == 1 && d.nkey_revokes == 1 && d.nrevokes == 0, "its row stays; kept apart from the accounts' revocations");
    CHECK(GRANT(500, phone, now) < 0 && GRANT(500, laptop, now) == 0, "its credential issued before: refused; the other terminal's taken");
    CHECK(GRANT(500, phone, now + 2) == 0, "one issued after (the platform would not, unless it logged in again): taken");
    {
        uint8_t ig[NPF_GRANT_MAX];
        size_t il = cred_of(ig, &iss, NPF_GRANT_IDENT, 500, 1, phone, now, NULL);
        npf_call *x = in_call(&node, NPF_AUTH_PAKE, 0, phone, 0);
        const char *r = d.ops.paired(&node, x, phone, NULL, ig, il, &d);
        CHECK(r && strcmp(r, "forbidden") == 0, "its identity issued before: no pairing either");
        npf_call_end(x, "test");
    }
    CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && again.nkey_revokes == 1
              && again.key_revokes[0].account == 500 && again.key_revokes[0].key == npf_fp(phone)
              && again.key_revokes[0].before == now + 1, "a terminal's revocation is kept across a restart");
    npf_callee_free(&again);
    rv.before = now - 5;
    d.ops.revoke(&node, &rv, &d);
    CHECK(d.nkey_revokes == 1 && d.key_revokes[0].before == now + 1, "the same again, earlier: one record, the later time kept");
    /* ... dropped once no credential issued before it can be alive */
    d.key_revokes[0].before = (int64_t)now - NPF_GRANT_LIFE - 10;
    rv = (npf_revoke){.account = 501, .before = now, .has_key = 1, .key = npf_fp(other)};
    d.ops.revoke(&node, &rv, &d);
    CHECK(d.nkey_revokes == 1 && d.key_revokes[0].account == 501 && OVER(co) && !OVER(cv) && !OVER(cl),
          "a record older than a credential's life goes with the next one; that terminal's session ends");
    /* full: the account's every credential instead (more, never less) */
    for (i = 0; i < NPF_MAX_KEY_REVOKES; i++)
        d.key_revokes[i].account = 600 + (uint64_t)i, d.key_revokes[i].key = 1, d.key_revokes[i].before = now;
    d.nkey_revokes = NPF_MAX_KEY_REVOKES;
    rv = (npf_revoke){.account = 500, .before = now + 1, .has_key = 1, .key = npf_fp(phone)};
    d.ops.revoke(&node, &rv, &d);
    CHECK(d.nkey_revokes == NPF_MAX_KEY_REVOKES && d.nrevokes == 1 && d.revokes[0].account == 500 && OVER(cl) && arow(&d, 500)
              && GRANT(500, laptop, now) < 0 && GRANT(500, laptop, now + 2) == 0,
          "64 terminals' records: the account's revocation instead (all its sessions end, the row stays)");
    d.nkey_revokes = 0;
    d.nrevokes = 0;

    /* a row: removed only while it has that number; then the account's sessions end */
    cl = in_call(&node, NPF_AUTH_GRANT, 501, laptop, 1);
    cp = in_call(&node, NPF_AUTH_GRANT, 500, phone, 1);
    rv = (npf_revoke){.account = 501, .before = now + 1, .remove = 7};
    d.ops.revoke(&node, &rv, &d);
    CHECK(arow(&d, 501) && arow(&d, 501)->id == 2 && d.nrevokes == 0 && !OVER(cl) && !OVER(cv) && GRANT(501, laptop, now) == 0,
          "a removal of another row number (a row made since): nothing removed, no session ended, its grants still taken");
    rv.remove = 2;
    d.ops.revoke(&node, &rv, &d);
    CHECK(!arow(&d, 501) && d.npaired == 1 && d.nrevokes == 0 && OVER(cl) && OVER(cv) && !OVER(cp) && GRANT(501, laptop, now + 2) < 0,
          "a removal of its own number: the row gone, the account's sessions (every terminal) end, no grant taken "
          "(no row), no time kept");
    d.ops.revoke(&node, &rv, &d);
    CHECK(d.npaired == 1 && !OVER(cp), "the same again (sent until acknowledged): nothing more");
    /* ... granted again on the device meanwhile: a new number, the late removal passes it by */
    CHECK(!pair(&d, &node, &iss, laptop, NULL, NPF_GRANT_IDENT, 501, 1, NULL),
          "paired again with the password at once (an identity issued before the removal is as good as it was)");
    rid = arow(&d, 501) ? arow(&d, 501)->id : 0;
    CHECK(rid > 2 && is_adm(&d, 501), "... a new row number");
    rv = (npf_revoke){.account = 501, .before = now - 100, .remove = 2};
    d.ops.revoke(&node, &rv, &d);
    CHECK(arow(&d, 501) && arow(&d, 501)->id == rid, "the old number's removal, late: the new row stays");
    rv = (npf_revoke){.account = 700, .before = now, .remove = 1};
    d.ops.revoke(&node, &rv, &d);
    CHECK(arow(&d, 500) && d.npaired == 2, "a removal naming another account's row number: nothing (the account must match)");

    /* the account's: every credential issued before, every session; the row stays (the platform's list decides) */
    cl = in_call(&node, NPF_AUTH_GRANT, 500, laptop, 1);
    rv = (npf_revoke){.account = 500, .before = now + 1};
    d.ops.revoke(&node, &rv, &d);
    CHECK(OVER(cp) && OVER(cl) && arow(&d, 500) && GRANT(500, laptop, now) < 0 && GRANT(500, laptop, now + 2) == 0,
          "the account revoked: its sessions end, its credentials issued before are refused, later ones taken");
    d.damaged = 1;
    rv = (npf_revoke){.account = 501, .before = now + 1, .remove = rid};
    d.ops.revoke(&node, &rv, &d);
    d.damaged = 0;
    CHECK(arow(&d, 501), "safe mode: a revocation changes nothing (the platform sends it again)");
#undef GRANT
#undef OVER
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* Who may administer in a session, and who removes whom (device-account.md
 * 2.7, security.md D25): by the role of the session's account, a grant's
 * session too */
static void admin_rights(const char *dir)
{
    static npf_callee d;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    uint8_t seed[32] = {7}, k[32] = {0x51}, ma[32] = {0x41}, mm[32] = {0x42};
    char path[256], st[900], ea[NPF_B64_LEN(32)], em[NPF_B64_LEN(32)];
    int stl;
    npf_call *owner, *b, *c, *m, *temp, *hosted, *direct, *nobody, *mach, *machm;
    const npf_paired *row;
    snprintf(path, sizeof path, "%s/admin-state.json", dir);
    npf_b64url_encode(ma, 32, ea);
    npf_b64url_encode(mm, 32, em);
    stl = snprintf(st, sizeof st, "{\"password\":\"pw-123456\",\"owner\":\"77\",\"row_seq\":9,\"paired\":["
                   "{\"id\":1,\"account\":\"500\",\"gen\":1,\"added\":5,\"role\":\"admin\"},"
                   "{\"id\":2,\"account\":\"501\",\"gen\":1,\"added\":5,\"role\":\"admin\"},"
                   "{\"id\":3,\"account\":\"502\",\"gen\":1,\"added\":5,\"role\":\"member\"},"
                   "{\"id\":4,\"pub\":\"%s\",\"machine\":true,\"added\":5,\"role\":\"admin\"},"
                   "{\"id\":5,\"pub\":\"%s\",\"machine\":true,\"added\":5,\"role\":\"member\"}]}", ea, em);
    npf_file_write(path, st, (size_t)stl, 0600);
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0
              && d.npaired == 5, "rights: init");
    npf_callee_attach(&d, &node);
    d.machine_peers = 1;
    owner = in_call(&node, NPF_AUTH_GRANT, 77, k, 1);
    b = in_call(&node, NPF_AUTH_GRANT, 500, k, 1);
    c = in_call(&node, NPF_AUTH_PAKE, 501, k, 1);          /* (an admin's pairing session, with its identity) */
    m = in_call(&node, NPF_AUTH_GRANT, 502, k, 1);
    temp = in_call(&node, NPF_AUTH_PAKE, 503, k, 1);
    temp->temp = 1;
    hosted = in_call(&node, NPF_AUTH_GRANT, 77, k, 1);
    hosted->hosted_grant = 1;
    direct = in_call(&node, NPF_AUTH_DIRECT, 0, k, 1);
    nobody = in_call(&node, NPF_AUTH_GRANT, 555, k, 1);    /* (a row removed since: about to end) */
    mach = in_call(&node, NPF_AUTH_IK, 0, ma, 1);
    machm = in_call(&node, NPF_AUTH_IK, 0, mm, 1);
    CHECK(npf_callee_as(&d, owner, &row) == NPF_AS_OWNER && !row && npf_callee_admin_session(&d, owner),
          "the owner's grant session: the owner, no row, may administer");
    CHECK(npf_callee_as(&d, b, &row) == NPF_AS_ADMIN && row && row->id == 1 && npf_callee_admin_session(&d, b)
              && npf_callee_admin_session(&d, c), "an admin's session, by a grant or its pairing: may administer");
    CHECK(npf_callee_as(&d, m, &row) == NPF_AS_MEMBER && row && row->id == 3 && !npf_callee_admin_session(&d, m),
          "a member's session: its row, no administration");
    CHECK(npf_callee_as(&d, temp, &row) == NPF_AS_MEMBER && !row && !npf_callee_admin_session(&d, temp),
          "an assist code's session: a member of no row, no administration");
    CHECK(npf_callee_as(&d, hosted, NULL) == NPF_AS_NONE && npf_callee_as(&d, direct, NULL) == NPF_AS_NONE
              && !npf_callee_admin_session(&d, hosted) && !npf_callee_admin_session(&d, direct),
          "a hosted client's (the owner's account) and a direct session: nobody on the list, no administration");
    CHECK(!npf_callee_admin_session(&d, nobody), "an account with no row: no administration");
    CHECK(npf_callee_as(&d, mach, &row) == NPF_AS_ADMIN && row && row->id == 4 && npf_callee_as(&d, machm, &row) == NPF_AS_MEMBER
              && row && row->id == 5, "a configured peer's session: its key's row and role");
    d.machine_peers = 0;
    CHECK(npf_callee_as(&d, mach, &row) == NPF_AS_MEMBER && !row && !npf_callee_admin_session(&d, mach),
          "machine_peers off: a key's row gives nothing");
    d.machine_peers = 1;

    /* who removes whom: owner 77; admins 500 (row 1), 501 (row 2); member 502 (row 3); configured peers 4, 5 */
#define NO(call, id, why) (npf_callee_remove_refused(&d, (call), (id)) && strcmp(npf_callee_remove_refused(&d, (call), (id)), (why)) == 0)
    CHECK(!npf_callee_remove_refused(&d, b, 3) && !npf_callee_remove_refused(&d, owner, 3) && !npf_callee_remove_refused(&d, m, 3),
          "a member: removed by an admin, by the owner, by itself");
    CHECK(NO(b, 2, "forbidden") && !npf_callee_remove_refused(&d, owner, 2) && !npf_callee_remove_refused(&d, c, 2)
              && !npf_callee_remove_refused(&d, b, 1), "an admin: not by another admin; by the owner, by itself");
    CHECK(NO(m, 1, "forbidden") && NO(temp, 3, "forbidden") && NO(hosted, 3, "forbidden") && NO(direct, 3, "forbidden")
              && NO(nobody, 3, "forbidden"), "a member, an assist code's, a hosted or direct session, a stranger: remove nobody else");
    CHECK(NO(owner, 4, "forbidden") && NO(b, 5, "forbidden") && NO(mach, 5, "forbidden") && NO(mach, 3, "forbidden") == 0,
          "a configured peer: removed on the device itself only (not by the owner, an admin or an admin peer); "
          "an admin peer removes a member as an admin does");
    CHECK(NO(owner, 99, "not_found"), "no such row: not_found");
#undef NO
    /* binding: an admin's session where nobody owns it */
    CHECK(strcmp(npf_callee_bind_refused(&d, b), "conflict") == 0 && strcmp(npf_callee_bind_refused(&d, m), "forbidden") == 0,
          "an admin's bind with an owner is a conflict, a member's forbidden");
    d.owner = 0;
    CHECK(!npf_callee_bind_refused(&d, b) && !npf_callee_bind_refused(&d, c) && !npf_callee_bind_refused(&d, mach)
              && strcmp(npf_callee_bind_refused(&d, temp), "forbidden") == 0 && strcmp(npf_callee_bind_refused(&d, hosted), "forbidden") == 0,
          "no owner: an admin's session binds (a grant's too), an assist code's or a hosted client's does not");
    d.by_login = 1;
    CHECK(strcmp(npf_callee_bind_refused(&d, b), "by_login") == 0 && strcmp(npf_callee_bind_refused(&d, m), "forbidden") == 0,
          "by_login: an admin's bind is refused by_login, a member's forbidden as ever");
    d.by_login = 0;
    /* on the device itself: anyone */
    CHECK(npf_callee_unpair(&d, 99) == -1 && npf_callee_unpair(&d, 2) == 0 && !arow(&d, 501) && npf_callee_unpair(&d, 4) == 0
              && !npf_callee_key_row(&d, ma) && d.npaired == 3, "on the device: an admin and a configured peer removed by their numbers");
    CHECK(npf_callee_member_set(&d, 3, NULL, 0, 2000000000, "Ann") == 0 && arow(&d, 502)->until == 2000000000
              && strcmp(arow(&d, 502)->label, "Ann") == 0 && npf_callee_member_set(&d, 1, NULL, 0, 2000000000, NULL) == -3
              && npf_callee_member_set(&d, 1, NULL, 0, -1, "Bo") == 0 && npf_callee_member_set(&d, 99, NULL, 0, -1, "x") == -1,
          "a member's expiry and label by its row; an admin: a label only; no such row");
    CHECK(npf_callee_unpair(&d, 0) == 0 && d.npaired == 0 && d.row_seq == 9, "everyone removed; the numbers are not used again");
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* Machine to machine (device-account.md 2.6): a key alone pairs and calls
 * only while machine_peers is on; rows of before the list held accounts are
 * void */
static int ended;
static void count_ended(npf_node *n, npf_call *c, int state, const char *why, void *arg)
{
    (void)n, (void)c, (void)why, (void)arg;
    ended += state == NPF_CALL_CLOSED;
}

static void machine_peers(const char *dir)
{
    static const npf_node_hooks hooks = {.on_call_state = count_ended};
    static npf_callee d, again;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    npf_identity iss;
    uint8_t seed[32] = {8}, ka[32] = {1}, kb[32] = {2}, kold[32];
    char path[256], e[NPF_B64_LEN(32)], b[700], *f = NULL;
    uint32_t krow = 0;
    const char *code = "K7Q2-ABCD-EFGH", *r;
    char s1[NPF_SHARE_SECRET];
    npf_call *c;
    int n;
    snprintf(path, sizeof path, "%s/machine-state.json", dir);
    npf_share_parse(code, NULL, s1);
    memset(kold, 7, 32);
    npf_b64url_encode(kold, 32, e);
    /* an earlier version's rows: by key, with a role or none; a key's row without the mark; one with */
    n = snprintf(b, sizeof b, "{\"password\":\"pw-123456\",\"owner\":\"77\",\"paired\":[{\"pub\":\"%s\",\"added\":1},"
                              "{\"pub\":\"%s\",\"added\":1,\"role\":\"member\"},{\"id\":3,\"pub\":\"%s\",\"added\":1,\"machine\":false},"
                              "{\"account\":\"0\",\"role\":\"admin\"},{\"role\":\"admin\",\"machine\":true},"
                              "{\"id\":6,\"pub\":\"%s\",\"added\":2,\"machine\":true,\"role\":\"admin\"}],"
                              "\"shares\":[{\"id\":\"K7Q2\",\"secret\":\"%s\",\"uses\":5,\"expires\":%lld}]}",
                 e, e, e, e, s1, (long long)time(NULL) + 3600);
    npf_file_write(path, b, (size_t)n, 0600);
    CHECK(loop && offline_node(&node, loop, &hooks, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0
              && !d.damaged && d.npaired == 1 && d.paired[0].id == 6 && npf_callee_key_row(&d, kold),
          "rows by key without the mark (an earlier version's), or of nobody: removed at the start; the marked one kept");
    CHECK(npf_file_read(path, &f) > 0 && !strstr(f, "\"machine\":false") && strstr(f, "\"machine\":true") && strstr(f, "\"id\":6"),
          "and the file written without them");
    free(f);
    npf_callee_attach(&d, &node);
    issuer(&node, &iss);

    /* off (the default): its rows out of use, no key pairs */
    CHECK(!d.machine_peers && !d.ops.machine(&node, &d), "off by default");
    CHECK((r = d.ops.authorized(&node, kold, &d)) && strcmp(r, "need_account") == 0, "off: a key's session is refused need_account, its row or not");
    CHECK((r = pair(&d, &node, &iss, ka, NULL, 0, 0, 0, NULL)) && strcmp(r, "need_account") == 0 && d.npaired == 1,
          "off: the password without an identity pairs nobody (need_account)");
    CHECK((r = pair(&d, &node, &iss, ka, s1, 0, 0, 0, NULL)) && strcmp(r, "need_account") == 0 && d.shares[0].uses == 5,
          "off: nor does a share code, no use gone");
    CHECK(npf_callee_key_row(&d, kold), "its rows stay (out of use, not deleted)");

    /* on */
    d.machine_peers = 1;
    CHECK(d.ops.machine(&node, &d) && !d.ops.authorized(&node, kold, &d), "on: a marked row's key is let in");
    CHECK((r = d.ops.authorized(&node, ka, &d)) && strcmp(r, "unauthorized") == 0, "on: a key with no row: unauthorized");
    CHECK(!pair(&d, &node, &iss, ka, NULL, 0, 0, 0, &c) && npf_callee_key_row(&d, ka) && npf_callee_row_admin(npf_callee_key_row(&d, ka))
              && !npf_callee_key_row(&d, ka)->account && (krow = npf_callee_key_row(&d, ka)->id) > 6 && !npf_call_account(c)
              && npf_callee_as(&d, c, NULL) == NPF_AS_ADMIN, "on: the password without an identity: the key's row, an admin");
    npf_call_end(c, "test");
    CHECK(!pair(&d, &node, &iss, kb, s1, 0, 0, 0, NULL) && npf_callee_key_row(&d, kb) && !npf_callee_row_admin(npf_callee_key_row(&d, kb)),
          "on: a share code without an identity: the key's row, a member");
    CHECK(!d.ops.authorized(&node, ka, &d) && !d.ops.authorized(&node, kb, &d), "their keys are let in from then on");
    CHECK(npf_callee_init(&again, path, 123, seed, "default-pw-0") == 0 && again.npaired == 3 && npf_callee_key_row(&again, ka)
              && npf_callee_key_row(&again, ka)->id == krow, "the keys' rows are kept, marked, across a restart");
    npf_callee_free(&again);
    /* an account's row is not a key's: the same person's terminal has no way in by its key */
    CHECK(!pair(&d, &node, &iss, kb, NULL, NPF_GRANT_IDENT, 500, 1, NULL) && is_adm(&d, 500) && npf_callee_key_row(&d, kb)
              && !npf_callee_row_admin(npf_callee_key_row(&d, kb)), "the same key with an identity: the account's row, the key's as it was");
    d.machine_peers = 0;
    c = in_call(&node, NPF_AUTH_IK, 0, ka, 1);
    CHECK(c != NULL, "a session");
    ended = 0;
    npf_callee_changed(&d);
    LOOP_UNTIL(loop, ended, 200);
    CHECK(ended == 1 && npf_callee_key_row(&d, ka), "turned off: a key's session ends, its row stays");
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* by_login: the owner only from the login */
static void by_login(const char *dir)
{
    static npf_callee d, again;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    char path[256];
    uint8_t seed[32] = {4};
    const char *code = "K7Q2-ABCD-EFGH";
    snprintf(path, sizeof path, "%s/login-state.json", dir);
    roles_state(path, "member", code, 5, time(NULL) + 3600);    /* owner 77, admin 500, member 501, a share code */
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw") == 0
              && d.owner == 77, "by_login: init");
    npf_callee_attach(&d, &node);
    npf_timer_cancel(loop, d.t_watch);
    d.t_watch = NULL;

    /* without the switch: a device bound with its password */
    npf_callee_owner_is(&d, 80, 0);
    CHECK(d.owner == 77 && d.nshares == 1, "not by_login: the platform's word of the owner is not taken");

    /* with it */
    d.by_login = 1;
    npf_callee_owner_is(&d, 77, 0);
    CHECK(d.owner == 77 && d.nshares == 1, "the owner the platform names is the one here: nothing changes");
    npf_callee_owner_is(&d, 80, 0);
    CHECK(d.owner == 80 && d.nshares == 0 && d.npaired == 2, "another account logged in: the owner, the codes of the one before gone, the list stays");
    CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && again.owner == 80, "and saved");
    npf_callee_free(&again);
    npf_callee_owner_is(&d, 501, 0);
    CHECK(d.owner == 501 && !arow(&d, 501) && d.npaired == 1, "a member logs in on it: the owner, its row gone (the owner is not a row)");
    npf_callee_owner_is(&d, 0, 0);
    CHECK(d.owner == 0 && is_adm(&d, 500), "the platform names no owner: none here, the list stays");
    npf_callee_owner_is(&d, 81, 0);
    CHECK(d.owner == 81 && npf_callee_owner_reset(&d) == 0 && d.owner == 0 && d.owner_reset_pending, "an owner, then its reset (a logout offline)");
    npf_callee_owner_is(&d, 81, 0);
    CHECK(d.owner == 0, "the reset unanswered: the platform still names the one being forgotten, not taken");
    npf_callee_owner_is(&d, 81, 1);
    CHECK(d.owner == 81 && !d.owner_reset_pending, "a session its login brought since: the reset is void, the account is the owner");
    npf_callee_owner_is(&d, 0, 0);
    d.owner_reset_pending = 0;
    d.damaged = 1;
    npf_callee_owner_is(&d, 81, 0);
    CHECK(d.owner == 0, "safe mode: no owner taken");
    d.damaged = 0;
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* a role that is not "admin" is a member's (lib-core audit 3) */
static void role_values(const char *dir)
{
    static npf_callee d;
    static const char *const roles[] = {"\"member\"", "\"Member\"", "\"moderator\"", "\"memb\\u0001er\"",
                                        "null", "1", "[\"admin\"]", "\"\"", "\"administrator\"", "{}"};
    char path[256], b[300];
    uint8_t seed[32] = {1};
    size_t i;
    int n;
    snprintf(path, sizeof path, "%s/role-state.json", dir);
    for (i = 0; i < sizeof roles / sizeof roles[0]; i++) {
        n = snprintf(b, sizeof b, "{\"password\":\"pw-123456\",\"paired\":[{\"id\":1,\"account\":\"500\",\"added\":1,\"role\":%s}]}",
                     roles[i]);
        npf_file_write(path, b, (size_t)n, 0600);
        CHECK(npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0 && !d.damaged
                  && (d.npaired == 0 || !is_adm(&d, 500)), "role %s: not an admin", roles[i]);
    }
    n = snprintf(b, sizeof b, "{\"password\":\"pw-123456\",\"paired\":[{\"id\":1,\"account\":\"500\",\"added\":1}]}");
    npf_file_write(path, b, (size_t)n, 0600);
    CHECK(npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0 && d.npaired == 1 && !is_adm(&d, 500),
          "no role: a member (nothing is an admin by default)");
    n = snprintf(b, sizeof b, "{\"password\":\"pw-123456\",\"paired\":[{\"account\":\"500\",\"added\":1,\"role\":\"admin\"},"
                              "{\"account\":\"501\",\"added\":1,\"role\":\"admin\"}]}");
    npf_file_write(path, b, (size_t)n, 0600);
    CHECK(npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0 && d.npaired == 2 && d.paired[0].id && d.paired[1].id
              && d.paired[0].id != d.paired[1].id, "rows without a number get one each");
}

/* an existing state.json without a usable password (a key mistyped, null,
 * "", a number) is damaged, not a first run: never the default password
 * with the pairings kept (lib-core audit 4); its copy when that has one */
static void password_damaged(const char *dir)
{
    static npf_callee d;
    static const char *const pws[] = {"\"passwore\":\"changed-pw-1\"", "\"password\":null", "\"password\":\"\"",
                                      "\"password\":12345678", "\"password\":[\"changed-pw-1\"]"};
    char path[256], bak[300], b[300];
    uint8_t seed[32] = {1};
    size_t i;
    int n;
    snprintf(path, sizeof path, "%s/pw-state.json", dir);
    snprintf(bak, sizeof bak, "%s.bak", path);
    for (i = 0; i < sizeof pws / sizeof pws[0]; i++) {
        n = snprintf(b, sizeof b, "{%s,\"paired\":[],\"owner\":\"77\"}", pws[i]);
        npf_file_write(path, b, (size_t)n, 0600);
        remove(bak);
        CHECK(npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0 && d.damaged && !d.password[0],
              "%s: safe mode, not the default password", pws[i]);
        write_pw(bak, "copy-pw-123");
        CHECK(npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0 && !d.damaged
                  && strcmp(d.password, "copy-pw-123") == 0, "%s: its copy taken", pws[i]);
    }
}

int test_callee(void)
{
    static npf_callee d;
    char dir[] = "/tmp/npf-callee-XXXXXX", path[256], pw[64], seedp[256], tmp[300], target[300];
    uint8_t seed[32] = {1};
    if (!mkdtemp(dir)) {
        CHECK(0, "temp dir");
        return fails;
    }
    snprintf(path, sizeof path, "%s/state.json", dir);
    CHECK(npf_callee_init(&d, path, 123, seed, "default-pw") == 0, "init");
    CHECK(npf_callee_password_set(&d, "daemon-pw-1") == 0, "the daemon's password saved");

    /* another process sets a password of the same length in the same second */
    write_pw(path, "local-pw-22");
    /* the daemon changes the state (here: an owner reset; in the field a
     * failed pairing, a login's certificate ...) before its 5 s watch */
    CHECK(npf_callee_owner_reset(&d) == 0, "a change by the daemon");
    CHECK(file_pw(path, pw, sizeof pw) == 0 && strcmp(pw, "local-pw-22") == 0,
          "the local password survives the daemon's save (%s)", pw);
    CHECK(strcmp(d.password, "local-pw-22") == 0, "and is in force (%s)", d.password);

    /* a file that does not parse, read on a reload: the state stays */
    npf_file_write(path, "{not json", 9, 0600);
    CHECK(npf_callee_unpair(&d, 99) == -1, "a command reads it (nothing to unpair)");
    CHECK(strcmp(d.password, "local-pw-22") == 0, "the state in force kept (%s)", d.password);
    {
        /* at the start: its copy (state.json.bak, written after each save)
         * is taken, and the file written again from it (R2 M7) */
        static npf_callee first;
        char bak[300], out[2048];
        snprintf(bak, sizeof bak, "%s.bak", path);
        CHECK(file_pw(bak, pw, sizeof pw) == 0 && strcmp(pw, "local-pw-22") == 0, "the copy has the last save (%s)", pw);
        CHECK(npf_callee_init(&first, path, 123, seed, "default-pw") == 0 && !first.damaged
              && strcmp(first.password, "local-pw-22") == 0, "a corrupt file at startup: its copy taken (%s)",
              first.password);
        CHECK(file_pw(path, pw, sizeof pw) == 0 && strcmp(pw, "local-pw-22") == 0, "and the file written again");

        /* both unusable: safe mode, never the default authorization */
        npf_file_write(path, "{not json", 9, 0600);
        npf_file_write(bak, "{neither", 8, 0600);
        CHECK(npf_callee_init(&first, path, 123, seed, "default-pw") == 0 && first.damaged,
              "both corrupt at startup: safe mode, the start goes on");
        CHECK(!first.password[0] && first.npaired == 0, "no default password in force");
        CHECK(npf_callee_password_set(&first, "another-pw-1") == -2, "a password alone is not saved over it");
        CHECK(npf_callee_unpair(&first, 0) == -2 && npf_callee_owner_reset(&first) == -2,
              "unpair and the owner reset refused (damaged)");
        {
            char *t = NULL;
            CHECK(npf_file_read(path, &t) == 9, "the damaged file left for its repair");
            free(t);
        }
        npf_callee_refresh(&first);
        CHECK(first.damaged, "still damaged when the file did not change");
        CHECK(npf_callee_fresh(&first, "short") == -1 && first.damaged, "a fresh state needs a password of 8 or more");
        CHECK(npf_callee_fresh(&first, "fresh-pw-123") == 0 && !first.damaged && first.npaired == 0,
              "npf_callee_fresh (passwd NEW --clear): a fresh state");
        CHECK(file_pw(path, pw, sizeof pw) == 0 && strcmp(pw, "fresh-pw-123") == 0
              && file_pw(bak, out, sizeof out) == 0 && strcmp(out, "fresh-pw-123") == 0, "written with its copy");

        /* both unusable again, then the file repaired by hand: taken at the next look */
        npf_file_write(path, "{not json", 9, 0600);
        npf_file_write(bak, "{neither", 8, 0600);
        CHECK(npf_callee_init(&first, path, 123, seed, "default-pw") == 0 && first.damaged, "safe mode again");
        write_pw(path, "repaired-pw1");
        npf_callee_refresh(&first);
        CHECK(!first.damaged && strcmp(first.password, "repaired-pw1") == 0, "a repaired file ends safe mode (%s)",
              first.password);
    }

    /* a write that fails: in force, unsaved until a later save (npf_save) */
    chmod(dir, 0500);
    if (access(dir, W_OK) != 0) {
        CHECK(npf_callee_password_set(&d, "unsaved-pw-1") == -2 && d.unsaved && !strcmp(d.password, "unsaved-pw-1"),
              "the state cannot be written: in force, unsaved");
        chmod(dir, 0700);
        CHECK(npf_callee_save(&d) == 0 && !d.unsaved && file_pw(path, pw, sizeof pw) == 0
              && strcmp(pw, "unsaved-pw-1") == 0, "a later save writes it (%s)", pw);
    }
    chmod(dir, 0700);

    /* the identity seed: unreadable now, not replaced */
    snprintf(seedp, sizeof seedp, "%s/identity", dir);
    CHECK(npf_seed_file(seedp, seed, 1) == 0, "a seed made");
    if (geteuid() != 0) {
        uint8_t again[32];
        char *before, *after;
        long nb = npf_file_read(seedp, &before), na;
        chmod(seedp, 0);
        CHECK(npf_seed_file(seedp, again, 1) < 0, "an unreadable seed file is an error");
        chmod(seedp, 0600);
        na = npf_file_read(seedp, &after);
        CHECK(nb > 0 && na == nb && memcmp(before, after, (size_t)nb) == 0, "and stays as it was");
        free(before);
        free(after);
    }

    /* a symlink where the tmp file goes: removed, not written through */
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    snprintf(target, sizeof target, "%s/elsewhere", dir);
    npf_file_write(target, "keep", 4, 0644);
    unlink(tmp);
    CHECK(symlink(target, tmp) == 0, "symlink");
    write_pw(path, "after-link1");
    {
        char *s;
        long n = npf_file_read(target, &s);
        CHECK(n == 4 && memcmp(s, "keep", 4) == 0, "the link's target untouched");
        if (n >= 0)
            free(s);
    }
    CHECK(file_pw(path, pw, sizeof pw) == 0 && strcmp(pw, "after-link1") == 0, "the file written (%s)", pw);

    roles_shares(dir);
    grants(dir);
    verification(dir);
    revocations(dir);
    admin_rights(dir);
    machine_peers(dir);
    by_login(dir);
    role_values(dir);
    password_damaged(dir);
    rm_dir(dir);
    return fails;
}
