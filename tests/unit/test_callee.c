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
 *   hosted client's for the owner only; the terminal's tcert checked with
 *   the account key held here, advanced along the platform's succession
 *   entries only; the account's trust version (a newer one removes the
 *   row or the owner); the session's source fixed at admission;
 * - a pairing waits for its account key (account_key in the tunnel, 10 s):
 *   checked with the key held here for an account with a record, an
 *   identity naming another key refused with nothing changed; an assist
 *   code at once, its scope alone; an owner of before the keys filled at
 *   its first pairing by the password only;
 * - the platform's revocations: an account's, one terminal's, a row's, and
 *   the share codes made under the authorizations they void;
 * - who administers in a session and who removes whom, by role;
 * - machine to machine: a key alone pairs and calls only while
 *   machine_peers is on; the rows by key of an earlier version are removed
 *   at the start;
 * - the owner: a device its user logs in on (by_login) takes only the
 *   account logged in on it (with the share codes of the one before gone;
 *   not while an owner reset is unanswered, but for the account of a
 *   session the login brought since; not in safe mode), its key the
 *   terminal's; an embedded one only an account it signed a bind statement
 *   for (kept across a restart, void with its row), the row's key as it is
 *   then; anyone else refused with owner_reset{account, op};
 * - a share code's issuer: the session's authorization;
 * - the commit point (docs/design/state-commit.md): a change that gives,
 *   refused because the state would not fit its file or cannot be written,
 *   leaves the state in memory and the file as they were, nobody told; a
 *   change that takes is in force at once and written as soon as it can
 *   be (within 5 s of the file being writable again). */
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
#include "../../src/proto/sig_int.h"
#include "test.h"

/* the state a test made in memory, written: as what took effect and waits
 * for its write (nothing else writes the file from outside callee.c) */
static int state_write(npf_callee *d)
{
    d->unsaved = 1;
    return npf_callee_flush(d);
}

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

/* account's key at generation kgen (the tests': made from the two) */
static void akey(uint64_t account, uint32_t kgen, npf_identity *id)
{
    uint8_t s[32] = {0xa5};
    npf_le64(s + 1, account);
    npf_le32(s + 9, kgen);
    npf_identity_from_seed(id, s);
}

/* its public key, base64 (a rotating buffer: a few in one printf) */
static const char *apk64(uint64_t account, uint32_t kgen)
{
    static char b[4][NPF_B64_LEN(32) + 1];
    static int i;
    npf_identity id;
    char *o = b[i++ & 3];
    akey(account, kgen, &id);
    o[npf_b64url_encode(id.sign_pub, 32, o)] = 0;
    return o;
}

/* a row's or the owner's key in state.json: generation 1 of the account */
static const char *K(uint64_t account)
{
    static char b[4][100];
    static int i;
    char *o = b[i++ & 3];
    snprintf(o, 100, "\"kgen\":1,\"apk\":\"%s\"", apk64(account, 1));
    return o;
}

static const char *OWNER_K(uint64_t account)
{
    static char b[140];
    snprintf(b, sizeof b, "\"owner_gen\":1,\"owner_kgen\":1,\"owner_apk\":\"%s\"", apk64(account, 1));
    return b;
}

/* a state with the admin rows of accounts 500 (row 1) and, role given, 501
 * (row 2), owner 77, each with its key of generation 1, and the share code */
static void roles_state(const char *path, const char *role2, const char *code, int64_t uses, int64_t expires)
{
    char b[1200], id[8], sec[NPF_SHARE_SECRET], r2[300] = "";
    int n;
    npf_share_parse(code, id, sec);
    if (role2)
        snprintf(r2, sizeof r2, ",{\"id\":2,\"account\":\"501\",\"gen\":1,\"added\":6,\"role\":\"%s\",%s}", role2, K(501));
    n = snprintf(b, sizeof b, "{\"password\":\"the-pw-123\",\"owner\":\"77\",%s,\"row_seq\":2,"
                              "\"paired\":[{\"id\":1,\"account\":\"500\",\"gen\":1,\"added\":5,\"role\":\"admin\",%s}%s],"
                              "\"shares\":[{\"id\":\"%s\",\"secret\":\"%s\",\"uses\":%lld,\"expires\":%lld}]}",
                 OWNER_K(77), K(500), r2, id, sec, (long long)uses, (long long)expires);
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

/* the account key a credential names: generation cred_kgen, its key
 * cred_apk (NULL: the account's of that generation) */
static uint32_t cred_kgen = 1;
static const uint8_t *cred_apk;
static uint32_t cred_life = NPF_GRANT_TTL;  /* its life (s): the platform's */

/* a credential (device-account.md 11.1, 0.12) of kind for caller to callee
 * 123, of account at trust version gen with the account key above, issued
 * at (0: now), signed by iss; its length */
static size_t cred_of(uint8_t g[NPF_GRANT_MAX], const npf_identity *iss, int kind, uint64_t account, uint32_t gen,
                      const uint8_t caller[32], uint32_t at)
{
    static const char *const dom[] = {NULL, "npf-grant-v1", "npf-grant-hosted-v1", "npf-grant-ident-v1"};
    size_t k = kind == NPF_GRANT_ACCOUNT || kind == NPF_GRANT_IDENT ? 36 : 0, p = 64 + k;
    if (!at)
        at = (uint32_t)time(NULL);
    memset(g, 0, NPF_GRANT_MAX);
    g[0] = 2, g[1] = (uint8_t)kind;
    npf_le64(g + 2, 123);
    memcpy(g + 10, caller, 32);
    npf_le64(g + 42, account);
    le32(g + 50, gen);
    if (k) {
        npf_identity a;
        akey(account, cred_kgen, &a);
        le32(g + 54, cred_kgen);
        memcpy(g + 58, cred_apk ? cred_apk : a.sign_pub, 32);
    }
    le32(g + 54 + k, at);
    le32(g + 58 + k, at + cred_life);
    le32(g + p, (uint32_t)npf_fp(iss->sign_pub));
    p += 4;
    npf_sign2(g + p, iss->sign_sk, dom[kind], strlen(dom[kind]), g, p);
    return p + 64;
}

/* the terminal credential of the key pub for account at gen, signed by its
 * key of generation kgen (by: another account's key, 0 none) */
static void tcert_of(uint8_t t[NPF_ACCT_CRED_LEN], uint64_t account, uint32_t gen, uint32_t kgen, const uint8_t pub[32],
                     uint64_t by)
{
    npf_acct_cred c = {.account = account, .gen = gen, .kgen = kgen};
    npf_identity a;
    memcpy(c.key, pub, 32);
    akey(by ? by : account, kgen, &a);
    npf_acct_cred_sign(t, NPF_TCERT, &c, a.sign_sk);
}

/* the succession entry to account's key of kgen, signed by the one before
 * (by: another account's key, 0 none) */
static void succ_of(uint8_t t[NPF_ACCT_CRED_LEN], uint64_t account, uint32_t gen, uint32_t kgen, uint64_t by)
{
    npf_acct_cred c = {.account = account, .gen = gen, .kgen = kgen};
    npf_identity a, b;
    akey(account, kgen, &a);
    memcpy(c.key, a.sign_pub, 32);
    akey(by ? by : account, kgen - 1, &b);
    npf_acct_cred_sign(t, NPF_SUCC, &c, b.sign_sk);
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

/* ... with the source its admission fixes (the owner, the account's row) */
static npf_call *in_as(const npf_callee *d, npf_node *n, int auth, uint64_t account, const uint8_t pub[32])
{
    npf_call *c = in_call(n, auth, account, pub, 1);
    const npf_paired *p = npf_callee_account_row(d, account);
    if (c && account && account == d->owner)
        npf_call_source_set(c, NPF_SRC_OWNER, 0);
    else if (c && p)
        npf_call_source_set(c, NPF_SRC_ROW, p->id);
    return c;
}

/* ... its credential issued at (not the clock now: a slow run must not move it past a revocation's time) */
static npf_call *in_at(const npf_callee *d, npf_node *n, uint32_t at, int auth, uint64_t account, const uint8_t pub[32])
{
    npf_call *c = in_as(d, n, auth, account, pub);
    if (c)
        npf_call_account_set(c, account, at);
    return c;
}

/* a grant's session: the credential g for the key pub with the terminal's
 * tcert of account at gen (the generation cred_kgen), and nsucc succession
 * entries; the grant check's answer, *keep the session (else ended) */
static int grant_in(npf_callee *d, npf_node *n, const uint8_t *g, size_t gl, const uint8_t pub[32], uint64_t account,
                    uint32_t gen, const uint8_t *succ, int nsucc, uint64_t *acct, npf_grant *gr, npf_call **keep)
{
    npf_call *c = in_call(n, NPF_AUTH_GRANT, 0, pub, 0);
    int r;
    if (!c)
        return -9;
    tcert_of(c->tcert, account, gen, cred_kgen, pub, 0);
    c->tcert_len = NPF_ACCT_CRED_LEN;
    if (nsucc && (c->succ = malloc((size_t)nsucc * NPF_ACCT_CRED_LEN))) {
        memcpy(c->succ, succ, (size_t)nsucc * NPF_ACCT_CRED_LEN);
        c->nsucc = nsucc;
    }
    *acct = 0;
    r = d->ops.grant_check(n, c, g, gl, pub, acct, gr, d);
    if (r == 0)
        npf_call_account_set(c, *acct, gr->issued);
    if (keep)
        *keep = c;
    else
        npf_call_end(c, "test");
    return r;
}

/* why the last session ended (the node's hook) */
static char end_why[32];
static void why_ended(npf_node *n, npf_call *c, int state, const char *why, void *arg)
{
    (void)n, (void)c, (void)arg;
    if (state == NPF_CALL_CLOSED)
        snprintf(end_why, sizeof end_why, "%s", why ? why : "");
}

/* account_key{apk, tcert} in session c (device-account.md 0.5): the key of
 * account's generation kgen (apk_of: another account's key, 0 none), its
 * tcert for the session's key at gen signed by the key of account by (0:
 * account itself); the session's end reason, NULL still open */
static const char *key_in(npf_callee *d, npf_node *n, npf_call *c, uint64_t account, uint32_t gen, uint32_t kgen,
                          uint64_t apk_of, uint64_t by)
{
    uint8_t t[NPF_ACCT_CRED_LEN];
    char ts[NPF_B64_LEN(NPF_ACCT_CRED_LEN) + 1], msg[400];
    npf_node_hooks old = n->hooks;
    npf_jtok tok[32];
    npf_json j;
    int l;
    tcert_of(t, account, gen, kgen, npf_call_peer_pub(c), by);
    ts[npf_b64url_encode(t, sizeof t, ts)] = 0;
    l = snprintf(msg, sizeof msg, "{\"v\":1,\"type\":\"account_key\",\"id\":\"k1\",\"data\":{\"apk\":\"%s\",\"tcert\":\"%s\"}}",
                 apk64(apk_of ? apk_of : account, kgen), ts);
    end_why[0] = 0;
    n->hooks.on_call_state = why_ended;
    if (npf_json_parse(&j, msg, (size_t)l, tok, 32) == 0)
        npf_callee_control(n, c, &j, d);
    n->hooks = old;
    return npf_call_state(c) == NPF_CALL_CLOSED ? end_why : NULL;
}

/* a pairing of the key pub by the password (code NULL) or a share code's
 * secret, showing the credential of kind for account at gen (kind 0: none),
 * then its account key (that account's own, pair_key_of: another's) when it
 * waits for it: the callee's answer (NULL: paired); *out the session (ended
 * by the test) */
static uint32_t pair_at;                /* its credential's time of issue (0: now) */
static uint64_t pair_key_of;

static const char *pair(npf_callee *d, npf_node *n, const npf_identity *iss, const uint8_t pub[32], const char *code,
                        int kind, uint64_t account, uint32_t gen, npf_call **out)
{
    uint8_t g[NPF_GRANT_MAX];
    size_t gl = kind ? cred_of(g, iss, kind, account, gen, pub, pair_at) : 0;
    npf_call *c = in_call(n, NPF_AUTH_PAKE, 0, pub, 0);
    const char *r = c ? d->ops.paired(n, c, pub, code, kind ? g : NULL, gl, d) : "error";
    if (!r && c && npf_call_pending(c))
        r = key_in(d, n, c, account, gen, cred_kgen, pair_key_of, pair_key_of);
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
              && npf_callee_account_row(&again, 501)->id == rid && again.row_seq == d.row_seq
              && npf_callee_account_row(&again, 502)->kgen == 1 && again.owner_kgen == 1
              && memcmp(npf_callee_account_row(&again, 502)->apk, arow(&d, 502)->apk, 32) == 0,
          "the rows, their numbers, roles and account keys read again after a restart");
    npf_callee_free(&again);

    /* a credential that is not this pairing's */
    {
        uint8_t g[NPF_GRANT_MAX], other[32] = {0x77};
        size_t gl = cred_of(g, &iss, NPF_GRANT_ACCOUNT, 503, 1, kc, 0);
        npf_call *x = in_call(&node, NPF_AUTH_PAKE, 0, kc, 0);
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "an account's grant shown as an identity: forbidden");
        gl = cred_of(g, &iss, NPF_GRANT_IDENT, 503, 1, other, 0);
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "an identity of another key: forbidden");
        gl = cred_of(g, &iss, NPF_GRANT_IDENT, 503, 1, kc, (uint32_t)time(NULL) - 2000);
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "an identity that expired: forbidden");
        gl = cred_of(g, &iss, NPF_GRANT_IDENT, 503, 1, kc, 0);
        g[gl - 1] ^= 1;
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "an identity not signed by the platform: forbidden");
        d.hosted_trust = 0;
        gl = cred_of(g, &iss, NPF_GRANT_IDENT, 503, 1, kc, 0);
        CHECK((r = d.ops.paired(&node, x, kc, NULL, g, gl, &d)) && strcmp(r, "forbidden") == 0 && !arow(&d, 503),
              "hosted_trust off: no credential of the platform counts");
        d.hosted_trust = 1;
        npf_call_end(x, "test");
    }

    /* a member's other code joins its row (the later expiry, never if either
     * is); an expired member's row is a new one; a temp one is the session's */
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
        CHECK(!pair(&d, &node, &iss, kb, s1, NPF_GRANT_IDENT, 510, 1, NULL) && arow(&d, 510)->id == rid
                  && !arow(&d, 510)->until && d.shares[0].uses == 6, "a code of an expiry, the member's never: joined, never");
        ((npf_paired *)arow(&d, 510))->until = time(NULL) - 1;
        CHECK(!pair(&d, &node, &iss, kb, s1, NPF_GRANT_IDENT, 510, 1, NULL) && arow(&d, 510)->id != rid
                  && arow(&d, 510)->until >= time(NULL) + 3599 && d.shares[0].uses == 5,
              "an expired member: a new row of the code's expiry");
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
    {
        /* the clock set back since the lock was made (a device without one,
         * started again in 1970): locked for the lock's length from now, not
         * for the decades between */
        int64_t until = d.locked_until;
        d.locked_until = time(NULL) + 20 * 365 * 86400LL;
        CHECK(d.ops.locked(&node, &d) && npf_callee_lock_left(&d) <= d.lock_secs && d.lock_secs == 15 * 60
                  && d.locked_until <= time(NULL) + d.lock_secs,
              "a lock far beyond its length: its length from now (%lld s)", (long long)npf_callee_lock_left(&d));
        d.locked_until = until;
    }

    /* expiry, revocation, the limits, unbinding */
    roles_state(path, NULL, code, 5, time(NULL) - 1);
    npf_callee_refresh(&d);
    CHECK(!d.ops.password(&node, "K7Q2", &d) && d.nshares == 0, "expired: gone");
    {
        /* this clock behind the platform's (no clock of its own): a code
         * that this clock would keep for an hour more ends by the platform's
         * time, known since the welcome; not before one */
        roles_state(path, NULL, code, 5, time(NULL) + 3600);
        npf_callee_refresh(&d);
        CHECK(d.ops.password(&node, "K7Q2", &d) && d.nshares == 1, "(a code of one hour more by this clock)");
        node.clock_known = 1;
        node.clock_base_ms = npf_unix_ms() - npf_boot_ms() + 2 * 3600 * 1000LL;
        CHECK(npf_callee_now(&d) >= (int64_t)time(NULL) + 7190 && !d.ops.password(&node, "K7Q2", &d) && d.nshares == 0,
              "the platform's time two hours ahead: the code expired by it");
        node.clock_base_ms = npf_unix_ms() - npf_boot_ms() - 2 * 3600 * 1000LL;
        CHECK(npf_callee_now(&d) <= (int64_t)time(NULL) + 1 && npf_callee_now(&d) >= (int64_t)time(NULL) - 1,
              "the platform's time behind: this clock's");
        node.clock_known = 0;
    }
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
    d.pending_row = 1;
    d.ops.bind_committed(&node, 500, d.pending_op, &d);
    CHECK(d.owner == 500 && d.nshares == 0 && !arow(&d, 500) && d.owner_kgen == 1 && d.owner_gen == 1 && d.owner_op_set,
          "bound: the codes of no owner gone; the owner is not a row (its admin row goes), its key taken from the row");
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

/* The platform's grants (device-account.md 2.6 row 1, 0.3, 0.5): the
 * owner's account and the accounts on the list, each with the terminal's
 * tcert signed by the account key held here, a hosted client's for the
 * owner only; an owner reset cuts the old owner off at once and asks the
 * platform (owner_reset_pending), and so does a fresh state leaving safe
 * mode. The account's trust version: a newer one removes its older row (or
 * the owner), an older one is refused. The key's generation: advanced along
 * the platform's succession entries only. */
static void grants(const char *dir)
{
    static npf_callee d, again;
    static npf_node node;
    char st[1400];
    npf_loop *loop = npf_loop_new();
    npf_identity iss, other;
    uint8_t nseed[32] = {3}, g[NPF_GRANT_MAX], caller[32] = {0x11}, e[3 * NPF_ACCT_CRED_LEN];
    char path[256];
    uint64_t acct = 0;
    npf_grant gr;
    npf_call *c;
    size_t gl;
    int n;
    snprintf(path, sizeof path, "%s/owner-state.json", dir);
    n = snprintf(st, sizeof st, "{\"password\":\"pw-123456\",\"owner\":\"77\",%s,\"row_seq\":3,\"paired\":["
                                "{\"id\":1,\"account\":\"500\",\"gen\":2,\"added\":5,\"role\":\"admin\",%s},"
                                "{\"id\":2,\"account\":\"501\",\"gen\":2,\"added\":5,\"role\":\"member\",\"until\":4102444800,%s},"
                                "{\"id\":3,\"account\":\"502\",\"gen\":2,\"added\":5,\"role\":\"member\",\"until\":1000,%s},"
                                "{\"id\":4,\"account\":\"503\",\"gen\":2,\"added\":5,\"role\":\"member\"}]}",
                 OWNER_K(77), K(500), K(501), K(502));
    npf_file_write(path, st, (size_t)n, 0600);
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, nseed, "default-pw-0") == 0
              && d.owner == 77 && d.owner_kgen == 1 && d.npaired == 3 && !arow(&d, 503),
          "grants: init (a row without its account key, of before them: removed)");
    npf_callee_attach(&d, &node);
    issuer(&node, &iss);
#define GRANT(kind, account, gen, at) \
    (gl = cred_of(g, &iss, (kind), (account), (gen), caller, (at)), \
     grant_in(&d, &node, g, gl, caller, (account), (gen), NULL, 0, &acct, &gr, NULL))
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 77, 1, 0) == 0 && acct == 77, "the owner's grant taken");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, 0) == 0 && acct == 500 && gr.gen == 2, "an admin's grant taken");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 501, 2, 0) == 0 && acct == 501, "a member's grant taken");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 502, 2, 0) < 0 && d.npaired == 2 && !arow(&d, 502), "an expired member's refused, its row gone");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 555, 1, 0) < 0, "the grant of an account not on the list refused");
    CHECK(GRANT(NPF_GRANT_IDENT, 500, 2, 0) < 0, "an identity shown as a grant: admits nobody");
    CHECK(GRANT(NPF_GRANT_HOSTED, 77, 1, 0) == 0 && GRANT(NPF_GRANT_HOSTED, 500, 2, 0) < 0,
          "a hosted client's grant: the owner's only, not an admin's");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, (uint32_t)time(NULL) - 1000) < 0 && GRANT(NPF_GRANT_ACCOUNT, 500, 2, (uint32_t)time(NULL) + 400) < 0,
          "a grant expired over 5 minutes ago, or issued over 5 minutes ahead: refused");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, 0) == 0, "(a good one)");
    g[50] ^= 1;
    CHECK(grant_in(&d, &node, g, gl, caller, 500, 2, NULL, 0, &acct, &gr, NULL) < 0,
          "a grant changed after it was signed (its trust version): refused");
    {
        uint8_t o[32] = {0x12};
        gl = cred_of(g, &iss, NPF_GRANT_ACCOUNT, 500, 2, caller, 0);
        CHECK(grant_in(&d, &node, g, gl, o, 500, 2, NULL, 0, &acct, &gr, NULL) < 0, "a grant for another caller key: refused");
        d.number = 124;
        CHECK(grant_in(&d, &node, g, gl, caller, 500, 2, NULL, 0, &acct, &gr, NULL) < 0,
              "a grant for another device (123, shown to 124): refused");
        d.number = 123;
        CHECK(grant_in(&d, &node, g, gl, caller, 500, 2, NULL, 0, &acct, &gr, NULL) == 0, "(taken by the one it names)");
    }

    /* the account key (scenario 2: the platform's word alone admits nobody) */
    akey(999, 1, &other);
    cred_apk = other.sign_pub;
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, 0) < 0 && GRANT(NPF_GRANT_ACCOUNT, 77, 1, 0) < 0 && arow(&d, 500) && d.owner == 77,
          "a grant naming another account key than the one held (the platform's alone): refused, nothing changed");
    cred_apk = NULL;
    gl = cred_of(g, &iss, NPF_GRANT_ACCOUNT, 500, 2, caller, 0);
    c = in_call(&node, NPF_AUTH_GRANT, 0, caller, 0);
    CHECK(d.ops.grant_check(&node, c, g, gl, caller, &acct, &gr, &d) < 0, "a grant without the terminal's tcert: refused");
    tcert_of(c->tcert, 500, 2, 1, caller, 999);
    c->tcert_len = NPF_ACCT_CRED_LEN;
    CHECK(d.ops.grant_check(&node, c, g, gl, caller, &acct, &gr, &d) < 0, "a tcert signed by another key: refused");
    tcert_of(c->tcert, 500, 2, 1, (const uint8_t[32]){0x13}, 0);
    CHECK(d.ops.grant_check(&node, c, g, gl, caller, &acct, &gr, &d) < 0, "a tcert of another terminal key: refused");
    tcert_of(c->tcert, 500, 1, 1, caller, 0);
    CHECK(d.ops.grant_check(&node, c, g, gl, caller, &acct, &gr, &d) < 0, "a tcert of another trust version: refused");
    tcert_of(c->tcert, 500, 2, 1, caller, 0);
    CHECK(d.ops.grant_check(&node, c, g, gl, caller, &acct, &gr, &d) == 0 && npf_call_source(c, NULL) == NPF_SRC_ROW,
          "(the right one: taken, its source the row)");
    npf_call_end(c, "test");

    /* the key's generation (rule 1): forward along the platform's entries only, kept */
    cred_kgen = 2;
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, 0) < 0 && arow(&d, 500)->kgen == 1,
          "a newer generation without its succession entry: refused, the key held stays");
    succ_of(e, 500, 2, 2, 999);
    CHECK(grant_in(&d, &node, g, cred_of(g, &iss, NPF_GRANT_ACCOUNT, 500, 2, caller, 0), caller, 500, 2, e, 1, &acct,
                   &gr, NULL) < 0 && arow(&d, 500)->kgen == 1, "an entry signed by another key: refused");
    succ_of(e, 501, 2, 2, 0);
    succ_of(e + NPF_ACCT_CRED_LEN, 500, 2, 2, 0);
    succ_of(e + 2 * NPF_ACCT_CRED_LEN, 500, 2, 3, 0);
    CHECK(grant_in(&d, &node, g, cred_of(g, &iss, NPF_GRANT_ACCOUNT, 500, 2, caller, 0), caller, 500, 2, e, 3, &acct,
                   &gr, NULL) == 0 && arow(&d, 500)->kgen == 2 && memcmp(arow(&d, 500)->apk, gr.apk, 32) == 0
              && arow(&d, 501)->kgen == 1,
          "with its entry (among others): taken, the row's key advanced to it (not past it, not another account's)");
    CHECK(npf_callee_init(&again, path, 123, nseed, "default-pw-0") == 0 && npf_callee_account_row(&again, 500)->kgen == 2,
          "the generation kept across a restart");
    npf_callee_free(&again);
    cred_kgen = 1;
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, 0) < 0, "an older generation after it: refused");
    cred_kgen = 3;
    CHECK(grant_in(&d, &node, g, cred_of(g, &iss, NPF_GRANT_ACCOUNT, 500, 2, caller, 0), caller, 500, 2, e, 3, &acct,
                   &gr, NULL) == 0 && arow(&d, 500)->kgen == 3, "the next step from the one held");
    cred_kgen = 1;

    /* the trust version (rule 3) */
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 501, 1, 0) < 0 && arow(&d, 501), "a grant of an older trust version than the row's: refused, the row stays");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 501, 3, 0) < 0 && !arow(&d, 501),
          "a grant of a newer one (the account reset its trust since): the older row is removed, not admitted");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 77, 0, 0) < 0 && d.owner == 77, "the owner's of an older one: refused, the owner stays");

    /* the session's source, fixed at admission */
    gl = cred_of(g, &iss, NPF_GRANT_ACCOUNT, 77, 1, caller, 0);
    CHECK(grant_in(&d, &node, g, gl, caller, 77, 1, NULL, 0, &acct, &gr, &c) == 0 && npf_callee_as(&d, c, NULL) == NPF_AS_OWNER,
          "the owner's session: the owner");
    d.owner = 78;
    CHECK(npf_callee_as(&d, c, NULL) == NPF_AS_NONE, "another owner since: nobody (not looked up again by its account)");
    d.owner = 77;
    npf_call_end(c, "test");

    /* the owner */
    CHECK(npf_callee_owner_reset(&d) == 0 && d.owner == 0 && d.owner_reset_pending && !d.owner_reset_asked && d.reset_account == 77
              && !d.owner_kgen, "an owner reset: pending (for that owner), offline (asked once online), its key forgotten");
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 77, 1, 0) < 0 && GRANT(NPF_GRANT_HOSTED, 77, 1, 0) < 0, "the old owner's grants refused after the reset");
    d.owner_reset_pending = 0;
    d.owner = 77, d.owner_gen = 1, d.owner_kgen = 1;
    akey(77, 1, &other);
    memcpy(d.owner_apk, other.sign_pub, 32);
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 77, 2, 0) < 0 && d.owner == 0 && !d.owner_kgen,
          "the owner's credential of a newer trust version (rule 3): no owner any more");
    d.hosted_trust = 0;
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, 0) < 0, "hosted_trust off: no grant");
    d.hosted_trust = 1;
    d.damaged = 1;
    CHECK(GRANT(NPF_GRANT_ACCOUNT, 500, 2, 0) < 0, "safe mode: no grant");
    CHECK(npf_callee_fresh(&d, "fresh-pw-123") == 0 && !d.owner_reset_pending && !d.owner,
          "a fresh state: no owner, nobody to name (the platform's next word is refused: no statement here)");
#undef GRANT
    npf_identity_wipe(&other);
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* A pairing waits for the account's key (device-account.md 0.5 "待交公钥",
 * 0.10 scenarios 10, 11): with the platform's identity the session holds,
 * reaching nothing, until account_key brings the identity's key and a tcert
 * it signed (checked with the key held here when there is one), ended
 * after 10 s; an assist code admits at once, its scope alone; a newer
 * trust version clears the owner or the row first */
static void key_wait(const char *dir)
{
    static npf_callee d;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    npf_identity iss;
    uint8_t seed[32] = {5}, kt[32] = {0x21}, kx[32] = {0x22}, g[NPF_GRANT_MAX];
    char path[256], st[1200];
    const char *code = "K7Q2-ABCD-EFGH", *r;
    char s1[NPF_SHARE_SECRET], id[8];
    const npf_paired *row;
    const npf_scope *sc;
    npf_call *c;
    int n;
    snprintf(path, sizeof path, "%s/verify-state.json", dir);
    npf_share_parse(code, NULL, s1);
    roles_state(path, "member", code, 5, time(NULL) + 3600);    /* owner 77, admin 500, member 501 */
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw") == 0,
          "keys: init");
    npf_callee_attach(&d, &node);
    issuer(&node, &iss);
    npf_timer_cancel(loop, d.t_watch);
    d.t_watch = NULL;

    /* scenario 11: held */
    c = in_call(&node, NPF_AUTH_PAKE, 0, kt, 0);
    {
        size_t gl = cred_of(g, &iss, NPF_GRANT_IDENT, 502, 1, kt, 0);
        CHECK(!d.ops.paired(&node, c, kt, s1, g, gl, &d) && npf_call_pending(c) && d.npaired == 2 && d.shares[0].uses == 5,
              "an identity with a share code: the session waits, nothing on the list, no use gone");
    }
    CHECK(npf_callee_as(&d, c, NULL) == NPF_AS_NONE && !npf_callee_admin_session(&d, c)
              && strcmp(npf_callee_bind_refused(&d, c), "forbidden") == 0 && npf_callee_share_by(&d, c, &(npf_share){0}) < 0,
          "waiting: nobody, no administration, no bind, no code");
    c->keys_ready = 1;
    call_set_state(c, CS_UP, NULL);
    CHECK(c->limit_at > npf_mono_ms() + 9000 && c->limit_at <= npf_mono_ms() + 10000,
          "up: 10 s for its account key");
    c->limit_at = npf_mono_ms() - 1;
    call_at(c, c->limit_at);
    LOOP_UNTIL(loop, npf_call_state(c) == NPF_CALL_CLOSED, 200);
    CHECK(npf_call_state(c) == NPF_CALL_CLOSED && d.npaired == 2 && d.shares[0].uses == 5,
          "no key in time: ended, nothing changed, no use gone");

    /* scenario 10: a forged identity (the platform's alone) for an account with a record */
    CHECK((r = pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 500, 1, NULL)) == NULL && is_adm(&d, 500),
          "(the admin itself with a code: admitted, an admin still)");
    n = (int)d.shares[0].uses;
    pair_key_of = 999;                      /* an attacker's key: the identity names it, its tcert signed by it */
    cred_apk = NULL;
    {
        npf_identity a;
        akey(999, 1, &a);
        cred_apk = a.sign_pub;
        r = pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 501, 1, NULL);
        CHECK(r && strcmp(r, "forbidden") == 0 && !is_adm(&d, 501) && d.shares[0].uses == n && d.npaired == 2,
              "an identity naming another key for a member: forbidden, its role unchanged, the code not used");
        r = pair(&d, &node, &iss, kx, NULL, NPF_GRANT_IDENT, 77, 1, NULL);
        CHECK(r && strcmp(r, "forbidden") == 0 && d.owner == 77 && d.npaired == 2,
              "... for the owner, with the password: forbidden, no row");
        cred_apk = NULL;
    }
    r = pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 501, 1, NULL);
    CHECK(r && strcmp(r, "forbidden") == 0 && d.shares[0].uses == n,
          "the identity naming the account's own key, another brought: forbidden, the code not used");
    pair_key_of = 0;
    c = in_call(&node, NPF_AUTH_PAKE, 0, kx, 0);
    {
        size_t gl = cred_of(g, &iss, NPF_GRANT_IDENT, 501, 1, kx, 0);
        CHECK(!d.ops.paired(&node, c, kx, s1, g, gl, &d) && (r = key_in(&d, &node, c, 501, 1, 1, 0, 999)) && strcmp(r, "forbidden") == 0
                  && d.shares[0].uses == n, "the identity's key brought, its tcert signed by another: forbidden");
    }
    c = in_call(&node, NPF_AUTH_PAKE, 0, kx, 0);
    CHECK(!key_in(&d, &node, c, 501, 1, 1, 0, 0) && !npf_call_pending(c), "account_key where nothing waits: ok, nothing looked at");
    npf_call_end(c, "test");

    /* an assist code: at once, its scope alone (an account that is nobody
     * here); one on the list: what it is, its account key checked first, a
     * member with the code's scope for this session too */
    d.shares[0].temp = 1;
    n = (int)(d.shares[0].uses = 9);
    CHECK(!pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 503, 1, &c) && !npf_call_pending(c) && d.shares[0].uses == n - 1
              && npf_call_temp(c) && npf_callee_as(&d, c, &row) == NPF_AS_MEMBER && !row && !npf_callee_admin_session(&d, c)
              && strcmp(npf_callee_bind_refused(&d, c), "forbidden") == 0 && npf_callee_share_by(&d, c, &(npf_share){0}) < 0
              && d.npaired == 2,
          "an assist code with a stranger's identity: no wait, a session of its scope, no administration, no code");
    npf_call_end(c, "test");
    c = in_call(&node, NPF_AUTH_PAKE, 0, kx, 0);
    {
        size_t gl = cred_of(g, &iss, NPF_GRANT_IDENT, 501, 1, kx, 0);
        CHECK(!d.ops.paired(&node, c, kx, s1, g, gl, &d) && npf_call_pending(c) && d.shares[0].uses == n - 1,
              "an assist code with a member's identity: the session waits for its account key, no use gone yet");
    }
    npf_call_end(c, "test");
    CHECK(!pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 501, 1, &c) && !npf_call_pending(c) && d.shares[0].uses == n - 2
              && npf_call_temp(c) && npf_call_grant(c, &sc) && npf_callee_as(&d, c, &row) == NPF_AS_MEMBER
              && row && row == arow(&d, 501) && !npf_callee_admin_session(&d, c) && d.npaired == 2,
          "... its key brought: its row's session with the code's scope for itself, the list unchanged, a use gone");
    npf_call_end(c, "test");
    pair_key_of = 999;                      /* a forged identity of the member with the code: its key fails */
    {
        npf_identity a;
        akey(999, 1, &a);
        cred_apk = a.sign_pub;
        r = pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 501, 1, NULL);
        CHECK(r && strcmp(r, "forbidden") == 0 && d.shares[0].uses == n - 2 && d.npaired == 2,
              "an assist code with an identity forged for the member (another key): forbidden, the code not used");
        cred_apk = NULL;
    }
    pair_key_of = 0;
    n = (int)d.shares[0].uses + 1;
    c = in_call(&node, NPF_AUTH_PAKE, 0, kx, 0);
    {
        size_t gl = cred_of(g, &iss, NPF_GRANT_IDENT, 500, 1, kx, 0);
        CHECK(!d.ops.paired(&node, c, kx, s1, g, gl, &d) && npf_call_pending(c) && d.shares[0].uses == n - 1,
              "an assist code with an admin's identity: the session waits for its account key, no use gone yet");
    }
    npf_call_end(c, "test");
    CHECK(!pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 500, 1, &c) && !npf_call_pending(c) && !npf_call_temp(c)
              && d.shares[0].uses == n - 2 && npf_callee_as(&d, c, NULL) == NPF_AS_ADMIN && npf_callee_admin_session(&d, c)
              && is_adm(&d, 500) && d.npaired == 2,
          "... its key brought: an admin's session (not the code's), the list unchanged, a use gone");
    npf_call_end(c, "test");
    CHECK(!pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 77, 1, &c) && !npf_call_temp(c)
              && npf_callee_as(&d, c, NULL) == NPF_AS_OWNER && d.npaired == 2,
          "... the owner's identity: the owner's session");
    npf_call_end(c, "test");
    pair_key_of = 999;                      /* a forged identity of the owner with the code: its key fails */
    {
        npf_identity a;
        akey(999, 1, &a);
        cred_apk = a.sign_pub;
        n = (int)d.shares[0].uses;
        r = pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 77, 1, NULL);
        CHECK(r && strcmp(r, "forbidden") == 0 && d.owner == 77 && d.shares[0].uses == n,
              "an assist code with an identity forged for the owner (another key): forbidden, the code not used");
        cred_apk = NULL;
    }
    pair_key_of = 0;
    d.shares[0].temp = 0;

    /* a newer trust version: the record goes first (rule 3) */
    CHECK((r = pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 501, 2, NULL)) == NULL && arow(&d, 501)
              && arow(&d, 501)->gen == 2 && arow(&d, 501)->id != 2,
          "a member's identity of gen+1: its old row gone, a new one with the key it brings");
    CHECK((r = pair(&d, &node, &iss, kx, NULL, NPF_GRANT_IDENT, 77, 2, NULL)) == NULL && d.owner == 0 && is_adm(&d, 77),
          "the owner's of gen+1: no owner any more (the password then makes it an admin)");

    /* an owner of before the account keys: its key filled at its first pairing by the password, nothing else */
    npf_share_parse(code, id, NULL);
    n = snprintf(st, sizeof st, "{\"password\":\"the-pw-123\",\"owner\":\"78\",\"paired\":[],"
                                "\"shares\":[{\"id\":\"%s\",\"secret\":\"%s\",\"uses\":5,\"expires\":%lld}]}",
                 id, s1, (long long)time(NULL) + 3600);
    npf_file_write(path, st, (size_t)n, 0600);
    npf_callee_refresh(&d);
    CHECK(d.owner == 78 && !d.owner_kgen, "an owner without its key");
    r = pair(&d, &node, &iss, kx, s1, NPF_GRANT_IDENT, 78, 1, NULL);
    CHECK(r && strcmp(r, "forbidden") == 0 && !d.owner_kgen && d.shares[0].uses == 5, "by a share code: not filled, forbidden");
    d.by_login = 1;
    r = pair(&d, &node, &iss, kx, NULL, NPF_GRANT_IDENT, 78, 1, NULL);
    CHECK(r && strcmp(r, "forbidden") == 0 && !d.owner_kgen, "on a device logged in on: not filled (its terminal says)");
    d.by_login = 0;
    CHECK(!pair(&d, &node, &iss, kx, NULL, NPF_GRANT_IDENT, 78, 1, &c) && d.owner_kgen == 1 && d.owner_gen == 1
              && npf_callee_as(&d, c, NULL) == NPF_AS_OWNER, "by the password: filled, the owner's session");
    npf_call_end(c, "test");
    {
        npf_identity a;
        akey(999, 1, &a);
        cred_apk = a.sign_pub;
        pair_key_of = 999;
        r = pair(&d, &node, &iss, kt, NULL, NPF_GRANT_IDENT, 78, 1, NULL);
        CHECK(r && strcmp(r, "forbidden") == 0 && d.owner_kgen == 1 && memcmp(d.owner_apk, a.sign_pub, 32) != 0,
              "filled once: an identity naming another key then refused, not replacing it");
        pair_key_of = 0;
        cred_apk = NULL;
    }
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
    (gl = cred_of(g, &iss, NPF_GRANT_ACCOUNT, (account), 1, (key), (at)), \
     grant_in(&d, &node, g, gl, (key), (account), 1, NULL, 0, &acct, &gr, NULL))
#define OVER(c) (npf_call_state(c) == NPF_CALL_CLOSED)

    /* one terminal: its sessions end however admitted, its older credentials are refused;
     * the row and the account's other terminals stay */
    cp = in_at(&d, &node, now, NPF_AUTH_GRANT, 500, phone);         /* the phone's, by a grant */
    ct = in_at(&d, &node, now, NPF_AUTH_PAKE, 500, phone);          /* ... and by an assist code (temp) */
    ct->temp = 1;
    cl = in_at(&d, &node, now, NPF_AUTH_GRANT, 500, laptop);        /* the laptop's */
    co = in_at(&d, &node, now, NPF_AUTH_GRANT, 501, other);         /* another account's */
    cv = in_at(&d, &node, now, NPF_AUTH_GRANT, 501, phone);         /* another account's on the same key (never so: by key and account) */
    rv = (npf_revoke){.account = 500, .before = now + 1, .has_key = 1, .key = npf_fp(phone)};
    d.ops.revoke(&node, &rv, &d);
    CHECK(OVER(cp) && OVER(ct) && !OVER(cl) && !OVER(co) && !OVER(cv),
          "a terminal revoked: its sessions end (the assist code's too), the account's other terminal and the others go on");
    CHECK(arow(&d, 500) && arow(&d, 500)->id == 1 && d.nkey_revokes == 1 && d.nrevokes == 0, "its row stays; kept apart from the accounts' revocations");
    CHECK(GRANT(500, phone, now) < 0 && GRANT(500, laptop, now) == 0, "its credential issued before: refused; the other terminal's taken");
    CHECK(GRANT(500, phone, now + 2) == 0, "one issued after (the platform would not, unless it logged in again): taken");
    {
        uint8_t ig[NPF_GRANT_MAX];
        size_t il = cred_of(ig, &iss, NPF_GRANT_IDENT, 500, 1, phone, now);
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
    rv = (npf_revoke){.account = 501, .before = now + 1, .has_key = 1, .key = npf_fp(other)};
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

    /* the accounts' table full of revocations still in force (finding 3 of
     * the third-party review): none of them is forgotten for a new one. The
     * first of the table, revoked again (its time moved in place), stays;
     * the one of the earliest time makes room and its time becomes the
     * floor: no credential issued before it is taken, whoever's. The price,
     * said here: an account never revoked whose credential is older than the
     * floor is refused too until it shows a newer one (a credential lives 10
     * minutes; the floor goes when nothing it refuses can be alive) */
    for (i = 0; i < NPF_MAX_REVOKES; i++)
        d.revokes[i].account = 700 + (uint64_t)i, d.revokes[i].before = (int64_t)now - 50;
    d.revokes[0].account = 500, d.revokes[0].before = (int64_t)now - 60;
    d.revokes[1].account = 501, d.revokes[1].before = (int64_t)now - 100;
    d.nrevokes = NPF_MAX_REVOKES;
    rv = (npf_revoke){.account = 500, .before = now + 1};
    d.ops.revoke(&node, &rv, &d);
    rv = (npf_revoke){.account = 900, .before = now + 1};
    d.ops.revoke(&node, &rv, &d);
    CHECK(d.nrevokes == NPF_MAX_REVOKES && GRANT(500, laptop, now) < 0 && GRANT(500, laptop, now + 2) == 0,
          "65 accounts revoked, the table's first revoked again before the last: its older credential still refused");
    CHECK(d.revoke_floor == (int64_t)now - 100 && GRANT(501, other, now - 150) < 0 && GRANT(501, other, now - 50) == 0,
          "the earliest made room: its time is the floor (%lld), its credentials issued before it still refused",
          (long long)d.revoke_floor - (long long)now);
    CHECK(GRANT(77, laptop, now - 150) < 0 && GRANT(77, laptop, now - 50) == 0,
          "the floor's price: an account never revoked, its credential issued before the floor: refused; a later one taken");
    CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && again.revoke_floor == (int64_t)now - 100
              && again.nrevokes == NPF_MAX_REVOKES, "the floor and the table are kept across a restart");
    npf_callee_free(&again);
    /* ... and each goes once no credential it refuses can be alive: none of a longer life is taken */
    for (i = 0; i < d.nrevokes; i++)
        if (d.revokes[i].account != 500)
            d.revokes[i].before = (int64_t)now - NPF_GRANT_LIFE - 10;
    d.revoke_floor = (int64_t)now - NPF_GRANT_LIFE - 10;
    rv = (npf_revoke){.account = 901, .before = now + 1};
    d.ops.revoke(&node, &rv, &d);
    CHECK(d.nrevokes == 2 && !d.revoke_floor && GRANT(500, laptop, now) < 0 && GRANT(77, laptop, now - 150) == 0,
          "revocations (and a floor) older than a credential's life go with the next one: %d left, the live ones kept", d.nrevokes);
    cred_life = NPF_GRANT_TTL + 1;
    i = GRANT(77, laptop, now);
    cred_life = NPF_GRANT_TTL;
    CHECK(i < 0 && GRANT(77, laptop, now) == 0, "a credential of a longer life than the platform gives (a revocation "
                                                "is kept only that long): refused");
    d.nrevokes = 0;

    /* a row: removed only while it has that number; then the account's sessions end */
    cl = in_at(&d, &node, now, NPF_AUTH_GRANT, 501, laptop);
    cp = in_at(&d, &node, now, NPF_AUTH_GRANT, 500, phone);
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

    /* the share codes made under an authorization revoked since go (device-account.md 0.5) */
    {
        static const struct { int src; uint32_t row; uint64_t account; int key; int64_t issued; } made[] = {
            {NPF_SRC_ROW, 1, 500, 0x32, -10}, {NPF_SRC_ROW, 1, 500, 0x31, -10}, {NPF_SRC_ROW, 1, 500, 0x32, 10},
            {NPF_SRC_OWNER, 0, 77, 0x32, -10}, {NPF_SRC_NONE, 0, 0, 0, 0}};
        uint8_t k[32] = {0};
        d.nshares = 0;
        for (i = 0; i < 5; i++) {
            npf_share *v = &d.shares[d.nshares++];
            memset(v, 0, sizeof *v);
            snprintf(v->id, sizeof v->id, "AAA%c", 'A' + i);
            v->uses = 1;
            v->expires = time(NULL) + 600;
            v->by_src = made[i].src;
            v->by_row = made[i].row;
            v->by_account = made[i].account;
            k[0] = (uint8_t)made[i].key;
            v->by_key = npf_fp(k);
            v->by_issued = (uint32_t)((int64_t)now + made[i].issued);
        }
        rv = (npf_revoke){.account = 500, .before = now, .has_key = 1, .key = npf_fp(laptop)};
        d.ops.revoke(&node, &rv, &d);
        CHECK(d.nshares == 4 && strcmp(d.shares[0].id, "AAAB") == 0,
              "a terminal revoked: the code its session made before goes; one made after, another terminal's, stay");
        rv = (npf_revoke){.account = 500, .before = now};
        d.ops.revoke(&node, &rv, &d);
        CHECK(d.nshares == 3 && strcmp(d.shares[0].id, "AAAC") == 0, "the account revoked: its every code made before goes");
        rv = (npf_revoke){.account = 500, .before = now - 100, .remove = 1};
        d.ops.revoke(&node, &rv, &d);
        CHECK(d.nshares == 2 && !arow(&d, 500) && strcmp(d.shares[0].id, "AAAD") == 0 && strcmp(d.shares[1].id, "AAAE") == 0,
              "its row removed: the codes of its sessions go, whenever made; the owner's and the device's own stay");
        d.nshares = 0;
        d.nrevokes = 0;
        d.nkey_revokes = 0;
        rv = (npf_revoke){.account = 500, .before = 0};
        CHECK(!pair(&d, &node, &iss, laptop, NULL, NPF_GRANT_IDENT, 500, 1, NULL) && is_adm(&d, 500), "(500 paired again)");
        cp = in_at(&d, &node, now, NPF_AUTH_GRANT, 500, phone);
    }

    /* the account's: every credential issued before, every session; the row stays (the platform's list decides) */
    cl = in_at(&d, &node, now, NPF_AUTH_GRANT, 500, laptop);
    rv = (npf_revoke){.account = 500, .before = now + 1};
    d.ops.revoke(&node, &rv, &d);
    CHECK(OVER(cp) && OVER(cl) && arow(&d, 500) && GRANT(500, laptop, now) < 0 && GRANT(500, laptop, now + 2) == 0,
          "the account revoked: its sessions end, its credentials issued before are refused, later ones taken");
    /* the same notice again (its write failed, or no acknowledgement came): a session set up since with a
     * credential issued after it stays (finding 7 of the seventh review); one issued before still ends */
    cl = in_at(&d, &node, now + 2, NPF_AUTH_GRANT, 500, laptop);
    cp = in_at(&d, &node, now, NPF_AUTH_GRANT, 500, phone);
    d.ops.revoke(&node, &rv, &d);
    CHECK(!OVER(cl) && OVER(cp), "the account's notice again: the session logged in since stays, one of before ends");
    rv.before = now - 10;
    d.ops.revoke(&node, &rv, &d);
    CHECK(!OVER(cl) && d.revokes[0].before == now + 1, "... again with an earlier time: the later one in force, still stays");
    rv = (npf_revoke){.account = 500, .before = now + 1, .has_key = 1, .key = npf_fp(laptop)};
    d.ops.revoke(&node, &rv, &d);
    CHECK(!OVER(cl), "a terminal's revocation of before: its session logged in since stays");
    rv.before = now + 3;
    d.ops.revoke(&node, &rv, &d);
    CHECK(OVER(cl), "... one after its credential: it ends");
    d.nkey_revokes = 0;
    d.damaged = 1;
    rv = (npf_revoke){.account = 501, .before = now + 1, .remove = rid};
    CHECK(d.ops.revoke(&node, &rv, &d) < 0, "safe mode: not acknowledged");
    d.damaged = 0;
    CHECK(arow(&d, 501), "safe mode: a revocation changes nothing (the platform sends it again)");

    /* acknowledged only once on disk; the notice again tries the write again
     * (finding 1 of the sixth review: a full disk, then a restart, must not
     * bring the row back with the notice gone) */
    chmod(dir, 0500);
    if (access(dir, W_OK) != 0) {
        cl = in_at(&d, &node, now, NPF_AUTH_GRANT, 501, laptop);
        CHECK(d.ops.revoke(&node, &rv, &d) < 0 && d.unsaved && !arow(&d, 501) && OVER(cl),
              "the state cannot be written: in force here (the row gone, its sessions ended), not acknowledged");
        CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && npf_callee_account_row(&again, 501),
              "(on disk the row is still there: a restart now would load it)");
        npf_callee_free(&again);
        CHECK(d.ops.revoke(&node, &rv, &d) < 0 && d.unsaved, "the notice again, still unwritable: not acknowledged");
        chmod(dir, 0700);
        {
            /* the file changed from outside before the revocation could be
             * written (a local command of another process, on the state of
             * before it): not loaded over what is in force, which is written
             * over it (2026-12-04: the load brought the row back, and the
             * save that followed wrote it) */
            char *g = NULL;
            long ng = npf_file_read(path, &g);
            FILE *fp = ng > 0 ? fopen(path, "wb") : NULL;
            int wrote = fp && fwrite(g, 1, (size_t)ng, fp) == (size_t)ng && fwrite("\n", 1, 1, fp) == 1;
            if (fp)
                fclose(fp);
            free(g);
            npf_callee_refresh(&d);
            CHECK(wrote && d.unsaved && !arow(&d, 501), "the file changed meanwhile: what is in force stays (the row gone)");
            CHECK(npf_callee_flush(&d) == 0 && !d.unsaved && !arow(&d, 501), "... and is written over it");
            CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && !npf_callee_account_row(&again, 501),
                  "... on disk: the row gone");
            npf_callee_free(&again);
        }
        CHECK(d.ops.revoke(&node, &rv, &d) == 0 && !d.unsaved, "the notice again, writable now: written, acknowledged");
        CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && !npf_callee_account_row(&again, 501),
              "on disk: the row gone");
        npf_callee_free(&again);
        rv = (npf_revoke){.account = 500, .before = now + 2, .has_key = 1, .key = npf_fp(phone)};
        chmod(dir, 0500);
        CHECK(d.ops.revoke(&node, &rv, &d) < 0, "a terminal's revocation unwritten: not acknowledged");
        chmod(dir, 0700);
        CHECK(d.ops.revoke(&node, &rv, &d) == 0, "... again, written: acknowledged");
    }
    chmod(dir, 0700);
#undef GRANT
#undef OVER
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* A share code is given out only once it is in the state file (finding 4 of
 * the third-party review): the platform's locator comes, the write fails:
 * no code (rc -7), no record of it in memory (a restart would not know it),
 * the platform told to forget the locator. The node's signaling here: a
 * connection that takes every message and was heard from just now (the
 * node's watch on a request's answer, 10 s, finds it alive however long
 * the test takes). */
static char sig_sent[2048];
static int sig_take(npf_sig *s, const char *json, size_t len)
{
    (void)s;
    snprintf(sig_sent + strlen(sig_sent), sizeof sig_sent - strlen(sig_sent), "%.*s\n", (int)len, json);
    return 0;
}
static int64_t sig_heard(const npf_sig *s) { (void)s; return npf_mono_ms(); }

static int share_rc;
static char share_code[NPF_SHARE_LEN];
static void share_got(void *arg, int rc, const char *code, const npf_share *v)
{
    (void)arg;
    share_rc = rc;
    snprintf(share_code, sizeof share_code, "%s", code && v ? code : "");
}

/* the platform's answer to the share_new that waits: a locator */
static int share_answer(npf_node *node, const char *loc)
{
    static npf_jtok tok[16];
    char msg[96];
    npf_json j;
    npf_env e = {.status = "ok"};
    int i;
    snprintf(msg, sizeof msg, "{\"locator\":\"%s\",\"expires\":%lld}", loc, (long long)time(NULL) + 3600);
    if (npf_json_parse(&j, msg, strlen(msg), tok, 16) < 0)
        return -1;
    e.j = &j;
    for (i = 0; i < NPF_PENDING_MAX; i++)
        if (node->pending[i].fn) {
            npf_reply_fn fn = node->pending[i].fn;
            node->pending[i].fn = NULL;
            fn(node, &e, 1, node->pending[i].arg);
            return 0;
        }
    return -1;
}

static void share_unsaved(const char *dir)
{
    static const sig_ops ops = {.via = "ws", .send_json = sig_take, .last_rx = sig_heard};
    static npf_sig sig;
    static npf_callee d, again;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    uint8_t seed[32] = {2};
    npf_share one = {.uses = 1};
    char path[256];
    snprintf(path, sizeof path, "%s/share-unsaved.json", dir);
    roles_state(path, NULL, "K7Q2-ABCD-EFGH", 2, time(NULL) + 3600);       /* owner 77, one code */
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw") == 0
              && d.nshares == 1, "share unsaved: init");
    npf_callee_attach(&d, &node);
    npf_timer_cancel(loop, d.t_watch);
    d.t_watch = NULL;
    sig.ops = &ops;
    sig.ready = 1;
    node.sc.c[SR_MAIN].s = &sig;
    node.online = 1;
    chmod(dir, 0500);
    if (access(dir, W_OK) != 0) {
        share_rc = 99;
        sig_sent[0] = 0;
        CHECK(npf_callee_share_new(&d, &one, 3600, share_got, NULL) == 0 && d.share_reqs == 1 && strstr(sig_sent, "share_new")
                  && share_answer(&node, "WXYZ") == 0, "share unsaved: asked of the platform, its locator comes");
        CHECK(share_rc == -7 && !share_code[0], "the state cannot be written: no code given out (rc %d)", share_rc);
        CHECK(d.nshares == 1 && strcmp(d.shares[0].id, "K7Q2") == 0 && !d.ops.password(&node, "WXYZ", &d),
              "... no record of it kept in memory (%d codes)", d.nshares);
        CHECK(strstr(sig_sent, "\"share_del\"") && strstr(sig_sent, "{\"locator\":\"WXYZ\"}"),
              "... and the platform told to forget its locator");
        chmod(dir, 0700);
        CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && again.nshares == 1, "(on disk: the code of before only)");
        npf_callee_free(&again);
    }
    chmod(dir, 0700);
    share_rc = 99;
    CHECK(npf_callee_share_new(&d, &one, 3600, share_got, NULL) == 0 && share_answer(&node, "WXYZ") == 0 && share_rc == 0
              && strncmp(share_code, "WXYZ-", 5) == 0 && d.nshares == 2,
          "writable: the code made, given out and kept (rc %d)", share_rc);
    CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && again.nshares == 2
              && strcmp(again.shares[1].id, "WXYZ") == 0, "... on disk before it was given out");
    npf_callee_free(&again);
    node.online = 0;
    node.sc.c[SR_MAIN].s = NULL;            /* (not a connection the node closes) */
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
    char path[256], st[1400], ea[NPF_B64_LEN(32)], em[NPF_B64_LEN(32)];
    int stl;
    npf_call *owner, *b, *c, *m, *temp, *hosted, *direct, *nobody, *mach, *machm;
    const npf_paired *row;
    snprintf(path, sizeof path, "%s/admin-state.json", dir);
    npf_b64url_encode(ma, 32, ea);
    npf_b64url_encode(mm, 32, em);
    stl = snprintf(st, sizeof st, "{\"password\":\"pw-123456\",\"owner\":\"77\",%s,\"row_seq\":9,\"paired\":["
                   "{\"id\":1,\"account\":\"500\",\"gen\":1,\"added\":5,\"role\":\"admin\",%s},"
                   "{\"id\":2,\"account\":\"501\",\"gen\":1,\"added\":5,\"role\":\"admin\",%s},"
                   "{\"id\":3,\"account\":\"502\",\"gen\":1,\"added\":5,\"role\":\"member\",%s},"
                   "{\"id\":4,\"pub\":\"%s\",\"machine\":true,\"added\":5,\"role\":\"admin\"},"
                   "{\"id\":5,\"pub\":\"%s\",\"machine\":true,\"added\":5,\"role\":\"member\"}]}",
                   OWNER_K(77), K(500), K(501), K(502), ea, em);
    npf_file_write(path, st, (size_t)stl, 0600);
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0
              && d.npaired == 5, "rights: init");
    npf_callee_attach(&d, &node);
    d.machine_peers = 1;
    owner = in_as(&d, &node, NPF_AUTH_GRANT, 77, k);
    b = in_as(&d, &node, NPF_AUTH_GRANT, 500, k);
    c = in_as(&d, &node, NPF_AUTH_PAKE, 501, k);          /* (an admin's pairing session, with its identity) */
    m = in_as(&d, &node, NPF_AUTH_GRANT, 502, k);
    temp = in_call(&node, NPF_AUTH_PAKE, 503, k, 1);
    temp->temp = 1;
    npf_call_source_set(temp, NPF_SRC_CODE, 0);
    hosted = in_as(&d, &node, NPF_AUTH_GRANT, 77, k);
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
    CHECK(!npf_callee_bind_refused(&d, b) && !npf_callee_bind_refused(&d, c) && strcmp(npf_callee_bind_refused(&d, mach), "forbidden") == 0
              && strcmp(npf_callee_bind_refused(&d, temp), "forbidden") == 0 && strcmp(npf_callee_bind_refused(&d, hosted), "forbidden") == 0,
          "no owner: an admin's session binds (a grant's too, its account key checked), a key's admin row, an assist "
          "code's or a hosted client's does not");
    {
        /* bind_approve for another account than the session's: never (device-account.md 0.10 scenario 8) */
        static const char req[] = "{\"v\":1,\"type\":\"bind_approve\",\"id\":\"b1\",\"data\":{\"account_id\":\"501\","
                                  "\"operation_id\":\"AAECAwQFBgcICQoLDA0ODw\",\"challenge\":\"AAECAwQFBgcICQoLDA0ODw\","
                                  "\"expires\":4102444800}}";
        npf_jtok tok[32];
        npf_json j;
        CHECK(npf_json_parse(&j, req, sizeof req - 1, tok, 32) == 0, "bind_approve: parsed");
        npf_callee_control(&node, b, &j, &d);
        CHECK(!d.pending_owner && !d.pending_row, "an admin's bind_approve for another account: refused, no statement");
    }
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


/* a member's row of the tests below: the account's, with the largest scope
 * there is (big), or none and a label of l bytes */
static void fill_row(npf_callee *d, int big, int l)
{
    npf_paired *p = &d->paired[d->npaired];
    int i, j;
    memset(p, 0, sizeof *p);
    p->id = ++d->row_seq;
    p->account = 100000 + p->id;
    p->gen = 1;
    p->added = 1;
    snprintf(p->role, sizeof p->role, "member");
    memset(p->label, 'l', (size_t)l);
    if (big && (p->scope = calloc(1, sizeof *p->scope + NPF_SCOPE_MAX * sizeof p->scope->g[0]))) {
        p->scope->n = NPF_SCOPE_MAX;
        for (i = 0; i < NPF_SCOPE_MAX; i++) {
            npf_scope_ent *g = &p->scope->g[i];
            memset(g->res, 'r', NPF_RES_NAME_MAX);
            memset(g->svc, 's', NPF_RES_SVC_MAX);
            for (j = 0; j < NPF_RES_CAPS_MAX; j++)
                memset(g->can[j], 'c', NPF_RES_CAP_LEN);
            g->ncan = NPF_RES_CAPS_MAX;
        }
    }
    d->npaired++;
}

/* the state file filled (members with the largest scopes, then rows with a
 * label, the last one's as long as still fits); the rows there are then */
static int state_fill(npf_callee *d)
{
    int l;
    for (l = -1; l < 0 && d->npaired < NPF_MAX_PAIRED - 2;) {
        fill_row(d, 1, 0);
        if (state_write(d) < 0)
            l = NPF_LABEL_LEN;
    }
    free(d->paired[--d->npaired].scope);    /* (the one too many) */
    while (l == NPF_LABEL_LEN && d->npaired < NPF_MAX_PAIRED - 2) {
        fill_row(d, 0, l);
        while (state_write(d) < 0 && l > 0)
            memset(d->paired[d->npaired - 1].label, 0, sizeof d->paired[0].label), memset(d->paired[d->npaired - 1].label, 'l', (size_t)--l);
    }
    if (state_write(d) < 0)             /* (not even without a label) */
        d->npaired--;
    return d->npaired;
}

/* The state file full (state_fill): a pairing by the password,
 * of a key or of an account, would add an admin's row that cannot be
 * written: refused (forbidden) with the row taken back, as a share code's
 * member is (state_fits), and the state can still be written. */
static void state_full(const char *dir)
{
    static npf_callee d;
    static npf_node node;
    static const char st[] = "{\"password\":\"pw-123456\",\"owner\":\"77\"}";
    npf_loop *loop = npf_loop_new();
    npf_identity iss;
    uint8_t seed[32] = {9}, ka[32] = {1}, kb[32] = {2};
    char path[256];
    const char *r;
    int rows;
    snprintf(path, sizeof path, "%s/full-state.json", dir);
    npf_file_write(path, st, sizeof st - 1, 0600);
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0
              && !d.damaged && d.npaired == 0, "the state full: init");
    npf_callee_attach(&d, &node);
    issuer(&node, &iss);
    npf_timer_cancel(loop, d.t_watch);
    d.t_watch = NULL;
    d.machine_peers = 1;
    rows = state_fill(&d);
    CHECK(rows > 8 && rows < NPF_MAX_PAIRED - 2 && state_write(&d) == 0, "the state file as full as it gets (%d rows)", rows);
    CHECK((r = pair(&d, &node, &iss, ka, NULL, 0, 0, 0, NULL)) && strcmp(r, "forbidden") == 0 && d.npaired == rows
              && !npf_callee_key_row(&d, ka) && state_write(&d) == 0,
          "the password and a key: its admin row would not fit: refused, no row, the state still written (%s)", r ? r : "paired");
    CHECK((r = pair(&d, &node, &iss, kb, NULL, NPF_GRANT_IDENT, 600, 1, NULL)) && strcmp(r, "forbidden") == 0 && d.npaired == rows
              && !arow(&d, 600) && state_write(&d) == 0,
          "the password and an account: the same (%s)", r ? r : "paired");
    npf_callee_unpair(&d, d.paired[0].id);  /* (a large one gone: room again) */
    CHECK(!pair(&d, &node, &iss, kb, NULL, NPF_GRANT_IDENT, 600, 1, NULL) && arow(&d, 600) && is_adm(&d, 600) && d.npaired == rows,
          "room again: paired, an admin");
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* a scope of the resource cam alone */
static npf_scope *scope_cam(void)
{
    npf_scope *s = calloc(1, sizeof *s + sizeof s->g[0]);
    if (s) {
        s->n = 1;
        snprintf(s->g[0].res, sizeof s->g[0].res, "cam");
        s->g[0].ncan = -1;
    }
    return s;
}

/* a member's row as a share code's pairing leaves it: a key's (account 0)
 * or an account's with its key of generation 1, numbered and added now,
 * its scope cam, with an expiry and a label (label NULL: neither) */
static void member_row(npf_callee *d, uint64_t account, const uint8_t pub[32], const char *label)
{
    npf_paired *p = &d->paired[d->npaired++];
    npf_identity a;
    memset(p, 0, sizeof *p);
    p->id = ++d->row_seq;
    p->added = time(NULL);
    snprintf(p->role, sizeof p->role, "member");
    if ((p->account = account)) {
        akey(account, 1, &a);
        p->gen = p->kgen = 1;
        memcpy(p->apk, a.sign_pub, 32);
    } else {
        memcpy(p->pub, pub, 32);
    }
    p->scope = scope_cam();
    if (label) {
        snprintf(p->label, sizeof p->label, "%s", label);
        p->until = time(NULL) + 3600;
    }
}

/* row p is the member's row was still, to the last field */
static int row_same(const npf_paired *p, const npf_paired *was)
{
    return p && p->id == was->id && p->account == was->account && !npf_callee_row_admin(p) && p->until == was->until
           && p->added == was->added && strcmp(p->label, was->label) == 0 && p->scope && p->scope->n == 1
           && strcmp(p->scope->g[0].res, "cam") == 0 && p->scope->g[0].ncan == -1;
}

/* A pairing changes the list only when the state with the change can be
 * written (third-party review, 2026-11-28). The file at its limit to the
 * byte: a member's second share code whose label its row would take is
 * refused, no use gone, the row as it was. Then over the limit
 * (revocations kept since: nobody asks whether they fit): a member pairing
 * with the password, a key's row and an account's, is refused and stays
 * the member it was, its row, number, scope, expiry and label (the old row
 * went first, and only the new one was taken back). With room again both
 * are admins in new rows. A full list: a member is still promoted (its row
 * replaced), another account refused with the list as it was. */
static void promote_full(const char *dir)
{
    static npf_callee d;
    static npf_node node;
    static const char st[] = "{\"password\":\"pw-123456\",\"owner\":\"77\"}";
    npf_loop *loop = npf_loop_new();
    npf_identity iss;
    npf_paired wk, wa, wb;
    uint8_t seed[32] = {9}, ka[32] = {1}, kb[32] = {2}, kc[32] = {3};
    char path[256], s1[NPF_SHARE_SECRET];
    const char *r;
    uint32_t seq, big;
    size_t pl;
    int rows, tight = 0, i;
    snprintf(path, sizeof path, "%s/promote-state.json", dir);
    npf_file_write(path, st, sizeof st - 1, 0600);
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0
              && !d.damaged && d.npaired == 0, "a promotion that cannot be written: init");
    npf_callee_attach(&d, &node);
    issuer(&node, &iss);
    npf_timer_cancel(loop, d.t_watch);
    d.t_watch = NULL;
    d.machine_peers = 1;
    d.row_seq = (uint32_t)time(NULL);       /* (numbers of now, as row_next gives) */
    member_row(&d, 0, ka, "the camera's");
    member_row(&d, 600, NULL, "the neighbour");
    member_row(&d, 601, NULL, NULL);
    npf_share_parse("K7Q2-ABCD-EFGH", NULL, s1);
    d.nshares = 1;
    memset(&d.shares[0], 0, sizeof d.shares[0]);
    snprintf(d.shares[0].id, sizeof d.shares[0].id, "K7Q2");
    snprintf(d.shares[0].secret, sizeof d.shares[0].secret, "%s", s1);
    d.shares[0].uses = 9;
    d.shares[0].expires = time(NULL) + 600;
    memset(d.shares[0].label, 'L', NPF_LABEL_LEN);
    d.shares[0].scope = scope_cam();
    rows = state_fill(&d);
    for (pl = strlen(d.password); pl < sizeof d.password - 1 && !tight; pl++) {    /* to the byte: the password longer */
        d.password[pl] = 'x';
        tight = state_write(&d) < 0;
    }
    d.password[pl - 1] = 0;
    CHECK(tight && rows > 8 && rows < NPF_MAX_PAIRED - 2 && state_write(&d) == 0,
          "the state file full to the byte (%d rows)", rows);
    wk = *npf_callee_key_row(&d, ka), wa = *arow(&d, 600), wb = *arow(&d, 601);
    seq = d.row_seq;

    /* a share code's label into a row without one: the state would not fit */
    CHECK((r = pair(&d, &node, &iss, kc, s1, NPF_GRANT_IDENT, 601, 1, NULL)) && strcmp(r, "forbidden") == 0
              && row_same(arow(&d, 601), &wb) && d.shares[0].uses == 9 && state_write(&d) == 0,
          "a member's second code, its label not fitting: refused, no use gone, the row as it was, the state still "
          "written (%s)", r ? r : "paired");

    /* over the limit: a member by the password */
    for (i = 0; i < 16; i++) {              /* (by more than a member's row: the first one refused frees no room for the second) */
        npf_revoke rv = {.account = 9000 + (uint64_t)i, .before = time(NULL)};
        d.ops.revoke(&node, &rv, &d);
    }
    CHECK(d.nrevokes == 16 && state_write(&d) < 0, "revocations kept since: the state is over its limit");
    CHECK((r = pair(&d, &node, &iss, ka, NULL, 0, 0, 0, NULL)) && strcmp(r, "forbidden") == 0 && d.npaired == rows
              && row_same(npf_callee_key_row(&d, ka), &wk) && d.row_seq == seq,
          "a member (a key's row) with the password, its admin row not fitting: refused, the member's row, scope, "
          "expiry and label as they were (%s)", r ? r : "paired");
    CHECK((r = pair(&d, &node, &iss, kb, NULL, NPF_GRANT_IDENT, 600, 1, NULL)) && strcmp(r, "forbidden") == 0 && d.npaired == rows
              && row_same(arow(&d, 600), &wa) && d.row_seq == seq,
          "a member (an account's row) with the password: the same (%s)", r ? r : "paired");
    CHECK(d.paired[0].id == wk.id && d.paired[1].id == wa.id && d.paired[2].id == wb.id, "and each row in its place");

    /* room again */
    big = d.paired[3].id;                   /* (a large one) */
    CHECK(npf_callee_unpair(&d, big) == 0 && state_write(&d) == 0, "a large row removed: room again");
    CHECK(!pair(&d, &node, &iss, ka, NULL, 0, 0, 0, NULL) && npf_callee_key_row(&d, ka)
              && npf_callee_row_admin(npf_callee_key_row(&d, ka)) && npf_callee_key_row(&d, ka)->id > seq
              && !npf_callee_key_row(&d, ka)->scope && !npf_callee_key_row(&d, ka)->until && !npf_callee_row(&d, wk.id)
              && d.npaired == rows - 1, "the key's member with the password now: an admin in a new row, the old one gone");
    CHECK(!pair(&d, &node, &iss, kb, NULL, NPF_GRANT_IDENT, 600, 1, NULL) && is_adm(&d, 600) && arow(&d, 600)->id > seq
              && !arow(&d, 600)->scope && !arow(&d, 600)->until && !npf_callee_row(&d, wa.id) && d.npaired == rows - 1,
          "the account's member too");

    /* the list full */
    npf_callee_free(&d);
    d.nrevokes = 0;
    d.password[9] = 0;
    member_row(&d, 601, NULL, NULL);
    wb = *arow(&d, 601);
    while (d.npaired < NPF_MAX_PAIRED)
        fill_row(&d, 0, 0);
    seq = d.row_seq;
    CHECK(state_write(&d) == 0 && (r = pair(&d, &node, &iss, kc, NULL, NPF_GRANT_IDENT, 700, 1, NULL))
              && strcmp(r, "auth_failed") == 0 && d.npaired == NPF_MAX_PAIRED && !arow(&d, 700) && d.row_seq == seq
              && row_same(&d.paired[0], &wb), "the list full: another account with the password refused, the list as it was");
    CHECK(!pair(&d, &node, &iss, kb, NULL, NPF_GRANT_IDENT, 601, 1, NULL) && is_adm(&d, 601) && d.npaired == NPF_MAX_PAIRED
              && arow(&d, 601)->id == seq + 1 && arow(&d, 601) == &d.paired[NPF_MAX_PAIRED - 1] && !npf_callee_row(&d, wb.id)
              && d.paired[0].account == 100000 + wb.id + 1,
          "the list full: a member with the password still becomes an admin (its row replaced, the others in order)");
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* The state as a test compares it (free): what state.json holds and what
 * goes back with it, the rows' and the owner's names (in no file); not
 * unsaved */
static char *state_text(const npf_callee *d)
{
    npf_out w = {0};
    int i;
    npf_out_printf(&w, "pw %s fails %d %lld %lld cert %zu owner %llu %u %u %016llx op %d [%s] bind %llu %u %lld "
                   "reset %d %llu seq %u floor %lld\n", d->password, d->fails, (long long)d->locked_until,
                   (long long)d->lock_secs, d->cert_len, (unsigned long long)d->owner, (unsigned)d->owner_gen,
                   (unsigned)d->owner_kgen, (unsigned long long)npf_fp(d->owner_apk), d->owner_op_set, d->owner_login,
                   (unsigned long long)d->pending_owner, (unsigned)d->pending_row, (long long)d->pending_until,
                   d->owner_reset_pending, (unsigned long long)d->reset_account, (unsigned)d->row_seq,
                   (long long)d->revoke_floor);
    for (i = 0; i < d->npaired; i++) {
        const npf_paired *p = &d->paired[i];
        npf_out_printf(&w, "row %u %llu %u %u %016llx %016llx %lld %s [%s] %lld [%s] %s", (unsigned)p->id,
                       (unsigned long long)p->account, (unsigned)p->gen, (unsigned)p->kgen,
                       (unsigned long long)npf_fp(p->apk), (unsigned long long)npf_fp(p->pub), (long long)p->added,
                       p->role, p->label, (long long)p->until, p->login, p->scope ? "" : "all");
        npf_scope_json(&w, p->scope, 1);
        npf_out_printf(&w, "\n");
    }
    for (i = 0; i < d->nshares; i++) {
        const npf_share *v = &d->shares[i];
        npf_out_printf(&w, "code %s %s %lld %lld %lld %d [%s] %lld by %d %u %llu %llx %u %s", v->id, v->secret,
                       (long long)v->uses, (long long)v->expires, (long long)v->fails, v->temp, v->label,
                       (long long)v->member_ttl, v->by_src, (unsigned)v->by_row, (unsigned long long)v->by_account,
                       (unsigned long long)v->by_key, (unsigned)v->by_issued, v->scope ? "" : "all");
        npf_scope_json(&w, v->scope, 1);
        npf_out_printf(&w, "\n");
    }
    for (i = 0; i < d->nrevokes; i++)
        npf_out_printf(&w, "revoked %llu %lld\n", (unsigned long long)d->revokes[i].account, (long long)d->revokes[i].before);
    for (i = 0; i < d->nkey_revokes; i++)
        npf_out_printf(&w, "revoked %llu %llx %lld\n", (unsigned long long)d->key_revokes[i].account,
                       (unsigned long long)d->key_revokes[i].key, (long long)d->key_revokes[i].before);
    return w.failed ? NULL : w.p;
}

/* the members and the code the changes below are made to: a key's row and
 * account 600's (scope cam, an expiry, a label), account 601's (scope cam
 * alone), each with its name as the platform gave it, the owner's too; a
 * share code of cam with a label of 64 bytes */
static void give_base(npf_callee *d, const char *secret)
{
    static const uint8_t ka[32] = {1};
    int i;
    d->row_seq = (uint32_t)time(NULL);
    member_row(d, 0, ka, "the camera's");
    member_row(d, 600, NULL, "the neighbour");
    member_row(d, 601, NULL, NULL);
    for (i = 0; i < 3; i++)
        snprintf(d->paired[i].login, sizeof d->paired[i].login, "u***%d@example.com", i);
    snprintf(d->owner_login, sizeof d->owner_login, "o***r@example.com");
    d->nshares = 1;
    memset(&d->shares[0], 0, sizeof d->shares[0]);
    snprintf(d->shares[0].id, sizeof d->shares[0].id, "K7Q2");
    snprintf(d->shares[0].secret, sizeof d->shares[0].secret, "%s", secret);
    d->shares[0].uses = 9;
    d->shares[0].expires = time(NULL) + 600;
    memset(d->shares[0].label, 'L', NPF_LABEL_LEN);
    d->shares[0].scope = scope_cam();
}

/* each change that gives, made by its operation: 1 when refused as that
 * operation refuses (at: why it cannot be kept, below) */
enum { AT_TIGHT, AT_OVER, AT_RO };
typedef struct give_ctx {
    npf_callee  *d;
    npf_node    *node;
    npf_identity iss;
    char         s1[NPF_SHARE_SECRET];
    int          at;
} give_ctx;

static int give_narrow(give_ctx *x)
{
    npf_scope_ent to = {.res = "cam", .can = {"read"}, .ncan = 1};
    return npf_callee_narrow(x->d, &to) == -2;
}

static int give_drop(give_ctx *x)
{
    return npf_callee_drop(x->d, "cam") == -2;
}

static int give_code(give_ctx *x)
{
    npf_share one = {.uses = 1};
    int i;
    for (i = 0; i < NPF_PENDING_MAX; i++)   /* (the pairings' sessions ended: their call_end unanswered) */
        x->node->pending[i].fn = NULL;
    share_rc = 99;
    return npf_callee_share_new(x->d, &one, 3600, share_got, NULL) == 0 && share_answer(x->node, "WXYZ") == 0
           && share_rc == -7 && !share_code[0];
}

static int give_pair(give_ctx *x, uint8_t key, const char *code, uint64_t account)
{
    uint8_t pub[32] = {key};
    const char *r = pair(x->d, x->node, &x->iss, pub, code, NPF_GRANT_IDENT, account, 1, NULL);
    return r && strcmp(r, x->at == AT_RO ? "error" : "forbidden") == 0;    /* (not written; would not fit) */
}

static int give_pw_new(give_ctx *x) { return give_pair(x, 0x41, NULL, 700); }
static int give_pw_member(give_ctx *x) { return give_pair(x, 0x42, NULL, 600); }
static int give_code_new(give_ctx *x) { return give_pair(x, 0x43, x->s1, 701); }
static int give_code_member(give_ctx *x) { return give_pair(x, 0x44, x->s1, 601); }
static int give_pw_owner(give_ctx *x) { return give_pair(x, 0x45, NULL, 77) && !x->d->owner_kgen; }

/* a member given more: -4 it would not fit, -5 it cannot be written */
static int give_member(give_ctx *x, uint64_t account, npf_scope *sc, int64_t until, const char *label)
{
    return npf_callee_member_set(x->d, arow(x->d, account)->id, sc, sc != NULL, until, label) == (x->at == AT_RO ? -5 : -4);
}

static int give_scope_more(give_ctx *x)
{
    npf_scope *sc = calloc(1, sizeof *sc + 2 * sizeof sc->g[0]);
    if (!sc)
        return 0;
    sc->n = 2;
    snprintf(sc->g[0].res, sizeof sc->g[0].res, "cam");
    snprintf(sc->g[1].res, sizeof sc->g[1].res, "door");
    sc->g[0].ncan = sc->g[1].ncan = -1;
    return give_member(x, 601, sc, -1, NULL);
}

static int give_until_later(give_ctx *x) { return give_member(x, 600, NULL, arow(x->d, 600)->until + 86400, NULL); }
static int give_until_never(give_ctx *x) { return give_member(x, 600, NULL, 0, NULL); }
static int give_label(give_ctx *x) { return give_member(x, 601, NULL, -1, "the neighbour's daughter"); }

/* when each is refused: the file full to the byte (one that makes the
 * state smaller fits: not run), over its limit, its directory read-only */
static const struct {
    const char *what;
    int       (*run)(give_ctx *);
    int         at[3];
} gives[] = {
    {"a resource's grants narrowed", give_narrow, {1, 1, 1}},
    {"a resource forgotten", give_drop, {0, 1, 1}},
    {"a share code made", give_code, {1, 1, 1}},
    {"the password, an account not on the list", give_pw_new, {1, 1, 1}},
    {"the password, a member", give_pw_member, {0, 1, 1}},
    {"a share code, an account not on the list", give_code_new, {1, 1, 1}},
    {"a share code, a member (its label taken)", give_code_member, {1, 1, 1}},
    {"the password, the owner (its account key noted)", give_pw_owner, {1, 1, 1}},
    {"a member's scope with a resource more", give_scope_more, {1, 1, 1}},
    {"a member's expiry later", give_until_later, {0, 1, 1}},
    {"a member's expiry removed", give_until_never, {0, 1, 1}},
    {"a member's label", give_label, {1, 1, 1}},
};

static void gives_refused(give_ctx *x, const char *path, int at, const char *when)
{
    npf_callee *d = x->d;
    size_t i;
    for (i = 0; i < sizeof gives / sizeof gives[0]; i++) {
        char *was, *now, *fwas = NULL, *fnow = NULL;
        long nwas, nnow;
        int ok, uns = d->unsaved;
        if (!gives[i].at[at])
            continue;
        x->at = at;
        was = state_text(d);
        nwas = npf_file_read(path, &fwas);
        sig_sent[0] = 0;
        ok = gives[i].run(x);
        now = state_text(d);
        nnow = npf_file_read(path, &fnow);
        CHECK(ok, "%s, %s: refused", gives[i].what, when);
        CHECK(was && now && strcmp(was, now) == 0, "%s, %s: the state in memory as it was, the names too", gives[i].what, when);
        CHECK(nwas > 0 && nnow == nwas && memcmp(fwas, fnow, (size_t)nwas) == 0, "%s, %s: the file as it was, byte for byte",
              gives[i].what, when);
        CHECK(d->unsaved == uns, "%s, %s: unsaved or not as it was (%d)", gives[i].what, when, uns);
        CHECK(!d->recheck && !strstr(sig_sent, "\"paired_sync\"") && !strstr(sig_sent, "\"key_sync\"")
                  && !strstr(sig_sent, "\"lock_report\"") && !strstr(sig_sent, "\"share_del\"") == (gives[i].run != give_code),
              "%s, %s: nobody told, no session rechecked (a code not made: the platform forgets its locator)",
              gives[i].what, when);
        if (at == AT_TIGHT) {               /* (what is in memory writes the very file) */
            free(fnow);
            fnow = NULL;
            CHECK(state_write(d) == 0 && npf_file_read(path, &fnow) == nwas && memcmp(fwas, fnow, (size_t)nwas) == 0,
                  "%s, %s: written again, the same file", gives[i].what, when);
        }
        free(was);
        free(now);
        free(fwas);
        free(fnow);
    }
}

/* each change that takes, made by its operation: 1 when in force as that
 * operation says (the state not written: -2 where it answers) */
static int take_scope_less(give_ctx *x)
{
    npf_scope *sc = scope_cam();            /* (account 601's: all of cam; to its reading alone) */
    if (!sc)
        return 0;
    sc->g[0].ncan = 1;
    snprintf(sc->g[0].can[0], sizeof sc->g[0].can[0], "read");
    return npf_callee_member_set(x->d, arow(x->d, 601)->id, sc, 1, -1, NULL) == -2 && arow(x->d, 601)->scope == sc;
}

static int take_until_sooner(give_ctx *x)
{
    int64_t to = time(NULL) + 60;           /* (account 600's: in an hour) */
    return npf_callee_member_set(x->d, arow(x->d, 600)->id, NULL, 0, to, NULL) == -2 && arow(x->d, 600)->until == to;
}

static int take_password(give_ctx *x)
{
    return npf_callee_password_set(x->d, "another-pw-12") == -2 && x->d->ops.password(x->node, NULL, x->d)
           && strcmp(x->d->ops.password(x->node, NULL, x->d), "another-pw-12") == 0;
}

/* a device its user logs in on: the account logged in, named by the
 * platform, is the owner (the reset of the one before void) */
static int take_login_owner(give_ctx *x)
{
    static const uint8_t op[16] = {7};
    x->d->by_login = 1;
    npf_callee_owner_said(x->d, 79, op, 79, 1);
    x->d->by_login = 0;
    return x->d->owner == 79 && !x->d->owner_reset_pending;
}

static int take_wrong_pw(give_ctx *x)
{
    int was = x->d->fails;
    x->d->ops.pair_failed(x->node, NULL, x->d);
    return x->d->fails == was + 1;
}

static int take_wrong_code(give_ctx *x)
{
    x->d->ops.pair_failed(x->node, x->s1, x->d);
    return x->d->nshares == 1 && x->d->shares[0].fails == 1;
}

static int take_expired(give_ctx *x)
{
    static const uint8_t pub[32] = {0x51};
    x->d->paired[1].until = time(NULL) - 1; /* (account 600's) */
    x->d->ops.authorized(x->node, pub, x->d);   /* anybody's session */
    return !arow(x->d, 600) && x->d->npaired == 1;
}

static int take_unpair_key(give_ctx *x)
{
    return npf_callee_unpair(x->d, x->d->paired[0].id) == -2 && x->d->npaired == 0;
}

static int take_code_del(give_ctx *x)
{
    return npf_callee_share_del(x->d, "K7Q2") == -2 && x->d->nshares == 0;
}

static int take_owner_reset(give_ctx *x)
{
    return npf_callee_owner_reset(x->d) == -2 && !x->d->owner && x->d->owner_reset_pending && x->d->reset_account == 77;
}

static int take_no_owner(give_ctx *x)
{
    x->d->owner = 78;
    npf_callee_owner_said(x->d, 0, NULL, 0, 0);
    return !x->d->owner;
}

/* the platform's revocations: acknowledged (0) only once on disk, the
 * notice again being that write tried again */
static int take_revoke(give_ctx *x)
{
    npf_revoke rv = {.account = 9100, .before = 1000};
    int rc = x->d->ops.revoke(x->node, &rv, x->d);
    return x->d->nrevokes == 1 && x->d->revokes[0].account == 9100 && (x->d->unsaved ? rc == -1 : rc == 0);
}

static int take_revoke_row(give_ctx *x)
{
    static uint32_t id;                     /* (account 601's row: gone at the notice again) */
    npf_revoke rv = {.account = 601, .remove = arow(x->d, 601) ? id = arow(x->d, 601)->id : id};
    int rc = x->d->ops.revoke(x->node, &rv, x->d);
    return !arow(x->d, 601) && (x->d->unsaved ? rc == -1 : rc == 0);
}

/* in this order on one state (give_base's, owner 77); told: the platform's
 * lists sent and the sessions rechecked; again: what writes it once the
 * directory is writable (NULL: any write) */
static const struct {
    const char *what;
    int       (*run)(give_ctx *);
    int         told;
    int       (*again)(give_ctx *);
} takes[] = {
    {"a member's scope with less", take_scope_less, 1, NULL},
    {"a member's expiry sooner", take_until_sooner, 1, NULL},
    {"the password changed", take_password, 0, NULL},
    {"an account's credentials revoked", take_revoke, 1, take_revoke},
    {"a row removed by the platform", take_revoke_row, 1, take_revoke_row},
    {"a wrong password counted", take_wrong_pw, 0, NULL},
    {"a share code's wrong secret counted", take_wrong_code, 0, NULL},
    {"a member past its expiry", take_expired, 1, NULL},
    {"a member removed here", take_unpair_key, 1, NULL},
    {"a share code deleted", take_code_del, 0, NULL},
    {"the owner forgotten here", take_owner_reset, 1, NULL},
    {"the account logged in, the owner the platform names", take_login_owner, 1, NULL},
    {"no owner any more, the platform says", take_no_owner, 1, NULL},
};

/* each with the state's directory read-only: in force at once, the file as
 * it was, unsaved; written by the next write that can be (npf_save's), the
 * last one by itself within 5 s of the directory being writable again */
static void takes_in_force(give_ctx *x, npf_loop *loop, const char *dir, const char *path)
{
    npf_callee *d = x->d;
    size_t i, n = sizeof takes / sizeof takes[0];
    char *f = NULL, *g = NULL;
    long nf, ng;
    for (i = 0; i < n; i++) {
        int ok;
        nf = npf_file_read(path, &f);
        chmod(dir, 0500);
        sig_sent[0] = 0;
        ok = takes[i].run(x);
        ng = npf_file_read(path, &g);
        CHECK(ok, "%s, the directory read-only: in force", takes[i].what);
        CHECK(d->unsaved && nf > 0 && ng == nf && memcmp(f, g, (size_t)nf) == 0, "%s: unsaved, the file as it was",
              takes[i].what);
        CHECK(!strstr(sig_sent, "\"paired_sync\"") == !takes[i].told && !d->recheck == !takes[i].told,
              "%s: the platform's lists and the sessions' recheck %s", takes[i].what, takes[i].told ? "follow" : "not needed");
        LOOP_UNTIL(loop, !d->recheck, 500);
        chmod(dir, 0700);
        free(f);
        free(g);
        f = g = NULL;
        if (takes[i].again)
            CHECK(takes[i].again(x) && !d->unsaved, "%s: the notice again writes it and is acknowledged", takes[i].what);
        else if (i + 1 < n)
            CHECK(state_write(d) == 0 && !d->unsaved, "%s: written by the next write", takes[i].what);
    }
    npf_callee_on_login(d);                 /* (the 5 s watch, cancelled above, runs again) */
    CHECK(d->unsaved && d->t_watch, "the last one left unsaved, the directory writable again");
    LOOP_UNTIL(loop, !d->unsaved, 6000);
    nf = npf_file_read(path, &f);
    CHECK(!d->unsaved && state_write(d) == 0 && (ng = npf_file_read(path, &g)) == nf && nf > 0
              && memcmp(f, g, (size_t)nf) == 0 && !strstr(f, "\"owner\""),
          "written within 5 s by itself: the file is the state in force");
    free(f);
    free(g);
}

/* the node's certificate as the platform issues it: an intermediate of a
 * root trusted here and the node's own under it, of key generation 3
 * (bind_approve reads that from it) */
static void node_chain(npf_node *n)
{
    uint8_t s[32] = {1};
    npf_identity root, inter;
    size_t p = 0, el;
    int k;
    npf_identity_from_seed(&root, s);
    s[0] = 2;
    npf_identity_from_seed(&inter, s);
    memcpy(n->cfg.roots[0], root.sign_pub, 32);
    n->cfg.nroots = 1;
    for (k = 0; k < 2; k++, p += 32 + el + 128) {
        const npf_identity *by = k ? &inter : &root, *of = k ? &n->id : &inter;
        uint8_t *c = n->cert + p;
        memset(c, 0, 40);
        c[0] = 1, c[1] = k ? NPF_CERT_NODE : NPF_CERT_INTERMEDIATE;
        le32(c + 2, (uint32_t)npf_fp(by->sign_pub));
        le32(c + 26, 0xffffffffu);
        if (k)
            c[32] = 1, c[33] = 4, le32(c + 34, 3);
        else
            c[32] = 5, c[33] = 2, le16(c + 34, 1u << NPF_CERT_NODE);
        le16(c + 30, (unsigned)(el = k ? 6 : 4));
        memcpy(c + 32 + el, of->sign_pub, 32);
        memcpy(c + 64 + el, of->dh_pub, 32);
        npf_sign2(c + 96 + el, by->sign_sk, "npf-cert-v1", 11, c, 96 + el);
    }
    n->cert_len = p;
}

/* what a session's tunnel was given to send: the last control message */
static char ctl_sent[1024];
static int ctl_take(void *arg, const uint8_t *p, size_t n)
{
    (void)arg;
    snprintf(ctl_sent, sizeof ctl_sent, "%.*s", n > NPF_CU_HDR ? (int)(n - NPF_CU_HDR) : 0, (const char *)p + NPF_CU_HDR);
    return 0;
}

static int saves;
static void save_seen(void *arg) { (void)arg; saves++; }

/* every request that waits answered with msg (one of them understands it) */
static void answer_all(npf_node *node, const char *msg)
{
    static npf_jtok tok[16];
    npf_json j;
    npf_env e = {.status = "ok"};
    int i;
    if (npf_json_parse(&j, msg, strlen(msg), tok, 16) < 0)
        return;
    e.j = &j;
    for (i = 0; i < NPF_PENDING_MAX; i++)
        if (node->pending[i].fn) {
            npf_reply_fn fn = node->pending[i].fn;
            node->pending[i].fn = NULL;
            fn(node, &e, 1, node->pending[i].arg);
        }
}

/* What each login brings and changes nothing is not written again: the
 * device's certificate (the one kept), the platform's word that it has our
 * share codes still */
static void login_writes(give_ctx *x, npf_loop *loop)
{
    npf_callee *d = x->d;
    uint8_t cert[164];
    int i;
    memcpy(cert, x->node->cert, sizeof cert);
    for (i = 0; i < NPF_PENDING_MAX; i++)
        x->node->pending[i].fn = NULL;
    d->on_save = save_seen;
    saves = 0;
    npf_callee_cert(d, cert, sizeof cert);
    CHECK(saves == 1 && !d->unsaved && d->cert_len == sizeof cert, "the device's certificate, a new one: kept and written");
    npf_callee_cert(d, cert, sizeof cert);
    npf_callee_on_login(d);
    npf_timer_cancel(loop, d->t_watch);
    d->t_watch = NULL;
    answer_all(x->node, "{\"locators\":[\"K7Q2\"]}");
    CHECK(saves == 1 && d->nshares == 1, "the same certificate again, a login, our share code still at the platform: "
          "nothing written (%d)", saves);
    cert[40] ^= 1;
    npf_callee_cert(d, cert, sizeof cert);
    CHECK(saves == 2 && !d->unsaved, "another certificate: written");
    d->on_save = NULL;
}

/* bind_approve gives (the proof is this device's word for an owner): its
 * statement is on disk before the proof leaves, or there is neither; the
 * owner the platform then commits is taken: in force though not written */
static void bind_given(give_ctx *x, npf_loop *loop, const char *dir, const char *path)
{
    static const npf_tunnel_io io = {.write_ctrl = ctl_take};
    static const char req[] = "{\"v\":1,\"type\":\"bind_approve\",\"id\":\"b1\",\"data\":{\"account_id\":\"500\","
                              "\"operation_id\":\"AAECAwQFBgcICQoLDA0ODw\",\"challenge\":\"AAECAwQFBgcICQoLDA0ODw\","
                              "\"expires\":4102444800}}";
    static const uint8_t pub[32] = {0x61}, op[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    npf_callee *d = x->d;
    npf_tunnel *tun = npf_tunnel_new(loop, 0, &io, NULL, NULL);
    char *was, *now, *f = NULL, *g = NULL;
    npf_jtok tok[32];
    npf_json j;
    npf_call *c;
    uint32_t row;
    long nf, ng;
    npf_callee_free(d);
    d->owner = 0, d->owner_reset_pending = 0, d->reset_account = 0;
    member_row(d, 500, NULL, NULL);
    snprintf(d->paired[0].role, sizeof d->paired[0].role, "admin");
    free(d->paired[0].scope);
    d->paired[0].scope = NULL;
    row = d->paired[0].id;
    node_chain(x->node);
    c = in_as(d, x->node, NPF_AUTH_GRANT, 500, pub);
    CHECK(tun && c && state_write(d) == 0 && npf_json_parse(&j, req, sizeof req - 1, tok, 32) == 0
              && !npf_callee_bind_refused(d, c), "bind: an admin's session of a device nobody owns");
    if (!tun || !c)
        return;
    c->tun = tun;
    was = state_text(d);
    nf = npf_file_read(path, &f);
    chmod(dir, 0500);
    ctl_sent[0] = 0;
    npf_callee_control(x->node, c, &j, d);
    now = state_text(d);
    ng = npf_file_read(path, &g);
    CHECK(strstr(ctl_sent, "\"status\":\"error\"") && strstr(ctl_sent, "internal_error") && !strstr(ctl_sent, "proof"),
          "bind_approve, the directory read-only: an error, no proof (%s)", ctl_sent);
    CHECK(!d->pending_owner && !d->unsaved && was && now && strcmp(was, now) == 0 && nf > 0 && ng == nf
              && memcmp(f, g, (size_t)nf) == 0, "... no statement in memory or in the file, nothing unsaved");
    npf_callee_owner_said(d, 500, op, 0, 0);
    CHECK(!d->owner && d->owner_reset_pending && d->reset_account == 500,
          "... the platform naming that account all the same: refused (nothing was signed)");
    d->owner_reset_pending = 0, d->reset_account = 0;
    chmod(dir, 0700);
    free(g);
    g = NULL;
    ctl_sent[0] = 0;
    npf_callee_control(x->node, c, &j, d);
    CHECK(state_write(d) == 0 && strstr(ctl_sent, "\"status\":\"ok\"") && strstr(ctl_sent, "\"proof\"")
              && strstr(ctl_sent, "\"key_gen\":3") && d->pending_owner == 500 && d->pending_row == row
              && npf_file_read(path, &g) > 0 && strstr(g, "\"bind\":{\"account\":\"500\""),
          "writable: the proof, its statement in the file (%s)", ctl_sent);
    c->tun = NULL;
    npf_tunnel_free(tun);
    npf_call_end(c, "test");
    /* the commit: a take */
    free(f);
    free(g);
    f = g = NULL;
    nf = npf_file_read(path, &f);
    chmod(dir, 0500);
    sig_sent[0] = 0;
    d->ops.bind_committed(x->node, 500, op, d);
    ng = npf_file_read(path, &g);
    CHECK(d->owner == 500 && !arow(d, 500) && !d->pending_owner && d->unsaved && ng == nf && memcmp(f, g, (size_t)nf) == 0
              && strstr(sig_sent, "\"paired_sync\"") && d->recheck,
          "the platform commits it, the directory read-only: the owner at once, unsaved, the lists and the sessions follow");
    LOOP_UNTIL(loop, !d->recheck, 500);
    chmod(dir, 0700);
    free(g);
    g = NULL;
    CHECK(npf_callee_flush(d) == 0 && !d->unsaved && npf_file_read(path, &g) > 0 && strstr(g, "\"owner\":\"500\"")
              && !strstr(g, "\"bind\""), "writable: written");
    free(was);
    free(now);
    free(f);
    free(g);
}

/* The commit point (docs/design/state-commit.md 1): a change that gives is
 * all of it or nothing. Each one (the grants of a resource narrowed or
 * forgotten, a share code made, a pairing by the password or a share code,
 * of a new account or a member's, the owner's key noted, a member given
 * more, a bind statement) with the state file full to the byte, over its
 * limit (revocations kept since) and in a read-only directory: refused, the
 * state in memory (the accounts' names with it) and the file as they were,
 * nobody told. A change that takes: in force at once, written as soon as
 * it can be (takes_in_force). */
static void commit_point(const char *dir)
{
    static const sig_ops ops = {.via = "ws", .send_json = sig_take, .last_rx = sig_heard};
    static const char st[] = "{\"password\":\"pw-123456\",\"owner\":\"77\"}";
    static npf_sig sig;
    static npf_callee d;
    static npf_node node;
    static give_ctx x = {.d = &d, .node = &node};
    npf_loop *loop = npf_loop_new();
    uint8_t seed[32] = {9};
    char path[256];
    size_t pl;
    int rows, tight = 0, ro, i;
    snprintf(path, sizeof path, "%s/commit-state.json", dir);
    npf_file_write(path, st, sizeof st - 1, 0600);
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0
              && !d.damaged && d.npaired == 0, "the commit point: init");
    npf_callee_attach(&d, &node);
    issuer(&node, &x.iss);
    npf_timer_cancel(loop, d.t_watch);
    d.t_watch = NULL;
    d.machine_peers = 1;
    sig.ops = &ops;
    sig.ready = 1;
    node.sc.c[SR_MAIN].s = &sig;
    node.online = 1;
    npf_share_parse("K7Q2-ABCD-EFGH", NULL, x.s1);

    /* full to the byte */
    give_base(&d, x.s1);
    rows = state_fill(&d);
    for (pl = strlen(d.password); pl < sizeof d.password - 1 && !tight; pl++) {
        d.password[pl] = 'x';
        tight = state_write(&d) < 0;
    }
    d.password[pl - 1] = 0;
    CHECK(tight && rows > 8 && state_write(&d) == 0 && !d.unsaved, "the state file full to the byte (%d rows)", rows);
    gives_refused(&x, path, AT_TIGHT, "the file full");

    /* over its limit */
    for (i = 0; i < 16; i++) {
        npf_revoke rv = {.account = 9000 + (uint64_t)i, .before = time(NULL)};
        d.ops.revoke(&node, &rv, &d);
    }
    LOOP_UNTIL(loop, !d.recheck, 500);
    CHECK(d.nrevokes == 16 && state_write(&d) < 0 && !d.recheck, "revocations kept since: the state is over its limit");
    gives_refused(&x, path, AT_OVER, "the state over its limit");

    /* a read-only directory */
    npf_callee_free(&d);
    d.nrevokes = 0;
    d.password[9] = 0;
    give_base(&d, x.s1);
    CHECK(state_write(&d) == 0, "a small state, written");
    chmod(dir, 0500);
    ro = access(dir, W_OK) != 0;            /* (root writes anywhere) */
    if (ro)
        gives_refused(&x, path, AT_RO, "the directory read-only");
    chmod(dir, 0700);
    /* the code's last use: not gone, the code kept (the platform not told) */
    d.shares[0].uses = 1;
    CHECK(state_write(&d) == 0 && !d.unsaved, "writable again: written");
    chmod(dir, 0500);
    if (ro)
        gives_refused(&x, path, AT_RO, "the directory read-only, the code's last use");
    chmod(dir, 0700);
    /* what a pairing takes comes first and stays: the password was right,
     * its count of failures starts again though the pairing is refused */
    d.shares[0].uses = 9;
    d.fails = 3;
    CHECK(state_write(&d) == 0, "three wrong passwords counted, written");
    chmod(dir, 0500);
    x.at = AT_RO;
    if (ro)
        CHECK(give_pw_new(&x) && !d.fails && d.unsaved && !arow(&d, 700) && d.npaired == 3,
              "the password right, the pairing refused: its count of failures cleared all the same, unsaved");
    chmod(dir, 0700);
    CHECK(state_write(&d) == 0 && !d.unsaved, "writable again: written");
    login_writes(&x, loop);
    if (ro) {
        takes_in_force(&x, loop, dir, path);
        bind_given(&x, loop, dir, path);
    }
    /* the node's watch on its requests' answers comes due (10 s after the
     * first: this test takes longer under load): the connection heard from,
     * kept (one never heard from was pinged: the fake has no ping, a call
     * through NULL, 2026-11-30) */
    CHECK(node.t_expect && npf_timer_set(loop, node.t_expect, 0) == 0, "a request out: its answer watched");
    npf_loop_once(loop, 0);
    CHECK(!node.t_expect && node.online && node.sc.c[SR_MAIN].s == &sig, "the watch due: the connection heard from, kept");
    node.online = 0;
    node.sc.c[SR_MAIN].s = NULL;            /* (not a connection the node closes) */
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* The owner (device-account.md 0.5, 0.10 scenario 8): a device its user
 * logs in on (by_login) takes only the account logged in on it, refusing
 * another the platform names (owner_reset{account, op}); an embedded one
 * only an account it signed a bind statement for, the statement noted with
 * its row and kept across a restart, void once that row goes; the owner's
 * key from the row (as it is then) or the terminal logged in */
static void owners(const char *dir)
{
    static npf_callee d, again;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    npf_identity a;
    char path[256];
    uint8_t seed[32] = {4}, op[16] = {1, 2, 3}, op2[16] = {4, 5, 6};
    const char *code = "K7Q2-ABCD-EFGH";
    snprintf(path, sizeof path, "%s/login-state.json", dir);
    roles_state(path, "member", code, 5, time(NULL) + 3600);    /* owner 77, admin 500 (row 1), member 501 (row 2), a share code */
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw") == 0
              && d.owner == 77, "owners: init");
    npf_callee_attach(&d, &node);
    npf_timer_cancel(loop, d.t_watch);
    d.t_watch = NULL;

    /* embedded: a statement or nothing */
    npf_callee_owner_said(&d, 77, op, 0, 0);
    CHECK(d.owner == 77 && d.owner_op_set && memcmp(d.owner_op, op, 16) == 0 && d.nshares == 1,
          "the owner it has, named: its operation noted, nothing else");
    npf_callee_owner_said(&d, 80, op2, 0, 0);
    CHECK(d.owner == 77 && d.nshares == 1 && d.owner_reset_pending && d.reset_account == 80 && d.reset_op_set
              && memcmp(d.reset_op, op2, 16) == 0, "another named, no statement for it: refused, owner_reset{80, its op} asked");
    npf_callee_owner_said(&d, 77, op, 0, 0);
    CHECK(d.owner == 77 && d.owner_reset_pending, "the platform's word of an owner waits for the reset's answer");
    npf_callee_owner_said(&d, 0, NULL, 0, 0);
    CHECK(d.owner == 0 && d.nshares == 0 && !d.owner_kgen, "no owner said (a reset pending too): none here, its codes and key gone");
    d.owner_reset_pending = 0, d.reset_account = 0;
    d.pending_owner = 500, d.pending_row = 1, d.pending_until = time(NULL) + 600;
    memcpy(d.pending_op, op, 16);
    CHECK(state_write(&d) == 0 && npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && again.pending_owner == 500
              && again.pending_row == 1 && memcmp(again.pending_op, op, 16) == 0, "a bind statement signed: kept across a restart");
    npf_callee_free(&again);
    npf_callee_owner_said(&d, 500, op2, 0, 0);
    CHECK(d.owner == 0 && d.owner_reset_pending && d.reset_account == 500 && d.pending_owner == 500,
          "the account named with another operation than the statement's: refused");
    d.owner_reset_pending = 0, d.reset_account = 0;
    akey(500, 2, &a);
    ((npf_paired *)arow(&d, 500))->kgen = 2;            /* the row advanced since the statement */
    memcpy(((npf_paired *)arow(&d, 500))->apk, a.sign_pub, 32);
    npf_callee_owner_said(&d, 500, op, 0, 0);
    CHECK(d.owner == 500 && !arow(&d, 500) && d.owner_kgen == 2 && memcmp(d.owner_apk, a.sign_pub, 32) == 0 && !d.pending_owner
              && !d.owner_reset_pending, "with its operation: the owner, its key the row's as it is now, the row gone");
    /* the row gone before the commit */
    roles_state(path, "member", code, 5, time(NULL) + 3600);
    npf_callee_refresh(&d);
    d.owner = 0;
    d.pending_owner = 501, d.pending_row = 2, d.pending_until = time(NULL) + 600;
    memcpy(d.pending_op, op, 16);
    CHECK(npf_callee_unpair(&d, 2) == 0 && !d.pending_owner, "its row removed: the statement void");
    d.ops.bind_committed(&node, 501, op, &d);
    CHECK(d.owner == 0 && d.owner_reset_pending && d.reset_account == 501, "the commit then: refused, the platform asked to clear");
    d.owner_reset_pending = 0, d.reset_account = 0;
    d.pending_owner = 500, d.pending_row = 1, d.pending_until = time(NULL) + 600;
    memcpy(d.pending_op, op, 16);
    {
        npf_revoke rv = {.account = 500, .before = 1, .remove = 1};
        d.ops.revoke(&node, &rv, &d);
    }
    CHECK(!d.pending_owner && !arow(&d, 500), "removed by the platform (another admin): void too");
    d.owner_reset_pending = 0;

    /* by_login */
    roles_state(path, "member", code, 5, time(NULL) + 3600);
    npf_callee_refresh(&d);
    d.by_login = 1;
    npf_callee_owner_said(&d, 77, op, 77, 1);
    CHECK(d.owner == 77 && d.nshares == 1 && d.owner_kgen == 1, "the owner the platform names is the one logged in: nothing changes");
    npf_callee_owner_said(&d, 80, op, 77, 1);
    CHECK(d.owner == 77 && d.nshares == 1 && d.owner_reset_pending && d.reset_account == 80,
          "another account (not logged in here): refused, asked to clear, nothing of the owner's touched");
    CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && again.owner_reset_pending && again.reset_account == 80,
          "... and that kept across a restart");
    npf_callee_free(&again);
    npf_callee_owner_said(&d, 77, op, 77, 1);
    CHECK(d.owner == 77 && !d.owner_reset_pending && !d.unsaved && npf_callee_init(&again, path, 123, seed, "default-pw") == 0
              && again.owner == 77 && !again.owner_reset_pending,
          "the owner logged in here named again: the reset void, and written so (not asked after a restart)");
    npf_callee_free(&again);
    npf_callee_owner_said(&d, 80, op, 80, 1);
    CHECK(d.owner == 80 && d.nshares == 0 && d.npaired == 2 && !d.owner_kgen,
          "another account logged in: the owner, the codes and key of the one before gone, the list stays");
    CHECK(npf_callee_init(&again, path, 123, seed, "default-pw") == 0 && again.owner == 80 && again.owner_op_set, "and saved");
    npf_callee_free(&again);
    akey(80, 1, &a);
    npf_callee_owner_key(&d, 80, 1, 1, a.sign_pub);
    CHECK(d.owner_kgen == 1 && d.owner_gen == 1 && memcmp(d.owner_apk, a.sign_pub, 32) == 0, "its key from the terminal here");
    npf_callee_owner_key(&d, 81, 1, 2, a.sign_pub);
    npf_callee_owner_key(&d, 80, 1, 0, a.sign_pub);
    CHECK(d.owner_kgen == 0, "another account's: not taken; none (not approved): cleared");
    npf_callee_owner_key(&d, 80, 1, 1, a.sign_pub);
    akey(80, 2, &a);
    npf_callee_owner_key(&d, 80, 1, 2, a.sign_pub);
    akey(80, 1, &a);
    npf_callee_owner_key(&d, 80, 1, 1, a.sign_pub);
    CHECK(d.owner_kgen == 2, "forward only");
    npf_callee_owner_said(&d, 501, NULL, 501, 1);
    CHECK(d.owner == 501 && !arow(&d, 501) && d.npaired == 1, "a member logs in on it: the owner, its row gone (the owner is not a row)");
    npf_callee_owner_said(&d, 0, NULL, 501, 0);
    CHECK(d.owner == 0 && is_adm(&d, 500), "the platform names no owner: none here, the list stays");
    npf_callee_owner_said(&d, 81, op, 81, 1);
    CHECK(d.owner == 81 && npf_callee_owner_reset(&d) == 0 && d.owner == 0 && d.owner_reset_pending && d.reset_account == 81
              && d.reset_op_set && memcmp(d.reset_op, op, 16) == 0, "an owner, then its reset (a logout offline): the owner and its op asked");
    npf_callee_owner_said(&d, 81, op, 81, 0);
    CHECK(d.owner == 0, "the reset unanswered: the platform still names the one being forgotten, not taken");
    npf_callee_owner_said(&d, 81, op2, 81, 1);
    CHECK(d.owner == 81 && !d.owner_reset_pending, "a session its login brought since: the reset is void, the account is the owner");
    npf_callee_owner_said(&d, 0, NULL, 0, 0);
    d.owner_reset_pending = 0;
    d.damaged = 1;
    npf_callee_owner_said(&d, 81, op, 81, 1);
    CHECK(d.owner == 0, "safe mode: no owner taken");
    d.damaged = 0;
    npf_identity_wipe(&a);
    npf_callee_free(&d);
    npf_node_stop(&node);
    npf_loop_free(loop);
}

/* a share code's issuer (device-account.md 0.5): the session's
 * authorization, an admin's or the owner's only */
static void share_issuer(const char *dir)
{
    static npf_callee d;
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    uint8_t seed[32] = {6}, k[32] = {0x44};
    char path[256];
    npf_share v;
    npf_call *c;
    snprintf(path, sizeof path, "%s/issuer-state.json", dir);
    roles_state(path, "member", "K7Q2-ABCD-EFGH", 5, time(NULL) + 3600);
    CHECK(loop && offline_node(&node, loop, NULL, NULL) == 0 && npf_callee_init(&d, path, 123, seed, "default-pw") == 0,
          "issuer: init");
    npf_callee_attach(&d, &node);
    c = in_as(&d, &node, NPF_AUTH_GRANT, 500, k);
    CHECK(npf_callee_share_by(&d, c, &v) == 0 && v.by_src == NPF_SRC_ROW && v.by_row == 1 && v.by_account == 500
              && v.by_key == npf_fp(k) && v.by_issued == npf_call_issued(c) && strcmp(v.by_call, npf_call_id(c)) == 0,
          "an admin's session: its row, account, terminal and the credential's time");
    npf_call_end(c, "test");
    c = in_as(&d, &node, NPF_AUTH_GRANT, 77, k);
    CHECK(npf_callee_share_by(&d, c, &v) == 0 && v.by_src == NPF_SRC_OWNER && v.by_account == 77, "the owner's");
    npf_call_end(c, "test");
    c = in_as(&d, &node, NPF_AUTH_GRANT, 501, k);
    CHECK(npf_callee_share_by(&d, c, &v) < 0, "a member's: none");
    npf_call_end(c, "test");
    CHECK(npf_callee_share_by(&d, NULL, &v) == 0 && v.by_src == NPF_SRC_NONE, "the device's own (no session)");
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
    char path[256], b[500];
    uint8_t seed[32] = {1};
    size_t i;
    int n;
    snprintf(path, sizeof path, "%s/role-state.json", dir);
    for (i = 0; i < sizeof roles / sizeof roles[0]; i++) {
        n = snprintf(b, sizeof b, "{\"password\":\"pw-123456\",\"paired\":[{\"id\":1,\"account\":\"500\",\"added\":1,\"role\":%s,%s}]}",
                     roles[i], K(500));
        npf_file_write(path, b, (size_t)n, 0600);
        CHECK(npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0 && !d.damaged
                  && (d.npaired == 0 || !is_adm(&d, 500)), "role %s: not an admin", roles[i]);
    }
    n = snprintf(b, sizeof b, "{\"password\":\"pw-123456\",\"paired\":[{\"id\":1,\"account\":\"500\",\"added\":1,%s}]}", K(500));
    npf_file_write(path, b, (size_t)n, 0600);
    CHECK(npf_callee_init(&d, path, 123, seed, "default-pw-0") == 0 && d.npaired == 1 && !is_adm(&d, 500),
          "no role: a member (nothing is an admin by default)");
    n = snprintf(b, sizeof b, "{\"password\":\"pw-123456\",\"paired\":[{\"account\":\"500\",\"added\":1,\"role\":\"admin\",%s},"
                              "{\"account\":\"501\",\"added\":1,\"role\":\"admin\",%s}]}", K(500), K(501));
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
        chmod(dir, 0500);
        if (access(dir, W_OK) != 0) {
            char *t = NULL;
            CHECK(npf_callee_fresh(&first, "fresh-pw-123") == -2 && first.damaged && !first.unsaved
                      && npf_file_read(path, &t) == 9,
                  "a fresh state that cannot be written: safe mode still (a restart finds the damaged file), nothing waits");
            free(t);
        }
        chmod(dir, 0700);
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
        CHECK(state_write(&d) == 0 && !d.unsaved && file_pw(path, pw, sizeof pw) == 0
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
    key_wait(dir);
    revocations(dir);
    share_unsaved(dir);
    admin_rights(dir);
    machine_peers(dir);
    state_full(dir);
    promote_full(dir);
    commit_point(dir);
    owners(dir);
    share_issuer(dir);
    role_values(dir);
    password_damaged(dir);
    rm_dir(dir);
    return fails;
}
