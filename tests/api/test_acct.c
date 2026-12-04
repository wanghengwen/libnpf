/* This terminal in its account (src/api/acct.c, terminal.c;
 * docs/design/device-account.md 0.3, 0.4, 0.6, 0.7, 0.8): two instances, a
 * primary P and a new terminal T, against a platform faked here (acct.c's
 * request hook; terminal_msg carried between them): the registration's
 * primary_init, the state kept across a restart, an approval with wrong
 * digits then the right ones, an answer lost and the request sent again as
 * it was, the generation rules, the logout kept until the platform heard,
 * primary_init begun by the session's establish (migrated terminals: the
 * first one takes, the second waits). */
#define _DEFAULT_SOURCE                     /* mkdtemp */
#include <stdlib.h>
#include <string.h>

#include "api_test.h"
#include "api_internal.h"
#include "node_internal.h"                  /* node_msg, node_udp_open: a login answered as the node takes it */

#define ACCOUNT 1001
#define NX_MAX  30                          /* the other approved terminals: 32 with P and T (terminal.go's maxApproved) */

static int by_login_create(npf_t *n, char *err, size_t errcap)
{
    (void)err, (void)errcap;
    n->by_login = 1;
    return 0;
}

static int g_acct_on;                       /* the modules' account hook ran (on) */

static void by_login_account(npf_t *n, int on)
{
    (void)n;
    g_acct_on += on;
}

static const npf_module by_login_module = {.name = "acct_test", .create = by_login_create, .account = by_login_account};

/* ---- the platform ---- */

typedef struct item {
    struct item *next;
    npf_t       *to;
    int          event;                     /* 1: terminal_msg to to, 2: to's session pushed, 3: the event "terminal" */
    char        *text;                      /* a reply's or an event's JSON; NULL: a reply that never came */
    npf_reply_fn fn;
    void        *arg;
} item;

static struct {
    npf_t   *inst[2];
    uint8_t  lid[2];                        /* the logins' lid bytes */
    uint32_t gen, kgen;
    uint8_t  apk[32];
    int      primary;                       /* -1 none */
    int      establish[2];                  /* the terminal may set the account key up (while kgen 0) */
    int      offline;                       /* session(): the node not connected */
    int      stale;                         /* session(): a word from before the key was set up (kgen 0) */
    int      has_tcert[2];
    uint8_t  tcert[2][NPF_ACCT_CRED_LEN];
    int      has_areq[2];                   /* approved_req: the record of the approval that gave the tcert */
    uint8_t  areq[2][16];
    char     last_reply[2][8192];           /* the answer to the last operation (sent again: the same one) */
    int      drop_msg;                      /* the drop_msg-th terminal_msg from now on is lost on its way */
    int      waiting[2];
    uint8_t  req[2][16];
    uint64_t last_n[2];                     /* the last operation number answered */
    uint8_t  last_lid[2];                   /* ... of this login (another: numbers from 1 again) */
    int      lose;                          /* the next operation's answer is lost */
    int      drop;                          /* the next operation never reaches the platform (no answer either) */
    int      unauth;                        /* operations answered unauthenticated (the session over there) */
    int      ierr;                          /* the next operation: internal_error, 1 after it took, 2 before */
    int      gone;                          /* an operation sent again finds its login ended (unauthenticated) */
    int      redone, approves, inits, logouts, msgs, lists, waits;
    int64_t  wexp[2];                       /* the requests' expires */
    int      wfar;                          /* ... named as far as a number goes (INT64_MAX) */
    int      werr;                          /* terminal_wait refused, with a quote in the error's name */
    char     last_op[2][8192];              /* the last operation request's data */
    char     logout[200];
    char     blob[96];                      /* primary_init's escrow blob, as sent */
    int64_t  escrow_ver;                    /* the escrow held: its version and eid */
    uint8_t  eid[16];
    int      nsucc;
    uint8_t  succ[8][NPF_ACCT_CRED_LEN];
    uint8_t  ehash[32], eblob[NPF_ESCROW_BLOB];     /* the escrow held */
    int64_t  ver;                           /* the terminal list's version */
    int      right[2];                      /* a succession's right (primary_offer, recovery_get) */
    int      rfails, locked, offers, sets, rgets, checks;
    int      quiet;                         /* no account event after primary_set (the connection went) */
    char     token[32];                     /* trust_reset_preview's */
    int      nx;                            /* terminals of nobody's instance (approved: a tcert) */
    struct { uint8_t dh[32]; uint8_t tcert[NPF_ACCT_CRED_LEN]; int has; } x[NX_MAX];
    int      full;                          /* every request fails to go (the signaling's request slots full) */
    int      noget;                         /* account_get answered unavailable */
    item    *q, **tail;
} P_;

static int who(npf_t *n)
{
    return n == P_.inst[0] ? 0 : n == P_.inst[1] ? 1 : -1;
}

static void tid(npf_t *n, char out[24])
{
    snprintf(out, 24, "%llu", (unsigned long long)npf_fp(n->node.id.dh_pub));
}

static void push(npf_t *to, int event, char *text, npf_reply_fn fn, void *arg)
{
    item *it = calloc(1, sizeof *it);
    it->to = to;
    it->event = event;
    it->text = text;
    it->fn = fn;
    it->arg = arg;
    if (!P_.q)
        P_.tail = &P_.q;
    *P_.tail = it;
    P_.tail = &it->next;
}

static char *reply_ok(const char *type, const char *data)
{
    char *t = malloc(strlen(data) + 128);
    sprintf(t, "{\"v\":1,\"type\":\"%s\",\"status\":\"ok\",\"data\":%s}", type, data);
    return t;
}

/* as the platform answers (session.go's answer): "code:reason" goes as
 * error = code, message = reason */
static char *reply_err(const char *type, const char *err)
{
    char *t = malloc(256);
    const char *c = strchr(err, ':');
    snprintf(t, 256, "{\"v\":1,\"type\":\"%s\",\"status\":\"error\",\"error\":\"%.*s\",\"message\":\"%s\",\"data\":{}}",
             type, c ? (int)(c - err) : (int)strlen(err), err, c ? c + 1 : "");
    return t;
}

static void b64(const uint8_t *b, size_t n, char *out)
{
    out[npf_b64url_encode(b, n, out)] = 0;
}

/* the platform's word on k's session into its node (welcome, "account"), not taken yet */
static void sess_in(int k)
{
    npf_t *n = P_.inst[k];
    npf_acct_sess *s = &n->node.sess;
    n->node.account_id = ACCOUNT;
    n->node.online = !P_.offline;
    n->node.acct_ver = 2;
    memset(s, 0, sizeof *s);
    s->has = 1;
    memset(s->lid, P_.lid[k], 16);
    s->gen = P_.gen;
    s->kgen = P_.stale ? 0 : P_.kgen;
    s->primary = P_.primary == k;
    s->has_primary = P_.primary >= 0 && !P_.stale;
    s->establish = P_.establish[k] && !s->kgen;
    s->escrow_ver = P_.escrow_ver;
    memcpy(s->eid, P_.eid, 16);
    if (P_.has_tcert[k]) {
        memcpy(s->tcert, P_.tcert[k], NPF_ACCT_CRED_LEN);
        s->tcert_len = NPF_ACCT_CRED_LEN;
        s->approved = 1;
        s->has_areq = P_.has_areq[k];
        memcpy(s->approved_req, P_.areq[k], 16);
    }
}

/* k's login answered (welcome, through the node: msgs.c) with that word in it. The node has its UDP
 * socket and a probe server that never answers: on_login waits for the first NAT profile, as at
 * every start (about 20 ms on loopback; seconds where UDP is blocked) */
static void welcome_in(int k)
{
    static npf_jtok tok[128];
    static const uint8_t key[32] = {1};
    npf_t *n = P_.inst[k];
    npf_out o = {0};
    npf_json j;
    uint8_t lid[16];
    memset(lid, P_.lid[k], 16);
    if (n->node.udp_fd < 0)
        node_udp_open(&n->node);
    n->node.login_cert_account = npf_node_cert_account(&n->node);   /* (send_login: the certificate shown) */
    npf_out_jobj(&o);
    npf_out_kint(&o, "v", 1);
    npf_out_kstr(&o, "type", "login");
    npf_out_kstr(&o, "reply_to", "r1");
    npf_out_kstr(&o, "status", "ok");
    npf_out_jkey(&o, "data");
    npf_out_jobj(&o);
    npf_out_kint(&o, "server_id", 1);
    npf_out_kstr(&o, "account_id", "1001");
    npf_out_kint(&o, "acct", 2);
    npf_out_kb64(&o, "lid", lid, 16);
    npf_out_kint(&o, "gen", P_.gen);
    npf_out_kint(&o, "kgen", P_.kgen);
    npf_out_kbool(&o, "approved", P_.has_tcert[k]);
    npf_out_kbool(&o, "primary", P_.primary == k);
    npf_out_kbool(&o, "has_primary", P_.primary >= 0);
    if (P_.has_tcert[k])
        npf_out_kb64(&o, "tcert", P_.tcert[k], NPF_ACCT_CRED_LEN);
    if (P_.has_tcert[k] && P_.has_areq[k])
        npf_out_kb64(&o, "approved_req", P_.areq[k], 16);
    npf_out_jkey(&o, "probe_keys");
    npf_out_jarr(&o);
    npf_out_jobj(&o);
    npf_out_kint(&o, "day", 1);
    npf_out_kb64(&o, "key", key, 32);
    npf_out_jend(&o);
    npf_out_jend(&o);
    npf_out_jkey(&o, "probe");
    npf_out_jarr(&o);
    npf_out_jstr(&o, "127.0.0.1:9");
    npf_out_jend(&o);
    npf_out_jend(&o);
    npf_out_jend(&o);
    if (!o.failed && npf_json_parse(&j, o.p, o.len, tok, 128) == 0)
        node_msg(&n->node, &j);
    npf_out_free(&o);
}

/* ... taken (npf_acct_session: on_welcome's, or an "account" event's), then what a login does */
static void session(int k, int login)
{
    npf_t *n = P_.inst[k];
    sess_in(k);
    npf_acct_session(n);
    if (login)
        npf_acct_login(n);
}

static int op_n(const npf_json *j, int d, int k, uint64_t *nn)
{
    int o = npf_json_get(j, d, "op");
    uint8_t lid[16], want[16];
    int64_t v;
    memset(want, P_.lid[k], 16);
    if (o < 0 || npf_json_get_b64(j, o, "lid", lid, 16) != 16 || npf_json_get_int(j, o, "n", 1, INT64_MAX, &v) < 0)
        return -1;
    *nn = (uint64_t)v;
    return memcmp(lid, want, 16) == 0 ? 0 : -2;
}

static char *fake_more(npf_t *n, int k, const char *type, const npf_json *j, int d);

static int fake_send(npf_t *n, const char *type, const char *data, npf_reply_fn fn, void *arg)
{
    int k = who(n), d, i;
    npf_json j;
    char *r = NULL, buf[32768], id[24], s1[200], s2[200];
    uint64_t nn = 0;
    npf_acct_cred c;
    if (P_.full)                            /* (as npf_node_request: no slot, nothing sent, no callback) */
        return -1;
    if (k < 0 || npf_json_parse_big(&j, data ? data : "{}", data ? strlen(data) : 2) < 0)
        return -1;
    d = 0;
    if (npf_acct_op_type(type) && P_.unauth) {     /* (before the operation is looked at, as needAccount) */
        push(n, 0, reply_err(type, "unauthenticated"), fn, arg);
        goto done;
    }
    if (npf_acct_op_type(type)) {
        int rc = op_n(&j, d, k, &nn);
        snprintf(P_.last_op[k], sizeof P_.last_op[k], "%s", data);
        if (P_.last_lid[k] != P_.lid[k]) {  /* (the record of another login: as none) */
            P_.last_lid[k] = P_.lid[k];
            P_.last_n[k] = 0;
        }
        if (rc < 0 || nn < P_.last_n[k]) {
            push(n, 0, reply_err(type, "expired"), fn, arg);
            goto done;
        }
        if (nn == P_.last_n[k] && P_.gone) {    /* it ended the login it came from */
            push(n, 0, reply_err(type, "unauthenticated"), fn, arg);
            goto done;
        }
        if (nn == P_.last_n[k]) {           /* sent again: answered as before, nothing done again */
            P_.redone++;
            push(n, 0, P_.last_reply[k][0] ? strdup(P_.last_reply[k]) : reply_ok(type, "{}"), fn, arg);
            goto done;
        }
        if (P_.drop) {                      /* lost on its way: nothing done, no answer */
            P_.drop = 0;
            push(n, 0, NULL, fn, arg);
            goto done;
        }
        if (P_.ierr == 2) {                 /* its transaction failed: nothing done, nothing recorded */
            P_.ierr = 0;
            push(n, 0, reply_err(type, "internal_error"), fn, arg);
            goto done;
        }
        P_.last_n[k] = nn;
    }
    if (strcmp(type, "primary_init") == 0) {
        uint8_t apk[32], tc[NPF_ACCT_CRED_LEN];
        int e = npf_json_get(&j, d, "escrow");
        P_.inits++;
        if (e >= 0)
            npf_json_get_str(&j, e, "blob", P_.blob, sizeof P_.blob);
        if (P_.kgen || npf_json_get_b64(&j, d, "apk", apk, 32) != 32
            || npf_json_get_b64(&j, d, "tcert", tc, sizeof tc) != NPF_ACCT_CRED_LEN
            || npf_acct_cred_verify(tc, sizeof tc, NPF_TCERT, apk, &c) < 0 || c.account != ACCOUNT || c.gen != P_.gen
            || c.kgen != 1 || memcmp(c.key, n->node.id.dh_pub, 32) != 0 || e < 0
            || npf_json_get_b64(&j, e, "hash", (uint8_t *)buf, 64) != 32
            || npf_json_get_b64(&j, e, "blob", (uint8_t *)buf, 128) != NPF_ESCROW_BLOB) {
            r = reply_err(type, "conflict");
        } else {
            uint8_t bl[NPF_ESCROW_BLOB];
            memcpy(P_.apk, apk, 32);
            P_.kgen = 1;
            P_.primary = k;
            npf_b64url_decode(P_.blob, strlen(P_.blob), bl, sizeof bl);
            npf_escrow_eid(P_.eid, bl);
            memcpy(P_.eblob, bl, sizeof bl);
            npf_json_get_b64(&j, e, "hash", P_.ehash, 32);
            P_.escrow_ver++;
            P_.ver++;
            memcpy(P_.tcert[k], tc, sizeof tc);
            P_.has_tcert[k] = 1;
            P_.has_areq[k] = 0;
            r = reply_ok(type, "{}");
        }
    } else if (strcmp(type, "terminal_wait") == 0 && P_.werr) {
        r = reply_err(type, "bad\\\"word");
    } else if (strcmp(type, "terminal_wait") == 0) {
        memset(P_.req[k], 0x50 + ++P_.waits, 16);
        P_.waiting[k] = 1;
        P_.wexp[k] = P_.wfar ? INT64_MAX : (int64_t)time(NULL) + 300;
        tid(n, id);                         /* (the account's other connections hear of it) */
        snprintf(buf, sizeof buf, "{\"id\":\"%s\",\"pending\":true}", id);
        push(P_.inst[1 - k], 3, strdup(buf), NULL, NULL);
        b64(P_.req[k], 16, s1);
        snprintf(buf, sizeof buf, "{\"req\":\"%s\",\"expires\":%lld}", s1, (long long)P_.wexp[k]);
        r = reply_ok(type, buf);
    } else if (strcmp(type, "terminal_list") == 0) {
        size_t l = (size_t)snprintf(buf, sizeof buf, "{\"ver\":%lld,\"terminals\":[", (long long)P_.ver);
        char s3[200];
        P_.lists++;
        for (i = 0; i < 2; i++) {
            tid(P_.inst[i], id);
            b64(P_.inst[i]->node.id.dh_pub, 32, s1);
            b64(P_.req[i], 16, s2);
            b64(P_.tcert[i], NPF_ACCT_CRED_LEN, s3);
            l += (size_t)snprintf(buf + l, sizeof buf - l, "%s{\"id\":\"%s\",\"name\":\"t%d\",\"approved\":%s,\"primary\":%s,"
                                  "\"dh_pub\":\"%s\"%s%s%s%s%s%s}",
                                  i ? "," : "", id, i, P_.has_tcert[i] ? "true" : "false", P_.primary == i ? "true" : "false",
                                  s1, P_.waiting[i] ? ",\"req\":\"" : "", P_.waiting[i] ? s2 : "", P_.waiting[i] ? "\"" : "",
                                  P_.has_tcert[i] ? ",\"tcert\":\"" : "", P_.has_tcert[i] ? s3 : "", P_.has_tcert[i] ? "\"" : "");
            if (P_.waiting[i])              /* (its request's end: as the platform lists it) */
                l += (size_t)snprintf(buf + l - 1, sizeof buf - l + 1, ",\"expires\":%lld}", (long long)P_.wexp[i]) - 1;
        }
        for (i = 0; i < P_.nx; i++) {
            if (!P_.x[i].has)
                continue;
            b64(P_.x[i].dh, 32, s1);
            b64(P_.x[i].tcert, NPF_ACCT_CRED_LEN, s3);
            l += (size_t)snprintf(buf + l, sizeof buf - l, ",{\"id\":\"%llu\",\"name\":\"x%d\",\"number\":\"31820477%d\",\"approved\":true,"
                                  "\"primary\":false,\"dh_pub\":\"%s\",\"tcert\":\"%s\",\"mappings\":%d}",
                                  (unsigned long long)npf_fp(P_.x[i].dh), i, i, s1, s3, i + 1);
        }
        snprintf(buf + l, sizeof buf - l, "]}");
        r = reply_ok(type, buf);
    } else if (strcmp(type, "terminal_msg") == 0) {
        int o = 1 - k;
        char to[24], msg[2048];
        npf_json_get_str(&j, d, "to", to, sizeof to);
        tid(P_.inst[o], id);
        npf_json_get_str(&j, d, "data", msg, sizeof msg);
        if (strcmp(to, id) != 0 || !((P_.primary == k && P_.waiting[o]) || (P_.primary == o && P_.waiting[k]))
            || strlen(msg) > 1366) {
            r = reply_err(type, "forbidden");
        } else if (P_.drop_msg && --P_.drop_msg == 0) {
            r = reply_ok(type, "{}");       /* (taken, never passed on) */
        } else {
            char *ev = malloc(4096);
            tid(n, id);
            b64(n->node.id.dh_pub, 32, s1);
            snprintf(ev, 4096, "{\"from\":\"%s\",\"from_dh\":\"%s\",\"data\":\"%s\"}", id, s1, msg);
            P_.msgs++;
            push(P_.inst[o], 1, ev, NULL, NULL);
            r = reply_ok(type, "{}");
        }
    } else if (strcmp(type, "terminal_approve") == 0) {
        uint8_t tc[NPF_ACCT_CRED_LEN], rq[16];
        int o = 1 - k;
        P_.approves++;
        npf_json_get_str(&j, d, "id", id, sizeof id);
        tid(P_.inst[o], s1);
        if (P_.primary != k || strcmp(id, s1) != 0 || !P_.waiting[o] || npf_json_get_b64(&j, d, "req", rq, 16) != 16
            || memcmp(rq, P_.req[o], 16) != 0 || npf_json_get_b64(&j, d, "tcert", tc, sizeof tc) != NPF_ACCT_CRED_LEN
            || npf_acct_cred_verify(tc, sizeof tc, NPF_TCERT, P_.apk, &c) < 0 || c.gen != P_.gen || c.kgen != P_.kgen
            || memcmp(c.key, P_.inst[o]->node.id.dh_pub, 32) != 0) {
            r = reply_err(type, "not_found");
        } else {
            memcpy(P_.tcert[o], tc, sizeof tc);
            P_.has_tcert[o] = 1;
            memcpy(P_.areq[o], rq, 16);
            P_.has_areq[o] = 1;
            P_.waiting[o] = 0;
            r = reply_ok(type, "{}");
            push(P_.inst[o], 2, NULL, NULL, NULL);  /* its "account" event */
        }
    } else if (strcmp(type, "account_get") == 0 && P_.noget) {
        r = reply_err(type, "unavailable");
    } else if (strcmp(type, "account_get") == 0) {    /* the session's state */
        memset(buf, P_.lid[k], 16);
        b64((const uint8_t *)buf, 16, s1);
        b64(P_.tcert[k], NPF_ACCT_CRED_LEN, s2);
        char e64[32], q64[32];
        b64(P_.eid, 16, e64);
        b64(P_.areq[k], 16, q64);
        snprintf(buf, sizeof buf, "{\"account_id\":\"1001\",\"lid\":\"%s\",\"gen\":%u,\"kgen\":%u,\"approved\":%s,"
                 "\"primary\":%s,\"has_primary\":%s,\"establish\":%s%s%s%s%s%s%s,\"escrow\":{\"ver\":%lld,\"eid\":\"%s\"}}",
                 s1, (unsigned)P_.gen,
                 (unsigned)P_.kgen, P_.has_tcert[k] ? "true" : "false", P_.primary == k ? "true" : "false",
                 P_.primary >= 0 ? "true" : "false", P_.establish[k] && !P_.kgen ? "true" : "false",
                 P_.has_tcert[k] ? ",\"tcert\":\"" : "", P_.has_tcert[k] ? s2 : "", P_.has_tcert[k] ? "\"" : "",
                 P_.has_tcert[k] && P_.has_areq[k] ? ",\"approved_req\":\"" : "",
                 P_.has_tcert[k] && P_.has_areq[k] ? q64 : "", P_.has_tcert[k] && P_.has_areq[k] ? "\"" : "",
                 (long long)P_.escrow_ver, e64);
        r = reply_ok(type, buf);
    } else if (strcmp(type, "account_logout") == 0) {
        P_.logouts++;
        snprintf(P_.logout, sizeof P_.logout, "%s", data);
        r = reply_ok(type, "{}");
    } else if (strcmp(type, "succ_get") == 0) {
        size_t l = (size_t)snprintf(buf, sizeof buf, "{\"entries\":[");
        int64_t from = 0, m = 0;
        npf_json_get_int(&j, d, "from", 0, INT64_MAX, &from);
        for (i = 0; i < P_.nsucc; i++) {
            if (npf_rd32(P_.succ[i] + 13) <= from)
                continue;
            b64(P_.succ[i], NPF_ACCT_CRED_LEN, s1);
            l += (size_t)snprintf(buf + l, sizeof buf - l, "%s\"%s\"", m++ ? "," : "", s1);
        }
        snprintf(buf + l, sizeof buf - l, "]}");
        r = reply_ok(type, buf);
    } else if (!(r = fake_more(n, k, type, &j, d))) {
        r = reply_err(type, "unsupported_type");
    }
    if (npf_acct_op_type(type))             /* (recorded with the operation: a request sent again gets it) */
        snprintf(P_.last_reply[k], sizeof P_.last_reply[k], "%s", r ? r : "");
    if (P_.ierr == 1 && npf_acct_op_type(type)) {  /* taken and recorded, its commit not confirmed */
        P_.ierr = 0;
        free(r);
        r = reply_err(type, "internal_error");
    }
    if (P_.lose && npf_acct_op_type(type) && --P_.lose == 0) {     /* (lose n: the n-th answer lost) */
        free(r);
        r = NULL;                           /* done, its answer lost */
    }
    push(n, 0, r, fn, arg);
done:
    npf_json_free(&j);
    return 0;
}

/* 0.12's requests of the primary changing hands; NULL: not one of them */
static char *fake_more(npf_t *n, int k, const char *type, const npf_json *j, int d)
{
    char buf[4096], pw[64] = "", s1[200], s2[64];
    uint8_t b[NPF_ESCROW_BLOB], h[32], apk[32], t[NPF_ACCT_CRED_LEN];
    npf_acct_cred c, sc;
    int o = 1 - k, i, e, arr;
    npf_json_get_str(j, d, "password", pw, sizeof pw);
    if (strcmp(type, "recovery_get") == 0) {
        P_.rgets++;
        if (P_.locked)
            return reply_err(type, "rate_limited:recovery");
        if (npf_json_get_b64(j, d, "auth", t, 32) != 32)
            return reply_err(type, "bad_request");
        npf_escrow_hash(h, t);
        if (!P_.escrow_ver || memcmp(h, P_.ehash, 32) != 0) {
            if (++P_.rfails >= 5)
                P_.locked = 1, P_.rfails = 0;
            return reply_err(type, "auth_failed");
        }
        P_.rfails = 0;
        P_.right[k] = 2;                    /* (a recovery's: the primary of before is not kept) */
        P_.right[o] = 0;                    /* (one right per account) */
        b64(P_.eblob, NPF_ESCROW_BLOB, s1);
        snprintf(buf, sizeof buf, "{\"blob\":\"%s\"}", s1);
        return reply_ok(type, buf);
    }
    if (strcmp(type, "primary_offer") == 0) {
        uint8_t rq[16];
        char to[24];
        P_.offers++;
        tid(P_.inst[o], s2);
        if (P_.primary != k)
            return reply_err(type, "not_primary");
        if (pw[0] && strcmp(pw, "pw") != 0)
            return reply_err(type, "auth_failed");
        if (npf_json_get_str(j, d, "to", to, sizeof to) <= 0 || strcmp(to, s2) != 0 || !P_.waiting[o]
            || npf_json_get_b64(j, d, "req", rq, 16) != 16 || memcmp(rq, P_.req[o], 16) != 0)
            return reply_err(type, "not_found");
        if (!pw[0]) {                       /* no auth: the right checked (signaling.md 1.02), nothing changed */
            P_.checks++;
            return P_.right[o] == 1 ? reply_ok(type, "{}") : reply_err(type, "expired:right");
        }
        P_.right[o] = 1;
        P_.right[k] = 0;
        return reply_ok(type, "{}");
    }
    if (strcmp(type, "recovery_set") == 0) {
        int64_t ver = -1;
        if (P_.primary != k)
            return reply_err(type, "not_primary");
        if (strcmp(pw, "pw") != 0)
            return reply_err(type, "auth_failed");
        npf_json_get_int(j, d, "ver", 0, INT64_MAX, &ver);
        if (ver != P_.escrow_ver)
            return reply_err(type, "conflict");
        e = npf_json_get(j, d, "escrow");
        npf_json_get_b64(j, e, "hash", P_.ehash, 32);
        npf_json_get_b64(j, e, "blob", P_.eblob, NPF_ESCROW_BLOB);
        npf_escrow_eid(P_.eid, P_.eblob);
        P_.escrow_ver++;
        P_.right[0] = P_.right[1] = 0;
        return reply_ok(type, "{}");
    }
    if (strcmp(type, "trust_reset_preview") == 0) {
        if (strcmp(pw, "pw") != 0)
            return reply_err(type, "auth_failed");
        snprintf(P_.token, sizeof P_.token, "tok%u", (unsigned)P_.gen);
        snprintf(buf, sizeof buf, "{\"gen\":%u,\"devices\":2,\"mappings\":1,\"terminals\":1,\"token\":\"%s\",\"expires\":%lld}",
                 (unsigned)P_.gen + 1, P_.token, (long long)time(NULL) + 600);
        return reply_ok(type, buf);
    }
    if (strcmp(type, "trust_reset") == 0) {
        char tok[32] = "";
        npf_json_get_str(j, d, "token", tok, sizeof tok);
        e = npf_json_get(j, d, "escrow");
        if (!P_.token[0] || strcmp(tok, P_.token) != 0)
            return reply_err(type, "conflict");
        if (npf_json_get_b64(j, d, "apk", apk, 32) != 32 || npf_json_get_b64(j, d, "tcert", t, sizeof t) != sizeof t
            || npf_acct_cred_verify(t, sizeof t, NPF_TCERT, apk, &c) < 0 || c.gen != P_.gen + 1 || c.kgen != 1
            || memcmp(c.key, n->node.id.dh_pub, 32) != 0 || e < 0)
            return reply_err(type, "bad_request");
        P_.token[0] = 0;
        P_.gen++;
        P_.kgen = 1;
        memcpy(P_.apk, apk, 32);
        P_.primary = k;
        memcpy(P_.tcert[k], t, sizeof t);
        P_.has_tcert[k] = 1;
        P_.has_tcert[o] = 0;
        P_.has_areq[k] = P_.has_areq[o] = 0;
        P_.nsucc = 0;
        P_.nx = 0;
        npf_json_get_b64(j, e, "hash", P_.ehash, 32);
        npf_json_get_b64(j, e, "blob", P_.eblob, NPF_ESCROW_BLOB);
        npf_escrow_eid(P_.eid, P_.eblob);
        P_.escrow_ver++;
        P_.ver++;
        if (!P_.quiet)
            push(P_.inst[k], 2, NULL, NULL, NULL);
        return reply_ok(type, "{\"devices\":2,\"mappings\":1}");
    }
    if (strcmp(type, "primary_set") == 0) {
        uint8_t succ[NPF_ACCT_CRED_LEN], own[NPF_ACCT_CRED_LEN], ts[NX_MAX + 1][NPF_ACCT_CRED_LEN];
        int64_t ver = -1;
        int nts = 0, keep_o = 0, keep_x[NX_MAX] = {0}, x;
        size_t l;
        P_.sets++;
        e = npf_json_get(j, d, "escrow");
        if (npf_json_get_b64(j, d, "succ", succ, sizeof succ) != sizeof succ)
            return reply_err(type, "bad_request");
        if (npf_rd32(succ + 9) != P_.gen || npf_rd32(succ + 13) != P_.kgen + 1)
            return reply_err(type, "conflict:gen");     /* (not a successor of the key in effect) */
        if (npf_acct_cred_verify(succ, sizeof succ, NPF_SUCC, P_.apk, &sc) < 0 || sc.account != ACCOUNT)
            return reply_err(type, "bad_request");
        if (!P_.right[k])                   /* (the platform's order: the right, then the list's version) */
            return reply_err(type, "expired:right");
        npf_json_get_int(j, d, "terminals_ver", 0, INT64_MAX, &ver);
        if (ver != P_.ver)
            return reply_err(type, "conflict:terminals");
        if (npf_json_get_b64(j, d, "tcert", own, sizeof own) != sizeof own
            || npf_acct_cred_verify(own, sizeof own, NPF_TCERT, sc.key, &c) < 0 || c.kgen != sc.kgen
            || memcmp(c.key, n->node.id.dh_pub, 32) != 0 || e < 0)
            return reply_err(type, "bad_request");
        arr = npf_json_get(j, d, "tcerts");
        for (i = 0; arr >= 0 && i < j->tok[arr].size && nts < NX_MAX + 1; i++, nts++) {
            if (npf_json_b64(j, npf_json_item(j, arr, i), ts[nts], NPF_ACCT_CRED_LEN) != NPF_ACCT_CRED_LEN
                || npf_acct_cred_verify(ts[nts], NPF_ACCT_CRED_LEN, NPF_TCERT, sc.key, &c) < 0 || c.kgen != sc.kgen)
                return reply_err(type, "bad_request");
            for (x = 0; x < P_.nx && !(P_.x[x].has && memcmp(c.key, P_.x[x].dh, 32) == 0); x++)
                ;
            if (memcmp(c.key, P_.inst[o]->node.id.dh_pub, 32) == 0 && P_.has_tcert[o])
                keep_o = nts + 1;
            else if (x < P_.nx)
                keep_x[x] = nts + 1;
            else
                return reply_err(type, "bad_request");     /* (not an approved terminal) */
        }
        if (keep_o && P_.right[k] == 2 && P_.primary == o)
            return reply_err(type, "bad_request");
        /* in effect: the new key, the primary, the kept ones' tcerts, the rest revoked */
        memcpy(P_.succ[P_.nsucc++], succ, sizeof succ);
        memcpy(P_.apk, sc.key, 32);
        P_.kgen = sc.kgen;
        P_.primary = k;
        memcpy(P_.tcert[k], own, sizeof own);
        P_.has_tcert[k] = 1;
        P_.has_areq[k] = 0;
        /* voided: each one revoked with its public mappings ended (o none, x[i] i + 1) */
        tid(P_.inst[o], s2);
        l = (size_t)snprintf(buf, sizeof buf, "{\"voided\":{");
        if (keep_o) {
            memcpy(P_.tcert[o], ts[keep_o - 1], NPF_ACCT_CRED_LEN);
        } else {
            l += (size_t)snprintf(buf + l, sizeof buf - l, "\"%s\":0", s2);
            P_.has_tcert[o] = P_.has_areq[o] = 0;
        }
        for (i = 0; i < P_.nx; i++)
            if (keep_x[i]) {
                memcpy(P_.x[i].tcert, ts[keep_x[i] - 1], NPF_ACCT_CRED_LEN);
            } else if (P_.x[i].has) {
                l += (size_t)snprintf(buf + l, sizeof buf - l, "%s\"%llu\":%d", l > 11 ? "," : "",
                                      (unsigned long long)npf_fp(P_.x[i].dh), i + 1);
                P_.x[i].has = 0;
            }
        snprintf(buf + l, sizeof buf - l, "}}");
        npf_json_get_b64(j, e, "hash", P_.ehash, 32);
        npf_json_get_b64(j, e, "blob", P_.eblob, NPF_ESCROW_BLOB);
        npf_escrow_eid(P_.eid, P_.eblob);
        P_.escrow_ver++;
        P_.ver++;
        P_.right[0] = P_.right[1] = 0;
        if (!P_.quiet) {
            push(P_.inst[k], 2, NULL, NULL, NULL);
            push(P_.inst[o], 2, NULL, NULL, NULL);
        }
        (void)b;
        return reply_ok(type, buf);
    }
    return NULL;
}

static void deliver(item *it)
{
    npf_json j;
    npf_env e;
    if (it->event == 2) {
        session(who(it->to), 0);
        return;
    }
    if (!it->text) {
        if (it->fn)
            it->fn(&it->to->node, NULL, 0, it->arg);
        return;
    }
    if (npf_json_parse_big(&j, it->text, strlen(it->text)) < 0)
        return;
    if (it->event == 1) {
        npf_term_msg(it->to, &j, 0);
    } else if (it->event == 3) {
        it->to->node.hooks.on_event(&it->to->node, "terminal", &j, 0, it->to->node.hook_arg);
    } else if (it->fn) {
        memset(&e, 0, sizeof e);
        e.j = &j;
        e.data = npf_json_get(&j, 0, "data");
        npf_json_get_str(&j, 0, "status", e.status, sizeof e.status);
        npf_json_get_str(&j, 0, "error", e.error, sizeof e.error);
        npf_json_get_str(&j, 0, "message", e.message, sizeof e.message);
        npf_json_get_str(&j, 0, "type", e.type, sizeof e.type);
        it->fn(&it->to->node, &e, strcmp(e.status, "ok") == 0, it->arg);
    }
    npf_json_free(&j);
}

/* the platform's next answer or event only */
static void pump1(void)
{
    item *it = P_.q;
    if (!it)
        return;
    P_.q = it->next;
    if (!P_.q)
        P_.tail = &P_.q;
    deliver(it);
    free(it->text);
    free(it);
}

static void pump(void)
{
    while (P_.q) {
        item *it = P_.q;
        P_.q = it->next;
        if (!P_.q)
            P_.tail = &P_.q;
        deliver(it);
        free(it->text);
        free(it);
    }
}

/* ---- the application's side ---- */

typedef struct got {
    int  n, ok;
    char text[8192];
} got;

static void on_got(void *user, int ok, const char *reply)
{
    got *g = user;
    g->n++;
    g->ok = ok;
    snprintf(g->text, sizeof g->text, "%s", reply ? reply : "(none)");
}

static npf_t *make(const char *dir)
{
    npf_options o;
    npf_t *n = NULL;
    char err[300] = "";
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    npf_options_init(&o);
    o.conf_dir = dir;
    o.role = NPF_ROLE_CLIENT;
    o.overrides = "udp_port = 0\n";
    if (npf_create(&o, &n, err, sizeof err) != NPF_OK || !n || !n->acct) {
        printf("     (%s)\n", err);
        return NULL;
    }
    n->acct->request = fake_send;
    return n;
}

static int status_has(npf_t *n, const char *what)
{
    char *st = npf_status_json(n);
    int r = st && strstr(st, what) != NULL;
    npf_free(st);
    return r;
}

/* the same of the status given to a reader who is not npf's user (npf_status_json_redacted) */
static int redacted_has(npf_t *n, const char *what)
{
    char *st = npf_status_json_redacted(n);
    int r = st && strstr(st, what) != NULL;
    npf_free(st);
    return r;
}

/* the status' string member key, the first after the text at: out ("" none) */
static void status_str(npf_t *n, const char *at, const char *key, char *out, size_t cap)
{
    char *st = npf_status_json(n), want[64];
    const char *p = st ? strstr(st, at) : NULL, *e;
    out[0] = 0;
    snprintf(want, sizeof want, "\"%s\":\"", key);
    if (p && (p = strstr(p, want)) && (e = strchr(p += strlen(want), '"')) && (size_t)(e - p) < cap)
        snprintf(out, cap, "%.*s", (int)(e - p), p);
    npf_free(st);
}

/* the code shown written down, named by its id (the status' recovery_id) */
static int ack(npf_t *n)
{
    char id[NPF_RECOVERY_ID];
    npf_recovery_id(id, n->acct->recovery_eid);
    return npf_recovery_ack(n, id);
}

static int digits_of(const char *text, char d[7], char id[24])
{
    const char *p = strstr(text, "\"digits\":\""), *q = strstr(text, "\"id\":\"");
    if (!p || !q)
        return -1;
    memcpy(d, p + 10, 6);
    d[6] = 0;
    q += 6;
    snprintf(id, 24, "%.*s", (int)(strchr(q, '"') - q), q);
    return 0;
}

/* findings 5, 6, 7 of the 2026-11-21 review: primary_init that took though
 * the program ended before its outcome was kept; an offline logout whose
 * write fails; a recovery code shown after the trust moved on */
static void faults(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", text[4096];
    npf_t *p, *t;
    got gx = {0};
    int inits;
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "fault tests: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 7;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.establish[0] = P_.establish[1] = 1;
    P_.lid[0] = 0x55;
    P_.lid[1] = 0x66;
    P_.last_n[0] = P_.last_n[1] = 0;
    inits = P_.inits;

    /* ---- 5: the answer came, the write of its outcome failed, the program ended ---- */
    session(0, 1);
    check(p->acct->has_init && P_.inits == inits + 1, "5: primary_init sent");
    p->acct->fail_save = 1000;              /* (every write from now on, to the end of the program) */
    pump();
    check(P_.primary == 0 && npf_acct_primary(p), "5: taken at the platform and in memory");
    file_text(dp, "terminal.json", text, sizeof text);
    check(strstr(text, "\"init\":{") && strstr(text, "\"op\":{") && !strstr(text, "\"key\":"),
          "5: on disk still the request and its key in waiting (the write failed)");
    npf_destroy(p);
    p = P_.inst[0] = make(dp);
    check(p && p->acct->has_init && !p->acct->has_key, "5: after the restart: the key in waiting, no key in effect");
    session(0, 0);
    check(npf_acct_primary(p) && npf_user_approved(p) == 1 && !p->acct->has_init && status_has(p, "\"recovery_code\":\""),
          "5: the session shows the platform holds its tcert: the primary, approved, its recovery code shown");
    check(!redacted_has(p, "recovery_code") && !redacted_has(p, "recovery_id") && redacted_has(p, "\"primary\":true"),
          "5: not to a reader who is not npf's user: that status has the rest, no code and nothing naming it");
    npf_acct_login(p);
    pump();
    check(!p->acct->op_type[0] && npf_acct_primary(p), "5: the request kept answered as before: nothing changes");
    file_text(dp, "terminal.json", text, sizeof text);
    check(strstr(text, "\"key\":") && !strstr(text, "\"init\"") && !strstr(text, "\"op\":{"),
          "5: one write: the key in effect, the request and the key in waiting gone");

    /* ---- 5: T's attempt of the same generation, another key taken meanwhile ---- */
    {
        uint8_t seed[32];

        memset(seed, 9, 32);
        t->node.account_id = ACCOUNT;
        t->acct->account = ACCOUNT;
        memcpy(t->acct->init_seed, seed, 32);
        t->acct->init_gen = 7;
        snprintf(t->acct->init_code, sizeof t->acct->init_code, "AAAA-BBBB-CCCC");
        t->acct->has_init = 1;
        npf_acct_save(t);
        P_.establish[1] = 0;
        session(1, 0);
        check(!t->acct->has_init && !npf_acct_primary(t) && npf_user_approved(t) == 0 && !status_has(t, "\"recovery_code\""),
              "5: another terminal's key of that generation: the attempt here is void, no code shown");
    }

    /* ---- 7: the code shown, the escrow replaced elsewhere ---- */
    check(status_has(p, "\"recovery_code\":\""), "7: P shows its code (not acknowledged)");
    P_.escrow_ver++;
    memset(P_.eid, 0x77, 16);
    session(0, 0);
    check(!status_has(p, "\"recovery_code\"") && npf_acct_primary(p),
          "7: the platform's escrow is another: the code is not shown any more");
    /* the code shown again (a new one of this key), then trust reset while P was offline */
    snprintf(p->acct->recovery, sizeof p->acct->recovery, "DDDD-EEEE-FFFF");
    memcpy(p->acct->recovery_eid, P_.eid, 16);
    npf_acct_save(p);
    npf_destroy(p);
    P_.gen = 8;
    P_.kgen = 0;
    P_.primary = -1;
    P_.has_tcert[0] = 0;
    P_.escrow_ver++;
    memset(P_.eid, 0, 16);
    P_.establish[0] = 0;
    p = P_.inst[0] = make(dp);
    check(p && strstr(file_text(dp, "terminal.json", text, sizeof text), "\"recovery\":\"DDDD"),
          "7: offline: the code kept");
    session(0, 0);
    check(!status_has(p, "\"recovery_code\"") && !p->acct->has_key && !p->acct->recovery[0]
              && !strstr(file_text(dp, "terminal.json", text, sizeof text), "\"recovery\""),
          "7: back after a trust reset elsewhere: the key and the code are gone");

    /* ---- 6: an offline logout whose write fails ---- */
    {
        uint8_t seed[32];
        memset(seed, 3, 32);
        memcpy(p->acct->seed, seed, 32);    /* (a key, as a primary's: what must not stay behind) */
        p->acct->has_key = 1;
        p->acct->key_gen = 8;
        p->acct->key_kgen = 1;
        p->lc.account = ACCOUNT;
        npf_acct_save(p);
    }
    p->node.online = 0;
    p->acct->fail_save = 1;
    gx.n = 0;
    check(npf_request(p, "account_logout", NULL, 0, on_got, &gx) == NPF_EKEEP, "6: the write fails: NPF_EKEEP to the caller");
    npf_loop_once(p->loop, 0);
    file_text(dp, "terminal.json", text, sizeof text);
    check(gx.n == 0 && p->acct->has_key && !p->acct->logout_account && p->lc.account == ACCOUNT
              && strstr(text, "\"key\":") && !strstr(text, "\"logout\""),
          "6: nothing changed: the key, the account's data, no logout kept, no callback");
    check(npf_request(p, "account_logout", NULL, 0, on_got, &gx) == NPF_OK, "6: again, the write works");
    npf_loop_once(p->loop, 0);
    file_text(dp, "terminal.json", text, sizeof text);
    check(gx.n == 1 && gx.ok && !strstr(text, "\"key\":") && strstr(text, "\"logout\":{\"account\":\"1001\"")
              && p->lc.account == 0, "6: key cleared and the logout pending, in one write; the account's data gone");
    /* the program ended between that write and the wipe of the account's data */
    p->lc.account = ACCOUNT;
    npf_local_save(&p->lc);
    npf_destroy(p);
    p = P_.inst[0] = make(dp);
    check(p && p->lc.account == 0 && p->acct->logout_account == ACCOUNT,
          "6: at the start the logout kept finishes: the account's data here go");

    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* an approved terminal of nobody's instance (x[i]), its tcert signed by k's key */
static void x_add(int i, npf_t *signer)
{
    uint8_t sk[64], pub[32], seed[32];
    npf_acct_cred c = {ACCOUNT, P_.gen, P_.kgen, {0}};
    memset(seed, 0x40 + i, 32);
    do {                                    /* (an id of 20 digits: the longest there is) */
        seed[31]++;
        npf_x25519_pub(P_.x[i].dh, seed);
    } while (npf_fp(P_.x[i].dh) < 10000000000000000000ull);
    npf_acct_sk(signer, sk, pub);
    memcpy(c.key, P_.x[i].dh, 32);
    npf_acct_cred_sign(P_.x[i].tcert, NPF_TCERT, &c, sk);
    npf_wipe(sk, sizeof sk);
    P_.x[i].has = 1;
    if (P_.nx <= i)
        P_.nx = i + 1;
    P_.ver++;
}

/* device-account.md 0.6: a new recovery code, a transfer of the primary
 * role, a takeover by the recovery code (wrong codes, the lock, a list that
 * changed, a right expired, an answer lost and a restart) */
static void succession(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", text[8192], d[7], id[24], code[16], tid0[24];
    npf_t *p, *t;
    got g = {0}, gc = {0}, ga = {0};
    int i;
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "succession tests: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 10;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x71;
    P_.lid[1] = 0x72;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);                          /* (the account event after primary_init) */
    session(1, 1);
    ack(p);
    check(npf_acct_primary(p) && P_.kgen == 1, "set-up: P the primary of generation 10.1");
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    check(npf_user_approved(t) == 1, "set-up: T approved");
    x_add(0, p);                            /* another approved terminal (a laptop of the account) */

    /* ---- recovery_set on the primary ---- */
    check(npf_request(t, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_EFORBIDDEN,
          "recovery_set: the primary only");
    check(npf_request(p, "recovery_set", "{\"password\":\"bad\"}", 0, on_got, &g) == NPF_OK, "recovery_set, a wrong password");
    pump();
    check(g.n == 1 && !g.ok && strstr(g.text, "auth_failed") && strstr(g.text, "\"old_code\":\"valid\"") && !p->acct->has_rset,
          "refused: the new code void, the one before still in effect (the escrow's eid)");
    P_.lose = 1;
    check(npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_OK && p->acct->has_rset
              && status_has(p, "\"recovery_new\":{\"code\":\""), "recovery_set: the code shown as pending");
    check(redacted_has(p, "\"recovery_new\":{\"state\":\"pending\"}"),
          "recovery_set: redacted, that one is on its way and no more");
    file_text(dp, "terminal.json", text, sizeof text);
    check(strstr(text, "\"rset\":{") && !strstr(text, "\"pw\""), "its code and escrow kept, the password not");
    pump();
    check(g.n == 2 && !g.ok && strstr(g.text, "pending"), "its answer lost: pending, sent again");
    npf_destroy(p);                         /* (the program ends: the request with its password goes) */
    p = P_.inst[0] = make(dp);
    session(0, 1);
    check(!p->acct->has_rset && status_has(p, "\"recovery_code\":\"") && memcmp(p->acct->recovery_eid, P_.eid, 16) == 0,
          "after a restart: the platform's escrow is the one made: the new code in effect, shown");
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    ack(p);
    P_.escrow_ver++;                        /* (behind the platform: its escrow moved on) */
    check(npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_OK, "recovery_set, behind the platform");
    pump();
    check(g.n == 3 && !g.ok && strstr(g.text, "conflict") && !p->acct->has_rset, "conflict: the new code void");
    P_.escrow_ver--;

    /* ---- transfer P -> T ---- */
    tid(p, tid0);
    gc.n = 0;
    check(npf_terminal_code(t, on_got, &gc) == NPF_OK, "T (approved) shows digits for the transfer");
    pump();
    digits_of(gc.text, d, id);
    check(npf_terminal_transfer(p, id, d, NULL, on_got, &ga) == NPF_EINVAL, "a transfer needs the password first");
    snprintf(text, sizeof text, "%06u", (unsigned)(atoi(d) + 1) % 1000000u);
    ga.n = 0;
    check(npf_terminal_transfer(p, id, text, "{\"password\":\"pw\"}", on_got, &ga) == NPF_OK, "P hands its role, wrong digits");
    pump();
    check(ga.n == 1 && !ga.ok && strstr(ga.text, "wrong_digits") && P_.offers == 1 && P_.right[1] == 1 && P_.nsucc == 0,
          "wrong digits: primary_offer made, nothing signed");
    p->acct->fails[ACCT_P] = 0;
    t->acct->fails[ACCT_T] = 0;
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    check(npf_terminal_transfer(p, id, d, NULL, on_got, &ga) == NPF_OK, "again within 10 minutes: no password");
    pump();
    check(P_.offers == 2 && P_.checks == 1 && ga.n == 2 && ga.ok && strstr(ga.text, "\"transfer\":true") && gc.n == 3 && gc.ok
              && strstr(gc.text, "\"transfer\":true"), "the channel (the right checked, no password): P gave the succ; T confirmed it");
    snprintf(text, sizeof text, "\"id\":\"%s\",\"name\":\"t0\",\"primary\":true,\"keep\":true", tid0);
    check(P_.sets == 0 && t->acct->has_take && status_has(t, "\"takeover\":{\"kind\":\"transfer\",\"state\":\"confirm\"")
              && status_has(t, text) && status_has(t, "\"name\":\"x0\",\"number\":\"318204770\",\"primary\":false,\"keep\":true"),
          "T lists the terminals for the user to confirm (design 0.6): every one kept by default, the primary of before too");
    g.n = 0;
    check(npf_primary_commit(t, NULL, "1234", on_got, &g) == NPF_EINVAL && P_.sets == 0, "--drop of an id not listed: refused here");
    check(npf_primary_commit(t, NULL, NULL, on_got, &g) == NPF_OK, "T confirms (nothing dropped)");
    pump();
    check(g.n == 1 && g.ok && strstr(g.text, "\"recovery\":\""), "the commit's answer: the new code");
    check(P_.sets == 1 && P_.primary == 1 && P_.kgen == 2 && npf_acct_primary(t) && status_has(t, "\"recovery_code\":\"")
              && t->acct->kgen == 2, "T committed primary_set: the primary of 10.2, its new code shown");
    check(P_.x[0].has && P_.has_tcert[0], "a transfer keeps every terminal (P and the laptop signed again)");
    check(npf_acct_primary(p) == 0 && !p->acct->has_key && npf_user_approved(p) == 1 && p->acct->kgen == 2,
          "P followed the succession: its key gone, an approved terminal of 10.2");
    snprintf(code, sizeof code, "%s", t->acct->recovery);
    ack(t);

    /* ---- takeover by the recovery code (P, T lost) ---- */
    check(npf_primary_recover(t, code, on_got, &g) != NPF_OK, "the primary itself does not take over");
    for (i = 0; i < 5; i++) {
        g.n = 0;
        npf_primary_recover(p, "2345-6789-ABCD", on_got, &g);
        pump();
    }
    check(g.n == 1 && !g.ok && strstr(g.text, "auth_failed") && P_.locked, "five wrong codes: auth_failed, the account locked");
    g.n = 0;
    npf_primary_recover(p, code, on_got, &g);
    pump();
    check(g.n == 1 && !g.ok && strstr(g.text, "\"error\":\"rate_limited\",\"message\":\"recovery\"") && !p->acct->has_take,
          "locked: even the right code (rate_limited / recovery)");
    P_.locked = 0;
    check(npf_primary_recover(p, "not a code", on_got, &g) == NPF_EINVAL, "not a code: refused here");
    g.n = 0;
    check(npf_primary_recover(p, code, on_got, &g) == NPF_OK, "the right code");
    pump();
    check(g.n == 1 && g.ok && strstr(g.text, "\"state\":\"confirm\"") && p->acct->has_take && !p->acct->take_has_code,
          "the escrow opened here; the terminals listed for the user");
    tid(t, tid0);
    snprintf(text, sizeof text, "\"id\":\"%s\",\"name\":\"t1\",\"primary\":true,\"keep\":false", tid0);
    check(strstr(g.text, text) != NULL && strstr(g.text, "\"name\":\"x0\",\"number\":\"318204770\",\"primary\":false,\"keep\":true"),
          "the primary of before not kept; the laptop kept by default");
    check(!strstr(file_text(dp, "terminal.json", text, sizeof text), code), "the recovery code is not kept anywhere");
    x_add(1, t);                            /* another laptop approved by T meanwhile */
    g.n = 0;
    check(npf_primary_commit(p, NULL, NULL, on_got, &g) == NPF_OK, "commit");
    pump();
    check(g.n == 1 && !g.ok && strstr(g.text, "\"error\":\"conflict\",\"message\":\"terminals\"") && strstr(g.text, "\"name\":\"x1\"")
              && strstr(g.text, "\"keep\":false,\"new\":true") && P_.kgen == 2 && p->acct->take_has_code,
          "the list changed: listed again, the new one marked and not kept, the user asked again");
    {
        char kept[16];
        snprintf(kept, sizeof kept, "%s", p->acct->take_code);
        check(status_has(p, "\"takeover\":{\"kind\":\"recover\",\"state\":\"confirm\",\"recovery_code\":\""),
              "the status: the new code (not in effect yet) and the terminals to confirm");
        check(redacted_has(p, "\"takeover\":{\"kind\":\"recover\",\"state\":\"confirm\",\"terminals\":"),
              "the status redacted: the takeover without its code");
        int rgets = P_.rgets, sets = P_.sets;
        char ids[64];
        P_.right[0] = 0;                    /* (the right expired while the user read) */
        P_.lose = 2;                        /* (expired:right comes; the answer to the next one is lost) */
        P_.quiet = 1;
        g.n = 0;
        snprintf(ids, sizeof ids, "%llu", (unsigned long long)npf_fp(P_.x[1].dh));
        check(npf_primary_commit(p, NULL, ids, on_got, &g) == NPF_OK, "commit again, the new laptop dropped");
        pump();
        check(P_.rgets == rgets + 1 && P_.sets == sets + 2 && P_.kgen == 3 && P_.primary == 0
                  && strcmp(p->acct->take_code, kept) == 0 && g.n == 1 && strstr(g.text, "pending"),
              "expired:right (the real error and message): fetched again once with the code's auth, then submitted "
              "again (not resubmitted blind); taken, its answer lost");
        P_.quiet = 0;
        npf_destroy(p);                     /* the program ends before the answer */
        p = P_.inst[0] = make(dp);
        check(p->acct->has_take && p->acct->take_has_code && strcmp(p->acct->take_code, kept) == 0
                  && strcmp(p->acct->op_type, "primary_set") == 0, "after a restart: the succession and its request kept");
        session(0, 1);
        check(npf_acct_primary(p) && !p->acct->has_take && strcmp(p->acct->recovery, kept) == 0 && p->acct->kgen == 3,
              "the session shows it took: the primary of 10.3 with the code shown before");
        pump();
        check(!p->acct->op_type[0] && npf_acct_primary(p), "the kept request sent again: answered as before");
    }
    check(!P_.has_tcert[1] && P_.x[0].has && !P_.x[1].has, "the primary of before and the new laptop revoked, the laptop kept");
    session(1, 0);
    pump();
    check(!npf_acct_primary(t) && !t->acct->has_key && npf_user_approved(t) == 0,
          "T, the primary of before: followed to 10.3, its key gone, not approved");

    /* ---- a takeover that comes too late (another one first) ---- */
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    g.n = 0;
    check(npf_primary_recover(t, code, on_got, &g) == NPF_OK, "T takes over with the new code");
    pump();
    check(g.ok && t->acct->has_take, "listed");
    x_add(1, p);                            /* a laptop approved by P meanwhile */
    npf_destroy(t);                         /* T's program ends; its succession is kept */
    t = P_.inst[1] = make(dt);
    session(1, 1);
    g.n = 0;
    {
        got gw = {0};                       /* (a commit before this one, its list still on its way: told once) */
        check(npf_primary_commit(t, NULL, NULL, on_got, &gw) == NPF_OK && gw.n == 0, "after a restart: a commit waits for the list");
        check(npf_primary_commit(t, NULL, NULL, on_got, &g) == NPF_OK && gw.n == 1 && !gw.ok
                  && strstr(gw.text, "\"error\":\"cancelled\"") && g.n == 0,
              "another commit while that one waits: the one before hears it (cancelled), this one waits for the list");
        pump();
        check(gw.n == 1, "... and nothing more");
    }
    check(g.n == 1 && !g.ok && strstr(g.text, "\"error\":\"conflict\",\"message\":\"terminals\"") && strstr(g.text, "\"name\":\"x1\"")
              && strstr(g.text, "\"keep\":false,\"new\":true") && !t->acct->take_has_code,
          "the new laptop is not in the list the user saw (kept on disk): not kept, the user asked again");
    check(strstr(g.text, "\"name\":\"x0\",\"number\":\"318204770\",\"primary\":false,\"keep\":true") != NULL,
          "after the restart: the laptop the user saw is kept as it was (each one's keep read back)");
    {
        uint8_t seed[32], sk[64], npub[32], osk[64], opub[32];
        npf_acct_cred c = {ACCOUNT, 10, 4, {0}};
        memset(seed, 0x99, 32);
        npf_acct_key(sk, npub, seed);
        npf_acct_sk(p, osk, opub);
        memcpy(c.key, npub, 32);
        npf_acct_cred_sign(P_.succ[P_.nsucc++], NPF_SUCC, &c, osk);
        memcpy(P_.apk, npub, 32);
        P_.kgen = 4;                        /* (P handed it on meanwhile) */
        P_.escrow_ver++;
        memset(P_.eid, 0x44, 16);
        npf_wipe(sk, sizeof sk);
        npf_wipe(osk, sizeof osk);
    }
    g.n = 0;
    npf_primary_commit(t, NULL, NULL, on_got, &g);
    pump();
    check(g.n == 1 && !g.ok && strstr(g.text, "\"error\":\"conflict\",\"message\":\"gen\"") && strstr(g.text, "\"old_code\":")
              && !t->acct->has_take
              && status_has(t, "\"takeover\":{\"kind\":null,\"state\":\"failed\",\"error\":\"conflict\",\"message\":\"gen\""),
          "conflict:gen: the new code void, the code of before judged by the escrow");
    check(npf_primary_cancel(t) == NPF_OK && !status_has(t, "\"takeover\""), "the failure seen: shown no more");

    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* k's connection back without its account's session (an anonymous login:
 * the account certificate expired) */
static void session_anon(int k)
{
    npf_t *n = P_.inst[k];
    n->node.account_id = 0;
    n->node.online = 1;
    memset(&n->node.sess, 0, sizeof n->node.sess);
    npf_acct_session(n);
    npf_acct_login(n);
}

static void id_of(npf_t *n, char out[24])
{
    tid(n, out);
}

/* the second review of the implementation (2026-11-21): P1-1 the refusals
 * as the platform sends them (code and reason apart), P1-2 a request kept
 * through an anonymous login and a session over, P1-3 recovery_set whose
 * answer says nothing of it, P1-4 the user's whole choice at the commit */
static void review2(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", text[4096], d[7], id[24], code[16], kept[16];
    char pid[24], x0[24], x1[24], choice[80];
    npf_t *p, *t;
    got g = {0}, gc = {0}, ga = {0};
    int sets, gen;
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "review 2: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 20;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x31;
    P_.lid[1] = 0x32;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);
    session(1, 1);
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    ack(p);
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    x_add(0, p);
    id_of(p, pid);
    snprintf(x0, sizeof x0, "%llu", (unsigned long long)npf_fp(P_.x[0].dh));
    check(npf_acct_primary(p) && npf_user_approved(t) == 1 && code[0], "review 2: P the primary of 20.1, T approved, a laptop");

    /* ---- P1-1, P1-4: conflict:terminals in a takeover's confirmation; a new one ticked is kept ---- */
    g.n = 0;
    check(npf_primary_recover(t, code, on_got, &g) == NPF_OK, "T takes over with P's code");
    pump();
    check(g.n == 1 && g.ok && strstr(g.text, "\"state\":\"confirm\""), "listed");
    x_add(1, p);                            /* a laptop approved by P while T's user reads */
    snprintf(x1, sizeof x1, "%llu", (unsigned long long)npf_fp(P_.x[1].dh));
    snprintf(choice, sizeof choice, "%s", x0);
    g.n = 0;
    sets = P_.sets;
    check(npf_primary_commit(t, choice, pid, on_got, &g) == NPF_OK, "commit: the laptop kept, P dropped (the page's whole choice)");
    pump();
    snprintf(kept, sizeof kept, "%s", t->acct->take_code);
    check(P_.sets == sets + 1 && g.n == 1 && !g.ok && strstr(g.text, "\"error\":\"conflict\",\"message\":\"terminals\"")
              && strstr(g.text, "\"name\":\"x1\",\"number\":\"318204771\",\"primary\":false,\"keep\":false,\"new\":true")
              && t->acct->has_take && t->acct->take_has_code && kept[0]
              && status_has(t, "\"takeover\":{\"kind\":\"recover\",\"state\":\"confirm\""),
          "P1-1 conflict / terminals as the platform sends it: the key and the code kept, the list shown again, the new "
          "laptop not kept");
    g.n = 0;
    check(npf_primary_commit(t, choice, pid, on_got, &g) == NPF_OK && P_.sets == sets + 1 && g.n == 1 && !g.ok
              && strstr(g.text, "\"message\":\"terminals\"") && strstr(g.text, "\"name\":\"x1\""),
          "P1-4 a choice that does not name a keepable one: asked again, nothing sent");
    snprintf(choice, sizeof choice, "%s,%s", x0, x1);
    g.n = 0;
    check(npf_primary_commit(t, choice, pid, on_got, &g) == NPF_OK, "commit: the new laptop ticked");
    pump();
    check(g.n == 1 && g.ok && npf_acct_primary(t) && strcmp(t->acct->recovery, kept) == 0 && P_.kgen == 2,
          "taken: T the primary of 20.2 with the code shown before the conflict");
    {
        npf_acct_cred c;
        check(P_.x[1].has && npf_acct_cred_verify(P_.x[1].tcert, NPF_ACCT_CRED_LEN, NPF_TCERT, P_.apk, &c) == 0 && c.kgen == 2
                  && P_.x[0].has && !P_.has_tcert[0],
              "P1-4 the just-joined laptop ticked to keep is kept (signed again), the other laptop too, P revoked");
    }
    snprintf(code, sizeof code, "%s", t->acct->recovery);
    ack(t);
    session(0, 0);

    /* ---- P1-2: primary_set took, its answer lost; an anonymous login; a session over; then the account's ---- */
    g.n = 0;
    npf_primary_recover(p, code, on_got, &g);
    pump();
    id_of(t, id);
    P_.lose = 1;
    P_.quiet = 1;
    g.n = 0;
    check(npf_primary_commit(p, NULL, id, on_got, &g) == NPF_OK, "P takes over, T dropped");
    pump();
    P_.quiet = 0;
    snprintf(kept, sizeof kept, "%s", p->acct->take_code);
    sets = P_.sets;
    check(P_.primary == 0 && P_.kgen == 3 && g.n == 1 && strstr(g.text, "pending") && p->acct->has_take
              && strcmp(p->acct->op_type, "primary_set") == 0, "P1-2 taken at the platform, its answer lost: pending");
    {
        npf_acct_sess was = p->node.sess;   /* (its word from before the commit) */
        session_anon(0);
        pump();
        check(P_.sets == sets && p->acct->has_take && p->acct->take_has_code && strcmp(p->acct->op_type, "primary_set") == 0,
              "P1-2 an anonymous login: the request is not sent, the key and code kept");
        P_.unauth = 1;
        p->node.account_id = ACCOUNT;       /* (the session as it was, over at the platform) */
        p->node.sess = was;
    }
    npf_acct_login(p);
    pump();
    check(P_.sets == sets && p->acct->has_take && p->acct->take_has_code && strcmp(p->acct->op_type, "primary_set") == 0
              && !npf_acct_primary(p), "P1-2 answered unauthenticated: kept (never taken as refused)");
    npf_acct_login(p);
    pump();
    check(p->acct->op_type[0] && !p->acct->op_sent, "P1-2 not sent again in the login that answered unauthenticated");
    P_.unauth = 0;
    P_.lid[0]++;                            /* the account's login again */
    session(0, 1);
    pump();
    check(npf_acct_primary(p) && !p->acct->has_take && strcmp(p->acct->recovery, kept) == 0 && p->acct->kgen == 3
              && !p->acct->op_type[0], "P1-2 it took: the session says so, P the primary of 20.3 with the code shown");
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    ack(p);
    session(1, 0);
    pump();

    /* ---- P1-2: primary_set lost on its way (not taken); the same logins ---- */
    g.n = 0;
    npf_primary_recover(t, code, on_got, &g);
    pump();
    P_.drop = 1;
    g.n = 0;
    check(npf_primary_commit(t, NULL, pid, on_got, &g) == NPF_OK, "T takes over, P dropped");
    pump();
    snprintf(kept, sizeof kept, "%s", t->acct->take_code);
    sets = P_.sets;
    check(P_.primary == 0 && g.n == 1 && strstr(g.text, "pending") && t->acct->has_take, "P1-2 lost on its way: pending");
    session_anon(1);
    P_.unauth = 1;
    t->node.account_id = ACCOUNT;
    session(1, 0);
    npf_acct_login(t);
    pump();
    check(t->acct->has_take && t->acct->take_has_code && strcmp(t->acct->op_type, "primary_set") == 0,
          "P1-2 anonymous, then unauthenticated: kept");
    P_.unauth = 0;
    P_.lid[1]++;
    P_.right[1] = 0;                        /* (the right was of the login before) */
    session(1, 1);
    pump();
    check(npf_acct_primary(t) && strcmp(t->acct->recovery, kept) == 0 && P_.kgen == 4 && P_.primary == 1,
          "P1-2 it had not taken: expired at the new login, the account's key as it was: submitted again (the right "
          "fetched again with the code's auth), taken with the code shown before");
    ack(t);
    session(0, 0);
    pump();

    /* ---- P1-2: trust_reset took, its answer lost; then lost on its way ---- */
    gen = (int)P_.gen;
    check(npf_request(p, "trust_reset_preview", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_OK, "P previews a trust reset");
    pump();
    snprintf(text, sizeof text, "{\"token\":\"%s\"}", P_.token);
    P_.lose = 1;
    P_.quiet = 1;
    g.n = 0;
    check(npf_request(p, "trust_reset", text, 0, on_got, &g) == NPF_OK, "trust_reset");
    pump();
    P_.quiet = 0;
    snprintf(kept, sizeof kept, "%s", p->acct->init_code);
    check((int)P_.gen == gen + 1 && P_.primary == 0 && g.n == 1 && strstr(g.text, "pending") && p->acct->has_init,
          "P1-2 trust_reset taken, its answer lost: pending");
    session_anon(0);
    P_.unauth = 1;
    p->node.account_id = ACCOUNT;
    p->node.sess.has = 1;                   /* (its session's word from before: over at the platform) */
    npf_acct_login(p);
    pump();
    check(p->acct->has_init && p->acct->init_reset && strcmp(p->acct->op_type, "trust_reset") == 0 && !npf_acct_primary(p),
          "P1-2 anonymous, then unauthenticated: the new key kept");
    P_.unauth = 0;
    P_.lid[0]++;
    session(0, 1);
    pump();
    check(npf_acct_primary(p) && p->acct->gen == (uint32_t)gen + 1 && !p->acct->has_init && strcmp(p->acct->recovery, kept) == 0
              && !p->acct->op_type[0], "P1-2 it took: P the primary of the new generation with its code");
    ack(p);
    session(1, 0);
    pump();
    gen = (int)P_.gen;
    check(npf_request(t, "trust_reset_preview", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_OK, "T previews a trust reset");
    pump();
    snprintf(text, sizeof text, "{\"token\":\"%s\"}", P_.token);
    P_.drop = 1;
    g.n = 0;
    check(npf_request(t, "trust_reset", text, 0, on_got, &g) == NPF_OK && t->acct->has_init, "trust_reset, lost on its way");
    pump();
    session_anon(1);
    P_.unauth = 1;
    t->node.account_id = ACCOUNT;
    t->node.sess.has = 1;
    npf_acct_login(t);
    pump();
    check(t->acct->has_init && strcmp(t->acct->op_type, "trust_reset") == 0, "P1-2 kept through both");
    P_.unauth = 0;
    P_.lid[1]++;
    session(1, 1);
    pump();
    check((int)P_.gen == gen && P_.primary == 0 && !t->acct->has_init && !npf_acct_primary(t) && !t->acct->op_type[0],
          "P1-2 it had not taken: expired at the new login, the generation as it was: nothing changed (preview again)");

    /* ---- P1-3: recovery_set answered internal_error ---- */
    {
        int64_t ver = P_.escrow_ver;
        uint8_t eid[16];
        memcpy(eid, P_.eid, 16);
        P_.ierr = 1;                        /* taken, its commit not confirmed */
        g.n = 0;
        check(npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_OK, "recovery_set");
        pump();
        snprintf(kept, sizeof kept, "%s", p->acct->rset_code);
        check(P_.escrow_ver == ver + 1 && g.n == 1 && strstr(g.text, "pending") && p->acct->has_rset
                  && status_has(p, "\"recovery_new\":{\"code\":\"") && strcmp(p->acct->op_type, "recovery_set") == 0,
              "P1-3 internal_error after it took: the new code pending, not void");
        npf_acct_login(p);                  /* (sent again: as the timer, or the next login) */
        pump();
        check(!p->acct->has_rset && strcmp(p->acct->recovery, kept) == 0 && memcmp(p->acct->recovery_eid, P_.eid, 16) == 0
                  && !p->acct->op_type[0], "P1-3 sent again: answered as before (it took): the new code in effect");
        ack(p);
        ver = P_.escrow_ver;
        memcpy(eid, P_.eid, 16);
        P_.ierr = 2;                        /* its transaction failed: nothing written */
        g.n = 0;
        npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g);
        pump();
        check(P_.escrow_ver == ver && g.n == 1 && strstr(g.text, "pending") && p->acct->has_rset,
              "P1-3 internal_error before it took: pending");
        npf_destroy(p);                     /* (the password with it, in memory only) */
        p = P_.inst[0] = make(dp);
        check(p->acct->has_rset && !p->acct->op_type[0], "after a restart: the code kept, the request gone");
        session(0, 1);
        check(!p->acct->has_rset && status_has(p, "\"recovery_new\":{\"state\":\"failed\",\"error\":\"not_taken\"")
                  && memcmp(P_.eid, eid, 16) == 0,
              "P1-3 the session's escrow is the one of before: the new code void (judged, not assumed), the status says so");
        P_.ierr = 1;
        g.n = 0;
        npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g);
        pump();
        snprintf(kept, sizeof kept, "%s", p->acct->rset_code);
        npf_destroy(p);
        p = P_.inst[0] = make(dp);
        session(0, 1);
        check(!p->acct->has_rset && strcmp(p->acct->recovery, kept) == 0 && memcmp(p->acct->recovery_eid, P_.eid, 16) == 0,
              "P1-3 internal_error after it took, then a restart: the session's escrow is the new one: in effect");
    }

    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* the third review of the implementation (2026-11-21): finding 2 a write
 * request that cannot go when it is made (the signaling's request slots
 * full) is sent once a slot frees, not left for the next login; finding 4 a
 * choice of 32 terminals of 20-digit ids is taken (no 512-byte text), each
 * id checked; finding 5 the commit's voided told in full (31 terminals) */
static void review3(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", d[7], id[24], code[16], pid[24], xid[48];
    char ids[NX_MAX + 2][24], drop[1200], bad[1300];
    npf_t *p, *t;
    got g = {0}, gc = {0}, ga = {0};
    npf_out err = {0};
    int i, sets, turns;
    size_t l;
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "review 3: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 30;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x35;
    P_.lid[1] = 0x36;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);
    session(1, 1);
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    ack(p);
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    for (i = 0; i < NX_MAX; i++) {
        x_add(i, p);
        snprintf(ids[i], sizeof ids[i], "%llu", (unsigned long long)npf_fp(P_.x[i].dh));
    }
    snprintf(ids[NX_MAX], sizeof ids[NX_MAX], "18446744073709551615");
    snprintf(ids[NX_MAX + 1], sizeof ids[NX_MAX + 1], "10000000000000000001");
    id_of(p, pid);
    check(npf_acct_primary(p) && npf_user_approved(t) == 1 && strlen(ids[0]) == 20 && strlen(ids[NX_MAX - 1]) == 20,
          "review 3: P the primary of 30.1, T approved, 30 more terminals of 20-digit ids (32 in all)");

    /* ---- finding 2: the slots full when the request is made ---- */
    P_.full = 1;
    g.n = 0;
    check(npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_OK && p->acct->has_rset
              && strcmp(p->acct->op_type, "recovery_set") == 0 && !p->acct->op_sent && p->acct->t_op,
          "2: recovery_set made while no request slot is free: kept, not sent, tried again on a timer");
    npf_loop_once(p->loop, 0);
    pump();
    check(g.n == 0 && p->acct->op_type[0] && !p->acct->op_sent, "2: still no slot: still waiting, nothing lost");
    P_.full = 0;
    for (turns = 0; turns < 40 && !p->acct->op_sent; turns++)
        npf_loop_once(p->loop, 100);
    pump();
    check(g.n == 1 && g.ok && !p->acct->op_type[0] && !p->acct->has_rset && p->acct->recovery[0],
          "2: a slot free: sent within a moment (no login needed), answered, the new code in effect");
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    ack(p);

    /* ---- finding 4: the choice by ids, each one checked ---- */
    g.n = 0;
    check(npf_primary_recover(t, code, on_got, &g) == NPF_OK, "T takes over with P's code");
    pump();
    check(g.n == 1 && g.ok && strstr(g.text, ids[NX_MAX - 1]) && strstr(g.text, "\"state\":\"confirm\""),
          "4: listed: P and the 30 others");
    for (l = 0, i = 0; i < NX_MAX + 2; i++)
        l += (size_t)snprintf(bad + l, sizeof bad - l, "%s%s", i ? "," : "", ids[i]);
    sets = P_.sets;
    check(l > 600 && npf_prim_commit(t, NULL, bad, on_got, &g, &err) == NPF_EINVAL && P_.sets == sets && err.p
              && strstr(err.p, "18446744073709551615: not one of the terminals listed"),
          "4: --drop of 32 twenty-digit ids (671 bytes): read in full, each checked: the first one not listed named");
    npf_out_free(&err);
    check(npf_prim_commit(t, NULL, "12345x", on_got, &g, &err) == NPF_EINVAL && err.p && strstr(err.p, "not a terminal id"),
          "4: a word that is not an id: refused");
    npf_out_free(&err);
    check(npf_prim_commit(t, "123456789012345678901", NULL, on_got, &g, &err) == NPF_EINVAL && err.p
              && strstr(err.p, "not a terminal id"), "4: 21 digits (more than 64 bits): refused");
    npf_out_free(&err);
    for (l = 0, i = 0; i < 49; i++)
        l += (size_t)snprintf(bad + l, sizeof bad - l, "%s%d", i ? "," : "", i + 1);
    check(npf_prim_commit(t, bad, NULL, on_got, &g, &err) == NPF_EINVAL && err.p && strstr(err.p, "more than 48"),
          "4: more ids than a list holds: refused");
    npf_out_free(&err);

    /* the web's choice: none kept, P and the 30 dropped (31 ids); its request
     * made with the slots full (finding 2 for primary_set) */
    for (l = (size_t)snprintf(drop, sizeof drop, "%s", pid), i = 0; i < NX_MAX; i++)
        l += (size_t)snprintf(drop + l, sizeof drop - l, ",%s", ids[i]);
    P_.full = 1;
    g.n = 0;
    check(npf_primary_commit(t, "", drop, on_got, &g) == NPF_OK && strcmp(t->acct->op_type, "primary_set") == 0
              && !t->acct->op_sent && t->acct->t_op && P_.sets == sets,
          "2, 4: the whole choice taken; primary_set (the new key made) kept while no slot is free");
    P_.full = 0;
    for (turns = 0; turns < 40 && !t->acct->op_sent; turns++)
        npf_loop_once(t->loop, 100);
    pump();
    check(P_.sets == sets + 1 && npf_acct_primary(t) && P_.primary == 1 && !P_.has_tcert[0] && !P_.x[0].has
              && !P_.x[NX_MAX - 1].has, "2: sent once a slot was free: taken, P and the 30 revoked");

    /* ---- finding 5: the commit's voided in full ---- */
    snprintf(xid, sizeof xid, "\"%s\":0", pid);
    check(g.n == 1 && g.ok && strstr(g.text, xid) != NULL, "5: the answer's voided names P (0 mappings)");
    for (i = 0; i < NX_MAX; i++) {
        snprintf(xid, sizeof xid, "\"%.20s\":%d", ids[i], i + 1);
        if (!strstr(g.text, xid))
            break;
    }
    check(i == NX_MAX && strlen(strstr(g.text, "\"voided\":")) > 31 * 24,
          "5: ... and each of the 30 with its mappings ended (31 terminals, over 700 bytes: not cut to {})");

    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* the fourth review of the implementation (2026-11-23): finding 1 the
 * takeover's list read again (a dialog opened again) never submits; 2 the
 * approval enabled only by its own record (approved_req), not by a tcert of
 * the same bytes held from before; 3 only this computer's own unbinding,
 * still owned, is not taken as done; 4 trust_reset_preview's answer to the
 * request sent again reaches the status; 6 an approved terminal's digits
 * are not ended by an account event */
static void review4(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", text[4096], d[7], id[24], code[16], pid[24];
    char x0[24], x1[24], choice[80], path[600];
    npf_t *p, *t;
    got g = {0}, gc = {0}, ga = {0}, g2 = {0};
    int sets, approves, sent;
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "review 4: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 40;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x45;
    P_.lid[1] = 0x46;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);
    session(1, 1);
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    ack(p);
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    x_add(0, p);
    id_of(p, pid);
    snprintf(x0, sizeof x0, "%llu", (unsigned long long)npf_fp(P_.x[0].dh));
    check(npf_acct_primary(p) && npf_user_approved(t) == 1 && P_.has_areq[1], "review 4: P the primary of 40.1, T approved, a laptop");

    /* ---- 6: an approved terminal's digits (for the primary role), an account event meanwhile ---- */
    gc.n = 0;
    check(npf_terminal_code(t, on_got, &gc) == NPF_OK, "6: T (approved) shows digits");
    pump();
    check(gc.n == 1 && gc.ok && status_has(t, "\"state\":\"showing\""), "6: shown");
    session(1, 0);                          /* an account event of nothing of this approval's */
    npf_term_session(t);                    /* (as the "account" event's on_account does first) */
    check(gc.n == 1 && t->apr && status_has(t, "\"state\":\"showing\",\"digits\":\""),
          "6: an account event while the digits are shown keeps them (the run ends by its own end only)");
    check(redacted_has(t, "\"state\":\"showing\"") && !redacted_has(t, "\"digits\""),
          "the status redacted: digits are shown, not which");

    /* ---- 2: T lost its local data; approved again, message 4 lost (nothing submitted) ---- */
    npf_destroy(t);
    snprintf(path, sizeof path, "%s/terminal.json", dt);
    remove(path);
    t = P_.inst[1] = make(dt);
    session(1, 1);
    check(t && npf_user_approved(t) == 0 && P_.has_tcert[1] && P_.has_areq[1],
          "2: T without its data: not approved here, the platform still holds its tcert (and that approval's req)");
    /* (the digits shown, then a logout and a login again: no failure kept, new digits by themselves) */
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);
    pump();
    check(status_has(t, "\"state\":\"showing\""), "logout: T shows digits");
    session_anon(1);
    npf_term_session(t);
    session(1, 1);
    check(!t->apr && !status_has(t, "\"state\":\"failed\""),
          "logout: a run ended by the logout is no failure at the login again (the console makes new digits)");
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    approves = P_.approves;
    P_.drop_msg = 4;                        /* (messages 1, 2, 3 pass; T's message 4 never reaches P) */
    ga.n = 0;
    check(npf_terminal_approve(p, id, d, on_got, &ga) == NPF_OK, "2: P approves T again with its digits");
    pump();
    {
        uint8_t again[NPF_ACCT_CRED_LEN];
        memcpy(again, t->acct->wait.cred, NPF_ACCT_CRED_LEN);
        check(t->acct->has_wait && memcmp(again, P_.tcert[1], NPF_ACCT_CRED_LEN) == 0,
              "2: message 3's tcert is byte for byte the one the platform holds from before (the same generation)");
    }
    check(P_.approves == approves && npf_user_approved(t) == 0 && t->acct->has_wait && gc.n == 1
              && status_has(t, "\"approval\":{\"role\":\"new\",\"state\":\"confirmed\""),
          "2: message 4 lost, nothing submitted: T not enabled (the platform's approved_req is the approval of before)");
    session(1, 0);
    npf_account_info(t);
    pump();
    check(npf_user_approved(t) == 0 && t->acct->has_wait, "2: the session again (account_get): still not this approval's");
    npf_term_free(p);                       /* (P's run would end in 30 s: no message 4) */
    g2.n = 0;
    npf_terminal_code(t, on_got, &g2);      /* (the run before replaced) */
    pump();
    digits_of(g2.text, d, id);
    ga.n = 0;
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    check(P_.approves == approves + 1 && npf_user_approved(t) == 1 && !t->acct->has_wait && ga.n == 1 && ga.ok && g2.n == 2
              && g2.ok, "2: approved again in full: terminal_approve took, the platform's approved_req this one's: enabled");

    /* ---- 3: device_unbind of another computer, and of this one still owned ---- */
    t->node.cfg.number = 7770001;           /* (T a computer of the account) */
    t->node.owner = ACCOUNT;
    P_.drop = 1;
    ga.n = 0;
    check(npf_request(t, "device_unbind", "{\"device_id\":\"7770002\"}", 0, on_got, &ga) == NPF_OK, "3: T removes another computer");
    pump();
    check(t->acct->op_type[0] && ga.n == 1 && !ga.ok, "3: lost on its way: kept, the caller told it is not known");
    sent = P_.redone;
    session_anon(1);                        /* (its session over: a password changed meanwhile) */
    P_.unauth = 1;
    pump();
    check(strcmp(t->acct->op_type, "device_unbind") == 0 && !t->acct->op_sent,
          "3: another computer's unbinding is not this login's end: not sent without the account's session, kept");
    P_.unauth = 0;
    session(1, 1);
    pump();
    check(!t->acct->op_type[0], "3: the account's login: sent again (and settled by its answer)");
    P_.drop = 1;
    check(npf_request(t, "device_unbind", "{\"device_id\":\"7770001\"}", 0, on_got, &ga) == NPF_OK, "3: T removes itself");
    pump();
    session_anon(1);
    P_.unauth = 1;
    pump();
    check(strcmp(t->acct->op_type, "device_unbind") == 0 && !t->acct->op_sent,
          "3: its own, the platform still naming the account its owner (it did not take): kept, not taken as done");
    t->node.owner = 0;                      /* the platform's word now: no owner (it took) */
    npf_acct_login(t);
    pump();
    check(!t->acct->op_type[0], "3: its own, no longer owned: unauthenticated taken as done");
    P_.unauth = 0;
    t->node.cfg.number = 0;
    (void)sent;
    P_.lid[1]++;
    session(1, 1);
    pump();

    /* ---- 4: trust_reset_preview's answer lost, the answer to it sent again ---- */
    P_.lose = 1;
    g.n = 0;
    check(npf_request(p, "trust_reset_preview", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_OK, "4: P previews a trust reset");
    pump();
    check(g.n == 1 && !g.ok && strstr(g.text, "\"error\":\"pending\"") && !status_has(p, "\"reset_preview\""),
          "4: its answer lost: the caller told pending");
    npf_acct_login(p);                      /* (sent again: the platform answers the same op as before) */
    pump();
    snprintf(text, sizeof text, "\"reset_preview\":{\"gen\":41,\"devices\":2,\"mappings\":1,\"terminals\":1,\"token\":\"%s\"",
             P_.token);
    check(g.n == 1 && !p->acct->op_type[0] && status_has(p, text),
          "4: the answer to the request sent again: the original token and preview in the status");
    snprintf(text, sizeof text, "{\"token\":\"%s\"}", P_.token);
    g2.n = 0;
    check(npf_request(p, "trust_reset", text, 0, on_got, &g2) == NPF_OK, "4: the confirmation goes on with it (no preview again)");
    pump();
    check(g2.n == 1 && g2.ok && P_.gen == 41 && npf_acct_primary(p) && !status_has(p, "\"reset_preview\""),
          "4: the trust reset took; the preview shown no more");
    ack(p);
    session(1, 0);
    pump();

    /* ---- 1: the takeover's list changed, then read again (twice, and after a restart) ---- */
    snprintf(code, sizeof code, "%s", p->acct->recovery[0] ? p->acct->recovery : code);
    {
        /* a new code of the reset key for T to take over with */
        g.n = 0;
        npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g);
        pump();
        snprintf(code, sizeof code, "%s", p->acct->recovery);
        ack(p);
    }
    x_add(0, p);
    snprintf(x0, sizeof x0, "%llu", (unsigned long long)npf_fp(P_.x[0].dh));
    g.n = 0;
    check(npf_primary_recover(t, code, on_got, &g) == NPF_OK, "1: T takes over with P's code");
    pump();
    check(g.n == 1 && g.ok && strstr(g.text, "\"state\":\"confirm\""), "1: listed");
    x_add(1, p);                            /* a laptop approved by P while T's user reads */
    snprintf(x1, sizeof x1, "%llu", (unsigned long long)npf_fp(P_.x[1].dh));
    snprintf(choice, sizeof choice, "%s", x0);
    sets = P_.sets;
    g.n = 0;
    check(npf_primary_commit(t, choice, pid, on_got, &g) == NPF_OK, "1: commit (the laptop kept, P dropped)");
    pump();
    check(P_.sets == sets + 1 && g.n == 1 && strstr(g.text, "\"message\":\"terminals\"") && t->acct->take_has_code,
          "1: conflict:terminals: the new code made, the list shown again with the new laptop");
    g.n = 0;
    check(npf_primary_list(t, on_got, &g) == NPF_OK, "1: the dialog opened again: the list read");
    pump();
    snprintf(text, sizeof text, "\"id\":\"%s\",\"name\":\"x1\",\"number\":\"318204771\",\"primary\":false,\"keep\":false,\"new\":true", x1);
    check(P_.sets == sets + 1 && g.n == 1 && g.ok && strstr(g.text, text) && t->acct->has_take,
          "1: read once: nothing submitted, the new laptop still marked new and not kept");
    g.n = 0;
    npf_primary_list(t, on_got, &g);
    pump();
    check(P_.sets == sets + 1 && g.n == 1 && g.ok && strstr(g.text, text) && t->acct->has_take,
          "1: read twice: primary_set sent 0 times more");
    npf_destroy(t);
    t = P_.inst[1] = make(dt);
    session(1, 1);
    pump();
    check(P_.sets == sets + 1 && t->acct->has_take && t->acct->take_ask && status_has(t, "\"state\":\"confirm\"")
              && status_has(t, text), "1: after a restart: listed for the user again, not submitted, still marked");
    snprintf(choice, sizeof choice, "%s,%s", x0, x1);
    g.n = 0;
    check(npf_primary_commit(t, choice, pid, on_got, &g) == NPF_OK, "1: the user commits, the new laptop ticked");
    pump();
    check(P_.sets == sets + 2 && g.n == 1 && g.ok && npf_acct_primary(t) && P_.x[1].has && !t->acct->has_take,
          "1: only the commit submitted: taken, the new laptop kept");

    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* the module's terminal_list read given back (npf_term_list_seen) */
static uint64_t seen_mark;

static void seen_got(npf_node *node, const npf_env *e, int ok, void *arg)
{
    (void)node;
    if (e && ok)
        npf_term_list_seen(arg, seen_mark, e->j, e->data);
}

static void module_read(npf_t *p)
{
    seen_mark = npf_term_list_mark(p);
    npf_acct_send(p, "terminal_list", "{}", seen_got, p);
}

/* the fifth review of the implementation: 1 the default commit keeps what
 * the list showed (a new one shown not kept is not kept; --keep brings one
 * back); 2 a list kept without "decided" (0.9.15's) is asked about, never
 * submitted by itself; 3 a logout whose write fails puts back a late
 * preview still valid (ASan: no use after free, no double free); 4 a
 * refusal of the preview sent again reaches the status; 5 internal_error
 * keeps the preview's op number. And the primary's approval without a
 * terminal_list of its own while the module's answer holds (one round
 * trip less), read again after an event "terminal" */
static void review5(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", text[8192], d[7], id[24], code[16], pid[24];
    char x[4][24], choice[80];
    npf_t *p, *t;
    got g = {0}, gc = {0}, ga = {0};
    int sets, lists, i, rc;
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "review 5: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 50;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x55;
    P_.lid[1] = 0x56;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);
    session(1, 1);
    ack(p);
    id_of(p, pid);

    /* ---- the approval: the module's answer kept, no terminal_list of its own ---- */
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    module_read(p);                         /* (the module, at the event "terminal" of T's wait) */
    pump();
    lists = P_.lists;
    {
        /* an id is decimal digits alone: it goes into the requests as it is */
        char bad[40];
        snprintf(bad, sizeof bad, "%.20s\"", id);
        check(npf_terminal_approve(p, bad, d, on_got, &ga) == NPF_EINVAL
                  && npf_terminal_approve(p, "12 ", d, on_got, &ga) == NPF_EINVAL
                  && npf_terminal_approve(p, "0", d, on_got, &ga) == NPF_EINVAL && ga.n == 0,
              "approval: an id that is not a decimal number: not taken");
    }
    check(npf_terminal_approve(p, id, d, on_got, &ga) == NPF_OK && ga.n == 0, "approval: P approves T (its answer later)");
    npf_loop_once(p->loop, 0);              /* (message 1 on the next turn) */
    pump();
    check(P_.lists == lists && ga.n == 1 && ga.ok && npf_user_approved(t) == 1,
          "approval: the module's answer held: approved without a terminal_list of its own");
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);      /* (T asks again: a new req, its event "terminal" voids the answer) */
    module_read(p);                         /* (a read that went before the event: its answer not kept) */
    pump();
    digits_of(gc.text, d, id);
    lists = P_.lists;
    ga.n = 0;
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    check(P_.lists == lists + 1 && ga.n == 1 && ga.ok,
          "approval: after an event \"terminal\": read again (the new req), approved again");
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);
    pump();
    module_read(p);
    pump();
    digits_of(gc.text, d, id);
    p->node.hooks.on_event(&p->node, "terminal", NULL, -1, p->node.hook_arg);  /* (another terminal changed) */
    lists = P_.lists;
    ga.n = 0;
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    check(P_.lists == lists + 1 && ga.n == 1 && ga.ok, "approval: an event after the answer voids it: read again");

    /* ---- 5: trust_reset_preview answered internal_error after it took ---- */
    P_.ierr = 1;
    g.n = 0;
    check(npf_request(p, "trust_reset_preview", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_OK, "5: P previews");
    pump();
    check(g.n == 1 && !g.ok && strstr(g.text, "\"error\":\"pending\"") && strcmp(p->acct->op_type, "trust_reset_preview") == 0,
          "5: internal_error: the caller told pending, the request kept");
    npf_acct_login(p);                      /* (sent again: the same op number) */
    pump();
    snprintf(text, sizeof text, "\"reset_preview\":{\"gen\":51,\"devices\":2,\"mappings\":1,\"terminals\":1,\"token\":\"%s\"",
             P_.token);
    check(P_.redone && !p->acct->op_type[0] && status_has(p, text),
          "5: answered as before under the same number: the original token in the status");

    /* ---- 3: a logout whose write fails, a late preview held ---- */
    p->acct->fail_save = 1;
    g.n = 0;
    rc = npf_request(p, "account_logout", NULL, 0, on_got, &g);
    check(rc == NPF_EKEEP && p->acct->account == ACCOUNT && status_has(p, text),
          "3: the write failed: NPF_EKEEP, not logged out, the late preview read back valid");
    p->acct->fail_save = 0;                 /* (its end, npf_destroy: nothing freed twice) */

    /* ---- 4: the preview's answer lost, the request sent again refused ---- */
    P_.lose = 1;
    g.n = 0;
    npf_request(p, "trust_reset_preview", "{\"password\":\"bad\"}", 0, on_got, &g);
    pump();
    check(g.n == 1 && strstr(g.text, "\"error\":\"pending\""), "4: a wrong password, its answer lost: pending");
    npf_acct_login(p);
    pump();
    check(g.n == 1 && !p->acct->op_type[0] && status_has(p, "\"reset_preview\":{\"state\":\"failed\",\"error\":\"auth_failed\""),
          "4: the request sent again refused (auth_failed): the status says so, the wait over");
    check(!redacted_has(p, "reset_preview"), "4: nothing of a preview in the status redacted");
    P_.lose = 1;
    npf_request(p, "trust_reset_preview", "{\"password\":\"pw\"}", 0, on_got, &g);
    pump();
    check(!status_has(p, "\"reset_preview\""), "4: another preview: the refusal shown no more");
    P_.lid[0]++;                            /* (another login: the request of before expired) */
    session(0, 1);
    pump();
    check(!p->acct->op_type[0] && status_has(p, "\"reset_preview\":{\"state\":\"failed\",\"error\":\"expired\""),
          "4: sent again in another login: expired, said in the status");

    /* ---- 1, 2: a takeover's list changed; the default commit; a list kept by 0.9.15 ---- */
    g.n = 0;
    npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g);
    pump();
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    ack(p);
    for (i = 0; i < 4; i++)
        x[i][0] = 0;
    x_add(0, p);
    snprintf(x[0], sizeof x[0], "%llu", (unsigned long long)npf_fp(P_.x[0].dh));
    g.n = 0;
    check(code[0] && npf_primary_recover(t, code, on_got, &g) == NPF_OK, "1: T takes over with P's code");
    pump();
    check(g.n == 1 && g.ok && strstr(g.text, "\"state\":\"confirm\""), "1: listed");
    x_add(1, p);                            /* a laptop approved meanwhile */
    snprintf(x[1], sizeof x[1], "%llu", (unsigned long long)npf_fp(P_.x[1].dh));
    sets = P_.sets;
    g.n = 0;
    npf_primary_commit(t, x[0], pid, on_got, &g);
    pump();
    check(P_.sets == sets + 1 && g.n == 1 && strstr(g.text, "\"message\":\"terminals\"") && t->acct->take_ask,
          "1: conflict:terminals: the new laptop listed, not kept, the user asked");
    /* 2: as 0.9.15 kept it: seen and keep, no "new" (and no word that the user decided) */
    npf_destroy(t);
    file_text(dt, "terminal.json", text, sizeof text);
    {
        char *q;
        while ((q = strstr(text, ",\"new\":true")))
            memmove(q, q + 11, strlen(q + 11) + 1);
        check(!strstr(text, "\"decided\"") && strstr(text, "\"seen\":["), "2: terminal.json as 0.9.15's (no new, no decided)");
        put_file(dt, "terminal.json", text);
    }
    t = P_.inst[1] = make(dt);
    session(1, 1);
    pump();
    check(P_.sets == sets + 1 && t->acct->has_take && t->acct->take_ask && status_has(t, "\"state\":\"confirm\""),
          "2: after the upgrade: asked again, primary_set not sent");
    /* 1: --keep brings one back; the default commit keeps what the list showed */
    x_add(2, p);
    snprintf(x[2], sizeof x[2], "%llu", (unsigned long long)npf_fp(P_.x[2].dh));
    g.n = 0;
    npf_primary_commit(t, NULL, NULL, on_got, &g);
    pump();
    check(P_.sets == sets + 2 && g.n == 1 && strstr(g.text, "\"message\":\"terminals\"") && strstr(g.text, x[2]),
          "1: the default commit: conflict:terminals again (another laptop meanwhile)");
    snprintf(text, sizeof text, "\"id\":\"%s\",\"name\":\"x2\",\"number\":\"318204772\",\"primary\":false,\"keep\":false,\"new\":true", x[2]);
    check(status_has(t, text), "1: the newest laptop shown new, KEEP no");
    x_add(3, p);
    snprintf(x[3], sizeof x[3], "%llu", (unsigned long long)npf_fp(P_.x[3].dh));
    snprintf(choice, sizeof choice, "%s", x[2]);
    g.n = 0;
    npf_primary_commit(t, choice, NULL, on_got, &g);    /* (--keep x2: the others as shown) */
    pump();
    check(P_.sets == sets + 3 && g.n == 1 && strstr(g.text, "\"message\":\"terminals\""),
          "1: --keep the newest: submitted (the others as shown), conflict again for a fourth");
    g.n = 0;
    npf_primary_commit(t, NULL, NULL, on_got, &g);
    pump();
    check(P_.sets == sets + 4 && g.n == 1 && g.ok && npf_acct_primary(t) && !t->acct->has_take,
          "1: the default commit: taken");
    check(P_.x[0].has && !P_.x[1].has && P_.x[2].has && !P_.x[3].has,
          "1: kept as the list showed: the first laptop, the one --keep named; not the ones shown not kept");

    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* the sixth review of the implementation (2026-11-23): 3 the code of before
 * read again after a refusal, 4 an approval not written is not confirmed,
 * 5 a logout ends the takeover's run, 7 the transfer's right as the status
 * shows it */
static void review6(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", text[256], d[7], id[24], code[16];
    npf_t *p, *t;
    got g = {0}, gc = {0}, ga = {0}, gx = {0};
    int lists, approves, msgs, sets;
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "review 6: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 60;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x61;
    P_.lid[1] = 0x62;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);
    session(1, 1);
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    ack(p);
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    check(code[0] && npf_user_approved(t) == 1 && npf_acct_primary(p), "review 6: P the primary, T approved");

    /* ---- 7: the transfer's right: shown while it holds, under the account key in effect ---- */
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    snprintf(text, sizeof text, "%06u", (unsigned)(atoi(d) + 1) % 1000000u);
    ga.n = 0;
    npf_terminal_transfer(p, id, text, "{\"password\":\"pw\"}", on_got, &ga);
    pump();
    snprintf(text, sizeof text, "\"transfer_offer\":{\"to\":\"%s\",\"expires\":", id);
    check(ga.n == 1 && strstr(ga.text, "wrong_digits") && P_.right[1] == 1 && status_has(p, text),
          "7: wrong digits: the right of primary_offer held, the status says so (the digits only, again)");
    p->acct->fails[ACCT_P] = 0;
    t->acct->fails[ACCT_T] = 0;
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    p->acct->offer_kgen--;                  /* (made under the account key of before: a primary_set, a reset since) */
    check(!status_has(p, "\"transfer_offer\"") && npf_terminal_transfer(p, id, d, NULL, on_got, &ga) == NPF_EINVAL,
          "7: made under another account key: void, the password again");
    p->acct->offer_kgen++;
    check(status_has(p, "\"transfer_offer\""), "7: (back: held)");

    /* ---- 4: the transfer's succession not written on T: not confirmed ---- */
    t->acct->fail_save = 1000;
    ga.n = gc.n = 0;
    msgs = P_.msgs;
    sets = P_.sets;
    check(npf_terminal_transfer(p, id, d, NULL, on_got, &ga) == NPF_OK, "4: a transfer, T cannot write");
    pump();
    t->acct->fail_save = 0;
    check(gc.n == 1 && !gc.ok && strstr(gc.text, "not_saved") && !t->acct->has_take && P_.msgs == msgs + 3 && ga.n == 0
              && P_.sets == sets, "4: T's state not written: the run failed (not_saved), no message 4, no succession here");
    npf_term_free(p);                       /* (P waits for message 4: its run would time out) */
    t->acct->fails[ACCT_T] = 0;

    /* ... a tcert not written on T: not confirmed, the primary submits nothing */
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    t->acct->fail_save = 1000;
    ga.n = gc.n = 0;
    approves = P_.approves;
    msgs = P_.msgs;
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    t->acct->fail_save = 0;
    check(gc.n == 1 && !gc.ok && strstr(gc.text, "not_saved") && !t->acct->has_wait && P_.msgs == msgs + 3
              && P_.approves == approves && ga.n == 0,
          "4: the approval not written: the run failed (not_saved), no message 4, nothing submitted");
    npf_term_free(p);
    t->acct->fails[ACCT_T] = 0;

    /* ---- 5: a logout while the takeover's list is read; a login again ---- */
    g.n = 0;
    check(npf_primary_recover(t, code, on_got, &g) == NPF_OK, "5: T takes over with P's code");
    pump1();                                /* recovery_get's answer: terminal_list on its way */
    check(status_has(t, "\"takeover\":{\"kind\":\"recover\",\"state\":\"listing\""), "5: listing");
    gx.n = 0;
    check(npf_request(t, "account_logout", NULL, 0, on_got, &gx) == NPF_OK, "5: T logs out");
    check(g.n == 1 && !g.ok && strstr(g.text, "logged_out") && !status_has(t, "\"takeover\""),
          "5: the takeover's run ends with the logout: the caller told, the status shows none");
    pump();                                 /* (the list's answer, late: void) */
    check(g.n == 1 && !status_has(t, "\"takeover\""), "5: the late list: nobody told, nothing shown");
    session(1, 1);
    g.n = 0;
    check(npf_primary_recover(t, code, on_got, &g) == NPF_OK, "5: logged in again: a takeover is not busy");
    pump();
    check(g.n == 1 && g.ok && strstr(g.text, "\"state\":\"confirm\""), "5: listed");
    npf_primary_cancel(t);
    /* ... a logout while recovery_get is on its way, a takeover again before its answer */
    g.n = 0;
    npf_primary_recover(t, code, on_got, &g);
    npf_request(t, "account_logout", NULL, 0, on_got, &gx);
    session(1, 1);
    gc.n = 0;
    lists = P_.lists;
    check(npf_primary_recover(t, code, on_got, &gc) == NPF_OK, "5: logged out with recovery_get on its way, in again: started");
    pump();
    check(g.n == 1 && strstr(g.text, "logged_out") && gc.n == 1 && gc.ok && P_.lists == lists + 1,
          "5: the answer to the run of before is void (one list, the new run's)");
    npf_primary_cancel(t);

    /* ---- 3: a refusal; the code of before read again from the platform ---- */
    g.n = 0;
    npf_primary_recover(t, code, on_got, &g);
    pump();
    check(g.ok && t->acct->has_take, "3: T takes over: listed");
    {
        uint8_t seed[32], sk[64], npub[32], osk[64], opub[32];
        npf_acct_cred c = {ACCOUNT, P_.gen, P_.kgen + 1, {0}};
        memset(seed, 0x98, 32);
        npf_acct_key(sk, npub, seed);
        npf_acct_sk(p, osk, opub);
        memcpy(c.key, npub, 32);
        npf_acct_cred_sign(P_.succ[P_.nsucc++], NPF_SUCC, &c, osk);
        memcpy(P_.apk, npub, 32);
        P_.kgen++;                          /* (another terminal took over meanwhile, a new code with it: */
        P_.escrow_ver++;                    /*  its account event not here yet) */
        memset(P_.eid, 0x46, 16);
        npf_wipe(sk, sizeof sk);
        npf_wipe(osk, sizeof osk);
    }
    g.n = 0;
    npf_primary_commit(t, NULL, NULL, on_got, &g);
    pump();
    check(g.n == 1 && strstr(g.text, "\"message\":\"gen\"") && strstr(g.text, "\"old_code\":\"void\"")
              && status_has(t, "\"old_code\":\"void\""),
          "3: conflict:gen with the session here of before: the platform's escrow read again: the code of before void");
    npf_primary_cancel(t);
    /* recovery_set refused on P, whose session is of before too */
    g.n = 0;
    npf_request(p, "recovery_set", "{\"password\":\"bad\"}", 0, on_got, &g);
    pump();
    check(g.n == 1 && !g.ok && strstr(g.text, "auth_failed") && strstr(g.text, "\"old_code\":\"void\""),
          "3: recovery_set refused: the code of before read again: void");
    P_.noget = 1;
    g.n = 0;
    npf_request(p, "recovery_set", "{\"password\":\"bad\"}", 0, on_got, &g);
    pump();
    check(g.n == 1 && !g.ok && strstr(g.text, "\"old_code\":\"unknown\""), "3: that read fails: unknown (not confirmed now)");
    P_.noget = 0;

    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* the seventh review of the implementation (2026-11-23): 3 a logout ends
 * the takeover's list and choice, 5 a new code refused with nobody waiting
 * shows in the status, 8 a trust reset's preview expired answers expired */
static void review7(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", d[7], id[24], code[16];
    npf_t *p, *t;
    got g = {0}, gc = {0}, ga = {0}, gx = {0};
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "review 7: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 70;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x71;
    P_.lid[1] = 0x72;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);
    session(1, 1);
    snprintf(code, sizeof code, "%s", p->acct->recovery);
    ack(p);
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    check(code[0] && npf_user_approved(t) == 1 && npf_acct_primary(p), "review 7: P the primary, T approved");

    /* ---- 3: a logout after the takeover's first list; in again: the new round's first list is a first one ---- */
    g.n = 0;
    check(npf_primary_recover(t, code, on_got, &g) == NPF_OK, "3: T takes over with P's code");
    pump();
    check(g.n == 1 && g.ok && strstr(g.text, "\"state\":\"confirm\"") && t->acct->take_listed, "3: listed, the user asked");
    check(npf_request(t, "account_logout", NULL, 0, on_got, &gx) == NPF_OK, "3: T logs out on the confirmation");
    pump();
    check(!t->acct->has_take && !t->acct->take_listed && !t->acct->take_nseen, "3: the list the user saw and the choice go with it");
    x_add(0, p);                            /* (a terminal approved meanwhile) */
    session(1, 1);
    g.n = 0;
    check(npf_primary_recover(t, code, on_got, &g) == NPF_OK, "3: logged in again: takes over again");
    pump();
    check(g.n == 1 && g.ok && strstr(g.text, "\"state\":\"confirm\"") && !strstr(g.text, "\"changed\"")
              && !strstr(g.text, "\"new\":true") && strstr(g.text, "\"name\":\"x0\",\"number\":\"318204770\",\"primary\":false,\"keep\":true"),
          "3: its first list: nothing \"just joined\", the terminal approved meanwhile kept by default");
    npf_primary_cancel(t);

    /* ---- 6: the transfer's right voided by the platform: checked first, void here, the account proved again ---- */
    {
        char wrong[7], want[96];
        int checks;
        gc.n = 0;
        npf_terminal_code(t, on_got, &gc);
        pump();
        digits_of(gc.text, d, id);
        snprintf(wrong, sizeof wrong, "%06u", (unsigned)(atoi(d) + 1) % 1000000u);
        ga.n = 0;
        npf_terminal_transfer(p, id, wrong, "{\"password\":\"pw\"}", on_got, &ga);
        pump();
        snprintf(want, sizeof want, "\"transfer_offer\":{\"to\":\"%s\"", id);
        check(ga.n == 1 && strstr(ga.text, "wrong_digits") && P_.right[1] == 1 && status_has(p, want),
              "6: wrong digits: the right held here");
        p->acct->fails[ACCT_P] = 0;
        t->acct->fails[ACCT_T] = 0;
        gc.n = 0;
        npf_terminal_code(t, on_got, &gc);
        pump();
        digits_of(gc.text, d, id);
        P_.right[1] = 0;                    /* (the platform voided it: a recovery_get, a login of T since) */
        checks = P_.checks;
        ga.n = gc.n = 0;
        check(npf_terminal_transfer(p, id, d, NULL, on_got, &ga) == NPF_OK, "6: the digits again, no password");
        pump();
        check(P_.checks == checks + 1 && ga.n == 1 && !ga.ok && strstr(ga.text, "need_password") && !status_has(p, "\"transfer_offer\"")
                  && P_.primary == 0,
              "6: the right checked first: void at the platform, void here (need_password: proved again), nothing handed over");
        p->acct->fails[ACCT_P] = 0;
        t->acct->fails[ACCT_T] = 0;
        /* ... a new recovery code on P voids it here at once */
        gc.n = 0;
        npf_terminal_code(t, on_got, &gc);
        pump();
        digits_of(gc.text, d, id);
        snprintf(wrong, sizeof wrong, "%06u", (unsigned)(atoi(d) + 1) % 1000000u);
        ga.n = 0;
        npf_terminal_transfer(p, id, wrong, "{\"password\":\"pw\"}", on_got, &ga);
        pump();
        check(status_has(p, want), "6: wrong digits again: the right held here");
        p->acct->fails[ACCT_P] = 0;
        t->acct->fails[ACCT_T] = 0;
        g.n = 0;
        npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g);
        pump();
        check(g.n == 1 && g.ok && !status_has(p, "\"transfer_offer\""), "6: a new recovery code: the right held here is void");
        ack(p);
        session(0, 0);                      /* (its account event: the escrow's version now) */
        snprintf(p->acct->offer_to, sizeof p->acct->offer_to, "%s", id);
        p->acct->offer_ever--;              /* (as if held still, but from before the escrow's version now) */
        check(!status_has(p, "\"transfer_offer\""), "6: one held from before the escrow's version now: void");
        p->acct->offer_to[0] = 0;
        npf_term_free(p);
        npf_term_free(t);
        p->acct->fails[ACCT_P] = 0;
        t->acct->fails[ACCT_T] = 0;
    }

    /* ---- 5: a new code whose answer was lost, refused when sent again: the status says so ---- */
    P_.ierr = 2;                            /* (nothing done: internal_error) */
    g.n = 0;
    check(npf_request(p, "recovery_set", "{\"password\":\"bad\"}", 0, on_got, &g) == NPF_OK, "5: recovery_set");
    pump();
    check(g.n == 1 && strstr(g.text, "pending") && p->acct->has_rset && status_has(p, "\"recovery_new\":{\"code\":\""),
          "5: no answer that says: the caller told pending, the code pending");
    npf_acct_login(p);                      /* (sent again: refused, nobody waiting) */
    pump1();
    check(!p->acct->has_rset && status_has(p, "\"recovery_new\":{\"state\":\"failed\",\"error\":\"auth_failed\",\"id\":\""),
          "5: refused when sent again: the status shows the refusal, the code void (the code of before being read)");
    pump();
    check(g.n == 1 && status_has(p, "\"recovery_new\":{\"state\":\"failed\",\"error\":\"auth_failed\",\"old_code\":\"valid\",\"id\":\""),
          "5: ... and the code of before as the platform's escrow says: valid");
    P_.ierr = 2;
    npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g);
    check(!status_has(p, "\"state\":\"failed\""), "5: another recovery_set: the refusal of before shown no more");
    pump();
    P_.escrow_ver++;                        /* (another primary's new code meanwhile) */
    memset(P_.eid, 0x57, 16);
    npf_acct_login(p);
    pump();
    check(status_has(p, "\"recovery_new\":{\"state\":\"failed\",\"error\":\"conflict\",\"old_code\":\"void\",\"id\":\""),
          "5: conflict when sent again, the escrow another's: the code of before void");
    p->acct->rset_until = npf_node_time(&p->node) / 1000 - 1;
    check(!status_has(p, "\"recovery_new\""), "5: shown 10 minutes");

    /* ---- 8: a trust reset's preview expired: expired / preview, to preview again ---- */
    {
        got gr = {0};
        char tok[200];
        check(npf_request(p, "trust_reset_preview", "{\"password\":\"pw\"}", 0, on_got, &gr) == NPF_OK, "8: preview");
        pump();
        snprintf(tok, sizeof tok, "{\"token\":\"%s\"}", p->acct->preview);
        check(gr.n == 1 && gr.ok && p->acct->preview[0], "8: previewed");
        p->acct->preview_until = npf_node_time(&p->node) / 1000 - 1;    /* (10 minutes on the confirmation) */
        gr.n = 0;
        check(npf_request(p, "trust_reset", tok, 0, on_got, &gr) == NPF_OK && !P_.q && !p->acct->has_init,
              "8: its token expired: nothing made, nothing sent");
        npf_loop_once(p->loop, 0);
        check(gr.n == 1 && !gr.ok && strstr(gr.text, "\"error\":\"expired\",\"message\":\"preview\""),
              "8: answered expired / preview (the dialog previews again)");
    }

    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* the third-party review of 0.9.19: 1 an ack names the code its dialog
 * showed (an older one's leaves the newer shown), 3 each new code's change
 * has its id (two refused alike told apart), 2 a transfer's right voided
 * at the platform leaves the digits for the retry with the password */
static void review8(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", d[7], id[24], wrong[7];
    char id1[24], id2[24], c1[24], c2[24], code1[16], want[96], text[4096];
    npf_node_info ni;
    npf_t *p, *t;
    got g = {0}, gc = {0}, ga = {0};
    int msgs;
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "review 8: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 80;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x81;
    P_.lid[1] = 0x82;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);
    session(1, 1);
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    check(npf_user_approved(t) == 1 && npf_acct_primary(p), "review 8: P the primary, T approved");

    /* ---- 1: the registration's code still shown, a new one made meanwhile (another window) ---- */
    status_str(p, "", "recovery_id", id1, sizeof id1);
    snprintf(code1, sizeof code1, "%s", p->acct->recovery);
    check(code1[0] && strlen(id1) == 16, "1: the code shown with its id (the status' recovery_id)");
    g.n = 0;
    npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g);
    pump();
    status_str(p, "", "recovery_id", id2, sizeof id2);
    check(g.n == 1 && g.ok && strlen(id2) == 16 && strcmp(id1, id2) != 0 && strcmp(p->acct->recovery, code1) != 0
              && strstr(g.text, id2) && strstr(g.text, "\"recovery_id\":\""),
          "1: a new code in effect: another id, in recovery_set's reply too");
    check(npf_recovery_ack(p, id1) == NPF_ESTATE && strcmp(p->acct->recovery, code1) != 0 && p->acct->recovery[0]
              && status_has(p, "\"recovery_code\":\""),
          "1: an ack naming the code of before (the old dialog): refused, the new code still shown");
    check(npf_recovery_ack(p, NULL) == NPF_EINVAL && npf_recovery_ack(p, "") == NPF_EINVAL && p->acct->recovery[0],
          "1: an ack naming none: refused");
    p->acct->fail_save = 1;                 /* (terminal.json cannot be written once) */
    check(npf_recovery_ack(p, id2) == NPF_ESAVE && !status_has(p, "\"recovery_code\"") && npf_recovery_ack(p, id2) == NPF_ENOENT
              && npf_node_get(p, &ni) == NPF_OK && ni.unsaved
              && strstr(file_text(dp, "terminal.json", text, sizeof text), "\"recovery\":\""),
          "1: the ack naming the code shown, terminal.json not written: NPF_ESAVE, shown no more, unsaved, the file as it was");
    check(npf_save(p) == NPF_OK && npf_node_get(p, &ni) == NPF_OK && !ni.unsaved
              && !strstr(file_text(dp, "terminal.json", text, sizeof text), "\"recovery\":\""),
          "1: npf_save writes it: the file has the code no more, nothing unsaved");
    session(0, 0);                          /* (its account event: the escrow's version now) */

    /* ---- 3: two new codes refused alike when sent again (nobody waiting): each its own id ---- */
    P_.ierr = 2;
    g.n = 0;
    npf_request(p, "recovery_set", "{\"password\":\"bad\"}", 0, on_got, &g);
    pump();
    status_str(p, "\"recovery_new\":{", "id", c1, sizeof c1);
    npf_acct_login(p);
    pump();
    status_str(p, "\"recovery_new\":{", "id", id1, sizeof id1);
    check(strlen(c1) == 16 && strcmp(c1, id1) == 0
              && status_has(p, "\"recovery_new\":{\"state\":\"failed\",\"error\":\"auth_failed\",\"old_code\":\"valid\""),
          "3: the first refused: the change's id the one it had pending");
    P_.ierr = 2;
    npf_request(p, "recovery_set", "{\"password\":\"bad\"}", 0, on_got, &g);
    pump();
    status_str(p, "\"recovery_new\":{", "id", c2, sizeof c2);
    npf_acct_login(p);
    pump();
    status_str(p, "\"recovery_new\":{", "id", id2, sizeof id2);
    check(strlen(c2) == 16 && strcmp(c2, id2) == 0 && strcmp(c1, c2) != 0
              && status_has(p, "\"recovery_new\":{\"state\":\"failed\",\"error\":\"auth_failed\",\"old_code\":\"valid\""),
          "3: the second refused alike: another id (its notice not taken as seen)");

    /* ---- 2: the right voided at the platform; the password then, the same digits: message 1 goes ---- */
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    snprintf(wrong, sizeof wrong, "%06u", (unsigned)(atoi(d) + 1) % 1000000u);
    ga.n = 0;
    npf_terminal_transfer(p, id, wrong, "{\"password\":\"pw\"}", on_got, &ga);
    pump();
    snprintf(want, sizeof want, "\"transfer_offer\":{\"to\":\"%s\"", id);
    check(ga.n == 1 && strstr(ga.text, "wrong_digits") && P_.right[1] == 1 && status_has(p, want),
          "2: wrong digits: the right held here");
    p->acct->fails[ACCT_P] = 0;
    t->acct->fails[ACCT_T] = 0;
    gc.n = 0;
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    P_.right[1] = 0;                        /* (the platform voided it: a login of T since) */
    msgs = P_.msgs;
    ga.n = 0;
    npf_terminal_transfer(p, id, d, NULL, on_got, &ga);
    pump();
    check(ga.n == 1 && !ga.ok && strstr(ga.text, "need_password") && P_.msgs == msgs,
          "2: the digits alone: the right void at the platform (need_password), no message 1");
    p->acct->fails[ACCT_P] = 0;
    ga.n = 0;
    check(npf_terminal_transfer(p, id, d, "{\"password\":\"pw\"}", on_got, &ga) == NPF_OK, "2: again, with the password");
    pump();
    check(ga.n == 1 && ga.ok && strstr(ga.text, "\"transfer\":true") && P_.msgs > msgs && !strstr(ga.text, "\"used\""),
          "2: the same digits still good: message 1 went, the role offered");
    npf_primary_cancel(t);
    p->acct->fails[ACCT_P] = 0;
    t->acct->fails[ACCT_T] = 0;
    gc.n = 0;
    ga.n = 0;
    npf_terminal_transfer(p, id, d, NULL, on_got, &ga);
    pump();
    check(ga.n == 1 && !ga.ok && strstr(ga.text, "\"used\""),
          "2: digits that went into a message 1: never again");

    npf_term_free(p);
    npf_term_free(t);
    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* the login's certificate kept in account.cert, as a welcome gives it: a
 * client certificate of the account for n's key (signed by keys of the
 * test's: nothing verifies it before a login, and the platform is fake) */
static void keep_cert(npf_t *n)
{
    uint8_t seed[32], sk[64], pub[32], *b = n->node.account_cert;
    size_t p = 0;
    int i;
    memset(seed, 9, 32);
    npf_acct_key(sk, pub, seed);
    for (i = 0; i < 2; i++) {               /* the intermediate, then the leaf */
        size_t at = p, e = at + 32;
        memset(b + at, 0, 32);
        b[at] = 1;
        b[at + 1] = i ? NPF_CERT_CLIENT : NPF_CERT_INTERMEDIATE;
        npf_le32(b + at + 2, (uint32_t)npf_fp(pub));
        npf_le32(b + at + 26, 0xffffffffu);
        if (i) {
            b[e] = 4, b[e + 1] = 8;
            npf_le64(b + e + 2, ACCOUNT);
            e += 10;
        }
        npf_le16(b + at + 30, (uint16_t)(e - at - 32));
        memcpy(b + e, i ? n->node.id.sign_pub : pub, 32);
        memcpy(b + e + 32, i ? n->node.id.dh_pub : pub, 32);
        npf_sign2(b + e + 64, sk, "npf-cert-v1", 11, b + at, e + 64 - at);
        p = e + 128;
    }
    n->node.account_cert_len = p;
    npf_save_account_cert(n);
    npf_wipe(sk, sizeof sk);
}

/* A start, before the platform's session (the 0.9.20 report: "你没有登录"
 * a moment on a computer logged in, the approval strip on its primary):
 * the status shows the login kept here and the standing terminal.json
 * keeps (account_session false); nothing goes through on what is shown
 * (npf_user_approved: no session). The session's welcome in: its word at
 * once, while on_login waits for the first NAT probe. Without a login
 * kept: nothing */
static void at_start(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", dn[] = "/tmp/npf-acct-XXXXXX", d[7], id[24];
    npf_t *p, *t, *x;
    got gc = {0}, ga = {0};
    if (!mkdtemp(dp) || !mkdtemp(dt) || !mkdtemp(dn) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "at the start: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 90;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x91;
    P_.lid[1] = 0x92;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);
    session(1, 1);
    npf_terminal_code(t, on_got, &gc);
    pump();
    digits_of(gc.text, d, id);
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    check(npf_user_approved(t) == 1 && npf_acct_primary(p), "at the start: P the primary, T approved");
    keep_cert(p);
    keep_cert(t);
    npf_destroy(p);
    npf_destroy(t);
    if (!(p = make(dp)) || !(t = make(dt))) {
        check(0, "at the start: again");
        return;
    }
    P_.inst[0] = p;
    P_.inst[1] = t;

    /* ---- 1: started, the platform not heard yet (unreachable, slow) ---- */
    check(status_has(p, "\"account\":\"1001\"")
              && status_has(p, "\"approved\":true,\"primary\":true,\"has_primary\":true,\"account_session\":false"),
          "1: P before its session: logged in, approved, the primary, as kept here");
    check(status_has(t, "\"account\":\"1001\"")
              && status_has(t, "\"approved\":true,\"primary\":false,\"has_primary\":null,\"account_session\":false"),
          "1: T before its session: logged in, approved, not the primary (whether the account has one: not known)");
    {
        uint8_t sk[64], pub[32];
        check(npf_user_approved(p) == -1 && !npf_acct_primary(p) && !p->node.approved && !p->node.acct_keyed
                  && npf_acct_sk(p, sk, pub) < 0,
              "1: shown only: no session, nothing approved, no tcert for calls, the account key signs nothing");
    }

    /* ---- 2: the welcome in, on_login not yet: it waits for the first NAT probe (no probe server
     * answers here). The session's word is judged with the welcome: what is asked as soon as the
     * status says online is not refused terminal_unverified (control.sh's automatic start under
     * load, 2026-11-28: an approved terminal counted as not approved until the "nat:" line came);
     * what its approval starts (the modules' account hook) comes with on_login ---- */
    g_acct_on = 0;
    t->started = 1;                         /* (standing tells the modules of a started instance) */
    welcome_in(0);
    welcome_in(1);
    t->started = 0;
    check(t->node.online && t->node.account_id == ACCOUNT && t->node.login_waits_nat && p->node.login_waits_nat
              && status_has(t, "\"online\":true"),
          "2: online with the account by the welcome, on_login waiting for the first NAT profile");
    check(npf_user_approved(p) == 1 && npf_acct_primary(p) && npf_user_approved(t) == 1 && t->node.acct_keyed
              && status_has(p, "\"approved\":true,\"primary\":true,\"has_primary\":true,\"account_session\":true")
              && status_has(t, "\"approved\":true,\"primary\":false,\"has_primary\":true,\"account_session\":true"),
          "2: the session's word judged with the welcome: approved (its tcert for calls), the primary");
    {
        npf_peer_opt po;
        uint32_t peer = 0;
        char err[200] = "", num[16];
        int rc;
        npf_peer_opt_init(&po);
        po.target = NPF_TARGET_NUMBER;
        for (po.number = 100000000; snprintf(num, sizeof num, "%llu", (unsigned long long)po.number), !npf_number_parse(num);)
            po.number++;                    /* (its check digit) */
        rc = npf_peer_create(t, &po, &peer, err, sizeof err);
        if (rc != NPF_OK)
            printf("     (%d %s)\n", rc, err);
        check(rc == NPF_OK && peer, "2: a peer added at once is taken (not refused terminal_unverified)");
        npf_peer_remove(t, peer);
    }
    check(g_acct_on == 0, "2: what the approval starts waits for on_login (no session before the first NAT profile)");
    t->started = 1;
    t->node.hooks.on_login(&t->node, t);
    t->started = 0;
    check(g_acct_on == 1, "2: on_login: the modules hear of the approved account, once");
    gc.n = 0;
    check(npf_terminal_code(p, on_got, &gc) == NPF_EFORBIDDEN && !p->apr && !P_.waiting[0],
          "2: the primary shows no digits (no wait of its own at the platform)");

    /* ---- 3: T's approval revoked at the platform: kept so, shown so at the next start ---- */
    P_.has_tcert[1] = 0;
    session(1, 0);
    check(npf_user_approved(t) == 0 && !t->acct->has_tcert, "3: T's tcert gone with the session's word");
    npf_destroy(t);
    if (!(t = make(dt))) {
        check(0, "3: T again");
        return;
    }
    P_.inst[1] = t;
    check(status_has(t, "\"account\":\"1001\"") && status_has(t, "\"approved\":false,\"primary\":false"),
          "3: T at the next start: logged in, not approved (as kept)");

    /* ---- 4: the session ended at the platform: the login kept goes, nothing shown at the next start ---- */
    t->node.on_account(&t->node, t->node.hook_arg);   /* ("account" without account_id, offline) */
    check(status_has(t, "\"account\":null,\"account_login\":null,\"approved\":null,\"primary\":null,\"has_primary\":null,"
                        "\"account_session\":null"),
          "4: the session ended: not logged in");
    npf_destroy(t);
    t = make(dt);
    P_.inst[1] = t;
    check(t && status_has(t, "\"account\":null,\"account_login\":null,\"approved\":null"), "4: and so at the next start");

    /* ---- 5: never logged in ---- */
    x = make(dn);
    check(x && status_has(x, "\"account\":null,\"account_login\":null,\"approved\":null,\"primary\":null,"
                             "\"has_primary\":null,\"account_session\":null"),
          "5: no login kept: nothing of an account");
    npf_destroy(x);
    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
    rm_dir(dn);
}

/* The primary's write requests that end without an answer (the review
 * before the release, D7 and D8). A recovery_set that cannot go (its data
 * over what a request holds) after its new code was written: the code is
 * not left in terminal.json as one on its way. One that waits (no request
 * slot free) when the account logs out here: its caller hears once, as a
 * refusal (logged_out), and nothing more when the slot frees. */
static void ops_ended(npf_t *p, const char *dir)
{
    static char big[20000], text[8192];
    got g = {0}, gx = {0};
    size_t l = (size_t)snprintf(big, sizeof big, "{\"password\":\"");
    memset(big + l, 'x', sizeof big - l - 3);
    snprintf(big + sizeof big - 3, 3, "\"}");
    check(npf_request(p, "recovery_set", big, 0, on_got, &g) != NPF_OK && g.n == 0 && !p->acct->has_rset
              && !p->acct->rset_code[0] && !p->acct->op_type[0]
              && !strstr(file_text(dir, "terminal.json", text, sizeof text), "\"rset\""),
          "recovery_set that could not go: its new code is nobody's, not kept in the file");
    P_.full = 1;
    check(npf_request(p, "recovery_set", "{\"password\":\"pw\"}", 0, on_got, &g) == NPF_OK && g.n == 0 && p->acct->has_rset
              && p->acct->op_fn && p->acct->op_arg, "recovery_set kept while no request slot is free: its caller waits");
    P_.full = 0;
    check(npf_request(p, "account_logout", NULL, 0, on_got, &gx) == NPF_OK && !p->acct->op_type[0], "the primary logs out");
    check(g.n == 1 && !g.ok && strstr(g.text, "\"error\":\"logged_out\"") && strstr(g.text, "\"type\":\"recovery_set\""),
          "... the caller of the request that waited is told: logged_out");
    pump();
    check(g.n == 1 && !p->acct->has_rset, "... once, and nothing of the request is left");
}

/* terminal.json with a "wait" and a "take" that lack their type / kind
 * (damaged, or written by hand): neither section is taken, and nothing is
 * read of a number that was never there */
static void sections_refused(void)
{
    char dir[] = "/tmp/npf-acct-XXXXXX";
    npf_t *n;
    if (!mkdtemp(dir))
        return;
    put_file(dir, "terminal.json", "{\"account\":\"1001\",\"gen\":3,\"kgen\":0,\"wait\":{\"gen\":3,\"kgen\":1},"
                                   "\"take\":{\"gen\":3,\"kgen\":1,\"seen\":[]}}");
    n = make(dir);
    check(n && n->acct->account == 1001 && n->acct->gen == 3 && !n->acct->has_wait && !n->acct->wait.type
              && !n->acct->has_take && !n->acct->take_kind,
          "terminal.json: a wait without its type, a take without its kind: not taken (type and kind 0)");
    npf_destroy(n);
    rm_dir(dir);
}

/* A succ_get held back by the platform over a logout and a login again
 * (the account key known here gone: kgen 0, apk all zero) and answered
 * with a "succession" under the all-zero key, whose signature anybody can
 * write, then a tcert under the key it names: not taken, the terminal is
 * not approved by it. The key of a generation known here is never replaced
 * by an approval's message 3 either (npf_acct_wait_set). */
static int late_calls;
static char ev_text[512];

static void ev_keep(void *user, const char *name, const char *json)
{
    (void)user;
    if (strcmp(name, "approval") == 0)
        snprintf(ev_text, sizeof ev_text, "%s", json);
}

static void late_fn(npf_node *node, const npf_env *e, int ok, void *arg)
{
    (void)node, (void)e, (void)ok, (void)arg;
    late_calls++;
}

static void late_succ(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", d[7], id[24], e64[200], data[260];
    uint8_t seed[32], nk[64], npub[32], fk[64], fpub[32], osk[64], opub[32], forged[NPF_ACCT_CRED_LEN] = {0}, zero[32] = {0};
    uint8_t req[16] = {7};
    npf_acct_cred c;
    npf_approve_grant g;
    npf_t *p, *t;
    item *it;
    got gc = {0}, ga = {0}, gx = {0};
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "late succ_get: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 95;
    P_.kgen = 0;
    P_.primary = -1;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x95;
    P_.lid[1] = 0x96;
    P_.last_n[0] = P_.last_n[1] = 0;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    session(0, 1);
    pump();
    session(0, 0);
    session(1, 1);
    /* (a refusal whose name has a quote in it: the "approval" event is JSON all the same) */
    {
        npf_jtok tok[16];
        npf_json j;
        char word[32] = "";
        t->cb.event = ev_keep;
        P_.werr = 1;
        npf_terminal_code(t, on_got, &gx);
        pump();
        P_.werr = 0;
        t->cb.event = NULL;
        check(gx.n == 1 && !gx.ok && npf_json_parse(&j, ev_text, strlen(ev_text), tok, 16) >= 0
                  && npf_json_get_str(&j, 0, "error", word, sizeof word) > 0 && strcmp(word, "bad\"word") == 0,
              "the platform's error with a quote in it: the approval event carries it escaped");
        gx.n = 0;
    }
    /* (the platform names an expiry no time reaches: the digits are shown
     * all the same, for 10 minutes at most, no arithmetic overflowing on
     * it: without the limit the timer was due at once, "expired") */
    P_.wfar = 1;
    npf_terminal_code(t, on_got, &gc);
    pump();
    npf_loop_once(t->loop, 0);
    npf_loop_once(t->loop, 0);
    P_.wfar = 0;
    check(gc.n == 1 && gc.ok && strstr(gc.text, "\"expires\":9223372036854775807") && t->apr
              && status_has(t, "\"state\":\"showing\""),
          "digits with an expiry of INT64_MAX from the platform: shown, not expired at once");
    digits_of(gc.text, d, id);
    npf_terminal_approve(p, id, d, on_got, &ga);
    pump();
    check(npf_user_approved(t) == 1 && npf_acct_primary(p) && t->acct->kgen == 1, "late succ_get: P the primary, T approved (95.1)");

    /* message 3 naming another key for the generation known here */
    memset(seed, 0x51, 32);
    npf_acct_key(fk, fpub, seed);
    memset(&g, 0, sizeof g);
    g.type = NPF_APPROVE_TCERT, g.gen = 95, g.kgen = 1;
    memcpy(g.apk, fpub, 32);
    c = (npf_acct_cred){ACCOUNT, 95, 1, {0}};
    memcpy(c.key, t->node.id.dh_pub, 32);
    npf_acct_cred_sign(g.cred, NPF_TCERT, &c, fk);
    check(npf_acct_wait_set(t, &g, req, INT64_MAX / 2000) == -1 && !t->acct->has_wait,
          "an approval whose key for the generation known here is another than the one known: not kept");

    /* the account key moves on (95.2): T asks for the succession, the platform holds the answer back */
    memset(seed, 0x52, 32);
    npf_acct_key(nk, npub, seed);
    npf_acct_sk(p, osk, opub);
    c = (npf_acct_cred){ACCOUNT, 95, 2, {0}};
    memcpy(c.key, npub, 32);
    npf_acct_cred_sign(P_.succ[0], NPF_SUCC, &c, osk);
    P_.nsucc = 1;
    P_.kgen = 2;
    session(1, 0);
    for (it = P_.q; it && !(it->text && strstr(it->text, "\"type\":\"succ_get\"")); it = it->next)
        ;
    check(it && t->acct->succ_asking, "T asked for the succession (succ_get on its way)");
    if (!it)
        goto out;
    /* ... its answer to be: account 1001's 95.1 is the key fpub, "signed" R = 1, s = 0 */
    forged[0] = 1;
    npf_le64(forged + 1, ACCOUNT);
    npf_le32(forged + 9, 95);
    npf_le32(forged + 13, 1);
    memcpy(forged + 17, fpub, 32);
    forged[49] = 1;
    b64(forged, sizeof forged, e64);
    snprintf(data, sizeof data, "{\"entries\":[\"%s\"]}", e64);
    free(it->text);
    it->text = reply_ok("succ_get", data);
    /* (a request of the real signaling with the succ_get's arg: cancelled with the logout) */
    t->node.pending[0].id = 1 << 30;
    t->node.pending[0].fn = late_fn;
    t->node.pending[0].arg = t->acct;
    late_calls = 0;
    check(npf_request(t, "account_logout", NULL, 0, on_got, &gx) == NPF_OK && !t->acct->kgen
              && memcmp(t->acct->apk, zero, 32) == 0, "T logs out: the account key known here is gone");
    check(!t->acct->succ_asking && !t->node.pending[0].fn && !late_calls,
          "... and the succ_get on its way is no longer waited for (cancelled)");
    t->node.pending[0].fn = NULL;
    /* T logs in again; the platform shows 95.1 and a tcert under fpub */
    P_.kgen = 1;
    c = (npf_acct_cred){ACCOUNT, 95, 1, {0}};
    memcpy(c.key, t->node.id.dh_pub, 32);
    npf_acct_cred_sign(P_.tcert[1], NPF_TCERT, &c, fk);
    P_.has_tcert[1] = 1;
    session(1, 1);
    check(npf_user_approved(t) == 0 && !t->acct->kgen, "logged in again: no key known, not approved");
    pump();                                 /* the answer held back, now */
    check(!t->acct->kgen && memcmp(t->acct->apk, zero, 32) == 0 && !t->acct->has_tcert && npf_user_approved(t) == 0,
          "the late succ_get answer under the all-zero key: not taken, no key from the platform, not approved");
    ops_ended(p, dp);
    sections_refused();
out:
    npf_wipe(osk, sizeof osk);
    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* this terminal's tcert as its key in waiting (init) signs it, with one
 * field other than in the one it sent: 0 none, 1 the account, 2 the trust
 * version, 3 the key's generation, 4 the terminal's key (other) */
static void init_cert(npf_t *n, int wrong, const uint8_t other[32], uint8_t out[NPF_ACCT_CRED_LEN])
{
    npf_acct *a = n->acct;
    npf_acct_cred c = {a->account + (wrong == 1), a->init_gen + (wrong == 2), 1u + (wrong == 3), {0}};
    uint8_t sk[64], pub[32];
    npf_acct_key(sk, pub, a->init_seed);
    memcpy(c.key, wrong == 4 ? other : n->node.id.dh_pub, 32);
    npf_acct_cred_sign(out, NPF_TCERT, &c, sk);
    npf_wipe(sk, sizeof sk);
}

/* "The platform holds this terminal's tcert of its key in waiting" is one
 * rule (npf_acct_init_took) for the three that ask it (third-party review,
 * 2026-11-28): the session's word taken (0), primary_init answered expired
 * in another login (1), trust_reset answered expired in another login (2).
 * Each with the session at the key's generation and a tcert that key
 * signed: the one P sent (taken: P the primary of that generation), and
 * four with one field other than its (another account, trust version, key
 * generation, another terminal's key): the attempt void, whoever asks. The
 * two answers used to look at less (primary_init at the signature alone,
 * trust_reset at it and the terminal's key).
 * No platform can make these certificates: the test signs them with the
 * key in waiting read from P's memory. The two answers get to ask only
 * while the session's word is in the node and not taken yet (sess_in; in
 * the engine: a welcome whose on_login waits for the first NAT probe, the
 * kept request sent again by its timer meanwhile): taken, the session
 * settles the attempt first. */
static void init_took(void)
{
    static const char *const by[] = {"the session's word", "primary_init expired", "trust_reset expired"};
    static const char *const what[] = {"the tcert P sent", "another account's", "another trust version's",
                                       "another key generation's", "another terminal's key"};
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", text[200], msg[200];
    npf_t *p, *t;
    got g = {0};
    int path, wrong;
    if (!mkdtemp(dp) || !mkdtemp(dt) || !(p = make(dp)) || !(t = make(dt))) {
        check(0, "the key in waiting taken: set-up");
        return;
    }
    memset(&P_.has_tcert, 0, sizeof P_.has_tcert);
    memset(&P_.has_areq, 0, sizeof P_.has_areq);
    P_.inst[0] = p;
    P_.inst[1] = t;
    P_.gen = 120;
    P_.escrow_ver = 0;
    P_.nsucc = P_.nx = 0;
    P_.establish[0] = 1;
    P_.establish[1] = 0;
    P_.lid[0] = 0x21;
    P_.lid[1] = 0x22;
    P_.waiting[0] = P_.waiting[1] = 0;
    P_.right[0] = P_.right[1] = 0;
    for (path = 0; path < 3; path++)
        for (wrong = 4; wrong >= 0; wrong--) {  /* (the one it sent last: P ends each round the primary) */
            uint32_t gen;
            int took;
            /* a generation without a key: P sets it up, its primary_init
             * lost on its way; 2: it took, then P's trust reset lost on its way */
            P_.gen++;
            P_.kgen = 0;
            P_.primary = -1;
            P_.has_tcert[0] = 0;
            P_.lid[0]++;
            P_.drop = path < 2;
            session(0, 1);
            pump();
            if (path == 2) {
                npf_request(p, "trust_reset_preview", "{\"password\":\"pw\"}", 0, on_got, &g);
                pump();
                snprintf(text, sizeof text, "{\"token\":\"%s\"}", P_.token);
                P_.drop = 1;
                npf_request(p, "trust_reset", text, 0, on_got, &g);
                pump();
            }
            gen = P_.gen + (path == 2);
            snprintf(msg, sizeof msg, "%s, %s: P's key of generation %u in waiting, its request lost on its way", by[path],
                     what[wrong], (unsigned)gen);
            check(p->acct->has_init && p->acct->init_gen == gen && !p->acct->init_reset == (path < 2)
                      && strcmp(p->acct->op_type, path == 2 ? "trust_reset" : "primary_init") == 0
                      && npf_acct_primary(p) == (path == 2), msg);
            /* the platform's word then: that generation at key generation
             * 1, this tcert of P, the escrow P sent with it */
            init_cert(p, wrong, t->node.id.dh_pub, P_.tcert[0]);
            P_.has_tcert[0] = 1;
            npf_escrow_eid(P_.eid, p->acct->init_blob);
            P_.escrow_ver++;
            P_.gen = gen;
            P_.kgen = 1;
            P_.primary = 0;
            if (path == 0) {
                session(0, 0);
            } else {                        /* (another login, its word not taken: the request sent again is expired) */
                P_.lid[0]++;
                sess_in(0);
                npf_acct_login(p);
                pump();
            }
            took = npf_acct_primary(p) && p->acct->key_gen == gen && p->acct->gen == gen && p->acct->recovery[0];
            snprintf(msg, sizeof msg, "... %s", wrong ? "not the tcert P sent: the attempt is void, no key, no code from it"
                                                       : "taken: P the primary of that generation, its code shown");
            check(!p->acct->has_init && took == !wrong, msg);
            ack(p);
        }
    P_.token[0] = 0;
    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
}

/* npf_acct_with: a member added to a request's JSON object, the one place
 * it is done (third-party review, 2026-11-28; platform.c had its own in a
 * buffer of the largest size, given back unfilled for a text without a
 * closing brace). One JSON object and nothing else, or NULL; the result
 * with its NUL within NPF_JSON_MAX_SIZE, or NULL */
static void with_cases(void)
{
    static const char *const bad[] = {"x", " ", "1", "\"{}\"", "[1]", "[{}]", "{", "}", "{\"a\":1", "{\"a\":1}x",
                                      "{\"a\":1}}", "{\"a\":1},{}", "{\"a\"}", "{,}"};
    static const struct { const char *in, *out; } good[] = {
        {NULL, "{\"m\":true}"}, {"", "{\"m\":true}"}, {"{}", "{\"m\":true}"}, {" { }\n", " { \"m\":true}"},
        {"{\"a\":1}", "{\"a\":1,\"m\":true}"}, {"{\"a\":{}} ", "{\"a\":{},\"m\":true}"},
        {"{\"a\":\"}\"}", "{\"a\":\"}\",\"m\":true}"}};
    char *big = malloc(NPF_JSON_MAX_SIZE + 16), *r, msg[120];
    size_t i, l;
    int ok = 1;
    for (i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        r = npf_acct_with(bad[i], "\"m\":true");
        snprintf(msg, sizeof msg, "npf_acct_with: not one JSON object (%s): NULL", bad[i]);
        check(!r, msg);
        free(r);
    }
    for (i = 0; i < sizeof good / sizeof good[0]; i++) {
        r = npf_acct_with(good[i].in, "\"m\":true");
        ok = ok && r && strcmp(r, good[i].out) == 0;
        free(r);
    }
    check(ok, "npf_acct_with: none or an empty object: the member alone; members there: after them, a comma between; "
              "white space and a brace in a string as they are");
    if (!big) {
        check(0, "npf_acct_with: no memory");
        return;
    }
    /* {"a":"xxx...x"} of l bytes: the result is l + 9 with its member */
    for (l = NPF_JSON_MAX_SIZE - 10; l <= NPF_JSON_MAX_SIZE - 9; l++) {
        memcpy(big, "{\"a\":\"", 6);
        memset(big + 6, 'x', l - 8);
        memcpy(big + l - 2, "\"}", 3);
        r = npf_acct_with(big, "\"m\":true");
        if (l == NPF_JSON_MAX_SIZE - 10)
            check(r && strlen(r) == NPF_JSON_MAX_SIZE - 1 && strcmp(r + l - 2, "\",\"m\":true}") == 0,
                  "npf_acct_with: a result of NPF_JSON_MAX_SIZE with its NUL: made");
        else
            check(!r, "npf_acct_with: one byte more: NULL");
        free(r);
    }
    free(big);
}

int main(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", text[8192], d[7], id[24], wrong[7];
    npf_t *p, *t;
    got reg = {0}, gc = {0}, ga = {0}, gx = {0};
    if (!mkdtemp(dp) || !mkdtemp(dt)) {
        check(0, "directories");
        return 1;
    }
    check(npf_register_module(&by_login_module) == 0, "the module that says by_login");
    P_.primary = -1;
    P_.gen = 1;
    P_.lid[0] = 0x11;
    P_.lid[1] = 0x22;
    if (!(p = make(dp)) || !(t = make(dt))) {
        check(0, "two instances");
        return 1;
    }
    P_.inst[0] = p;
    P_.inst[1] = t;

    /* ---- registration: P makes the account key (primary_init) ---- */
    P_.establish[0] = 1;                    /* (the registering terminal; its "account" event comes before the reply) */
    session(0, 1);
    check(npf_user_approved(p) == 0 && !npf_acct_primary(p) && status_has(p, "\"approved\":false")
              && status_has(p, "\"has_primary\":false") && p->acct->has_init && P_.q,
          "a new account: P not approved, no primary; the session's establish began primary_init");
    npf_acct_registered(p, "{\"v\":1,\"type\":\"account_register\",\"status\":\"ok\",\"data\":{\"account_id\":\"1001\","
                        "\"primary\":false, \"gen\":1}}",
                        on_got, &reg);
    check(reg.n == 0 && p->acct->has_init && strstr(file_text(dp, "terminal.json", text, sizeof text), "\"init\":{"),
          "the key, the recovery code and the escrow kept before primary_init goes; the reply waits for its answer");
    pump();
    check(P_.blob[0] && strstr(text, P_.blob) != NULL, "the escrow sent is the one kept (one blob from start to end)");
    check(reg.n == 1 && reg.ok && strstr(reg.text, "\"account_id\":\"1001\",\"gen\":1,\"primary\":true,\"recovery\":\"")
              && !strstr(reg.text, "\"primary\":false")
              && P_.inits == 1 && P_.kgen == 1 && P_.primary == 0, "primary_init taken; the reply has the recovery code, its primary in place of the session's");
    check(strstr(P_.last_op[0], "\"op\":{\"lid\":\"EREREREREREREREREREREQ\",\"n\":1}") != NULL,
          "primary_init with op {lid, n 1}");
    session(0, 0);
    check(npf_user_approved(p) == 1 && npf_acct_primary(p) && status_has(p, "\"primary\":true")
              && status_has(p, "\"recovery_code\":\""), "P: approved, the primary; the status shows the code");
    {
        uint32_t g, kg;
        uint8_t apk[32];
        check(npf_user_term_key(p, &g, &kg, apk) == 0 && g == 1 && kg == 1 && memcmp(apk, P_.apk, 32) == 0,
              "npf_user_term_key: the account key P recognises (gen 1, kgen 1)");
    }
    check(ack(p) == NPF_OK && !status_has(p, "\"recovery_code\"") && ack(p) == NPF_ENOENT,
          "acknowledged: shown no more");
    file_text(dp, "terminal.json", text, sizeof text);
    check(strstr(text, "\"key\":\"") && strstr(text, "\"tcert\":\"") && !strstr(text, "\"init\"")
              && !strstr(text, "\"recovery\""), "terminal.json: the key, the tcert; no init, no code");

    /* ---- the state across a restart ---- */
    npf_destroy(p);
    if (!(p = make(dp))) {
        check(0, "P again");
        return 1;
    }
    P_.inst[0] = p;
    check(p->acct->account == ACCOUNT && p->acct->has_key && p->acct->has_tcert && p->acct->kgen == 1 && p->acct->opn == 1,
          "after a restart: the account, its key, its tcert, the operation number");
    session(0, 1);
    check(npf_user_approved(p) == 1 && npf_acct_primary(p), "P approved and the primary again");

    /* ---- T: not approved; wrong digits once ---- */
    session(1, 1);
    check(npf_user_approved(t) == 0 && !npf_acct_primary(t) && status_has(t, "\"has_primary\":true"),
          "T: logged in, not approved, the account has a primary");
    check(npf_terminal_approve(t, "1", "123456", on_got, &ga) == NPF_EFORBIDDEN, "T approves nobody: not the primary");
    check(npf_terminal_code(t, on_got, &gc) == NPF_OK, "T shows digits");
    pump();
    check(gc.n == 1 && gc.ok && digits_of(gc.text, d, id) == 0 && status_has(t, "\"state\":\"showing\""),
          "its first answer: the digits and its id");
    snprintf(wrong, sizeof wrong, "%06u", (unsigned)(atoi(d) + 1) % 1000000u);
    check(npf_terminal_approve(p, id, wrong, on_got, &ga) == NPF_OK, "P with wrong digits");
    pump();
    check(ga.n == 1 && !ga.ok && strstr(ga.text, "wrong_digits") && P_.approves == 0 && !t->acct->has_wait,
          "wrong digits: refused, nothing signed, nothing submitted");
    check(npf_terminal_approve(p, id, d, on_got, &ga) == NPF_EBUSY && npf_acct_backoff(p, ACCT_P) > 0,
          "P waits before another try (the back-off)");
    check(status_has(p, "\"approval_wait\":") && !status_has(t, "\"approval_wait\":"),
          "the status says P's wait (its own side only)");
    p->acct->fails[ACCT_P] = 0;
    check(!status_has(p, "\"approval_wait\":"), "no wait: none said");
    check(npf_terminal_approve(p, id, d, on_got, &ga) == NPF_OK, "the same record again");
    pump();
    check(ga.n == 2 && !ga.ok && strstr(ga.text, "\"used\""), "one run per record: P refuses it");

    /* ---- the right digits, the answer to terminal_approve lost ---- */
    check(npf_terminal_code(t, on_got, &gx) == NPF_OK && gc.n == 2 && !gc.ok && strstr(gc.text, "replaced"),
          "new digits: the run before is over (replaced)");
    pump();
    digits_of(gx.text, d, id);
    P_.lose = 1;
    check(npf_terminal_approve(p, id, d, on_got, &ga) == NPF_OK, "P with the right digits");
    pump();
    check(P_.approves == 1 && P_.has_tcert[1] && ga.n == 3 && !ga.ok && strstr(ga.text, "pending"),
          "approved at the platform, the answer lost: P says pending");
    check(npf_user_approved(t) == 1 && gx.n == 2 && gx.ok && !t->acct->has_wait,
          "T enabled its tcert once the platform showed the same one");
    check(strstr(P_.last_op[0], "\"n\":2}") != NULL && p->acct->op_type[0], "terminal_approve: op n 2, kept");
    snprintf(text, sizeof text, "%s", P_.last_op[0]);
    check(npf_request(p, "terminal_revoke", "{\"id\":\"1\"}", 0, on_got, &gx) == NPF_EBUSY,
          "one at a time: another write waits");
    npf_acct_login(p);                      /* (the next connection) */
    pump();
    check(P_.redone == 1 && strcmp(P_.last_op[0], text) == 0 && !p->acct->op_type[0],
          "sent again as it was at the next login: the platform answers it without doing it again");

    /* ---- generations: a succession, a trust reset ---- */
    {
        uint8_t seed[32], sk[64], nk[64], npub[32], osk[64], opub[32];
        npf_acct_cred c = {ACCOUNT, 1, 2, {0}};
        memset(seed, 7, 32);
        npf_acct_key(nk, npub, seed);
        npf_acct_sk(p, osk, opub);
        memcpy(c.key, npub, 32);
        npf_acct_cred_sign(P_.succ[0], NPF_SUCC, &c, osk);
        P_.kgen = 2;                        /* (a transfer: T's tcert signed again by the new key) */
        memcpy(P_.apk, npub, 32);
        c = (npf_acct_cred){ACCOUNT, 1, 2, {0}};
        memcpy(c.key, t->node.id.dh_pub, 32);
        npf_acct_cred_sign(P_.tcert[1], NPF_TCERT, &c, nk);
        session(1, 0);
        check(npf_user_approved(t) == -1 && !t->node.acct_keyed && t->acct->succ_asking && t->acct->kgen == 1
                  && t->acct->has_tcert && status_has(t, "\"approved\":null,\"primary\":false,")
                  && status_has(t, "\"account_session\":true"),
              "a higher kgen, a tcert of T's at the platform: not known while the successions are fetched (not "
              "\"not approved\": nothing refused on it, no key for calls yet); nothing dropped");
        pump();
        check(npf_user_approved(t) == 0 && !t->acct->succ_asking && t->acct->kgen == 1 && t->acct->has_tcert
                  && status_has(t, "\"approved\":false,"),
              "the answer without the succession: known now, not approved; nothing dropped");
        P_.nsucc = 1;
        session(1, 0);
        check(npf_user_approved(t) == -1, "the session's next word: asked again, not known again");
        pump();
        check(t->acct->kgen == 2 && memcmp(t->acct->apk, npub, 32) == 0 && npf_user_approved(t) == 1,
              "T followed the succession (signed by the key it knew) and took the tcert of the new generation");
        session(0, 0);
        pump();
        check(!npf_acct_primary(p) && !p->acct->has_key && npf_user_approved(p) == 0,
              "P followed too: its key below the account's generation is wiped (not the primary)");
        npf_wipe(osk, sizeof osk);
        npf_wipe(nk, sizeof nk);
        npf_wipe(sk, sizeof sk);
        P_.gen = 2;
        P_.kgen = 1;
        session(1, 0);
        check(npf_user_approved(t) == 0 && t->acct->gen == 2 && t->acct->kgen == 0 && !t->acct->has_tcert,
              "a trust reset (higher gen): T's tcert and key known go");
        P_.gen = 1;
        P_.kgen = 2;
        session(1, 0);
        check(t->acct->gen == 2, "a lower gen takes nothing back");
        P_.gen = 2;
        P_.kgen = 1;
        P_.has_tcert[1] = 0;
    }

    /* ---- a computer unbinding itself, its answer lost: sent again, the login it ended is gone ---- */
    {
        uint32_t g, kg;
        uint8_t apk[32];
        check(npf_user_term_key(t, &g, &kg, apk) == -1, "npf_user_term_key: none after the trust reset");
    }
    P_.lose = 1;
    check(npf_request(t, "device_unbind", "{\"device_id\":\"1\"}", 0, on_got, &gx) == NPF_OK, "device_unbind of itself");
    pump();
    check(t->acct->op_type[0] && strstr(gx.text, "(none)"), "its answer lost: kept, the caller told it is not known");
    P_.gone = 1;
    t->node.cfg.number = 1;                 /* (T a computer: device 1 itself) */
    t->node.owner = 0;                      /* (the platform names no owner now: it took) */
    npf_acct_login(t);
    pump();
    P_.gone = 0;
    t->node.cfg.number = 0;
    check(!t->acct->op_type[0], "sent again: unauthenticated taken as done");

    /* ---- a trust reset by P: the preview, then the commit with the key made here ---- */
    {
        got gr = {0};
        char tok[200];
        P_.establish[0] = P_.establish[1] = 0;
        check(npf_request(p, "trust_reset", "{}", 0, on_got, &gr) == NPF_EINVAL && gr.n == 0, "trust_reset without a token: not sent");
        check(npf_request(p, "trust_reset", "{\"token\":\"tok2\"}", 0, on_got, &gr) == NPF_OK && gr.n == 0,
              "trust_reset without a preview: answered on a later turn");
        npf_loop_once(p->loop, 0);
        check(gr.n == 1 && !gr.ok && strstr(gr.text, "\"error\":\"expired\",\"message\":\"preview\"") && !P_.q,
              "... expired / preview (preview again), nothing sent");
        gr.n = 0;
        check(npf_request(p, "trust_reset_preview", "{\"password\":\"bad\"}", 0, on_got, &gr) == NPF_OK, "preview, a wrong password");
        pump();
        check(gr.n == 1 && !gr.ok && strstr(gr.text, "auth_failed") && !p->acct->preview[0], "refused: no token");
        check(npf_request(p, "trust_reset_preview", "{\"password\":\"pw\"}", 0, on_got, &gr) == NPF_OK, "preview");
        check(!strstr(file_text(dp, "terminal.json", text, sizeof text), "pw\""), "the password is not kept on disk");
        pump();
        check(gr.n == 2 && gr.ok && strstr(gr.text, "\"token\":\"tok2\"") && p->acct->preview_gen == 3 && P_.gen == 2,
              "the preview: its token and the gen after it (3); nothing done");
        snprintf(tok, sizeof tok, "{\"token\":\"%s\"}", p->acct->preview);
        P_.lose = 1;
        check(npf_request(p, "trust_reset", tok, 0, on_got, &gr) == NPF_OK && p->acct->has_init && p->acct->init_reset
                  && strstr(file_text(dp, "terminal.json", text, sizeof text), "\"reset\":true"),
              "the commit: the new key, its code and escrow kept before it goes");
        pump();
        check(P_.gen == 3 && P_.primary == 0 && gr.n == 3 && !gr.ok && strstr(gr.text, "pending"),
              "done at the platform, its answer lost: pending");
        check(npf_acct_primary(p) && p->acct->gen == 3 && !p->acct->has_init && status_has(p, "\"recovery_code\":\""),
              "its account event: the session shows it took: the primary of generation 3, its code shown");
        npf_acct_login(p);
        pump();
        check(!p->acct->op_type[0] && npf_acct_primary(p), "the kept request answered as before: nothing changes");
        ack(p);
    }

    /* ---- logout: offline, then online ---- */
    t->node.online = 0;
    check(npf_request(t, "account_logout", NULL, 0, on_got, &gx) == NPF_OK && P_.logouts == 0
              && t->acct->logout_account == ACCOUNT && t->node.logout_account == ACCOUNT && t->node.logout_lid[0] == 0x22
              && strstr(file_text(dt, "terminal.json", text, sizeof text), "\"logout\":{\"account\":\"1001\",\"lid\":\"IiIi"),
          "offline: the logout {account, lid} kept first, in every login from now on");
    check(!strstr(text, "\"tcert\"") && !strstr(text, "\"apk\"") && t->acct->account == 0, "and the account's state gone");
    npf_loop_once(t->loop, 0);
    check(gx.n && gx.ok && strstr(gx.text, "\"later\":true,\"kept\":true"), "answered ok on a later turn (later, kept)");
    t->node.logout_sent = 1;                /* (a login carried it and was accepted) */
    t->node.online = 1;
    npf_acct_login(t);
    check(t->acct->logout_account == 0 && t->node.logout_account == 0
              && !strstr(file_text(dt, "terminal.json", text, sizeof text), "\"logout\""),
          "settled with the login that carried it");
    session(0, 1);
    check(npf_request(p, "account_logout", NULL, 0, on_got, &gx) == NPF_OK && P_.logouts == 1
              && strstr(P_.logout, "{\"account\":\"1001\",\"lid\":\"EREREREREREREREREREREQ\"}"),
          "online: account_logout {account, lid} sent");
    check(p->acct->logout_account == ACCOUNT, "kept until answered");
    pump();
    check(p->acct->logout_account == 0 && !p->acct->has_key, "answered ok: settled");

    /* ---- logout with no login id known (the key's session: account_logout {}) ---- */
    session(0, 1);
    p->node.sess.has = 0, p->acct->has_lid = 0;
    p->node.online = 0;
    gx.n = 0;
    check(npf_request(p, "account_logout", NULL, 0, on_got, &gx) == NPF_OK && P_.logouts == 1 && p->acct->logout_account == 0,
          "no login id, offline: nothing sent, nothing kept");
    npf_loop_once(p->loop, 0);
    check(gx.n == 1 && gx.ok && strstr(gx.text, "\"later\":true,\"kept\":false"),
          "... answered later with kept false: the platform not told (the caller asks again online)");
    p->node.online = 1;
    sess_in(0);                             /* (online again: its session up, nobody logged in) */
    check(npf_request(p, "account_logout", NULL, 0, on_got, &gx) == NPF_OK && P_.logouts == 2,
          "asked again online (the button again): account_logout sent as it is, the platform ends the key's session");
    pump();
    check(gx.n == 2 && gx.ok && !strstr(gx.text, "\"later\""), "... the platform's answer");

    /* ---- migrated terminals (a new generation without a key): the session's establish begins primary_init ---- */
    {
        int inits = P_.inits;
        P_.gen = 4;
        P_.kgen = 0;
        P_.primary = -1;
        P_.has_tcert[0] = P_.has_tcert[1] = 0;
        P_.establish[0] = P_.establish[1] = 1;
        P_.lid[0] = 0x33;                   /* (new logins: their numbers from 1) */
        P_.lid[1] = 0x44;
        P_.last_n[0] = P_.last_n[1] = 0;
        P_.offline = 1;
        session(1, 0);
        check(!t->acct->has_init && P_.inits == inits, "offline: nothing begun");
        P_.offline = 0;
        session(1, 1);
        check(t->acct->has_init && strstr(file_text(dt, "terminal.json", text, sizeof text), "\"init\":{")
                  && strstr(P_.last_op[1], "\"op\":{\"lid\":\"RERERERERERERERERERERA\",\"n\":1}"),
              "T: the session says establish, kgen 0: the key and code kept, primary_init sent by itself");
        session(1, 0);
        check(P_.inits == inits + 1, "another word on the session meanwhile: not sent twice");
        pump();
        check(P_.inits == inits + 1 && P_.primary == 1 && npf_acct_primary(t) && t->acct->gen == 4
                  && status_has(t, "\"recovery_code\":\"") && status_has(t, "\"primary\":true"),
              "taken: T is the primary, the status shows the recovery code until acknowledged");
        session(1, 0);
        check(P_.inits == inits + 1 && npf_user_approved(t) == 1, "its session now (kgen 1): nothing more");
        check(ack(t) == NPF_OK && !status_has(t, "\"recovery_code\""), "acknowledged");
        /* P, migrated too, a moment late: its session still said kgen 0 */
        P_.stale = 1;
        session(0, 1);
        P_.stale = 0;
        check(p->acct->has_init && P_.inits == inits + 2, "P (a stale session): primary_init sent");
        pump();
        check(!npf_acct_primary(p) && !p->acct->has_init && npf_user_approved(p) == 0 && !status_has(p, "\"recovery_code\""),
              "refused (conflict): P waits for the primary's approval, no code shown");
        P_.stale = 1;
        session(0, 0);
        P_.stale = 0;
        check(P_.inits == inits + 2 && !p->acct->has_init, "the same stale word again: not asked again in this login");
        session(0, 0);
        check(P_.inits == inits + 2 && status_has(p, "\"has_primary\":true"), "its session now: has a primary, nothing to set up");
    }

    npf_destroy(p);
    npf_destroy(t);
    rm_dir(dp);
    rm_dir(dt);
    faults();
    succession();
    review2();
    review3();
    review4();
    review5();
    review6();
    review7();
    review8();
    at_start();
    late_succ();
    init_took();
    with_cases();
    printf("%s\n", fails ? "FAILED" : "ok");
    return fails ? 1 : 0;
}
