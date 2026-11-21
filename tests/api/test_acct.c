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

#define ACCOUNT 1001

static int by_login_create(npf_t *n, char *err, size_t errcap)
{
    (void)err, (void)errcap;
    n->by_login = 1;
    return 0;
}

static const npf_module by_login_module = {.name = "acct_test", .create = by_login_create};

/* ---- the platform ---- */

typedef struct item {
    struct item *next;
    npf_t       *to;
    int          event;                     /* 1: terminal_msg to to, 2: to's session pushed */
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
    int      waiting[2];
    uint8_t  req[2][16];
    uint64_t last_n[2];                     /* the last operation number answered */
    int      lose;                          /* the next operation's answer is lost */
    int      gone;                          /* an operation sent again finds its login ended (unauthenticated) */
    int      redone, approves, inits, logouts, msgs;
    char     last_op[2][1024];              /* the last operation request's data */
    char     logout[200];
    char     blob[96];                      /* primary_init's escrow blob, as sent */
    int64_t  escrow_ver;                    /* the escrow held: its version and eid */
    uint8_t  eid[16];
    int      nsucc;
    uint8_t  succ[4][NPF_ACCT_CRED_LEN];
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

static char *reply_err(const char *type, const char *err)
{
    char *t = malloc(256);
    snprintf(t, 256, "{\"v\":1,\"type\":\"%s\",\"status\":\"error\",\"error\":\"%s\",\"message\":\"\",\"data\":{}}",
             type, err);
    return t;
}

static void b64(const uint8_t *b, size_t n, char *out)
{
    out[npf_b64url_encode(b, n, out)] = 0;
}

/* the platform's word on k's session into its node, then what a login does */
static void session(int k, int login)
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
    }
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

static int fake_send(npf_t *n, const char *type, const char *data, npf_reply_fn fn, void *arg)
{
    int k = who(n), d, i;
    npf_json j;
    char *r = NULL, buf[4096], id[24], s1[200], s2[200];
    uint64_t nn = 0;
    npf_acct_cred c;
    if (k < 0 || npf_json_parse_big(&j, data ? data : "{}", data ? strlen(data) : 2) < 0)
        return -1;
    d = 0;
    if (npf_acct_op_type(type)) {
        int rc = op_n(&j, d, k, &nn);
        snprintf(P_.last_op[k], sizeof P_.last_op[k], "%s", data);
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
            push(n, 0, reply_ok(type, "{}"), fn, arg);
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
            P_.escrow_ver++;
            memcpy(P_.tcert[k], tc, sizeof tc);
            P_.has_tcert[k] = 1;
            r = reply_ok(type, "{}");
        }
    } else if (strcmp(type, "terminal_wait") == 0) {
        memset(P_.req[k], 0x50 + P_.msgs, 16);
        P_.waiting[k] = 1;
        b64(P_.req[k], 16, s1);
        snprintf(buf, sizeof buf, "{\"req\":\"%s\",\"expires\":%lld}", s1, (long long)(time(NULL) + 300));
        r = reply_ok(type, buf);
    } else if (strcmp(type, "terminal_list") == 0) {
        size_t l = (size_t)snprintf(buf, sizeof buf, "{\"ver\":1,\"terminals\":[");
        for (i = 0; i < 2; i++) {
            tid(P_.inst[i], id);
            b64(P_.inst[i]->node.id.dh_pub, 32, s1);
            b64(P_.req[i], 16, s2);
            l += (size_t)snprintf(buf + l, sizeof buf - l, "%s{\"id\":\"%s\",\"approved\":%s,\"primary\":%s,\"dh_pub\":\"%s\"%s%s%s}",
                                  i ? "," : "", id, P_.has_tcert[i] ? "true" : "false", P_.primary == i ? "true" : "false",
                                  s1, P_.waiting[i] ? ",\"req\":\"" : "", P_.waiting[i] ? s2 : "", P_.waiting[i] ? "\"" : "");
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
            P_.waiting[o] = 0;
            r = reply_ok(type, "{}");
            push(P_.inst[o], 2, NULL, NULL, NULL);  /* its "account" event */
        }
    } else if (strcmp(type, "account_get") == 0) {    /* the session's state */
        memset(buf, P_.lid[k], 16);
        b64((const uint8_t *)buf, 16, s1);
        b64(P_.tcert[k], NPF_ACCT_CRED_LEN, s2);
        char e64[32];
        b64(P_.eid, 16, e64);
        snprintf(buf, sizeof buf, "{\"account_id\":\"1001\",\"lid\":\"%s\",\"gen\":%u,\"kgen\":%u,\"approved\":%s,"
                 "\"primary\":%s,\"has_primary\":%s,\"establish\":%s%s%s%s,\"escrow\":{\"ver\":%lld,\"eid\":\"%s\"}}",
                 s1, (unsigned)P_.gen,
                 (unsigned)P_.kgen, P_.has_tcert[k] ? "true" : "false", P_.primary == k ? "true" : "false",
                 P_.primary >= 0 ? "true" : "false", P_.establish[k] && !P_.kgen ? "true" : "false",
                 P_.has_tcert[k] ? ",\"tcert\":\"" : "", P_.has_tcert[k] ? s2 : "", P_.has_tcert[k] ? "\"" : "",
                 (long long)P_.escrow_ver, e64);
        r = reply_ok(type, buf);
    } else if (strcmp(type, "account_logout") == 0) {
        P_.logouts++;
        snprintf(P_.logout, sizeof P_.logout, "%s", data);
        r = reply_ok(type, "{}");
    } else if (strcmp(type, "succ_get") == 0) {
        size_t l = (size_t)snprintf(buf, sizeof buf, "{\"entries\":[");
        for (i = 0; i < P_.nsucc; i++) {
            b64(P_.succ[i], NPF_ACCT_CRED_LEN, s1);
            l += (size_t)snprintf(buf + l, sizeof buf - l, "%s\"%s\"", i ? "," : "", s1);
        }
        snprintf(buf + l, sizeof buf - l, "]}");
        r = reply_ok(type, buf);
    } else {
        r = reply_err(type, "unsupported_type");
    }
    if (P_.lose && npf_acct_op_type(type)) {
        P_.lose = 0;
        free(r);
        r = NULL;                           /* done, its answer lost */
    }
    push(n, 0, r, fn, arg);
done:
    npf_json_free(&j);
    return 0;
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
    } else if (it->fn) {
        memset(&e, 0, sizeof e);
        e.j = &j;
        e.data = npf_json_get(&j, 0, "data");
        npf_json_get_str(&j, 0, "status", e.status, sizeof e.status);
        npf_json_get_str(&j, 0, "error", e.error, sizeof e.error);
        npf_json_get_str(&j, 0, "type", e.type, sizeof e.type);
        it->fn(&it->to->node, &e, strcmp(e.status, "ok") == 0, it->arg);
    }
    npf_json_free(&j);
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
    char text[1024];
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
    check(npf_request(p, "account_logout", NULL, 0, on_got, &gx) == NPF_EFAIL, "6: the write fails: an error to the caller");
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

int main(void)
{
    char dp[] = "/tmp/npf-acct-XXXXXX", dt[] = "/tmp/npf-acct-XXXXXX", text[4096], d[7], id[24], wrong[7];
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
    check(npf_recovery_ack(p) == NPF_OK && !status_has(p, "\"recovery_code\"") && npf_recovery_ack(p) == NPF_ENOENT,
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
    p->acct->fails[ACCT_P] = 0;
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
        P_.nsucc = 1;
        P_.kgen = 2;                        /* (a transfer: T's tcert signed again by the new key) */
        memcpy(P_.apk, npub, 32);
        c = (npf_acct_cred){ACCOUNT, 1, 2, {0}};
        memcpy(c.key, t->node.id.dh_pub, 32);
        npf_acct_cred_sign(P_.tcert[1], NPF_TCERT, &c, nk);
        session(1, 0);
        check(npf_user_approved(t) == 0 && t->acct->kgen == 1 && t->acct->has_tcert,
              "a higher kgen: not approved until caught up; nothing dropped");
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
    npf_acct_login(t);
    pump();
    P_.gone = 0;
    check(!t->acct->op_type[0], "sent again: unauthenticated taken as done");

    /* ---- a trust reset by P: its reply first, the session's new state after it (account_get), then primary_init ---- */
    {
        got gr = {0};
        int inits = P_.inits;
        P_.gen = 3;
        P_.kgen = 0;
        P_.primary = -1;
        P_.has_tcert[0] = P_.has_tcert[1] = 0;
        P_.establish[0] = 1;                /* (the terminal that reset trust) */
        P_.establish[1] = 0;
        npf_acct_reset_done(p, "{\"v\":1,\"type\":\"trust_reset\",\"status\":\"ok\",\"data\":{}}", on_got, &gr);
        check(gr.n == 0 && P_.inits == inits, "trust_reset answered: the session asked first (its event comes after)");
        pump();
        check(gr.n == 1 && gr.ok && strstr(gr.text, "\"primary\":true,\"recovery\":\"") && P_.inits == inits + 1
                  && P_.kgen == 1 && P_.primary == 0 && p->acct->gen == 3,
              "then the account's new key (primary_init, generation 3), the reply with the recovery code");
        session(0, 0);
        check(npf_acct_primary(p) && npf_user_approved(p) == 1, "P: the primary of the new generation, approved");
        npf_recovery_ack(p);
    }

    /* ---- logout: offline, then online ---- */
    t->node.online = 0;
    check(npf_request(t, "account_logout", NULL, 0, on_got, &gx) == NPF_OK && P_.logouts == 0
              && t->acct->logout_account == ACCOUNT && t->node.logout_account == ACCOUNT && t->node.logout_lid[0] == 0x22
              && strstr(file_text(dt, "terminal.json", text, sizeof text), "\"logout\":{\"account\":\"1001\",\"lid\":\"IiIi"),
          "offline: the logout {account, lid} kept first, in every login from now on");
    check(!strstr(text, "\"tcert\"") && !strstr(text, "\"apk\"") && t->acct->account == 0, "and the account's state gone");
    npf_loop_once(t->loop, 0);
    check(gx.n && gx.ok && strstr(gx.text, "\"later\":true"), "answered ok on a later turn (later)");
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
        check(npf_recovery_ack(t) == NPF_OK && !status_has(t, "\"recovery_code\""), "acknowledged");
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
    printf("%s\n", fails ? "FAILED" : "ok");
    return fails ? 1 : 0;
}
