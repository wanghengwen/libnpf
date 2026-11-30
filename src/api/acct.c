/* libnpf: this terminal in its account (docs/design/device-account.md 0.3,
 * 0.6, 0.7, 0.8, 0.12).
 *
 * Kept in data_dir/terminal.json, apart from the account's data here
 * (userdata.c, which a logout wipes):
 *
 *   account, gen, kgen, apk   the generation this terminal knows and its key
 *   tcert                     its own, enabled (of that generation)
 *   key                       the account key's seed: the primary only
 *   wait                      an approval's message 3, enabled only when the
 *                             platform shows the same tcert
 *   lid, n, op                this login's operation numbers and the one write
 *                             request without its answer (sent again as it is)
 *   logout                    the logout to settle (in every connection's login)
 *   init, recovery            primary_init on its way; the code in effect, shown
 *                             until acknowledged (primary_init begins whenever
 *                             the session says kgen 0 and establish: a
 *                             registration, a trust reset, a migrated terminal)
 *   fails, used               the approval channel's back-off; the records P ran
 *
 * The platform's word on the session (welcome, "account", account_get) is
 * taken in the order of 0.3: the generation first (rule 3: a higher gen
 * drops all; rule 1: a higher kgen is caught up with succ_get, each
 * succession checked with the key known), then the tcert (the platform's
 * same as the one waiting: enabled; none while one is enabled: dropped). The
 * primary's key goes only when its generation is below the one known, or by
 * the user's own logout. Nothing is dropped without a session. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"

#define OP_AGAIN_MS 10000                   /* a kept request whose outcome is not known: sent again */
#define OP_SLOT_MS  1000                    /* a request not sent (the signaling's request slots full): again */
#define FAIL_BASE_S 60                      /* the approval channel's back-off: 1 min, doubling, to 24 h */
#define FAIL_MAX_S  86400
#define SAVE_AGAIN_MS 5000                  /* terminal.json not written: again, as state.json */
#define OP_DATA_MAX 8192                    /* primary_set with 31 tcerts: about 7 KiB */

static const char *const op_types[] = {"terminal_approve", "primary_init", "terminal_revoke", "account_logout_others",
                                       "device_unbind", "node_retire", "primary_offer", "primary_set",
                                       "recovery_set", "trust_reset_preview", "trust_reset", NULL};

int npf_acct_op_type(const char *type)
{
    int i;
    for (i = 0; op_types[i]; i++)
        if (strcmp(type, op_types[i]) == 0)
            return 1;
    return 0;
}

static int64_t now_s(void)
{
    return npf_unix_ms() / 1000;
}

char *npf_acct_with(const char *data, const char *member)
{
    npf_json j;
    size_t end, at, l = strlen(member);
    char *buf;
    int some;
    if (!data || !*data)
        data = "{}";
    if ((end = strlen(data)) >= NPF_JSON_MAX_SIZE || npf_json_parse_big(&j, data, end) < 0)
        return NULL;
    end = j.tok[0].type == NPF_JT_OBJECT ? (size_t)j.tok[0].end : 0;
    some = j.tok[0].size > 0;
    npf_json_free(&j);
    if (!end || end + l + 2 > NPF_JSON_MAX_SIZE || !(buf = malloc(end + l + 2)))    /* (a comma, the NUL) */
        return NULL;
    at = end - 1;                           /* its '}' */
    memcpy(buf, data, at);
    if (some)
        buf[at++] = ',';
    memcpy(buf + at, member, l);
    memcpy(buf + at + l, "}", 2);
    return buf;
}

int npf_acct_err(const npf_env *e, const char *code, const char *reason)
{
    return e && strcmp(e->error, code) == 0 && (!reason || strcmp(e->message, reason) == 0);
}

void npf_acct_answer(npf_reply_cb cb, void *user, const char *type, int ok, const char *err, const char *msg,
                     const char *data)
{
    npf_out o = {.secret = 1};
    if (!cb)
        return;
    npf_out_jobj(&o);
    npf_out_kint(&o, "v", 1);
    npf_out_kstr(&o, "type", type);
    npf_out_kstr(&o, "status", ok ? "ok" : "error");
    if (!ok) {
        npf_out_kstr(&o, "error", err);
        npf_out_kstr(&o, "message", msg ? msg : "");
    }
    npf_out_jkey(&o, "data");
    npf_out_jraw(&o, data ? data : "{}");
    npf_out_jend(&o);
    cb(user, ok, o.failed ? "{}" : o.p);
    npf_out_free(&o);
}

void npf_acct_offer_void(npf_t *n)
{
    npf_acct *a = n->acct;
    if (!a || !a->offer_to[0])
        return;
    npf_log("the right to hand the primary role to terminal %s is void", a->offer_to);
    a->offer_to[0] = 0;
    npf_ev_account(n);                      /* (the status' transfer_offer goes) */
}

typedef struct later_arg {
    npf_reply_cb cb;
    void        *user;
    char         type[32], err[32], msg[128];
} later_arg;

static void refuse_fire(npf_loop *loop, void *arg)
{
    later_arg *l = arg;
    (void)loop;
    npf_acct_answer(l->cb, l->user, l->type, 0, l->err, l->msg, NULL);
    free(l);
}

void npf_acct_refuse_later(npf_t *n, npf_reply_cb cb, void *user, const char *type, const char *err, const char *msg)
{
    later_arg *l = cb ? calloc(1, sizeof *l) : NULL;
    if (!l)
        return;
    *l = (later_arg){cb, user, "", "", ""};
    snprintf(l->type, sizeof l->type, "%s", type);
    snprintf(l->err, sizeof l->err, "%s", err);
    snprintf(l->msg, sizeof l->msg, "%s", msg);
    if (!npf_timer_add(n->loop, 0, refuse_fire, l))
        refuse_fire(n->loop, l);
}

/* ---- terminal.json ---- */

static void free_op(npf_acct *a)
{
    if (a->op_data)
        npf_wipe_free(a->op_data, strlen(a->op_data));
    a->op_data = NULL;
    a->op_type[0] = 0;
    a->op_keep = a->op_sent = a->op_tries = a->op_settle = a->op_unauth = 0;
    a->op_fn = NULL;
    a->op_arg = NULL;
}

static void save_again(npf_loop *loop, void *arg)
{
    npf_t *n = arg;
    (void)loop;
    n->acct->t_save = NULL;
    if (n->acct->unsaved)
        npf_acct_save(n);
}

int npf_acct_save(npf_t *n)
{
    npf_acct *a = n->acct;
    npf_out o = {.secret = 1};
    char num[24];
    int i, r;
    npf_touch(n);                           /* (what the status shows of the account is kept here) */
    if (!a || !a->path)
        return -1;
    npf_out_jobj(&o);
    snprintf(num, sizeof num, "%llu", (unsigned long long)a->account);
    npf_out_kstr(&o, "account", a->account ? num : NULL);
    npf_out_kint(&o, "gen", a->gen);
    npf_out_kint(&o, "kgen", a->kgen);
    if (a->kgen)
        npf_out_kb64(&o, "apk", a->apk, 32);
    if (a->has_tcert)
        npf_out_kb64(&o, "tcert", a->tcert, NPF_ACCT_CRED_LEN);
    if (a->has_key) {
        npf_out_kb64(&o, "key", a->seed, 32);
        npf_out_kint(&o, "key_gen", a->key_gen);
        npf_out_kint(&o, "key_kgen", a->key_kgen);
    }
    if (a->has_wait) {
        npf_out_jkey(&o, "wait");
        npf_out_jobj(&o);
        npf_out_kint(&o, "type", a->wait.type);
        npf_out_kint(&o, "gen", a->wait.gen);
        npf_out_kint(&o, "kgen", a->wait.kgen);
        npf_out_kb64(&o, "apk", a->wait.apk, 32);
        npf_out_kb64(&o, "cred", a->wait.cred, NPF_ACCT_CRED_LEN);
        npf_out_kb64(&o, "req", a->wait_req, 16);
        npf_out_kint(&o, "until", a->wait_until);
        npf_out_jend(&o);
    }
    if (a->has_lid) {
        npf_out_kb64(&o, "lid", a->lid, 16);
        npf_out_kint(&o, "n", (long long)a->opn);
    }
    if (a->op_type[0] && a->op_keep) {
        npf_out_jkey(&o, "op");
        npf_out_jobj(&o);
        npf_out_kstr(&o, "type", a->op_type);
        npf_out_kstr(&o, "data", a->op_data);
        npf_out_jend(&o);
    }
    if (a->logout_account) {
        snprintf(num, sizeof num, "%llu", (unsigned long long)a->logout_account);
        npf_out_jkey(&o, "logout");
        npf_out_jobj(&o);
        npf_out_kstr(&o, "account", num);
        npf_out_kb64(&o, "lid", a->logout_lid, 16);
        npf_out_jend(&o);
    }
    if (a->has_init) {
        npf_out_jkey(&o, "init");
        npf_out_jobj(&o);
        npf_out_kb64(&o, "seed", a->init_seed, 32);
        npf_out_kint(&o, "gen", a->init_gen);
        npf_out_kstr(&o, "code", a->init_code);
        npf_out_kb64(&o, "hash", a->init_hash, 32);
        npf_out_kb64(&o, "blob", a->init_blob, NPF_ESCROW_BLOB);
        if (a->init_reset)
            npf_out_kbool(&o, "reset", 1);
        npf_out_jend(&o);
    }
    if (a->has_rset) {
        npf_out_jkey(&o, "rset");
        npf_out_jobj(&o);
        npf_out_kstr(&o, "code", a->rset_code);
        npf_out_kb64(&o, "hash", a->rset_hash, 32);
        npf_out_kb64(&o, "blob", a->rset_blob, NPF_ESCROW_BLOB);
        npf_out_kint(&o, "ver", a->rset_ver);
        npf_out_kb64(&o, "eid0", a->rset_eid0, 16);
        npf_out_jend(&o);
    }
    if (a->has_take) {
        npf_out_jkey(&o, "take");
        npf_out_jobj(&o);
        npf_out_kint(&o, "kind", a->take_kind);
        npf_out_kb64(&o, "seed", a->take_seed, 32);
        npf_out_kb64(&o, "succ", a->take_succ, NPF_ACCT_CRED_LEN);
        npf_out_kint(&o, "gen", a->take_gen);
        npf_out_kint(&o, "kgen", a->take_kgen);
        npf_out_kb64(&o, "apk", a->take_apk, 32);
        if (a->take_has_eid0)
            npf_out_kb64(&o, "eid0", a->take_eid0, 16);
        if (a->take_has_code) {
            npf_out_kstr(&o, "code", a->take_code);
            npf_out_kb64(&o, "hash", a->take_hash, 32);
            npf_out_kb64(&o, "blob", a->take_blob, NPF_ESCROW_BLOB);
        }
        if (a->take_listed) {
            int k;
            char id[24];
            npf_out_jkey(&o, "seen");       /* [{id, keep, new}] */
            npf_out_jarr(&o);
            for (k = 0; k < a->take_nseen; k++) {
                snprintf(id, sizeof id, "%llu", (unsigned long long)a->take_seen[k]);
                npf_out_jobj(&o);
                npf_out_kstr(&o, "id", id);
                npf_out_kbool(&o, "keep", a->take_keep[k] == 1);
                if (a->take_keep[k] == 2)
                    npf_out_kbool(&o, "new", 1);
                npf_out_jend(&o);
            }
            npf_out_jend(&o);
            if (!a->take_ask)           /* (the user's commit: only it says so) */
                npf_out_kbool(&o, "decided", 1);
        }
        npf_out_jend(&o);
    }
    if (a->recovery[0]) {
        npf_out_kstr(&o, "recovery", a->recovery);
        npf_out_kb64(&o, "recovery_eid", a->recovery_eid, 16);
    }
    npf_out_jkey(&o, "fails");
    npf_out_jarr(&o);
    for (i = 0; i < 2; i++) {
        npf_out_jint(&o, a->fails[i]);
        npf_out_jint(&o, a->fail_at[i]);
    }
    npf_out_jend(&o);
    npf_out_jkey(&o, "used");
    npf_out_jarr(&o);
    for (i = 0; i < a->nused; i++)
        npf_out_jb64(&o, a->used[i], 16);
    npf_out_jend(&o);
    npf_out_jend(&o);
    npf_out_write(&o, "\n", 1);
    if (a->fail_save && !o.failed) {        /* (tests: a full or read-only disk) */
        a->fail_save--;
        o.failed = 1;
    }
    r = o.failed ? -1 : npf_file_write(a->path, o.p, o.len, 0600);
    npf_out_free(&o);
    if (r < 0 && !a->unsaved)               /* (said once while it fails) */
        npf_loge("cannot write %s", a->path);
    else if (r == 0 && a->unsaved)
        npf_log("%s written", a->path);
    a->unsaved = r < 0;
    if (a->unsaved && !a->t_save && n->loop)
        a->t_save = npf_timer_add(n->loop, SAVE_AGAIN_MS, save_again, n);
    return r;
}

static int get_u32(const npf_json *j, int d, const char *k, uint32_t *out)
{
    int64_t v;
    if (npf_json_get_int(j, d, k, 0, UINT32_MAX, &v) < 0)
        return -1;
    *out = (uint32_t)v;
    return 0;
}

static void load_file(npf_t *n, const char *s, size_t len)
{
    npf_acct *a = n->acct;
    npf_json j;
    char num[24], *data;
    int t, i;
    int64_t v;
    if (npf_json_parse_big(&j, s, len) < 0) {
        npf_logw("%s is damaged: this terminal starts unapproved", a->path);
        return;
    }
    if (npf_json_get_str(&j, 0, "account", num, sizeof num) > 0)
        a->account = strtoull(num, NULL, 10);
    get_u32(&j, 0, "gen", &a->gen);
    get_u32(&j, 0, "kgen", &a->kgen);
    if (a->kgen && npf_json_get_b64(&j, 0, "apk", a->apk, 32) != 32)
        a->kgen = 0;
    a->has_tcert = npf_json_get_b64(&j, 0, "tcert", a->tcert, NPF_ACCT_CRED_LEN) == NPF_ACCT_CRED_LEN;
    a->has_key = npf_json_get_b64(&j, 0, "key", a->seed, 32) == 32 && get_u32(&j, 0, "key_gen", &a->key_gen) == 0
                 && get_u32(&j, 0, "key_kgen", &a->key_kgen) == 0;
    if ((t = npf_json_get(&j, 0, "wait")) >= 0) {
        v = 0;                              /* (no type: the section is not taken, nothing read of v) */
        a->has_wait = npf_json_get_int(&j, t, "type", 1, 2, &v) == 0 && get_u32(&j, t, "gen", &a->wait.gen) == 0
                      && get_u32(&j, t, "kgen", &a->wait.kgen) == 0
                      && npf_json_get_b64(&j, t, "apk", a->wait.apk, 32) == 32
                      && npf_json_get_b64(&j, t, "cred", a->wait.cred, NPF_ACCT_CRED_LEN) == NPF_ACCT_CRED_LEN
                      && npf_json_get_b64(&j, t, "req", a->wait_req, 16) == 16
                      && npf_json_get_int(&j, t, "until", 0, INT64_MAX, &a->wait_until) == 0;
        a->wait.type = (int)v;
    }
    if (npf_json_get_b64(&j, 0, "lid", a->lid, 16) == 16) {
        a->has_lid = 1;
        if (npf_json_get_int(&j, 0, "n", 0, INT64_MAX, &v) == 0)
            a->opn = (uint64_t)v;
    }
    if ((t = npf_json_get(&j, 0, "op")) >= 0 && (data = malloc(OP_DATA_MAX))) {
        if (npf_json_get_str(&j, t, "type", a->op_type, sizeof a->op_type) > 0
            && npf_json_get_str(&j, t, "data", data, OP_DATA_MAX) > 0) {
            a->op_data = data;
            a->op_keep = a->op_settle = 1;
        } else {
            a->op_type[0] = 0;
            free(data);
        }
    }
    if ((t = npf_json_get(&j, 0, "logout")) >= 0 && npf_json_get_str(&j, t, "account", num, sizeof num) > 0
        && npf_json_get_b64(&j, t, "lid", a->logout_lid, 16) == 16)
        a->logout_account = strtoull(num, NULL, 10);
    if ((t = npf_json_get(&j, 0, "init")) >= 0)
        a->has_init = npf_json_get_b64(&j, t, "seed", a->init_seed, 32) == 32
                      && get_u32(&j, t, "gen", &a->init_gen) == 0
                      && npf_json_get_str(&j, t, "code", a->init_code, sizeof a->init_code) > 0
                      && npf_json_get_b64(&j, t, "hash", a->init_hash, 32) == 32
                      && npf_json_get_b64(&j, t, "blob", a->init_blob, NPF_ESCROW_BLOB) == NPF_ESCROW_BLOB;
    if (a->has_init)
        npf_json_bool(&j, npf_json_get(&j, t, "reset"), &a->init_reset);
    if ((t = npf_json_get(&j, 0, "rset")) >= 0)
        a->has_rset = npf_json_get_str(&j, t, "code", a->rset_code, sizeof a->rset_code) > 0
                      && npf_json_get_b64(&j, t, "hash", a->rset_hash, 32) == 32
                      && npf_json_get_b64(&j, t, "blob", a->rset_blob, NPF_ESCROW_BLOB) == NPF_ESCROW_BLOB
                      && npf_json_get_int(&j, t, "ver", 0, INT64_MAX, &a->rset_ver) == 0
                      && npf_json_get_b64(&j, t, "eid0", a->rset_eid0, 16) == 16;
    if ((t = npf_json_get(&j, 0, "take")) >= 0) {
        v = 0;                              /* (no kind: not taken) */
        a->has_take = npf_json_get_int(&j, t, "kind", 1, 2, &v) == 0
                      && npf_json_get_b64(&j, t, "seed", a->take_seed, 32) == 32
                      && npf_json_get_b64(&j, t, "succ", a->take_succ, NPF_ACCT_CRED_LEN) == NPF_ACCT_CRED_LEN
                      && get_u32(&j, t, "gen", &a->take_gen) == 0 && get_u32(&j, t, "kgen", &a->take_kgen) == 0
                      && npf_json_get_b64(&j, t, "apk", a->take_apk, 32) == 32;
        a->take_kind = (int)v;
        a->take_has_eid0 = npf_json_get_b64(&j, t, "eid0", a->take_eid0, 16) == 16;
        a->take_has_code = npf_json_get_str(&j, t, "code", a->take_code, sizeof a->take_code) > 0
                           && npf_json_get_b64(&j, t, "hash", a->take_hash, 32) == 32
                           && npf_json_get_b64(&j, t, "blob", a->take_blob, NPF_ESCROW_BLOB) == NPF_ESCROW_BLOB;
        a->take_nseen = 0;
        {
            int arr = npf_json_get(&j, t, "seen"), k, it, kp, fr;
            a->take_listed = arr >= 0 && j.tok[arr].type == NPF_JT_ARRAY;
            char id[24];
            for (k = 0; arr >= 0 && j.tok[arr].type == NPF_JT_ARRAY && k < j.tok[arr].size && a->take_nseen < 48; k++) {
                it = npf_json_item(&j, arr, k);
                if (npf_json_get_str(&j, it, "id", id, sizeof id) <= 0)
                    continue;
                kp = 0;
                npf_json_bool(&j, npf_json_get(&j, it, "keep"), &kp);
                fr = 0;
                npf_json_bool(&j, npf_json_get(&j, it, "new"), &fr);
                a->take_seen[a->take_nseen] = strtoull(id, NULL, 10);
                a->take_keep[a->take_nseen++] = (uint8_t)(fr ? 2 : kp);
            }
            /* a list the user is not known to have decided on (one kept
             * without "decided": 0.9.15's) is asked about, never submitted
             * by itself (finding 2 of the fifth review) */
            kp = 0;
            npf_json_bool(&j, npf_json_get(&j, t, "decided"), &kp);
            a->take_ask = !kp;
        }
    }
    if (npf_json_get_str(&j, 0, "recovery", a->recovery, sizeof a->recovery) > 0
        && npf_json_get_b64(&j, 0, "recovery_eid", a->recovery_eid, 16) != 16)
        npf_wipe(a->recovery, sizeof a->recovery);
    if ((t = npf_json_get(&j, 0, "fails")) >= 0)
        for (i = 0; i < 2; i++) {
            if (npf_json_int(&j, npf_json_item(&j, t, 2 * i), 0, 64, &v) == 0)
                a->fails[i] = (int)v;
            npf_json_int(&j, npf_json_item(&j, t, 2 * i + 1), 0, INT64_MAX, &a->fail_at[i]);
        }
    if ((t = npf_json_get(&j, 0, "used")) >= 0)
        for (i = 0; i < ACCT_USED_MAX && npf_json_b64(&j, npf_json_item(&j, t, i), a->used[a->nused], 16) == 16; i++)
            a->nused++;
    npf_json_free(&j);
}

/* the node's copies: the logout its logins carry */
static void node_logout(npf_t *n)
{
    npf_acct *a = n->acct;
    n->node.logout_account = a->logout_account;
    memcpy(n->node.logout_lid, a->logout_lid, 16);
}

void npf_acct_load(npf_t *n)
{
    char *s = NULL;
    long len;
    npf_acct *a = calloc(1, sizeof *a);
    size_t pl = strlen(n->data_dir) + 16;
    if (!a || !(a->path = malloc(pl))) {
        free(a);
        npf_loge("no memory for the terminal's state");
        return;
    }
    snprintf(a->path, pl, "%s/terminal.json", n->data_dir);
    n->acct = a;
    if ((len = npf_file_read(a->path, &s)) > 0)
        load_file(n, s, (size_t)len);
    if (s)
        npf_wipe_free(s, (size_t)(len > 0 ? len : 0));
    node_logout(n);
}

void npf_acct_preview_drop(npf_acct *a)
{
    if (a->preview_late)
        npf_wipe_free(a->preview_late, strlen(a->preview_late));
    a->preview_late = NULL;
    a->preview_fail = 0;
}

void npf_acct_free(npf_t *n)
{
    npf_acct *a = n->acct;
    if (!a)
        return;
    npf_prim_free(n);
    n->acct = NULL;
    if (n->loop) {
        npf_timer_cancel(n->loop, a->t_op);
        npf_timer_cancel(n->loop, a->t_save);
    }
    free_op(a);
    npf_acct_preview_drop(a);
    free(a->path);
    npf_wipe_free(a, sizeof *a);
}

int npf_acct_send(npf_t *n, const char *type, const char *data, npf_reply_fn fn, void *arg)
{
    if (n->acct && n->acct->request)
        return n->acct->request(n, type, data, fn, arg);
    return npf_node_request(&n->node, type, data, fn, arg);
}

/* ---- the standing: approved, primary ---- */

/* the tcert kept is this terminal's, of the generation known, by its key */
static int tcert_ok(npf_t *n)
{
    npf_acct *a = n->acct;
    npf_acct_cred c;
    return a->has_tcert && a->kgen && npf_acct_cred_verify(a->tcert, NPF_ACCT_CRED_LEN, NPF_TCERT, a->apk, &c) == 0
           && c.account == a->account && c.gen == a->gen && c.kgen == a->kgen && memcmp(c.key, n->node.id.dh_pub, 32) == 0;
}

/* the account key of acc's generation known is held here */
static int primary_of(npf_t *n, uint64_t acc)
{
    npf_acct *a = n->acct;
    return a && a->has_key && a->account && a->account == acc && a->kgen && a->key_gen == a->gen
           && a->key_kgen == a->kgen;
}

int npf_acct_primary(npf_t *n)
{
    return primary_of(n, n->node.account_id);
}

int npf_user_primary(npf_t *n)
{
    return npf_acct_primary(n);
}

int npf_acct_sk(npf_t *n, uint8_t sk[64], uint8_t pub[32])
{
    if (!npf_acct_primary(n))
        return -1;
    npf_acct_key(sk, pub, n->acct->seed);
    if (memcmp(pub, n->acct->apk, 32) != 0) {   /* (not the key known: never signs) */
        npf_wipe(sk, 64);
        return -1;
    }
    return 0;
}

int npf_user_term_key(npf_t *n, uint32_t *gen, uint32_t *kgen, uint8_t apk[32])
{
    npf_acct *a = n->acct;
    uint64_t acc = n->node.account_id ? n->node.account_id : n->lc.account;
    *gen = *kgen = 0;
    memset(apk, 0, 32);
    if (!a || !acc || a->account != acc || !a->kgen)
        return -1;
    *gen = a->gen;
    *kgen = a->kgen;
    memcpy(apk, a->apk, 32);
    return 0;
}

int npf_user_approved(npf_t *n)
{
    return !n->node.account_id ? -1 : n->node.approved;
}

/* the node's approved and its credentials for calls, from the state; the
 * application and the peers told when it changes. Not known (-1) while
 * the account's key is ahead of the one known here, the platform holds a
 * tcert of this terminal and the successions that check it are on their
 * way (succ_got judges again): an approved terminal is not "not approved"
 * for that round trip after the primary changed, and nothing is refused
 * on it (npf_user_approved) */
static void standing(npf_t *n)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    int mine = a && n->node.account_id && a->account == n->node.account_id && s->has && s->gen == a->gen;
    int ok = mine && s->kgen == a->kgen && tcert_ok(n);
    int was = n->node.approved;
    if (!ok && mine && a->kgen && s->kgen > a->kgen && s->tcert_len && a->succ_asking)
        ok = -1;
    n->node.acct_keyed = ok == 1;
    if (ok == 1) {
        memcpy(n->node.acct_apk, a->apk, 32);
        memcpy(n->node.acct_tcert, a->tcert, NPF_ACCT_CRED_LEN);
    }
    n->node.approved = ok;
    if (was == ok)
        return;
    npf_term_session(n);                    /* (a new terminal's approval run is over) */
    if (ok < 0)
        npf_log("account %llu's key moved on (generation %u.%u, %u.%u known here): whether this terminal is "
                "approved is known once its successions are in", (unsigned long long)n->node.account_id, s->gen,
                s->kgen, a->gen, a->kgen);
    else
        npf_log("this terminal is %s for account %llu", ok ? "approved" : "not approved",
                (unsigned long long)n->node.account_id);
    if (ok == 1 && n->started) {
        if (n->login_due) {                 /* a welcome's word: with its on_login (the NAT profile first) */
            n->login_due = 2;
        } else {
            npf_mods_account(n, 1);         /* what the platform refused it until now (its mappings) */
            npf_peers_retry_now(n->peers);
        }
    }
    npf_ev_account(n);
}

/* all of an account here goes but the logout to settle and the back-off */
static void forget(npf_acct *a)
{
    a->account = 0;
    a->gen = a->kgen = 0;
    npf_wipe(a->apk, 32);
    a->succ_asking = 0;                     /* (its request: succ_cancel, once the account is gone for good) */
    a->has_tcert = a->has_key = a->has_wait = a->has_init = a->init_reset = a->has_rset = a->has_take = 0;
    /* the takeover's list and choice with it: the next round's first list is a first one
     * (finding 3 of the seventh review) */
    a->take_has_code = a->take_listed = a->take_nseen = a->take_ask = 0;
    a->rset_fail = 0;
    npf_wipe(a->seed, 32);
    npf_wipe(a->init_seed, 32);
    npf_wipe(a->init_code, sizeof a->init_code);
    npf_wipe(a->recovery, sizeof a->recovery);
    npf_wipe(a->rset_code, sizeof a->rset_code);
    npf_wipe(a->take_seed, 32);
    npf_wipe(a->take_code, sizeof a->take_code);
    a->nused = 0;
    a->took = 0;
    npf_acct_preview_drop(a);
}

/* the primary's key goes when its generation is below the one known */
static int key_check(npf_acct *a)
{
    if (!a->has_key || a->key_gen > a->gen || (a->key_gen == a->gen && a->key_kgen >= a->kgen) || !a->kgen)
        return 0;
    npf_log("the account key of generation %u.%u is below the account's %u.%u: wiped here (no longer the primary)",
            a->key_gen, a->key_kgen, a->gen, a->kgen);
    a->has_key = 0;
    npf_wipe(a->seed, 32);
    npf_wipe(a->recovery, sizeof a->recovery);  /* (its escrow was this key's) */
    return 1;
}

/* ---- rule 1: successions from the platform (succ_get) ---- */

static void succ_ask(npf_t *n);

static void succ_got(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_t *n = node->hook_arg;
    npf_acct *a = n->acct;
    uint8_t b[NPF_ACCT_CRED_LEN];
    npf_acct_cred c;
    int arr = -1, i, k = 0, asked;
    if (!a || a != arg)
        return;
    asked = a->succ_asking;
    a->succ_asking = 0;
    /* only the answer to what was asked, under the key it was asked with: one
     * held back over a logout or another account's login finds no key (kgen
     * 0, apk wiped: all zero, under which nothing may ever be verified) or
     * another one, and is not read at all */
    if (!e || !ok) {
        if (e)
            npf_logw("succ_get refused (%s)", e->error);
    } else if (!asked || !a->kgen || a->account != a->succ_account || a->gen != a->succ_gen || a->kgen != a->succ_kgen) {
        npf_logw("a succ_get answer to what is no longer asked: not taken");
    } else {
        arr = npf_json_get(e->j, e->data, "entries");
    }
    for (i = 0; arr >= 0 && i < e->j->tok[arr].size; i++) {
        if (npf_json_b64(e->j, npf_json_item(e->j, arr, i), b, sizeof b) != NPF_ACCT_CRED_LEN
            || npf_acct_cred_verify(b, sizeof b, NPF_SUCC, a->apk, &c) < 0 || c.account != a->account
            || c.gen != a->gen || c.kgen != a->kgen + 1) {
            npf_logw("a succession from the platform does not follow the account key known here: not taken");
            break;
        }
        memcpy(a->apk, c.key, 32);
        a->kgen = c.kgen;
        k++;
        npf_acct_save(n);                   /* each one checked, each one kept */
    }
    if (!k) {
        standing(n);                        /* (nothing on its way any more: what was not known is) */
        return;
    }
    npf_log("the account key followed %d succession(s): generation %u.%u now", k, a->gen, a->kgen);
    key_check(a);
    npf_acct_save(n);
    npf_acct_session(n);                    /* the tcert of the new generation; more to fetch */
}

static void succ_ask(npf_t *n)
{
    npf_acct *a = n->acct;
    char data[96];
    if (a->succ_asking || !a->kgen || !n->node.online)
        return;
    snprintf(data, sizeof data, "{\"account\":\"%llu\",\"from\":%u}", (unsigned long long)a->account, a->kgen);
    if (npf_acct_send(n, "succ_get", data, succ_got, a) == 0) {
        a->succ_asking = 1;
        a->succ_account = a->account;
        a->succ_gen = a->gen;
        a->succ_kgen = a->kgen;
    }
}

/* the account here went (forget): the succ_get on its way is not waited for */
static void succ_cancel(npf_t *n)
{
    npf_node_cancel_requests(&n->node, n->acct);
}

/* ---- the platform's word on the session ---- */

static void init_auto(npf_t *n);
static int init_settle(npf_t *n);
static void op_send(npf_t *n);

void npf_acct_session(npf_t *n)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    uint64_t acc = n->node.account_id;
    uint32_t was_gen = a ? a->gen : 0, was_kgen = a ? a->kgen : 0;
    uint8_t was_apk[32];
    int ch = 0, took = 0;
    if (a)
        memcpy(was_apk, a->apk, 32);
    if (!a || !acc || !s->has) {            /* no session: nothing is dropped */
        if (a)
            standing(n);
        return;
    }
    if (a->account != acc) {
        if (a->account)
            npf_log("account %llu logged in here: account %llu's key and approval go", (unsigned long long)acc,
                    (unsigned long long)a->account);
        forget(a);
        succ_cancel(n);
        npf_prim_end(n, "another account logged in");
        a->account = acc;
        ch = 1;
    }
    if (!a->has_lid || memcmp(a->lid, s->lid, 16) != 0) {     /* a new login: its numbers from 1 */
        memcpy(a->lid, s->lid, 16);
        a->has_lid = 1;
        a->opn = 0;
        ch = 1;
    }
    /* rule 3: a trust reset; a lower gen takes nothing back */
    if (s->gen > a->gen) {
        if (a->kgen || a->has_tcert || a->has_key)
            npf_log("the account's trust was reset (generation %u, this terminal knew %u): its approval goes", s->gen,
                    a->gen);
        a->gen = s->gen;
        a->kgen = 0;
        a->has_tcert = a->has_wait = 0;
        if (a->has_key) {
            a->has_key = 0;
            npf_wipe(a->seed, 32);
        }
        if (a->recovery[0])
            npf_log("the recovery code shown here is void with it");
        npf_wipe(a->recovery, sizeof a->recovery);  /* (the escrow of the key of before) */
        ch = 1;
    }
    ch |= init_settle(n);
    ch |= npf_prim_session(n);
    /* rule 1: a higher kgen is caught up with first */
    if (s->gen == a->gen && a->kgen && s->kgen > a->kgen)
        succ_ask(n);
    ch |= key_check(a);
    if (a->has_wait && a->wait_until < npf_node_time(&n->node) / 1000) {
        npf_log("the approval waiting for the platform expired");
        a->has_wait = 0;
        ch = 1;
    }
    /* then the tcert: once the generation known is the account's. Message
     * 3 kept is enabled when the platform holds its tcert by this very
     * approval (approved_req its record: finding 2 of the fourth review; a
     * tcert signed again at the same generation is the same bytes as one
     * held from an approval before) */
    if (s->gen == a->gen && (s->kgen == a->kgen || !a->kgen)) {
        npf_acct_cred c;
        if (a->has_wait && s->tcert_len && memcmp(s->tcert, a->wait.cred, NPF_ACCT_CRED_LEN) == 0
            && s->has_areq && memcmp(s->approved_req, a->wait_req, 16) == 0
            && a->wait.gen == s->gen && a->wait.kgen == s->kgen && a->wait.kgen >= a->kgen) {
            memcpy(a->apk, a->wait.apk, 32);
            a->kgen = a->wait.kgen;
            memcpy(a->tcert, a->wait.cred, NPF_ACCT_CRED_LEN);
            a->has_tcert = 1;
            a->has_wait = 0;
            a->took = 1;
            memcpy(a->took_req, a->wait_req, 16);
            took = 1;
            npf_log("approved: the platform holds the tcert the primary gave this terminal");
            ch = 1;
        } else if (a->has_tcert && !s->tcert_len) {
            npf_log("the platform holds no tcert of this terminal (it was logged out): not approved");
            a->has_tcert = 0;
            a->kgen = 0;
            ch = 1;
        } else if (a->kgen && s->tcert_len && (!a->has_tcert || memcmp(s->tcert, a->tcert, NPF_ACCT_CRED_LEN) != 0)
                   && npf_acct_cred_verify(s->tcert, NPF_ACCT_CRED_LEN, NPF_TCERT, a->apk, &c) == 0
                   && c.account == acc && c.gen == a->gen && c.kgen == a->kgen
                   && memcmp(c.key, n->node.id.dh_pub, 32) == 0) {
            memcpy(a->tcert, s->tcert, NPF_ACCT_CRED_LEN);  /* signed again by the key known (a new primary) */
            a->has_tcert = 1;
            ch = 1;
        }
    }
    /* the code shown is the one whose escrow the platform holds: another
     * there (a takeover, a new code elsewhere) voids it */
    if (a->recovery[0] && s->gen == a->gen && s->kgen == a->kgen && s->escrow_ver
        && memcmp(s->eid, a->recovery_eid, 16) != 0) {
        npf_log("the platform holds another escrow than the one of the recovery code shown here: not shown any more");
        npf_wipe(a->recovery, sizeof a->recovery);
        ch = 1;
    }
    if (ch)
        npf_acct_save(n);
    standing(n);
    if (took)
        npf_term_session(n);                /* (the run of that approval is done) */
    if (a->gen != was_gen || a->kgen != was_kgen || memcmp(a->apk, was_apk, 32) != 0)
        npf_user_sync(n);                   /* the owner's key on this computer's own device side (npf_user_term_key) */
    init_auto(n);
    op_send(n);                             /* (what waited for the account's login: an anonymous one before) */
    npf_prim_login(n);
}

void npf_acct_grant_gen(npf_t *n, uint32_t gen, uint32_t kgen)
{
    npf_acct *a = n->acct;
    if (!a || !n->node.account_id || (gen < a->gen || (gen == a->gen && kgen <= a->kgen)))
        return;
    npf_log("a grant names the account's generation %u.%u, this terminal knows %u.%u: catching up", gen, kgen, a->gen,
            a->kgen);
    if (gen == a->gen)
        succ_ask(n);
    npf_account_info(n);                    /* its tcert (account_get) */
}

/* ---- operation-numbered write requests (0.8) ---- */

static void op_reply(npf_node *node, const npf_env *e, int ok, void *arg);
static npf_acct_op_fn npf_acct_op_default(const char *type);

/* a computer's own unbinding (device_unbind or node_retire of this very
 * computer's number, not another one's: finding 3 of the fourth review)
 * sent again, and the platform's word at this login is that it took: the
 * account no longer owns this computer. Its session gone then is this
 * request's doing; one still owned (a session over for another reason: a
 * password changed meanwhile) did not take (op_reply) */
static int self_end(npf_t *n)
{
    const npf_acct *a = n->acct;
    npf_json j;
    char num[24] = "";
    int unbind = strcmp(a->op_type, "device_unbind") == 0;
    if (!a->op_tries || !a->op_data || !n->node.cfg.number || n->node.owner == a->account
        || (!unbind && strcmp(a->op_type, "node_retire") != 0)
        || npf_json_parse_big(&j, a->op_data, strlen(a->op_data)) < 0)
        return 0;
    npf_json_get_str(&j, 0, unbind ? "device_id" : "number", num, sizeof num);
    npf_json_free(&j);
    return strtoull(num, NULL, 10) == n->node.cfg.number;
}

static void op_again(npf_loop *loop, void *arg);

/* the request goes under the account's session only (an anonymous login, or
 * one without its session, answers unauthenticated: nothing of the request),
 * and not again in the login that answered so. One that cannot go now (the
 * signaling's request slots full: finding 2 of the third review) is tried
 * again in a moment, never left waiting for the next login */
static void op_send(npf_t *n)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    if (!a->op_type[0] || a->op_sent || !n->node.online)
        return;
    if (!self_end(n) && (!n->node.account_id || n->node.account_id != a->account || !s->has
                         || (a->op_unauth && memcmp(s->lid, a->op_unauth_lid, 16) == 0)))
        return;
    if (npf_acct_send(n, a->op_type, a->op_data, op_reply, n) == 0) {
        a->op_sent = 1;
        a->op_tries++;
    } else if (!a->t_op) {
        a->t_op = npf_timer_add(n->loop, OP_SLOT_MS, op_again, n);
    }
}

static void op_again(npf_loop *loop, void *arg)
{
    npf_t *n = arg;
    (void)loop;
    n->acct->t_op = NULL;
    op_send(n);
}

/* the errors the platform answers without recording the request, that say
 * nothing of it (internal_error: its transaction's commit may have taken).
 * A rate_limited with a reason (daily, password, ...) is a refusal */
static int unrecorded(const npf_env *e)
{
    return npf_acct_err(e, "rate_limited", "") || npf_acct_err(e, "unavailable", NULL)
           || npf_acct_err(e, "internal_error", NULL);
}

static void op_reply(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_t *n = arg;
    npf_acct *a = n->acct;
    npf_acct_op_fn fn;
    void *fa;
    char type[32];
    (void)node;
    if (!a || !a->op_type[0])
        return;
    a->op_sent = 0;
    fn = a->op_fn;
    fa = a->op_arg;
    snprintf(type, sizeof type, "%s", a->op_type);
    if (!e || (!ok && a->op_settle && (unrecorded(e) || (npf_acct_err(e, "unauthenticated", NULL) && !self_end(n))))) {
        /* not known: kept, sent again as it is (the connection's next
         * login, or in a while; one with a secret in memory only); the one
         * who asked hears it once, the later answer goes to the log.
         * unauthenticated (an anonymous login, the session over): it never
         * reached the request; sent again in the account's next login,
         * where it is answered as before, or expired and judged from that
         * session (never taken as refused: a key in effect would go) */
        npf_logw("%s: %s: sent again as it is%s", type, e ? e->error : "no answer (the connection went)",
                 e && !unrecorded(e) ? " once the account's login is back" : "");
        if (e && !unrecorded(e)) {
            a->op_unauth = 1;
            memcpy(a->op_unauth_lid, n->node.sess.lid, 16);
        } else if (e && !a->t_op) {
            a->t_op = npf_timer_add(n->loop, OP_AGAIN_MS, op_again, n);
        }
        a->op_fn = NULL;
        a->op_arg = NULL;
        if (fn)
            fn(n, NULL, 0, fa);
        return;
    }
    if (!ok && a->op_tries > 1 && npf_acct_err(e, "unauthenticated", NULL) && self_end(n)) {
        /* sent again after it ended this very login (a computer unbinding
         * itself): the platform has no session for it any more: it was done */
        static const char done[] = "{\"v\":1,\"status\":\"ok\",\"data\":{}}";
        npf_json j;
        npf_log("%s: the login it ended is gone: taken as done", type);
        free_op(a);
        npf_acct_save(n);
        if (fn && npf_json_parse_big(&j, done, sizeof done - 1) == 0) {
            npf_env ok_env = {.status = "ok", .data = npf_json_get(&j, 0, "data"), .j = &j};
            snprintf(ok_env.type, sizeof ok_env.type, "%s", type);
            fn(n, &ok_env, 1, fa);
            npf_json_free(&j);
        } else if (fn) {
            fn(n, NULL, 0, fa);
        }
        return;
    }
    /* the request gone and what its answer makes of the state, in one write
     * (finding 5 of the 2026-11-21 review: two writes left a primary_init
     * that took forgotten here when the program ended between them) */
    free_op(a);
    if (!fn)
        fn = npf_acct_op_default(type);     /* (a kept one after a restart or a loss) */
    if (!fn)
        npf_log("%s answered %s%s%s", type, ok ? "ok" : "", ok ? "" : "with ", ok ? "" : e->error);
    else
        fn(n, e, ok, fa);
    if (!n->acct)
        return;
    npf_acct_save(n);
    init_auto(n);                           /* (one that waited for this answer) */
}

int npf_acct_op(npf_t *n, const char *type, const char *data, int keep, npf_acct_op_fn fn, void *arg, npf_out *err)
{
    npf_acct *a = n->acct;
    char member[96], lid[NPF_B64_LEN(16) + 1], *full;
    if (!a || !n->node.account_id || !n->node.sess.has) {
        npf_out_printf(err, "need_account: an account session is needed (log in first)\n");
        return NPF_EACCOUNT;
    }
    if (!n->node.online) {
        npf_out_printf(err, "not connected to the platform yet\n");
        return NPF_ESTATE;
    }
    if (a->op_type[0]) {
        npf_out_printf(err, "busy: the request before (%s) has no answer yet: try again in a moment\n", a->op_type);
        return NPF_EBUSY;
    }
    if (strlen(type) >= sizeof a->op_type) {
        npf_out_printf(err, "not a request type\n");
        return NPF_EINVAL;
    }
    lid[npf_b64url_encode(n->node.sess.lid, 16, lid)] = 0;
    snprintf(member, sizeof member, "\"op\":{\"lid\":\"%s\",\"n\":%llu}", lid, (unsigned long long)(a->opn + 1));
    if (!(full = npf_acct_with(data, member)) || strlen(full) >= OP_DATA_MAX) {
        if (full)
            npf_wipe_free(full, strlen(full));
        npf_out_printf(err, "bad request data\n");
        return NPF_EINVAL;
    }
    if (memcmp(a->lid, n->node.sess.lid, 16) != 0) {
        memcpy(a->lid, n->node.sess.lid, 16);
        a->has_lid = 1;
        a->opn = 0;
    }
    a->opn++;                               /* kept before it goes: never used twice */
    snprintf(a->op_type, sizeof a->op_type, "%s", type);
    a->op_data = full;
    a->op_keep = keep == ACCT_OP_KEEP;
    a->op_settle = keep != ACCT_OP_ONCE;
    a->op_unauth = 0;
    a->op_fn = fn;
    a->op_arg = arg;
    if (npf_acct_save(n) < 0 && a->op_keep) {
        free_op(a);
        npf_out_printf(err, "cannot write the terminal's state\n");
        return NPF_EKEEP;
    }
    op_send(n);
    return NPF_OK;
}

/* ---- logins, logouts ---- */

static void logout_settled(npf_t *n)
{
    npf_acct *a = n->acct;
    if (!a->logout_account)
        return;
    npf_log("the logout of account %llu is settled at the platform", (unsigned long long)a->logout_account);
    a->logout_account = 0;
    memset(a->logout_lid, 0, 16);
    node_logout(n);
    npf_acct_save(n);
}

typedef struct lo_arg {
    npf_reply_cb cb;
    void        *user;
    int          unsent;            /* logout_later: the platform not told and nothing kept to tell it */
} lo_arg;

static void relay(npf_reply_cb cb, void *user, const npf_env *e)
{
    char *t;
    if (!cb)
        return;
    if (!e) {
        cb(user, 0, NULL);
        return;
    }
    if ((t = malloc(e->j->len + 1))) {
        memcpy(t, e->j->s, e->j->len);
        t[e->j->len] = 0;
    }
    cb(user, strcmp(e->status, "ok") == 0, t ? t : "{}");
    free(t);
}

static void logout_reply(npf_node *node, const npf_env *e, int ok, void *arg)
{
    lo_arg *r = arg;
    npf_t *n = node->hook_arg;
    if (n->acct)
        n->acct->logout_asking = 0;
    if (ok && n->acct)
        logout_settled(n);
    if (r)
        relay(r->cb, r->user, e);
    free(r);
}

/* account_logout{account, lid} of the logout kept (it needs no session): 0 sent */
static int logout_send(npf_t *n, lo_arg *r)
{
    npf_acct *a = n->acct;
    char data[96], l64[NPF_B64_LEN(16) + 1];
    if (!a->logout_account || !n->node.online || a->logout_asking)
        return -1;
    l64[npf_b64url_encode(a->logout_lid, 16, l64)] = 0;
    snprintf(data, sizeof data, "{\"account\":\"%llu\",\"lid\":\"%s\"}", (unsigned long long)a->logout_account, l64);
    if (npf_acct_send(n, "account_logout", data, logout_reply, r) < 0)
        return -1;
    a->logout_asking = 1;
    return 0;
}

/* account_logout{} when no logout is kept (the login's id is not known
 * here: a legacy session, or one this computer lost): the platform ends
 * whatever session this key's record holds, else it keeps the device the
 * old account's and refuses another's login (device_owned). Online only:
 * not kept for later, when it could end a newer login. 0: sent */
static int key_logout_send(npf_t *n, lo_arg *r)
{
    npf_acct *a = n->acct;
    if (a->logout_account || !n->node.online || a->logout_asking)
        return -1;
    if (npf_acct_send(n, "account_logout", "{}", logout_reply, r) < 0)
        return -1;
    a->logout_asking = 1;
    return 0;
}


void npf_acct_login(npf_t *n)
{
    npf_acct *a = n->acct;
    if (!a)
        return;
    if (n->node.logout_sent && a->logout_account)   /* the login carrying it was accepted */
        logout_settled(n);
    a->logout_asking = 0;                   /* (a connection before) */
    logout_send(n, NULL);                   /* (not carried: kept since that login went) */
    op_send(n);
    npf_prim_login(n);
}

static void logout_later(npf_loop *loop, void *arg)
{
    lo_arg *r = arg;
    (void)loop;
    if (r->cb)                              /* (never inside the request's own call) */
        r->cb(r->user, 1, r->unsent ? "{\"v\":1,\"type\":\"account_logout\",\"status\":\"ok\",\"data\":{\"later\":true,\"kept\":false}}"
                                    : "{\"v\":1,\"type\":\"account_logout\",\"status\":\"ok\",\"data\":{\"later\":true,\"kept\":true}}");
    free(r);
}

/* The write request without its answer goes with the login it was sent in
 * (npf_acct_logout): whoever waits for that answer (fn with its arg: a
 * caller's callback and context) hears once that the account logged out
 * here, as a refusal of that name (npf.h: each cb exactly once) */
static void op_logged_out(npf_t *n, const char *type, npf_acct_op_fn fn, void *arg)
{
    char text[200];
    npf_jtok tok[16];
    npf_json j;
    npf_env e;
    snprintf(text, sizeof text, "{\"v\":1,\"type\":\"%s\",\"status\":\"error\",\"error\":\"logged_out\","
                                "\"message\":\"the account logged out here\",\"data\":{}}", type);
    if (npf_json_parse(&j, text, strlen(text), tok, 16) < 0)
        return;
    memset(&e, 0, sizeof e);
    e.v = 1;
    snprintf(e.type, sizeof e.type, "%s", type);
    snprintf(e.status, sizeof e.status, "error");
    snprintf(e.error, sizeof e.error, "logged_out");
    snprintf(e.message, sizeof e.message, "the account logged out here");
    e.data = npf_json_get(&j, 0, "data");
    e.j = &j;
    fn(n, &e, 0, arg);
}

int npf_acct_logout(npf_t *n, npf_reply_cb cb, void *user, int *rc, npf_out *err)
{
    npf_acct *a = n->acct, was;
    uint64_t acc = n->node.account_id ? n->node.account_id : n->lc.account ? n->lc.account : a ? a->account : 0;
    const uint8_t *lid = n->node.sess.has ? n->node.sess.lid : a && a->has_lid ? a->lid : NULL;
    npf_acct_op_fn op_fn;
    void *op_arg;
    char op_type[sizeof a->op_type];
    lo_arg *r;
    if (!n->by_login || (!npf_user_session(n) && !n->lc.account && !npf_user_owner(n) && !(a && a->account)))
        return 0;
    if (!(r = calloc(1, sizeof *r))) {
        *rc = NPF_ENOMEM;
        return 1;
    }
    r->cb = cb;
    r->user = user;
    *rc = NPF_OK;
    /* "key cleared, logout pending" kept in one write (finding 6 of the
     * 2026-11-21 review): written, or nothing changed and the caller told;
     * then the account's data go, then the platform hears */
    if (a) {
        /* (what is on the heap stays was's until the write took: a failure
         * puts back pointers still valid; finding 3 of the fifth review) */
        was = *a;
        a->preview_late = NULL;
        a->op_data = NULL;
        if (acc && lid) {
            a->logout_account = acc;
            memcpy(a->logout_lid, lid, 16);
        }
        forget(a);
        a->has_lid = 0;
        a->opn = 0;
        a->op_type[0] = 0;                  /* (the request without its answer goes with the login) */
        if (npf_acct_save(n) < 0) {
            was.fail_save = a->fail_save;
            was.t_save = a->t_save;         /* (armed: it writes the state as it is again) */
            was.unsaved = a->unsaved;
            *a = was;                       /* (its secrets back where they were) */
            npf_wipe(&was, sizeof was);
            free(r);
            npf_out_printf(err, "cannot write the terminal's state (%s): not logged out\n", a->path);
            *rc = NPF_EKEEP;
            return 1;
        }
        a->op_data = was.op_data;
        a->op_type[0] = 1;
        op_fn = a->op_fn;
        op_arg = a->op_arg;
        snprintf(op_type, sizeof op_type, "%s", was.op_type);
        free_op(a);
        succ_cancel(n);
        npf_prim_end(n, "logged out");      /* (finding 5 of the sixth review: no run left listing) */
        a->preview_late = was.preview_late;
        npf_acct_preview_drop(a);
        npf_wipe(&was, sizeof was);
        if (op_fn && op_arg)                /* (no arg: nobody waits, the run it was of ended above) */
            op_logged_out(n, op_type, op_fn, op_arg);
        node_logout(n);
        standing(n);
    }
    npf_user_wipe(n);
    /* the owner this login made goes here now (the platform's with the
     * logout settled; an owner_reset asked before stays asked) */
    if (n->callee && !n->callee->owner_reset_pending)
        npf_callee_owner_said(n->callee, 0, NULL, 0, 1);
    if (a && (logout_send(n, r) == 0 || key_logout_send(n, r) == 0))
        return 1;
    if (npf_user_session(n)) {
        npf_forget_account(n);
        npf_mods_account(n, 0);
    }
    /* no login id kept (key_logout_send's case, offline): nothing goes with
     * the next login, the platform may still hold the device the old
     * account's (device_owned): kept false, the caller asks again online */
    r->unsent = a && !a->logout_account;
    npf_log(r->unsent ? "logged out here; the platform is not told (offline, no login id kept): ask again when online"
                      : "logged out here; the platform hears of it at the next login");
    if (!npf_timer_add(n->loop, 0, logout_later, r))
        logout_later(n->loop, r);
    return 1;
}

/* a logout kept but the account's data still here (the program ended
 * between the two: npf_acct_logout): they go now, at the start */
void npf_acct_logout_finish(npf_t *n)
{
    npf_acct *a = n->acct;
    uint64_t cert = 0;
    npf_cert inter, leaf;
    if (!a || !a->logout_account)
        return;
    if (n->node.account_cert_len
        && npf_cert_chain_parse((const uint8_t (*)[32])n->node.cfg.roots, n->node.cfg.nroots, n->node.account_cert,
                                n->node.account_cert_len, &inter, &leaf, 0) == 0)
        cert = leaf.account;
    if (cert == a->logout_account)
        npf_forget_account(n);
    if (n->by_login && n->lc.account == a->logout_account) {
        npf_log("account %llu was logged out here before the program ended: its data here go now",
                (unsigned long long)a->logout_account);
        npf_user_wipe(n);
    }
}

/* ---- the account key made at the registration (primary_init, 0.6) ---- */

typedef struct reg_arg {
    npf_reply_cb cb;
    void        *user;
    char        *reply;                     /* account_register's */
} reg_arg;

/* reply with members put into its data (a copy: malloc'd), NULL when it cannot */
char *npf_acct_reply_with(const char *reply, const char *members)
{
    npf_json j;
    int d, v, left;
    size_t at, cap, from, to, k;
    char *out;
    if (npf_json_parse_big(&j, reply, strlen(reply)) < 0)
        return NULL;
    d = npf_json_get(&j, 0, "data");
    if (d < 0 || j.tok[d].type != NPF_JT_OBJECT) {
        npf_json_free(&j);
        return NULL;
    }
    at = j.tok[d].end - 1;                  /* its '}' */
    /* the session's "primary" in it (false: no key yet) gives way to this one */
    if ((v = npf_json_get(&j, d, "primary")) >= 0) {
        from = j.tok[v - 1].start - 1;      /* the key's opening quote */
        to = j.tok[v].end + (j.tok[v].type == NPF_JT_STRING);
        for (k = to; k < at && isspace((unsigned char)reply[k]); k++)
            ;
        if (k < at && reply[k] == ',') {    /* its comma: the one after it, or else the one before */
            for (to = k + 1; to < at && isspace((unsigned char)reply[to]); to++)
                ;
        } else {
            for (k = from; k > j.tok[d].start + 1 && isspace((unsigned char)reply[k - 1]); k--)
                ;
            if (reply[k - 1] == ',')
                from = k - 1;
        }
        left = j.tok[d].size - 1;
    } else {
        from = to = at;
        left = j.tok[d].size;
    }
    cap = strlen(reply) + strlen(members) + 2;
    if ((out = malloc(cap)))
        snprintf(out, cap, "%.*s%.*s%s%s%s", (int)from, reply, (int)(at - to), reply + to, left ? "," : "", members,
                 reply + at);
    npf_json_free(&j);
    return out;
}

void npf_acct_init_drop(npf_acct *a)
{
    a->has_init = a->init_reset = 0;
    npf_wipe(a->init_seed, 32);
    npf_wipe(a->init_code, sizeof a->init_code);
}

static void reg_finish(reg_arg *g, const char *members)
{
    char *t = members ? npf_acct_reply_with(g->reply, members) : NULL;
    if (g->cb)
        g->cb(g->user, 1, t ? t : g->reply);
    if (t)
        npf_wipe_free(t, strlen(t));
    free(g->reply);
    free(g);
}

/* init's key in effect (primary_init took): the key, the generation, its
 * tcert and the recovery code, in memory; init gone (the caller saves) */
void npf_acct_init_take(npf_t *n)
{
    npf_acct *a = n->acct;
    npf_acct_cred c = {a->account, a->init_gen, 1, {0}};
    uint8_t sk[64], pub[32];
    npf_acct_key(sk, pub, a->init_seed);
    memcpy(c.key, n->node.id.dh_pub, 32);
    memcpy(a->seed, a->init_seed, 32);
    a->has_key = 1;
    a->key_gen = a->gen = a->init_gen;
    a->key_kgen = a->kgen = 1;
    memcpy(a->apk, pub, 32);
    npf_acct_cred_sign(a->tcert, NPF_TCERT, &c, sk);    /* (deterministic: the one sent) */
    a->has_tcert = 1;
    snprintf(a->recovery, sizeof a->recovery, "%s", a->init_code);
    npf_escrow_eid(a->recovery_eid, a->init_blob);
    npf_wipe(sk, sizeof sk);
    npf_acct_init_drop(a);
}

/* The platform took init's key (primary_init's or trust_reset's): the
 * session, of init's account, is at init's generation with its first key,
 * and the tcert the platform holds of this terminal is of that account,
 * generation and key generation, for this terminal's key, signed by init's
 * key. The one rule for whoever asks: the session's word (init_settle) and
 * the two requests answered expired in another login (0.6 step 3). 1, 0 */
int npf_acct_init_took(npf_t *n)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    npf_acct_cred c;
    uint8_t sk[64], pub[32];
    if (!a->has_init || !s->has || n->node.account_id != a->account || s->gen != a->init_gen || s->kgen != 1
        || !s->tcert_len)
        return 0;
    npf_acct_key(sk, pub, a->init_seed);
    npf_wipe(sk, sizeof sk);
    return npf_acct_cred_verify(s->tcert, NPF_ACCT_CRED_LEN, NPF_TCERT, pub, &c) == 0 && c.account == a->account
           && c.gen == a->init_gen && c.kgen == 1 && memcmp(c.key, n->node.id.dh_pub, 32) == 0;
}

/* init kept, and the session's word on it (a restart after the answer came
 * but before its outcome was kept, an answer lost): the platform holds the
 * tcert of init's key, so it took; another key of that generation, or a
 * later generation: it did not. 1 changed */
static int init_settle(npf_t *n)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    if (!a->has_init || !s->has || s->gen < a->init_gen || (s->gen == a->init_gen && s->kgen == 0))
        return 0;
    if (npf_acct_init_took(n)) {
        npf_log("the platform holds this terminal's account key of generation %u.1: it is the primary", a->init_gen);
        npf_acct_init_take(n);
    } else {
        npf_log("the account key of generation %u was set up by another terminal (or trust was reset): this "
                "terminal's attempt is void", a->init_gen);
        npf_acct_init_drop(a);
    }
    return 1;
}

void npf_acct_init_done(npf_t *n, const npf_env *e, int ok, void *arg)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    reg_arg *g = arg;
    char m[96];
    int took = ok;
    if (!a || !a->has_init) {               /* (settled from the session meanwhile) */
        if (g && a && npf_acct_primary(n) && a->recovery[0]) {
            npf_acct_recovery_members(a, 1, m, sizeof m);
            reg_finish(g, m);
            npf_wipe(m, sizeof m);
        } else if (g) {
            reg_finish(g, NULL);
        }
        return;
    }
    if (!e) {                               /* not known: sent again; the status shows the code once it took */
        npf_logw("primary_init: no answer yet: sent again (the recovery code is shown once it took)");
        if (g)
            reg_finish(g, "\"primary\":\"pending\"");
        return;
    }
    if (!ok && npf_acct_err(e, "expired", "")) {
        /* another login: judged from the session (0.6 step 3) */
        if (s->has && s->kgen == 0) {
            npf_log("primary_init: expired (another login): asked again");
            npf_acct_init_request(n, g);
            return;
        }
        took = npf_acct_init_took(n);
    }
    if (took) {
        npf_acct_init_take(n);
    } else {
        npf_logw("primary_init refused (%s): this terminal waits for the primary's approval", e->error);
        a->init_off = s->has;               /* (not by itself again in this login and generation) */
        memcpy(a->init_off_lid, s->lid, 16);
        a->init_off_gen = s->gen;
        npf_acct_init_drop(a);
    }
    npf_acct_save(n);                       /* (one write: the key in effect and the request gone, op_reply) */
    if (!took) {
        if (g)
            reg_finish(g, "\"primary\":false");
        return;
    }
    npf_log("this terminal is the account's primary (account key of generation %u.1)", a->gen);
    npf_acct_session(n);
    npf_account_info(n);                    /* the platform's word on it (account_get) */
    if (g) {
        npf_acct_recovery_members(a, 1, m, sizeof m);
        reg_finish(g, m);
        npf_wipe(m, sizeof m);
    }
    npf_ev_account(n);
}

/* primary_init of what a->init holds: the key, its tcert and the escrow made
 * once (one code, one blob for the key from start to end: 0.6) */
void npf_acct_init_request(npf_t *n, void *g)
{
    npf_acct *a = n->acct;
    uint8_t sk[64], pub[32], tcert[NPF_ACCT_CRED_LEN];
    npf_acct_cred c = {a->account, a->init_gen, 1, {0}};
    npf_out w = {0}, err = {0};
    int r;
    npf_acct_key(sk, pub, a->init_seed);
    memcpy(c.key, n->node.id.dh_pub, 32);
    npf_acct_cred_sign(tcert, NPF_TCERT, &c, sk);
    npf_wipe(sk, sizeof sk);
    npf_out_jobj(&w);
    npf_out_kb64(&w, "apk", pub, 32);
    npf_out_kb64(&w, "tcert", tcert, NPF_ACCT_CRED_LEN);
    npf_out_jkey(&w, "escrow");
    npf_out_jobj(&w);
    npf_out_kb64(&w, "hash", a->init_hash, 32);
    npf_out_kb64(&w, "blob", a->init_blob, NPF_ESCROW_BLOB);
    npf_out_jend(&w);
    npf_out_jend(&w);
    r = w.failed ? NPF_ENOMEM : npf_acct_op(n, "primary_init", w.p, ACCT_OP_KEEP, npf_acct_init_done, g, &err);
    npf_out_free(&w);
    if (r != NPF_OK) {
        npf_logw("primary_init: %s", err.p ? err.p : "not sent");
        if (g)
            reg_finish(g, "\"primary\":\"pending\"");
    }
    npf_out_free(&err);
}

int npf_acct_escrow_new(uint64_t account, uint32_t gen, uint32_t kgen, const uint8_t seed[32],
                        char code[NPF_RECOVERY_SHOWN], uint8_t hash[32], uint8_t blob[NPF_ESCROW_BLOB])
{
    uint8_t auth[32], enc[32], back[32];
    int r;
    npf_recovery_new(code);
    if (npf_escrow_keys(code, account, auth, enc) < 0)
        return -1;
    npf_escrow_hash(hash, auth);
    npf_escrow_seal(blob, enc, seed, account, gen, kgen, NULL);
    r = npf_escrow_open(back, blob, enc, account, gen, kgen) == 0 && memcmp(back, seed, 32) == 0 ? 0 : -1;
    npf_wipe(auth, sizeof auth);
    npf_wipe(enc, sizeof enc);
    npf_wipe(back, sizeof back);
    return r;
}

/* a new account key, its recovery code and escrow, kept, then primary_init
 * (g: the registration's reply to finish, or NULL) */
static void init_begin(npf_t *n, reg_arg *g)
{
    npf_acct *a = n->acct;
    a->account = n->node.account_id;
    npf_random(a->init_seed, 32);
    a->init_gen = n->node.sess.gen;
    a->init_reset = 0;
    a->has_init = 1;                        /* kept first: the request goes after */
    if (npf_acct_escrow_new(a->account, a->init_gen, 1, a->init_seed, a->init_code, a->init_hash, a->init_blob) < 0
        || npf_acct_save(n) < 0) {
        npf_loge("primary_init: the account key's escrow could not be made or kept");
        a->has_init = 0;
        npf_wipe(a->init_seed, 32);
        npf_wipe(a->init_code, sizeof a->init_code);
        npf_acct_save(n);
        if (g)
            reg_finish(g, "\"primary\":false");
        return;
    }
    npf_log("this terminal sets the account key up (primary_init)");
    npf_acct_init_request(n, g);
}

/* primary_init on its way, its answer still to come to npf_acct_init_done */
static int init_going(npf_acct *a)
{
    return a->has_init && strcmp(a->op_type, "primary_init") == 0 && a->op_fn == npf_acct_init_done;
}

/* The session says this terminal sets the account key up (kgen 0,
 * establish: the registering terminal, the one that reset trust, a migrated
 * one): primary_init by itself, as after a registration; a key and code
 * kept from before (a restart) go again as they were. Not while another
 * write request waits (its answer comes back here), nor again in a login
 * and generation where the platform refused it. */
static void init_auto(npf_t *n)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    if (!a || !n->node.account_id || !s->has || !s->establish || s->kgen != 0 || a->has_key || !n->node.online
        || a->op_type[0] || a->account != n->node.account_id || (a->has_init && a->init_reset))
        return;
    if (a->init_off && memcmp(a->init_off_lid, s->lid, 16) == 0 && a->init_off_gen == s->gen)
        return;
    if (a->has_init && a->init_gen == s->gen)
        npf_acct_init_request(n, NULL);
    else
        init_begin(n, NULL);
}

void npf_acct_registered(npf_t *n, const char *reply, npf_reply_cb cb, void *user)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    reg_arg *g = NULL;
    char m[96];
    if (!a || !n->node.account_id || !s->has || !(g = calloc(1, sizeof *g)) || !(g->reply = strdup(reply))) {
        if (a && n->node.account_id && s->has) {
            npf_logw("primary_init: not now (no memory)");
            free(g);
        }
        if (cb)
            cb(user, 1, reply);
        return;
    }
    g->cb = cb;
    g->user = user;
    if (init_going(a) && !a->op_arg) {      /* begun by the session's establish: its answer finishes the reply */
        a->op_arg = g;
        return;
    }
    if (npf_acct_primary(n) && a->recovery[0]) {        /* (taken already) */
        npf_acct_recovery_members(a, 1, m, sizeof m);
        reg_finish(g, m);
        npf_wipe(m, sizeof m);
        return;
    }
    if (s->kgen != 0 || a->has_key) {
        reg_finish(g, NULL);
        return;
    }
    if (a->op_type[0]) {                    /* its answer not known, or another request first: the status shows the code once it took */
        npf_logw("primary_init: not answered yet");
        reg_finish(g, "\"primary\":\"pending\"");
        return;
    }
    a->init_off = 0;                        /* (asked for: a refusal before does not stand in the way) */
    if (a->has_init && a->init_gen == s->gen)
        npf_acct_init_request(n, g);        /* the key and code kept */
    else
        init_begin(n, g);
}

void npf_recovery_id(char out[NPF_RECOVERY_ID], const uint8_t eid[16])
{
    static const char hx[] = "0123456789abcdef";
    int i;
    for (i = 0; i < 8; i++) {
        out[2 * i] = hx[eid[i] >> 4];
        out[2 * i + 1] = hx[eid[i] & 15];
    }
    out[16] = 0;
}

void npf_acct_recovery_members(const npf_acct *a, int primary, char *m, size_t cap)
{
    char id[NPF_RECOVERY_ID];
    npf_recovery_id(id, a->recovery_eid);
    snprintf(m, cap, "%s\"recovery\":\"%s\",\"recovery_id\":\"%s\"", primary ? "\"primary\":true," : "", a->recovery, id);
}

/* the code shown is cleared only when id names it: a dialog of an older
 * code (another window, a change finished meanwhile) leaves the newer one
 * shown (third-party review, 1) */
int npf_acct_recovery_ack(npf_t *n, const char *id)
{
    npf_acct *a = n->acct;
    char cur[NPF_RECOVERY_ID];
    if (!id || strlen(id) != NPF_RECOVERY_ID - 1)
        return NPF_EINVAL;
    if (!a || !a->recovery[0])
        return NPF_ENOENT;
    npf_recovery_id(cur, a->recovery_eid);
    if (strcmp(cur, id) != 0) {
        npf_logw("recovery-ack of %s: the recovery code shown now is another (%s): it stays shown", id, cur);
        return NPF_ESTATE;
    }
    npf_wipe(a->recovery, sizeof a->recovery);
    return npf_acct_save(n) < 0 ? NPF_ESAVE : NPF_OK;
}

/* ---- the approval channel's bookkeeping (terminal.c) ---- */

int npf_acct_wait_took(npf_t *n, const uint8_t req[16])
{
    npf_acct *a = n->acct;
    return a && a->took && memcmp(a->took_req, req, 16) == 0;
}

int npf_acct_wait_set(npf_t *n, const npf_approve_grant *g, const uint8_t req[16], int64_t until)
{
    npf_acct *a = n->acct;
    npf_acct_cred c;
    if (!a || g->type != NPF_APPROVE_TCERT
        || npf_acct_cred_verify(g->cred, NPF_ACCT_CRED_LEN, NPF_TCERT, g->apk, &c) < 0
        || c.account != n->node.account_id || c.gen != g->gen || c.kgen != g->kgen || !g->kgen
        || memcmp(c.key, n->node.id.dh_pub, 32) != 0 || g->gen < a->gen || (g->gen == a->gen && g->kgen < a->kgen)
        /* the generation known here: its key is the one known here, never another shown for it */
        || (g->gen == a->gen && g->kgen == a->kgen && a->kgen && memcmp(g->apk, a->apk, 32) != 0))
        return -1;
    a->wait = *g;
    memcpy(a->wait_req, req, 16);
    a->wait_until = until;
    a->has_wait = 1;
    /* on disk before message 4 goes: the primary submits on it, and a
     * restart without it would leave the approval to be done again
     * (finding 4 of the sixth review) */
    if (npf_acct_save(n) < 0) {
        a->has_wait = 0;
        npf_wipe(&a->wait, sizeof a->wait);
        return -2;
    }
    return 0;
}

int64_t npf_acct_backoff(npf_t *n, int side)
{
    npf_acct *a = n->acct;
    int64_t t, wait;
    if (!a || !a->fails[side])
        return 0;
    t = now_s();
    if (t - a->fail_at[side] >= 86400) {    /* a day without a failure: from the start again */
        a->fails[side] = 0;
        return 0;
    }
    wait = a->fails[side] > 11 ? FAIL_MAX_S : (int64_t)FAIL_BASE_S << (a->fails[side] - 1);
    if (wait > FAIL_MAX_S)
        wait = FAIL_MAX_S;
    return a->fail_at[side] + wait > t ? a->fail_at[side] + wait - t : 0;
}

void npf_acct_fail(npf_t *n, int side, int failed)
{
    npf_acct *a = n->acct;
    if (!a)
        return;
    if (!failed) {
        a->fails[side] = 0;
    } else {
        npf_acct_backoff(n, side);          /* (a day since the last: from the start) */
        if (a->fails[side] < 64)
            a->fails[side]++;
        a->fail_at[side] = now_s();
    }
    npf_acct_save(n);
}

int npf_acct_req_used(npf_t *n, const uint8_t req[16])
{
    npf_acct *a = n->acct;
    int i;
    for (i = 0; i < a->nused; i++)
        if (memcmp(a->used[i], req, 16) == 0)
            return 1;
    return 0;
}

int npf_acct_req_take(npf_t *n, const uint8_t req[16])
{
    npf_acct *a = n->acct;
    if (npf_acct_req_used(n, req))
        return -1;
    if (a->nused == ACCT_USED_MAX) {
        memmove(a->used, a->used + 1, (ACCT_USED_MAX - 1) * 16);
        a->nused--;
    }
    memcpy(a->used[a->nused++], req, 16);
    npf_acct_save(n);
    return 0;
}

/* ---- the status ---- */

uint64_t npf_acct_shown(npf_t *n)
{
    return n->node.account_id ? n->node.account_id : npf_node_cert_account(&n->node);
}

/* a member true / false, or null (-1: not known) */
static void out_tri(npf_out *o, const char *k, int v)
{
    if (v < 0)
        npf_out_kstr(o, k, NULL);
    else
        npf_out_kbool(o, k, v);
}

void npf_acct_status(npf_t *n, npf_out *o)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    uint64_t acc = npf_acct_shown(n);
    int taken = n->node.account_id != 0, prim = primary_of(n, acc), ok = -1;
    int64_t wait;
    /* approved: the session's word, judged as it comes (standing; not
     * known while the account key's successions are fetched); before this
     * run's first session as terminal.json keeps it for the account: a
     * tcert of its own, true; none, and no approval waiting for the
     * platform, false; else not known. Shown only: what goes through goes
     * by the node's approved (npf_user_approved) */
    if (taken)
        ok = n->node.approved;
    else if (acc && a && a->account == acc)
        ok = tcert_ok(n) ? 1 : a->has_wait ? -1 : 0;
    out_tri(o, "approved", ok);
    out_tri(o, "primary", acc ? prim : -1);
    out_tri(o, "has_primary", n->node.account_id && s->has ? s->has_primary || prim : prim ? 1 : -1);
    out_tri(o, "account_session", acc ? taken : -1);
    if (a && n->node.online && n->node.acct_ver < 2)
        npf_out_kbool(o, "platform_mismatch", 1);   /* (its welcome without acct 2: no login here, npf_request) */
    if (a && a->recovery[0] && a->account == n->node.account_id) {
        char id[NPF_RECOVERY_ID];
        npf_recovery_id(id, a->recovery_eid);
        npf_out_ksecret(o, "recovery_code", a->recovery);    /* shown until acknowledged (npf_recovery_ack) */
        npf_out_ksecret(o, "recovery_id", id);               /* ... naming it */
    }
    if (a && a->has_init)
        npf_out_kbool(o, "primary_pending", 1);     /* (primary_init or trust_reset on its way) */
    if (a && a->logout_account)
        npf_out_kbool(o, "logout_pending", 1);
    if (a && n->node.account_id && a->account == n->node.account_id)
        npf_prim_status(n, o);
    /* the approval channel's back-off of this terminal's side (the primary's
     * when it is the primary): the seconds before it may run again */
    if (n->node.account_id && (wait = npf_acct_backoff(n, npf_acct_primary(n) ? ACCT_P : ACCT_T)) > 0)
        npf_out_kint(o, "approval_wait", wait);
}

/* ---- kept requests' answers after a restart (op_reply) ---- */

static npf_acct_op_fn npf_acct_op_default(const char *type)
{
    if (strcmp(type, "primary_init") == 0)
        return npf_acct_init_done;
    return npf_prim_op_default(type);
}
