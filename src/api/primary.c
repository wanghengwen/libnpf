/* libnpf: the account's primary changing hands (docs/design/device-account.md
 * 0.6, 0.8, 0.12): a new recovery code (recovery_set), a trust reset
 * (trust_reset_preview, then trust_reset with the account key made here),
 * and a succession to this terminal N (primary_set):
 *
 *   transfer   the primary P signed the succ to N's stand-by key in the
 *              approval channel (terminal.c, message 3 of type 2) after its
 *              primary_offer; every terminal kept by default
 *   recovery   recovery_get{auth} -> the escrow, opened with the code here;
 *              N signs the succ with the key it opened; the primary of
 *              before never kept
 *
 * then, the same for both: terminal_list, each tcert checked with the key
 * followed (not the platform's word on who is approved), listed for the
 * user, who confirms (npf_primary_commit: the whole choice); the kept ones
 * signed again by the new key; a new recovery code and its escrow, kept
 * before primary_set goes (one code and blob per key, from start to end);
 * the outcome judged as 0.6 step 3 says (the platform's error is a code
 * and a reason: "conflict" and "terminals" of conflict:terminals):
 *
 *   ok                     the new key in effect, the code shown
 *   conflict:terminals     listed again (the same key, succ, code, escrow):
 *                          gone ones out; new ones not kept, the user asked;
 *                          none new: submitted again (a new request)
 *
 * A list read for the user (npf_primary_list: a dialog opened again) never
 * submits: once the user is asked, only the user's commit does (take_ask,
 * kept; the new ones stay marked until the user decides)
 *   conflict:gen, expired:right, rate_limited:daily
 *                          void: the key and the code shown go; the code of
 *                          before is judged by the platform's escrow (eid)
 *                          only. expired:right of a recovery with its auth
 *                          still in memory: the right fetched again first
 *   no answer, expired (no reason), temporary errors, unauthenticated
 *                          not known: sent again as it is in the account's
 *                          login (acct.c), or judged from the session (the
 *                          platform's kgen, this terminal's tcert)
 *
 * What is kept (terminal.json): take (the succession), rset (recovery_set),
 * init with reset (trust_reset). The run (terminals listed, the caller,
 * the recovery code's auth) is in memory only. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"

#define TAKE_MAX     48                      /* terminal_list's: 32 approved, 16 waiting */
#define OFFER_S      600                     /* primary_offer's right: 10 minutes */

enum { TK_IDLE = 0, TK_LISTING, TK_CONFIRM, TK_SUBMIT, TK_FAILED, TK_DONE };
static const char *const tk_names[] = {"", "listing", "confirm", "submitting", "failed", "done"};

typedef struct take_term {
    char     id[24], number[24];
    char     name[72];
    int      primary, keep, fresh, ok;      /* ok: its tcert checks with the key followed */
    int64_t  mappings;
    uint8_t  dh[32];
} take_term;

/* a choice's terminal ids (keep or drop): each one checked, at most the
 * terminals a list holds (no text length caps it: finding 4 of the third
 * review) */
typedef struct id_set {
    int      n;
    uint64_t id[TAKE_MAX];
} id_set;

typedef struct npf_take {
    int          st;                        /* TK_* */
    take_term    t[TAKE_MAX];
    int          nt, listed;                /* listed: a list was read in this run */
    int64_t      ver;                       /* the terminal list's version read */
    int          has_auth;                  /* a recovery: the code's auth, to fetch the right again */
    uint8_t      auth[32];
    npf_reply_cb cb;                        /* the caller waiting (recover: the list; commit: the outcome) */
    void        *user;
    const char  *cb_type;
    char         error[32], reason[64];     /* TK_FAILED: why (the platform's code and reason) */
    const char  *old;                       /* ... the code of before: "valid", "void", "unknown" */
    int          commit, has_keep;          /* a commit waits for the list (after a restart): the choice */
    int          read;                      /* the list on its way is read for the user (npf_prim_list) */
    id_set       keep, drop;                /* ... its ids kept (has_keep), not kept */
    unsigned     run;                       /* this run's number: an answer to a run of before is void
                                               (a logout, a cancel, a new run: finding 5 of the sixth review) */
} npf_take;

/* a request of the run: its answer taken only while that run goes on */
typedef struct tk_req {
    npf_t   *n;
    unsigned run;
} tk_req;

static tk_req *tk_req_new(npf_t *n, npf_take *k)
{
    tk_req *r = malloc(sizeof *r);
    if (r)
        *r = (tk_req){n, k->run};
    return r;
}

/* the run r was sent in, still going on (r freed): its npf_take, else NULL */
static npf_take *tk_back(tk_req *r, npf_t **n)
{
    npf_take *k;
    *n = r->n;
    k = r->n->acct ? r->n->acct->tk : NULL;
    if (k && k->run != r->run)
        k = NULL;
    free(r);
    return k;
}

/* a new run: what was on its way goes with the one before (its number) */
static void tk_tell(npf_take *k, int ok, const char *err, const char *msg, const char *data);

/* a new run; a caller the one before left waiting (its answer void now)
 * hears that once (npf.h: each cb exactly once) */
static void tk_new(npf_take *k)
{
    unsigned run = k->run + 1;
    if (k->cb)
        tk_tell(k, 0, "cancelled", "another succession to this terminal took this one's place", NULL);
    npf_wipe(k, sizeof *k);                 /* (the code's auth with it) */
    k->run = run;
}

/* the recovery code's auth is of no use any more (the run failed or ended) */
static void auth_drop(npf_take *k)
{
    npf_wipe(k->auth, sizeof k->auth);
    k->has_auth = 0;
}

static npf_take *tk_of(npf_t *n)
{
    npf_acct *a = n->acct;
    if (!a->tk)
        a->tk = calloc(1, sizeof *a->tk);
    return a->tk;
}

void npf_prim_free(npf_t *n)
{
    npf_acct *a = n->acct;
    if (a && a->tk) {
        npf_wipe_free(a->tk, sizeof *a->tk);
        a->tk = NULL;
    }
}

/* the caller hears once */
static void tk_tell(npf_take *k, int ok, const char *err, const char *msg, const char *data)
{
    npf_reply_cb cb = k->cb;
    k->cb = NULL;
    npf_acct_answer(cb, k->user, k->cb_type ? k->cb_type : "primary", ok, err, msg, data);
}

/* the caller the run answers from now on; one still waiting (the list on
 * its way was read for it) hears once that another took its place */
static void tk_wait(npf_take *k, npf_reply_cb cb, void *user, const char *type)
{
    if (k->cb)
        tk_tell(k, 0, "cancelled", "another request of the succession took this one's place", NULL);
    k->cb = cb;
    k->user = user;
    k->cb_type = type;
}

static int has_session(npf_t *n, npf_out *err)
{
    if (!n->acct || !n->node.account_id || !n->node.sess.has || n->acct->account != n->node.account_id) {
        npf_out_printf(err, "need_account: log in to an account first\n");
        return NPF_EACCOUNT;
    }
    if (!n->node.online) {
        npf_out_printf(err, "not connected to the platform yet\n");
        return NPF_ESTATE;
    }
    return NPF_OK;
}

/* reply (a reply's JSON text), to cb as text with members put into its data */
static void relay_text(npf_reply_cb cb, void *user, const char *reply, int ok, const char *members)
{
    char *w = members ? npf_acct_reply_with(reply, members) : NULL;
    cb(user, ok, w ? w : reply);
    if (w)
        npf_wipe_free(w, strlen(w));
}

/* the reply e (an npf_acct_op_fn's), to cb as text with members put into its data */
static void relay_env(npf_reply_cb cb, void *user, const npf_env *e, int ok, const char *members)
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
    relay_text(cb, user, t ? t : "{}", ok, t ? members : NULL);
    free(t);
}

/* What the platform's escrow says of the code of before (eid0: its eid
 * then): "valid", "void", or "unknown". Read again (account_get) when a
 * succession or a new code was refused: the session's word here may be of
 * before (the account event of another primary's new code, from another
 * server, may come after the refusal: finding 3 of the sixth review); a read
 * that fails, or no session: unknown. fn(n, ctx, old) once */
typedef void (*old_fn)(npf_t *n, void *ctx, const char *old);

typedef struct oc_arg {
    npf_t   *n;
    int      has;
    uint8_t  eid0[16];
    old_fn   fn;
    void    *ctx;
} oc_arg;

static void old_got(npf_node *node, const npf_env *e, int ok, void *arg)
{
    oc_arg *c = arg;
    npf_acct_sess s;
    char id[24] = "";
    const char *old = "unknown";
    (void)node;
    if (e && ok && c->n->node.account_id) {
        npf_json_get_str(e->j, e->data, "account_id", id, sizeof id);
        if ((!id[0] || strtoull(id, NULL, 10) == c->n->node.account_id) && npf_acct_sess_parse(e->j, e->data, &s) == 0)
            old = c->has && s.escrow_ver && memcmp(s.eid, c->eid0, 16) == 0 ? "valid" : "void";
    }
    c->fn(c->n, c->ctx, old);
    npf_wipe_free(c, sizeof *c);
}

static void old_check(npf_t *n, int has_eid0, const uint8_t eid0[16], old_fn fn, void *ctx)
{
    oc_arg *c = n->node.account_id && n->node.sess.has ? calloc(1, sizeof *c) : NULL;
    if (c) {
        *c = (oc_arg){n, has_eid0, {0}, fn, ctx};
        memcpy(c->eid0, eid0, 16);
        if (npf_acct_send(n, "account_get", "{}", old_got, c) == 0)
            return;
        npf_wipe_free(c, sizeof *c);
    }
    fn(n, ctx, "unknown");
}

/* ---- recovery_set (the primary: a new code for the key it holds) ---- */

typedef struct rs_arg {
    npf_reply_cb cb;
    void        *user;
    char        *reply;                     /* a refusal's, until the code of before is known */
} rs_arg;

static void rset_told(npf_t *n, void *ctx, const char *old)
{
    rs_arg *r = ctx;
    char m[48];
    (void)n;
    npf_log("recovery_set refused: the recovery code of before: %s", old);
    snprintf(m, sizeof m, "\"old_code\":\"%s\"", old);
    relay_text(r->cb, r->user, r->reply, 0, m);
    free(r->reply);
    free(r);
}

/* a new code void with nobody waiting for its answer: the status says so,
 * and whether the code of before still works once read again */
static void rset_fail_told(npf_t *n, void *ctx, const char *old)
{
    npf_acct *a = n->acct;
    if (!a->rset_fail || a->rset_run != (unsigned)(uintptr_t)ctx)
        return;                             /* (another recovery_set since, a logout) */
    npf_log("the new recovery code is void: the recovery code of before: %s", old);
    a->rset_old = old;
    npf_ev_account(n);
}

static void rset_failed(npf_t *n, const char *err, const char *msg)
{
    npf_acct *a = n->acct;
    a->rset_fail = 1;
    snprintf(a->rset_err, sizeof a->rset_err, "%s", err);
    snprintf(a->rset_msg, sizeof a->rset_msg, "%s", msg ? msg : "");
    a->rset_old = NULL;
    a->rset_until = npf_node_time(&n->node) / 1000 + 600;
    npf_ev_account(n);
    old_check(n, a->rset_ver != 0, a->rset_eid0, rset_fail_told, (void *)(uintptr_t)++a->rset_run);
}

static void rset_take(npf_t *n)
{
    npf_acct *a = n->acct;
    snprintf(a->recovery, sizeof a->recovery, "%s", a->rset_code);
    npf_escrow_eid(a->recovery_eid, a->rset_blob);
    a->has_rset = 0;
    npf_wipe(a->rset_code, sizeof a->rset_code);
    npf_log("the new recovery code is in effect (the one before no longer works)");
    npf_acct_offer_void(n);                 /* (the platform voided a transfer's right with it) */
}

static void rset_done(npf_t *n, const npf_env *e, int ok, void *arg)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    rs_arg *r = arg;
    char m[160];
    uint8_t eid[16];
    if (!e) {                               /* not known: sent again as it is */
        if (r) {
            npf_acct_answer(r->cb, r->user, "recovery_set", 0, "pending",
                            "the platform's answer did not come: sent again; the new code is not in effect yet", NULL);
            free(r);
        }
        return;
    }
    if (!a->has_rset) {                     /* (settled from the session meanwhile) */
        if (r) {
            npf_acct_recovery_members(a, 0, m, sizeof m);
            relay_env(r->cb, r->user, e, ok || a->recovery[0], a->recovery[0] ? m : NULL);
            npf_wipe(m, sizeof m);
            free(r);
        }
        return;
    }
    npf_escrow_eid(eid, a->rset_blob);
    if (!ok && npf_acct_err(e, "expired", ""))      /* another login: the escrow's eid says */
        ok = s->has && s->escrow_ver && memcmp(s->eid, eid, 16) == 0;
    if (ok) {
        rset_take(n);
        npf_acct_save(n);
        npf_acct_recovery_members(a, 0, m, sizeof m);
        if (r)
            relay_env(r->cb, r->user, e, 1, m);
        npf_wipe(m, sizeof m);
        npf_ev_account(n);
    } else {
        npf_logw("recovery_set refused (%s): the new code is void", e->error);
        a->has_rset = 0;
        npf_wipe(a->rset_code, sizeof a->rset_code);
        npf_acct_save(n);
        /* the code of before: the platform's escrow as it is now */
        if (r && r->cb && (r->reply = malloc(e->j->len + 1))) {
            memcpy(r->reply, e->j->s, e->j->len);
            r->reply[e->j->len] = 0;
            old_check(n, a->rset_ver != 0, a->rset_eid0, rset_told, r);
            return;
        }
        if (r)
            relay_env(r->cb, r->user, e, 0, "\"old_code\":\"unknown\"");
        else                                /* (the caller was told pending: the status tells) */
            rset_failed(n, e->error, e->message);
    }
    free(r);
}

/* the request did not go after its code was kept: the code is none's, not
 * left on disk as one on its way (a restart would judge it from the session) */
static void rset_back(npf_t *n)
{
    npf_acct *a = n->acct;
    a->has_rset = 0;
    npf_wipe(a->rset_code, sizeof a->rset_code);
    npf_acct_save(n);
}

int npf_prim_recovery_set(npf_t *n, const char *data, npf_reply_cb cb, void *user, npf_out *err)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    char member[300], *full;
    rs_arg *r;
    int rc;
    if ((rc = has_session(n, err)) != NPF_OK)
        return rc;
    if (!npf_acct_primary(n)) {
        npf_out_printf(err, "not_primary: only the account's primary makes a new recovery code\n");
        return NPF_EFORBIDDEN;
    }
    if (a->op_type[0]) {
        npf_out_printf(err, "busy: the request before (%s) has no answer yet: try again in a moment\n", a->op_type);
        return NPF_EBUSY;
    }
    /* one code and blob for this request: kept before it goes */
    if (npf_acct_escrow_new(a->account, a->key_gen, a->key_kgen, a->seed, a->rset_code, a->rset_hash, a->rset_blob) < 0) {
        npf_out_printf(err, "the escrow could not be made (no memory for Argon2)\n");
        return NPF_ENOMEM;
    }
    a->rset_ver = s->escrow_ver;
    memcpy(a->rset_eid0, s->eid, 16);
    a->has_rset = 1;
    a->rset_fail = 0;                       /* (a refusal of before shown no more) */
    if (npf_acct_save(n) < 0) {
        a->has_rset = 0;
        npf_wipe(a->rset_code, sizeof a->rset_code);
        npf_out_printf(err, "cannot write the terminal's state\n");
        return NPF_EFAIL;
    }
    {
        char h[NPF_B64_LEN(32) + 1], b[NPF_B64_LEN(NPF_ESCROW_BLOB) + 1];
        h[npf_b64url_encode(a->rset_hash, 32, h)] = 0;
        b[npf_b64url_encode(a->rset_blob, NPF_ESCROW_BLOB, b)] = 0;
        snprintf(member, sizeof member, "\"escrow\":{\"hash\":\"%s\",\"blob\":\"%s\"},\"ver\":%lld", h, b,
                 (long long)a->rset_ver);
    }
    if (!(full = npf_acct_with(data, member)) || !(r = calloc(1, sizeof *r))) {
        if (full)
            npf_wipe_free(full, strlen(full));
        rset_back(n);
        npf_out_printf(err, "bad request data\n");
        return NPF_EINVAL;
    }
    r->cb = cb;
    r->user = user;
    /* the password in it: not kept on disk, settled all the same (an answer
     * that says nothing of it: sent again as it is, the code pending; a
     * restart: judged from the session's escrow) */
    rc = npf_acct_op(n, "recovery_set", full, ACCT_OP_MEM, rset_done, r, err);
    npf_wipe_free(full, strlen(full));
    if (rc != NPF_OK) {
        free(r);
        rset_back(n);
    }
    return rc;
}

/* ---- trust reset: the preview, then the commit with the key made here ---- */

typedef struct pv_arg {
    npf_t       *n;
    npf_reply_cb cb;
    void        *user;
} pv_arg;

/* the preview's answer. Its first one lost, or one that says nothing of
 * it (internal_error: the platform's commit may have taken, a provider's
 * code used; finding 5 of the fifth review), the caller is told pending and
 * the request goes again as it is, under the same op number: the platform
 * answers it with the token it gave. That answer has nobody waiting (r
 * NULL), so the status shows it (reset_preview) and the confirmation goes
 * on with it, the account not proved again (finding 4 of the fourth
 * review: a provider's code is used once); a refusal then (auth_failed,
 * expired: another login) shows there as {"state": "failed", error,
 * message}, the wait over (finding 4 of the fifth review) */
static void preview_done(npf_t *n, const npf_env *e, int ok, void *arg)
{
    npf_acct *a = n->acct;
    pv_arg *r = arg;
    int64_t gen = 0, until = 0;
    if (!e) {
        if (r)
            npf_acct_answer(r->cb, r->user, "trust_reset_preview", 0, "pending",
                            "the platform's answer did not come: asked again; the preview comes with its answer", NULL);
        free(r);
        return;
    }
    if (ok && npf_json_get_str(e->j, e->data, "token", a->preview, sizeof a->preview) > 0
        && npf_json_get_int(e->j, e->data, "gen", 1, UINT32_MAX, &gen) == 0) {
        npf_json_get_int(e->j, e->data, "expires", 0, INT64_MAX, &until);
        a->preview_gen = (uint32_t)gen;
        a->preview_until = until ? until : npf_node_time(&n->node) / 1000 + 600;
        npf_acct_preview_drop(a);
        if (!r && e->data >= 0 && (a->preview_late = malloc(e->j->tok[e->data].end - e->j->tok[e->data].start + 1))) {
            size_t l = (size_t)(e->j->tok[e->data].end - e->j->tok[e->data].start);
            memcpy(a->preview_late, e->j->s + e->j->tok[e->data].start, l);
            a->preview_late[l] = 0;
            npf_log("trust_reset_preview: the answer to the request sent again came: the confirmation goes on");
            npf_ev_account(n);
        }
    } else if (!r) {
        npf_out o = {0};
        npf_acct_preview_drop(a);
        npf_out_jobj(&o);
        npf_out_kstr(&o, "state", "failed");
        npf_out_kstr(&o, "error", ok ? "bad_reply" : e->error);
        npf_out_kstr(&o, "message", ok ? "" : e->message);
        npf_out_jend(&o);
        if (!o.failed && (a->preview_late = strdup(o.p))) {
            a->preview_fail = 1;
            a->preview_until = npf_node_time(&n->node) / 1000 + 600;
        }
        npf_out_free(&o);
        npf_logw("trust_reset_preview: the request sent again was refused (%s): the confirmation is over", e->error);
        npf_ev_account(n);
    }
    if (r) {
        relay_env(r->cb, r->user, e, ok, NULL);
        free(r);
    }
}

int npf_prim_preview(npf_t *n, const char *data, npf_reply_cb cb, void *user, npf_out *err)
{
    pv_arg *r;
    int rc;
    if ((rc = has_session(n, err)) != NPF_OK)
        return rc;
    if (!(r = calloc(1, sizeof *r)))
        return NPF_ENOMEM;
    *r = (pv_arg){n, cb, user};
    n->acct->preview[0] = 0;
    npf_acct_preview_drop(n->acct);
    /* settled in memory (the password or the provider's code in it): an
     * answer that says nothing of it keeps it, sent again as it is */
    if ((rc = npf_acct_op(n, "trust_reset_preview", data, ACCT_OP_MEM, preview_done, r, err)) != NPF_OK)
        free(r);
    return rc;
}

static void reset_done(npf_t *n, const npf_env *e, int ok, void *arg)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    pv_arg *r = arg;
    npf_acct_cred c;
    uint8_t sk[64], pub[32];
    char m[96];
    if (!e) {
        if (r) {
            npf_acct_answer(r->cb, r->user, "trust_reset", 0, "pending",
                            "the platform's answer did not come: sent again as it is; the new recovery code is not in "
                            "effect yet", NULL);
            free(r);
        }
        return;
    }
    if (a->has_init && a->init_reset) {
        if (!ok && npf_acct_err(e, "expired", "")) {
            /* another login: took when the session is of the preview's gen,
             * this terminal the primary with the tcert of this key (0.6) */
            npf_acct_key(sk, pub, a->init_seed);
            npf_wipe(sk, sizeof sk);
            ok = s->has && s->gen == a->init_gen && s->kgen == 1 && s->tcert_len
                 && npf_acct_cred_verify(s->tcert, NPF_ACCT_CRED_LEN, NPF_TCERT, pub, &c) == 0
                 && memcmp(c.key, n->node.id.dh_pub, 32) == 0;
        }
        if (ok) {
            npf_acct_init_take(n);
            npf_log("trust reset: this terminal is the primary of generation %u", a->gen);
        } else {
            npf_logw("trust_reset refused (%s): nothing changed here", e->error);
            npf_acct_init_drop(a);
        }
        npf_acct_save(n);
        a->preview[0] = 0;
        if (ok) {
            npf_acct_session(n);
            npf_account_info(n);
            npf_ev_account(n);
        }
    }
    else if (!ok && npf_acct_primary(n) && a->key_gen == a->preview_gen && a->key_kgen == 1)
        ok = 1;                             /* (settled from the session meanwhile: it took) */
    if (r) {
        if (ok && npf_acct_primary(n) && a->recovery[0]) {
            npf_acct_recovery_members(a, 1, m, sizeof m);
            relay_env(r->cb, r->user, e, 1, m);
            npf_wipe(m, sizeof m);
        } else {
            relay_env(r->cb, r->user, e, ok, NULL);
        }
        free(r);
    }
}

int npf_prim_reset(npf_t *n, const char *data, npf_reply_cb cb, void *user, npf_out *err)
{
    npf_acct *a = n->acct;
    npf_out w = {.secret = 1};
    npf_json j;
    char token[sizeof a->preview] = "";
    uint8_t sk[64], pub[32], tcert[NPF_ACCT_CRED_LEN];
    npf_acct_cred c;
    pv_arg *r;
    int rc;
    if ((rc = has_session(n, err)) != NPF_OK)
        return rc;
    if (data && npf_json_parse_big(&j, data, strlen(data)) == 0) {
        npf_json_get_str(&j, 0, "token", token, sizeof token);
        npf_json_free(&j);
    }
    if (!token[0]) {
        npf_out_printf(err, "the preview's token is needed (trust_reset_preview first: it lasts 10 minutes)\n");
        return NPF_EINVAL;
    }
    if (strcmp(token, a->preview) != 0 || npf_node_time(&n->node) / 1000 > a->preview_until) {
        /* its 10 minutes over (or another preview since): the caller hears
         * expired / preview, to preview again (finding 8 of the seventh review) */
        npf_acct_refuse_later(n, cb, user, "trust_reset", "expired", "preview");
        return NPF_OK;
    }
    if (a->op_type[0]) {
        npf_out_printf(err, "busy: the request before (%s) has no answer yet: try again in a moment\n", a->op_type);
        return NPF_EBUSY;
    }
    npf_acct_preview_drop(a);               /* (taken up: the status shows it no more) */
    /* the new key, its code and escrow, kept first (init with reset) */
    npf_random(a->init_seed, 32);
    a->init_gen = a->preview_gen;
    a->init_reset = 1;
    a->has_init = 1;
    if (npf_acct_escrow_new(a->account, a->init_gen, 1, a->init_seed, a->init_code, a->init_hash, a->init_blob) < 0
        || npf_acct_save(n) < 0) {
        npf_acct_init_drop(a);
        npf_acct_save(n);
        npf_out_printf(err, "the account key's escrow could not be made or kept\n");
        return NPF_EFAIL;
    }
    npf_acct_key(sk, pub, a->init_seed);
    c = (npf_acct_cred){a->account, a->init_gen, 1, {0}};
    memcpy(c.key, n->node.id.dh_pub, 32);
    npf_acct_cred_sign(tcert, NPF_TCERT, &c, sk);
    npf_wipe(sk, sizeof sk);
    npf_out_jobj(&w);
    npf_out_kstr(&w, "token", token);
    npf_out_kb64(&w, "apk", pub, 32);
    npf_out_kb64(&w, "tcert", tcert, NPF_ACCT_CRED_LEN);
    npf_out_jkey(&w, "escrow");
    npf_out_jobj(&w);
    npf_out_kb64(&w, "hash", a->init_hash, 32);
    npf_out_kb64(&w, "blob", a->init_blob, NPF_ESCROW_BLOB);
    npf_out_jend(&w);
    npf_out_jend(&w);
    if (!(r = calloc(1, sizeof *r))) {
        npf_out_free(&w);
        return NPF_ENOMEM;
    }
    *r = (pv_arg){n, cb, user};
    rc = w.failed ? NPF_ENOMEM : npf_acct_op(n, "trust_reset", w.p, ACCT_OP_KEEP, reset_done, r, err);
    npf_out_free(&w);
    if (rc != NPF_OK) {
        free(r);
        npf_acct_init_drop(a);
        npf_acct_save(n);
    }
    return rc;
}

/* ---- a succession to this terminal ---- */

static void take_drop(npf_t *n)
{
    npf_acct *a = n->acct;
    a->has_take = a->take_has_code = a->take_listed = a->take_nseen = a->take_ask = 0;
    npf_wipe(a->take_seed, 32);
    npf_wipe(a->take_code, sizeof a->take_code);
}

/* the code of before known: the caller and the status hear the failure */
static void take_told(npf_t *n, void *ctx, const char *old)
{
    npf_take *k = ctx ? tk_back(ctx, &n) : n->acct ? n->acct->tk : NULL;
    char data[64];
    if (!k || k->st != TK_FAILED || k->old)
        return;                             /* (another run since: cancelled, logged out) */
    k->old = old;
    npf_log("the recovery code of before: %s", old);
    snprintf(data, sizeof data, "{\"old_code\":\"%s\"}", old);
    tk_tell(k, 0, k->error, k->reason, data);
    {
        npf_out o = {0};                    /* (the error is the platform's word: escaped) */
        npf_out_jobj(&o);
        npf_out_kstr(&o, "state", "failed");
        npf_out_kstr(&o, "error", k->error);
        npf_out_jend(&o);
        if (!o.failed && o.p)
            npf_emit(n, "takeover", "%s", o.p);
        npf_out_free(&o);
    }
}

/* failed (the platform's code and reason, as its answer has them): the
 * key and its code go; the caller and the status hear why once the code of
 * before is read from the platform */
static void take_fail(npf_t *n, const char *err, const char *reason)
{
    npf_acct *a = n->acct;
    npf_take *k = tk_of(n);
    int had_code = a->take_has_code, has0 = a->take_has_eid0;
    uint8_t eid0[16];
    tk_req *q;
    if (!k)
        return;
    reason = reason ? reason : "";
    memcpy(eid0, a->take_eid0, 16);
    npf_logw("the succession to this terminal failed (%s%s%s)%s", err, *reason ? ":" : "", reason,
             had_code ? ": the new recovery code shown is void" : "");
    take_drop(n);
    npf_acct_save(n);
    k->st = TK_FAILED;
    snprintf(k->error, sizeof k->error, "%s", err);
    snprintf(k->reason, sizeof k->reason, "%s", reason);
    auth_drop(k);
    k->old = NULL;                          /* (being read: the platform's escrow now) */
    if ((q = tk_req_new(n, k)))
        old_check(n, has0, eid0, take_told, q);
    else
        take_told(n, NULL, "unknown");
}

/* the new key in effect: the generation it follows plus one, its tcert, the code */
static void take_enable(npf_t *n)
{
    npf_acct *a = n->acct;
    npf_acct_cred c;
    uint8_t sk[64], pub[32];
    npf_acct_key(sk, pub, a->take_seed);
    c = (npf_acct_cred){a->account, a->take_gen, a->take_kgen + 1, {0}};
    memcpy(c.key, n->node.id.dh_pub, 32);
    memcpy(a->seed, a->take_seed, 32);
    a->has_key = 1;
    a->key_gen = a->gen = a->take_gen;
    a->key_kgen = a->kgen = a->take_kgen + 1;
    memcpy(a->apk, pub, 32);
    npf_acct_cred_sign(a->tcert, NPF_TCERT, &c, sk);
    a->has_tcert = 1;
    a->has_wait = 0;
    npf_wipe(sk, sizeof sk);
    snprintf(a->recovery, sizeof a->recovery, "%s", a->take_code);
    npf_escrow_eid(a->recovery_eid, a->take_blob);
    take_drop(n);
    npf_log("this terminal is the account's primary (account key of generation %u.%u)", a->gen, a->kgen);
}

/* this terminal's tcert under the new key (deterministic: the one submitted) */
static void own_tcert(npf_t *n, uint8_t out[NPF_ACCT_CRED_LEN])
{
    npf_acct *a = n->acct;
    npf_acct_cred c = {a->account, a->take_gen, a->take_kgen + 1, {0}};
    uint8_t sk[64], pub[32];
    npf_acct_key(sk, pub, a->take_seed);
    memcpy(c.key, n->node.id.dh_pub, 32);
    npf_acct_cred_sign(out, NPF_TCERT, &c, sk);
    npf_wipe(sk, sizeof sk);
}

/* the session's word on a succession kept: it took (the platform's kgen is
 * the next one and its tcert of this terminal the new key's), or the account
 * moved on another way. 1 changed */
static int take_settle(npf_t *n)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    uint8_t t[NPF_ACCT_CRED_LEN];
    npf_take *k;
    if (!a->has_take || !s->has)
        return 0;
    if (a->take_has_code && s->gen == a->take_gen && s->kgen == a->take_kgen + 1 && s->tcert_len) {
        own_tcert(n, t);
        if (memcmp(t, s->tcert, NPF_ACCT_CRED_LEN) == 0) {
            char m[80], data[96];
            take_enable(n);
            if ((k = tk_of(n)) && strcmp(a->op_type, "primary_set") != 0) {   /* (else its reply tells, voided too) */
                k->st = TK_DONE;
                npf_acct_recovery_members(a, 0, m, sizeof m);
                snprintf(data, sizeof data, "{%s}", m);
                tk_tell(k, 1, NULL, NULL, data);
                npf_wipe(m, sizeof m);
                npf_wipe(data, sizeof data);
            }
            return 1;
        }
    }
    if (s->gen > a->take_gen || (s->gen == a->take_gen && s->kgen > a->take_kgen)) {
        if (!strcmp(a->op_type, "primary_set"))
            return 0;                       /* (its answer says) */
        take_fail(n, "conflict", "gen");   /* (the account's key changed meanwhile: another terminal, a trust reset) */
        return 1;
    }
    return 0;
}

int npf_prim_session(npf_t *n)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    uint8_t eid[16];
    int ch = take_settle(n);
    /* recovery_set kept without its request (a restart: the password was
     * not kept): the escrow's eid says whether it took */
    if (a->has_rset && s->has && strcmp(a->op_type, "recovery_set") != 0) {
        npf_escrow_eid(eid, a->rset_blob);
        if (s->escrow_ver && memcmp(s->eid, eid, 16) == 0) {
            rset_take(n);
        } else {
            npf_logw("the new recovery code asked for before did not take: void");
            a->has_rset = 0;
            npf_wipe(a->rset_code, sizeof a->rset_code);
            rset_failed(n, "not_taken", "");
        }
        ch = 1;
    }
    return ch;
}

static void take_list(npf_t *n);
static void take_submit(npf_t *n);

void npf_prim_login(npf_t *n)
{
    npf_acct *a = n->acct;
    npf_take *k;
    if (!a->has_take || !strcmp(a->op_type, "primary_set") || !n->node.online || !n->node.sess.has
        || n->node.account_id != a->account || !(k = tk_of(n))
        || k->st == TK_LISTING || k->st == TK_SUBMIT || (k->listed && k->st == TK_CONFIRM))
        return;
    /* a succession kept from before (a restart, a connection back): its
     * terminals listed for the user again (submitted again as chosen once
     * the code was made, none new) */
    take_list(n);
}

/* ---- the terminals: listed, checked with the key followed ---- */

/* the candidates as JSON (the status, the reply of a recovery's list) */
static void terms_out(npf_take *k, npf_out *o)
{
    int i;
    npf_out_jarr(o);
    for (i = 0; i < k->nt; i++) {
        take_term *t = &k->t[i];
        npf_out_jobj(o);
        npf_out_kstr(o, "id", t->id);
        npf_out_kstr(o, "name", t->name);
        if (t->number[0])
            npf_out_kstr(o, "number", t->number);
        npf_out_kbool(o, "primary", t->primary);
        npf_out_kbool(o, "keep", t->keep);
        if (t->fresh)
            npf_out_kbool(o, "new", 1);
        if (!t->ok)
            npf_out_kbool(o, "unchecked", 1);
        npf_out_kint(o, "mappings", t->mappings);
        npf_out_jend(o);
    }
    npf_out_jend(o);
}

/* the list as the user saw it (and chose), kept: a terminal not in it is a
 * new one (after a restart too); one marked new stays so until the user
 * decides. ask: the user is asked (only a commit submits), else the user
 * committed */
static void seen_keep(npf_t *n, int ask)
{
    npf_acct *a = n->acct;
    npf_take *k = a->tk;
    int i;
    a->take_nseen = 0;
    a->take_listed = 1;
    a->take_ask = ask;
    for (i = 0; k && i < k->nt && i < 48; i++) {
        a->take_seen[i] = strtoull(k->t[i].id, NULL, 10);
        a->take_keep[i] = (uint8_t)(k->t[i].fresh ? 2 : k->t[i].keep);
        a->take_nseen++;
    }
    npf_acct_save(n);
}

/* list (ids separated by commas or spaces; NULL none) into s, each one a
 * terminal id (decimal, 64 bits), the same one once. 0; -1 not an id or too
 * many, err told */
static int ids_parse(const char *list, id_set *s, npf_out *err)
{
    const char *p = list;
    s->n = 0;
    while (p && *(p += strspn(p, ", "))) {
        size_t m = strcspn(p, ", "), i;
        uint64_t v = 0;
        int j;
        for (i = 0; i < m && p[i] >= '0' && p[i] <= '9' && v <= (UINT64_MAX - (uint64_t)(p[i] - '0')) / 10; i++)
            v = v * 10 + (uint64_t)(p[i] - '0');
        if (i < m) {
            npf_out_printf(err, "%.*s: not a terminal id\n", (int)(m < 24 ? m : 24), p);
            return -1;
        }
        for (j = 0; j < s->n && s->id[j] != v; j++)
            ;
        if (j == s->n) {
            if (s->n == TAKE_MAX) {
                npf_out_printf(err, "more than %d terminal ids\n", TAKE_MAX);
                return -1;
            }
            s->id[s->n++] = v;
        }
        p += m;
    }
    return 0;
}

static int id_in(const id_set *s, const char *id)
{
    uint64_t v = strtoull(id, NULL, 10);
    int i;
    for (i = 0; i < s->n; i++)
        if (s->id[i] == v)
            return 1;
    return 0;
}

/* s's first id not among the terminals listed into bad: -1; 0 none */
static int unlisted(npf_take *k, const id_set *s, char bad[24])
{
    int i, j;
    for (i = 0; i < s->n; i++) {
        for (j = 0; j < k->nt && strtoull(k->t[j].id, NULL, 10) != s->id[i]; j++)
            ;
        if (j == k->nt) {
            snprintf(bad, 24, "%llu", (unsigned long long)s->id[i]);
            return -1;
        }
    }
    return 0;
}

/* the user's choice made the terminals' keep: one named in keep kept, one
 * named in drop not; one neither names as the list showed it (its KEEP:
 * finding 1 of the fifth review, a new one shown not kept stays so: only
 * --keep brings it back), but with keep given (the whole choice: the web
 * console names every one it shows) a new one not decided yet is asked
 * about again (it came after the list the user saw). One that cannot be
 * kept (the primary of before in a recovery, a tcert that does not check)
 * never is. -1: an id of drop not listed (keep NULL only: with keep, one
 * gone since is just gone). Else how many are asked about again */
static int choose(npf_t *n, npf_take *k, const id_set *keep, const id_set *drop, char bad[24])
{
    int i, unseen = 0, recover = n->acct->take_kind == NPF_TAKE_RECOVER;
    if (!keep && unlisted(k, drop, bad) < 0)
        return -1;
    for (i = 0; i < k->nt; i++) {
        take_term *t = &k->t[i];
        int can = t->ok && !(recover && t->primary), in_k = keep && id_in(keep, t->id), in_d = id_in(drop, t->id);
        if (in_k || in_d)
            t->keep = can && !in_d;
        else if (keep && t->fresh && can)
            t->keep = 0, unseen++;          /* (still new: asked) */
        else
            t->keep = can && t->keep;
        t->fresh = !in_k && !in_d && keep && t->fresh && can;
    }
    return unseen;
}

/* the terminals to confirm, to the caller (conflict:terminals when some are
 * new to the user: changed) and the status */
static void confirm_ask(npf_t *n, int changed)
{
    npf_acct *a = n->acct;
    npf_take *k = a->tk;
    npf_out o = {0};
    k->st = TK_CONFIRM;
    seen_keep(n, 1);                        /* (what the user sees now, asked) */
    npf_out_jobj(&o);
    npf_out_kstr(&o, "kind", a->take_kind == NPF_TAKE_RECOVER ? "recover" : "transfer");
    npf_out_kstr(&o, "state", "confirm");
    if (changed)
        npf_out_kbool(&o, "changed", 1);
    npf_out_jkey(&o, "terminals");
    terms_out(k, &o);
    npf_out_jend(&o);
    if (k->cb && changed)
        tk_tell(k, 0, "conflict", "terminals", o.failed ? NULL : o.p);
    else
        tk_tell(k, 1, NULL, NULL, o.failed ? NULL : o.p);
    npf_out_free(&o);
    npf_emit(n, "takeover", "{\"state\":\"confirm\",\"kind\":\"%s\"}", a->take_kind == NPF_TAKE_RECOVER ? "recover" : "transfer");
}

static void listed(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_t *n;
    npf_take *k = tk_back(arg, &n);
    npf_acct *a = n->acct;
    int arr, i, j2, fresh = 0, marked = 0, seen, nseen, recover, rc, read;
    char self_id[24], bad[24];
    (void)node;
    if (!k || k->st != TK_LISTING || !a->has_take)
        return;
    read = k->read;
    k->read = 0;
    if (!e || !ok) {                        /* (listed again on the next try: npf_prim_list, a login) */
        k->st = TK_CONFIRM;
        k->commit = 0;
        tk_tell(k, 0, e ? e->error : "offline", e ? e->message : "the connection to the platform was lost", NULL);
        return;
    }
    recover = a->take_kind == NPF_TAKE_RECOVER;
    nseen = a->take_listed ? a->take_nseen : -1;    /* (-1: the first list) */
    k->nt = 0;
    k->ver = 0;
    npf_json_get_int(e->j, e->data, "ver", 0, INT64_MAX, &k->ver);
    snprintf(self_id, sizeof self_id, "%llu", (unsigned long long)npf_fp(n->node.id.dh_pub));
    arr = npf_json_get(e->j, e->data, "terminals");
    for (i = 0; arr >= 0 && i < e->j->tok[arr].size && k->nt < TAKE_MAX; i++) {
        int it = npf_json_item(e->j, arr, i);
        take_term *t = &k->t[k->nt];
        uint8_t tc[NPF_ACCT_CRED_LEN];
        npf_acct_cred c;
        uint64_t id;
        memset(t, 0, sizeof *t);
        /* the approved ones (a tcert listed) but this one */
        if (npf_json_get_str(e->j, it, "id", t->id, sizeof t->id) <= 0 || strcmp(t->id, self_id) == 0
            || npf_json_get_b64(e->j, it, "tcert", tc, sizeof tc) != NPF_ACCT_CRED_LEN
            || npf_json_get_b64(e->j, it, "dh_pub", t->dh, 32) != 32)
            continue;
        npf_json_get_str(e->j, it, "name", t->name, sizeof t->name);
        npf_json_get_str(e->j, it, "number", t->number, sizeof t->number);
        npf_json_bool(e->j, npf_json_get(e->j, it, "primary"), &t->primary);
        npf_json_get_int(e->j, it, "mappings", 0, INT64_MAX, &t->mappings);
        id = strtoull(t->id, NULL, 10);
        /* the platform's word on who is approved is not taken: its tcert of
         * the generation followed, by the key followed, for the key listed */
        t->ok = npf_fp(t->dh) == id && npf_acct_cred_verify(tc, sizeof tc, NPF_TCERT, a->take_apk, &c) == 0
                && c.account == a->account && c.gen == a->take_gen && c.kgen == a->take_kgen
                && memcmp(c.key, t->dh, 32) == 0;
        if (!t->ok)
            npf_logw("terminal %s: its tcert does not check with the account key followed: not signed again", t->id);
        /* by default a transfer keeps everyone (the primary that hands its
         * role over approved them), a recovery all but the primary of
         * before; one the user saw as the user chose; one not in the list
         * the user saw only when the user says so */
        t->keep = !recover || !t->primary;
        for (seen = 0, j2 = 0; j2 < nseen; j2++)
            if (a->take_seen[j2] == id) {
                t->keep = a->take_keep[j2] == 1;
                t->fresh = a->take_keep[j2] == 2;   /* (new, shown, not decided yet) */
                marked += t->fresh;
                seen = 1;
            }
        if (nseen >= 0 && !seen) {
            t->fresh = 1;
            t->keep = 0;
            fresh++;
        }
        if (!t->ok || (recover && t->primary))
            t->keep = 0;
        k->nt++;
    }
    k->listed = 1;
    if (k->commit && !fresh) {              /* a commit waited for this list: the user's choice */
        k->commit = 0;
        if ((rc = choose(n, k, k->has_keep ? &k->keep : NULL, &k->drop, bad)) < 0) {
            char m[64];
            k->st = TK_CONFIRM;
            snprintf(m, sizeof m, "%s: not one of the terminals listed", bad);
            tk_tell(k, 0, "bad_request", m, NULL);
            return;
        }
        if (!rc) {
            seen_keep(n, 0);
            take_submit(n);
            return;
        }
        fresh = rc;
    }
    k->commit = 0;
    /* the user's commit going on (primary_set's conflict:terminals, a
     * restart or a connection lost on its way), none new: as it was. Never
     * for a list read for the user, nor once the user is asked */
    if (!fresh && !marked && !read && !a->take_ask && a->take_has_code && nseen >= 0) {
        seen_keep(n, 0);
        take_submit(n);
        return;
    }
    confirm_ask(n, fresh);
}

/* a request that could not go (offline, or the signaling's request slots
 * full): the caller told, the succession as it was (committed again) */
static void unsent(npf_t *n, npf_take *k)
{
    if (n->node.online)
        tk_tell(k, 0, "busy", "too many requests wait for the platform's answers: try again in a moment", NULL);
    else
        tk_tell(k, 0, "offline", "not connected to the platform", NULL);
}

static void take_list(npf_t *n)
{
    npf_take *k = tk_of(n);
    tk_req *q;
    if (!k)
        return;
    k->st = TK_LISTING;
    if (!(q = tk_req_new(n, k)) || npf_acct_send(n, "terminal_list", "{}", listed, q) < 0) {
        free(q);
        k->st = TK_CONFIRM;
        k->commit = k->read = 0;
        unsent(n, k);
    }
}

/* ---- primary_set ---- */

static void take_done(npf_t *n, const npf_env *e, int ok, void *arg);

/* recovery_get{auth} of the code's auth kept in memory, into data */
static void auth_data(const npf_take *k, char *data, size_t cap)
{
    char a64[NPF_B64_LEN(32) + 1];
    a64[npf_b64url_encode(k->auth, 32, a64)] = 0;
    snprintf(data, cap, "{\"auth\":\"%s\"}", a64);
    npf_wipe(a64, sizeof a64);
}

static void refetched(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_t *n;
    npf_take *k = tk_back(arg, &n);
    (void)node;
    if (!k || !n->acct->has_take)
        return;
    if (!e || !ok) {                        /* (the code changed meanwhile: auth_failed, ...) */
        npf_logw("the recovery code's right could not be fetched again");
        take_fail(n, e ? e->error : "offline", e ? e->message : NULL);
        return;
    }
    take_submit(n);                         /* the right again: a new request, the same key and code */
}

/* taken: the caller told the new code and the reply's voided ({"terminal
 * id": public mappings ended}) as the platform sent it, in full (finding 5
 * of the third review; {} without a reply) */
static void take_tell_done(npf_t *n, npf_take *k, const npf_env *e)
{
    npf_out o = {.secret = 1};
    int v = e ? npf_json_get(e->j, e->data, "voided") : -1;
    k->st = TK_DONE;
    npf_out_jobj(&o);
    npf_out_kstr(&o, "recovery", n->acct->recovery);
    npf_out_jkey(&o, "voided");
    if (v >= 0 && e->j->tok[v].type == NPF_JT_OBJECT)
        npf_out_printf(&o, "%.*s", (int)(e->j->tok[v].end - e->j->tok[v].start), e->j->s + e->j->tok[v].start);
    else
        npf_out_printf(&o, "{}");
    npf_out_jend(&o);
    tk_tell(k, 1, NULL, NULL, o.failed ? NULL : o.p);
    npf_out_free(&o);
}

static void take_done(npf_t *n, const npf_env *e, int ok, void *arg)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    npf_take *k = tk_of(n);
    uint8_t t[NPF_ACCT_CRED_LEN];
    (void)arg;
    if (!k)
        return;
    if (!a->has_take) {                     /* (settled from the session meanwhile: the reply's voided still told) */
        if (npf_acct_primary(n))
            take_tell_done(n, k, ok ? e : NULL);
        return;
    }
    if (!e) {                               /* not known: sent again as it is (acct.c) */
        tk_tell(k, 0, "pending", "the platform's answer did not come: sent again as it is; the new recovery code is "
                                 "not in effect yet", NULL);
        return;
    }
    if (!ok && npf_acct_err(e, "expired", "")) {
        /* another login (the request of before expired with it: not the
         * right's expired:right): the session says whether it took (0.6
         * step 3): this terminal's tcert of the new key is the platform's
         * (the code shown then while the platform's escrow is this one:
         * npf_acct_session); the account's key as it was: not taken */
        own_tcert(n, t);
        if (s->has && s->gen == a->take_gen && s->kgen == a->take_kgen + 1 && s->tcert_len
            && memcmp(t, s->tcert, NPF_ACCT_CRED_LEN) == 0) {
            ok = 1;
        } else if (s->has && s->gen == a->take_gen && s->kgen == a->take_kgen) {
            npf_log("primary_set: expired (another login), not taken: submitted again");
            take_submit(n);
            return;
        }
    }
    if (ok) {
        take_enable(n);
        npf_acct_save(n);
        take_tell_done(n, k, e);
        npf_acct_session(n);
        npf_account_info(n);
        npf_ev_account(n);
        npf_emit(n, "takeover", "{\"state\":\"done\"}");
        return;
    }
    if (npf_acct_err(e, "conflict", "terminals")) {
        npf_log("primary_set: the account's terminals changed: listed again (the same key and code)");
        take_list(n);
        return;
    }
    if (npf_acct_err(e, "expired", "right") && a->take_kind == NPF_TAKE_RECOVER && k->has_auth) {
        char data2[NPF_B64_LEN(32) + 16];
        tk_req *q = tk_req_new(n, k);
        npf_log("primary_set: the recovery code's right expired: fetched again");
        auth_data(k, data2, sizeof data2);
        if (q && npf_acct_send(n, "recovery_get", data2, refetched, q) == 0) {
            npf_wipe(data2, sizeof data2);
            return;
        }
        free(q);
        npf_wipe(data2, sizeof data2);
        k->st = TK_CONFIRM;                 /* (not taken: the key and the code kept, committed again) */
        unsent(n, k);
        npf_emit(n, "takeover", "{\"state\":\"confirm\"}");
        return;
    }
    take_fail(n, e->error, e->message);
}

/* the code and escrow of the new key once (kept before the request goes),
 * the kept ones' tcerts signed by it, primary_set */
static void take_submit(npf_t *n)
{
    npf_acct *a = n->acct;
    npf_take *k = tk_of(n);
    npf_out w = {0}, err = {0};
    uint8_t sk[64], pub[32], t[NPF_ACCT_CRED_LEN];
    npf_acct_cred c;
    int i, rc;
    if (!k)
        return;
    if (!a->take_has_code) {
        if (npf_acct_escrow_new(a->account, a->take_gen, a->take_kgen + 1, a->take_seed, a->take_code, a->take_hash,
                                a->take_blob) < 0) {
            take_fail(n, "internal_error", "the escrow could not be made (no memory for Argon2)");
            return;
        }
        a->take_has_code = 1;
        if (npf_acct_save(n) < 0) {
            a->take_has_code = 0;
            take_fail(n, "internal_error", "cannot write the terminal's state");
            return;
        }
        npf_log("the new recovery code is made (not in effect until the platform takes the succession)");
    }
    npf_acct_key(sk, pub, a->take_seed);
    own_tcert(n, t);
    npf_out_jobj(&w);
    npf_out_kb64(&w, "succ", a->take_succ, NPF_ACCT_CRED_LEN);
    npf_out_kb64(&w, "tcert", t, NPF_ACCT_CRED_LEN);
    npf_out_jkey(&w, "tcerts");
    npf_out_jarr(&w);
    for (i = 0; i < k->nt; i++) {
        if (!k->t[i].keep || !k->t[i].ok)
            continue;
        c = (npf_acct_cred){a->account, a->take_gen, a->take_kgen + 1, {0}};
        memcpy(c.key, k->t[i].dh, 32);
        npf_acct_cred_sign(t, NPF_TCERT, &c, sk);
        npf_out_jb64(&w, t, NPF_ACCT_CRED_LEN);
    }
    npf_out_jend(&w);
    npf_out_kint(&w, "terminals_ver", k->ver);
    npf_out_jkey(&w, "escrow");
    npf_out_jobj(&w);
    npf_out_kb64(&w, "hash", a->take_hash, 32);
    npf_out_kb64(&w, "blob", a->take_blob, NPF_ESCROW_BLOB);
    npf_out_jend(&w);
    npf_out_jend(&w);
    npf_wipe(sk, sizeof sk);
    k->st = TK_SUBMIT;
    rc = w.failed ? NPF_ENOMEM : npf_acct_op(n, "primary_set", w.p, ACCT_OP_KEEP, take_done, NULL, &err);
    npf_out_free(&w);
    if (rc != NPF_OK) {
        k->st = TK_CONFIRM;                 /* (busy, offline: committed again by the user) */
        tk_tell(k, 0, rc == NPF_EBUSY ? "busy" : "not_sent", err.p ? err.p : "not sent", NULL);
    }
    npf_out_free(&err);
    npf_emit(n, "takeover", "{\"state\":\"%s\"}", tk_names[k->st]);
}

/* ---- the transfer (N): the succ of message 3 ---- */

int npf_prim_transfer_in(npf_t *n, const uint8_t seed[32], const npf_approve_grant *g)
{
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    npf_acct_cred c;
    uint8_t sk[64], pub[32];
    npf_take *k;
    npf_acct_key(sk, pub, seed);
    npf_wipe(sk, sizeof sk);
    /* the succ of the account's key (the one the primary showed: a
     * generation not below the one known here, the same key at the same
     * generation) to the stand-by key sent in message 2 */
    if (!a || g->type != NPF_APPROVE_SUCC || npf_acct_cred_verify(g->cred, NPF_ACCT_CRED_LEN, NPF_SUCC, g->apk, &c) < 0
        || c.account != n->node.account_id || c.gen != g->gen || c.kgen != g->kgen + 1 || !g->kgen
        || memcmp(c.key, pub, 32) != 0 || g->gen < a->gen || (g->gen == a->gen && g->kgen < a->kgen)
        || (g->gen == a->gen && g->kgen == a->kgen && a->kgen && memcmp(g->apk, a->apk, 32) != 0)
        || a->has_take || a->has_key)
        return -1;
    a->has_take = 1;
    a->take_kind = NPF_TAKE_TRANSFER;
    a->take_has_code = 0;
    memcpy(a->take_seed, seed, 32);
    memcpy(a->take_succ, g->cred, NPF_ACCT_CRED_LEN);
    a->take_gen = g->gen;
    a->take_kgen = g->kgen;
    memcpy(a->take_apk, g->apk, 32);
    a->take_has_eid0 = s->escrow_ver != 0;
    memcpy(a->take_eid0, s->eid, 16);
    if (npf_acct_save(n) < 0) {
        take_drop(n);
        return -2;
    }
    npf_log("the primary hands its role to this terminal: the succession goes on");
    if ((k = tk_of(n))) {
        tk_new(k);
        take_list(n);
    }
    return 0;
}

/* ---- the takeover by the recovery code (N) ---- */

typedef struct rc_arg {
    npf_t   *n;
    unsigned run;
    char     code[NPF_RECOVERY_LEN + 1];
    uint8_t  enc[32];
    uint32_t gen, kgen;
} rc_arg;

static void rc_free(rc_arg *r)
{
    npf_wipe_free(r, sizeof *r);
}

static void recovered(npf_node *node, const npf_env *e, int ok, void *arg)
{
    rc_arg *r = arg;
    npf_t *n = r->n;
    npf_acct *a = n->acct;
    const npf_acct_sess *s = &n->node.sess;
    npf_take *k = a ? a->tk : NULL;
    uint8_t blob[NPF_ESCROW_BLOB], old[32], sk[64], opub[32], seed[32], nsk[64], npub[32];
    int64_t gen = 0, kgen = 0;
    npf_acct_cred c;
    (void)node;
    if (!k || k->st != TK_LISTING || k->run != r->run) {   /* (a run of before: logged out, cancelled) */
        rc_free(r);
        return;
    }
    if (!e || !ok) {                        /* (the platform's code and reason as they came: auth_failed, rate_limited:recovery, not_found) */
        k->st = TK_IDLE;
        auth_drop(k);
        tk_tell(k, 0, !e ? "offline" : e->error, !e ? "the connection to the platform was lost" : e->message, NULL);
        rc_free(r);
        return;
    }
    /* the escrow is of the account key in effect: the session's generation
     * (another one meanwhile: it does not open, tried again) */
    gen = s->gen;
    kgen = s->kgen;
    if (npf_json_get_b64(e->j, e->data, "blob", blob, sizeof blob) != NPF_ESCROW_BLOB
        || npf_escrow_open(old, blob, r->enc, a->account, (uint32_t)gen, (uint32_t)kgen) < 0) {
        npf_wipe(old, sizeof old);
        auth_drop(k);
        k->st = TK_IDLE;
        tk_tell(k, 0, "bad_escrow", "the platform's escrow does not open with this code (the account key changed "
                                    "meanwhile: try again)", NULL);
        rc_free(r);
        return;
    }
    /* the key of before, opened with the code: its public key is the
     * account's of (gen, kgen); the new key, the succ to it */
    npf_acct_key(sk, opub, old);
    npf_wipe(old, sizeof old);
    if ((uint32_t)gen < a->gen || ((uint32_t)gen == a->gen && (uint32_t)kgen < a->kgen)
        || ((uint32_t)gen == a->gen && (uint32_t)kgen == a->kgen && memcmp(opub, a->apk, 32) != 0)) {
        npf_wipe(sk, sizeof sk);
        auth_drop(k);
        k->st = TK_IDLE;
        tk_tell(k, 0, "conflict", "gen", NULL);  /* (the escrow is of an account key older than the one known here) */
        rc_free(r);
        return;
    }
    npf_random(seed, sizeof seed);
    npf_acct_key(nsk, npub, seed);
    npf_wipe(nsk, sizeof nsk);
    c = (npf_acct_cred){a->account, (uint32_t)gen, (uint32_t)kgen + 1, {0}};
    memcpy(c.key, npub, 32);
    npf_acct_cred_sign(a->take_succ, NPF_SUCC, &c, sk);
    npf_wipe(sk, sizeof sk);
    a->has_take = 1;
    a->take_kind = NPF_TAKE_RECOVER;
    a->take_has_code = 0;
    memcpy(a->take_seed, seed, 32);
    npf_wipe(seed, sizeof seed);
    a->take_gen = (uint32_t)gen;
    a->take_kgen = (uint32_t)kgen;
    memcpy(a->take_apk, opub, 32);
    a->take_has_eid0 = 1;
    npf_escrow_eid(a->take_eid0, blob);
    rc_free(r);
    if (npf_acct_save(n) < 0) {
        take_drop(n);
        auth_drop(k);
        k->st = TK_IDLE;
        tk_tell(k, 0, "internal_error", "cannot write the terminal's state", NULL);
        return;
    }
    npf_log("the recovery code opened the account key of generation %u.%u: the terminals to keep are listed",
            a->take_gen, a->take_kgen);
    k->listed = 0;
    take_list(n);
}

int npf_prim_recover(npf_t *n, const char *code, npf_reply_cb cb, void *user, npf_out *err)
{
    npf_acct *a = n->acct;
    npf_take *k;
    rc_arg *r;
    char data[NPF_B64_LEN(32) + 16];
    int rc;
    if ((rc = has_session(n, err)) != NPF_OK)
        return rc;
    if (npf_acct_primary(n)) {
        npf_out_printf(err, "this terminal is the account's primary already\n");
        return NPF_EINVAL;
    }
    if (a->has_take || (a->tk && (a->tk->st == TK_LISTING || (a->tk->st == TK_FAILED && !a->tk->old)))) {
        npf_out_printf(err, "busy: a succession to this terminal is on its way (commit or cancel it)\n");
        return NPF_EBUSY;
    }
    if (!(k = tk_of(n)) || !(r = calloc(1, sizeof *r)))
        return NPF_ENOMEM;
    if (!code || npf_recovery_norm(code, r->code) < 0) {
        rc_free(r);
        npf_out_printf(err, "bad_code: a recovery code is 12 characters (XXXX-XXXX-XXXX)\n");
        return NPF_EINVAL;
    }
    r->n = n;
    tk_new(k);                              /* (a failure seen before: shown no more) */
    r->run = k->run;
    /* the code never leaves: its auth goes, its enc opens the escrow here */
    if ((rc = npf_escrow_keys(r->code, a->account, k->auth, r->enc)) < 0) {
        rc_free(r);
        npf_out_printf(err, "no memory for Argon2\n");
        return NPF_ENOMEM;
    }
    k->has_auth = 1;
    k->cb = cb;
    k->user = user;
    k->cb_type = "recovery_get";
    auth_data(k, data, sizeof data);
    k->st = TK_LISTING;
    rc = npf_acct_send(n, "recovery_get", data, recovered, r);
    npf_wipe(data, sizeof data);
    if (rc < 0) {
        rc_free(r);
        auth_drop(k);
        k->st = TK_IDLE;
        k->cb = NULL;
        npf_out_printf(err, "cannot send the request\n");
        return NPF_ESTATE;
    }
    return NPF_OK;
}

int npf_prim_commit(npf_t *n, const char *keep, const char *drop, npf_reply_cb cb, void *user, npf_out *err)
{
    npf_acct *a = n->acct;
    npf_take *k = NULL;
    id_set ks, ds;
    char bad[24];
    int rc;
    if ((rc = has_session(n, err)) != NPF_OK)
        return rc;
    if (ids_parse(keep, &ks, err) < 0 || ids_parse(drop, &ds, err) < 0)
        return NPF_EINVAL;
    if (!a->has_take || !(k = tk_of(n)) || k->st == TK_SUBMIT || strcmp(a->op_type, "primary_set") == 0) {
        npf_out_printf(err, "%s\n", !a->has_take ? "no succession to this terminal waits (npf terminal takeover CODE)"
                                                 : "busy: the succession is submitted, its answer not here yet");
        return !a->has_take ? NPF_ESTATE : NPF_EBUSY;
    }
    if (!k->listed || k->st == TK_LISTING) {
        /* (a restart: the terminals listed first; the ones the user saw
         * before are kept as chosen, a new one is asked about) */
        tk_wait(k, cb, user, "primary_set");
        k->commit = 1;
        k->has_keep = keep != NULL;
        k->keep = ks;
        k->drop = ds;
        if (k->st != TK_LISTING)
            take_list(n);
        return NPF_OK;
    }
    if ((rc = choose(n, k, keep ? &ks : NULL, &ds, bad)) < 0) {
        npf_out_printf(err, "%s: not one of the terminals listed\n", bad);
        return NPF_EINVAL;
    }
    tk_wait(k, cb, user, "primary_set");
    if (rc) {                               /* one the choice does not name: new to the user, asked */
        confirm_ask(n, rc);
        return NPF_OK;
    }
    seen_keep(n, 0);
    take_submit(n);
    return NPF_OK;
}

int npf_prim_list(npf_t *n, npf_reply_cb cb, void *user, npf_out *err)
{
    npf_acct *a = n->acct;
    npf_take *k;
    int rc;
    if ((rc = has_session(n, err)) != NPF_OK)
        return rc;
    if (!a->has_take || !(k = tk_of(n)) || k->st == TK_LISTING || k->st == TK_SUBMIT) {
        npf_out_printf(err, "%s\n", !a->has_take ? "no succession to this terminal waits (npf terminal takeover CODE)"
                                                 : "busy: the succession is on its way");
        return !a->has_take ? NPF_ESTATE : NPF_EBUSY;
    }
    tk_wait(k, cb, user, "terminal_list");
    k->read = 1;                            /* (read only: never submits) */
    take_list(n);
    return NPF_OK;
}

int npf_prim_cancel(npf_t *n, npf_out *err)
{
    npf_acct *a = n->acct;
    if (!a || !a->has_take) {
        if (a && a->tk && a->tk->st != TK_IDLE) {   /* (the failure seen: the status shows it no more; a
                                                       recovery_get, or the read of a failure's code of
                                                       before, on its way: its answer void) */
            if (a->tk->cb)
                tk_tell(a->tk, 0, "cancelled", NULL, NULL);
            tk_new(a->tk);
        }
        return NPF_OK;
    }
    if (a->take_has_code && a->op_type[0] && strcmp(a->op_type, "primary_set") == 0) {
        npf_out_printf(err, "busy: primary_set has no answer yet: it cannot be called back\n");
        return NPF_EBUSY;
    }
    npf_log("the succession to this terminal is cancelled%s", a->take_has_code ? ": its new recovery code is void" : "");
    take_drop(n);
    if (a->tk) {
        tk_tell(a->tk, 0, "cancelled", NULL, NULL);
        tk_new(a->tk);                      /* (the auth wiped; what is on its way void) */
    }
    return npf_acct_save(n) < 0 ? NPF_ESAVE : NPF_OK;
}

void npf_prim_end(npf_t *n, const char *why)
{
    npf_take *k = n->acct ? n->acct->tk : NULL;
    int on = k && k->st != TK_IDLE && k->st != TK_DONE;
    if (!k)
        return;
    if (on)
        npf_log("the succession to this terminal ends here (%s)", why);
    if (k->cb)
        tk_tell(k, 0, "logged_out", why, NULL);
    tk_new(k);
    if (on)
        npf_emit(n, "takeover", "{\"state\":\"ended\"}");
}

npf_acct_op_fn npf_prim_op_default(const char *type)
{
    if (strcmp(type, "primary_set") == 0)
        return take_done;
    if (strcmp(type, "trust_reset") == 0)
        return reset_done;
    if (strcmp(type, "recovery_set") == 0)
        return rset_done;
    if (strcmp(type, "trust_reset_preview") == 0)
        return preview_done;
    return NULL;
}

/* ---- the status ---- */

void npf_prim_status(npf_t *n, npf_out *o)
{
    npf_acct *a = n->acct;
    npf_take *k = a->tk;
    uint8_t eid[16];
    char id[NPF_RECOVERY_ID];
    /* (its token commits that reset: none of it for a reader who is not npf's user, who could not commit it) */
    if (!o->redact && a->preview_late && (a->preview[0] || a->preview_fail)
        && npf_node_time(&n->node) / 1000 <= a->preview_until) {
        npf_out_jkey(o, "reset_preview");   /* a preview whose caller was told pending: as it came, or its refusal */
        npf_out_jraw(o, a->preview_late);
    }
    if (a->has_rset || (a->rset_fail && npf_node_time(&n->node) / 1000 <= a->rset_until)) {
        npf_out_jkey(o, "recovery_new");    /* recovery_set on its way: the code not in effect yet; or */
        npf_out_jobj(o);                    /* refused, its caller gone: the code is void */
        if (a->has_rset) {
            npf_out_ksecret(o, "code", a->rset_code);
            npf_out_kstr(o, "state", "pending");
        } else {
            npf_out_kstr(o, "state", "failed");
            npf_out_kstr(o, "error", a->rset_err);
            if (a->rset_msg[0])
                npf_out_kstr(o, "message", a->rset_msg);
            if (a->rset_old)                /* (else being read: the platform's escrow now) */
                npf_out_ksecret(o, "old_code", a->rset_old);
        }
        /* this change's id (its escrow's, kept till the next change): two
         * changes told apart, the same refusal of each shown (third-party
         * review, 3) */
        npf_escrow_eid(eid, a->rset_blob);
        npf_recovery_id(id, eid);
        npf_out_ksecret(o, "id", id);
        npf_out_jend(o);
    }
    if (!a->has_take && !(k && (k->st == TK_FAILED || k->st == TK_LISTING)))
        return;
    npf_out_jkey(o, "takeover");
    npf_out_jobj(o);
    npf_out_kstr(o, "kind", a->has_take ? (a->take_kind == NPF_TAKE_TRANSFER ? "transfer" : "recover") : NULL);
    npf_out_kstr(o, "state", k && k->st ? tk_names[k->st] : "confirm");
    if (a->has_take && a->take_has_code)
        npf_out_ksecret(o, "recovery_code", a->take_code);    /* shown before it goes, not in effect yet */
    if (k && k->st == TK_CONFIRM) {
        npf_out_jkey(o, "terminals");
        terms_out(k, o);
    }
    if (k && k->st == TK_FAILED) {
        npf_out_kstr(o, "error", k->error);
        if (k->reason[0])
            npf_out_kstr(o, "message", k->reason);
        if (k->old)                         /* (else being read: the platform's escrow now) */
            npf_out_ksecret(o, "old_code", k->old);
    }
    npf_out_jend(o);
}
