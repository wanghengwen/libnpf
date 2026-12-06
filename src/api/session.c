/* libnpf: the account logged in on this instance (docs/design/
 * account-slim.md 5; device-account.md 0.5, 0.7, 0.12).
 *
 * Who is logged in here, and whether that login still stands, is the
 * library's: signaling's login carries the account certificate and the
 * logout to settle. Whether this terminal's key may speak for the account
 * (the account key, tcerts, approvals, the primary, the recovery code) is a
 * module's (npf's client/modules/account). It hears every word of the
 * platform on the session (its hook "session") and hands in its
 * conclusion, one credential (npf_account_cred_set): the library knows no
 * more of the account's trust than that.
 *
 * Kept in data_dir/login.json, apart from the account's data here
 * (userdata.c, which a logout wipes):
 *
 *   account   logged in here: from a session's first word until a logout
 *             here or another account's login (not when the platform ends
 *             the session: a password changed, a certificate expired)
 *   lid       that login's id (the logout names it)
 *   logout    the logout to settle: carried by every login until the
 *             platform has heard of it (0.7)
 *
 * The first start after an upgrade takes the three from terminal.json,
 * where they were kept until 0.9.34. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include "npf/text.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"

#define SAVE_AGAIN_MS 5000                  /* login.json not written: again, as state.json */

/* ---- login.json ---- */

static void save_again(npf_loop *loop, void *arg)
{
    npf_t *n = arg;
    (void)loop;
    n->login->t_save = NULL;
    if (n->login->unsaved)
        npf_login_save(n);
}

int npf_login_save(npf_t *n)
{
    npf_login_st *l = n->login;
    npf_out o = {0};
    char num[24];
    int r;
    npf_touch(n);                           /* (the status shows what is kept here) */
    if (!l)
        return 0;
    npf_out_jobj(&o);
    snprintf(num, sizeof num, "%llu", (unsigned long long)l->account);
    npf_out_kstr(&o, "account", l->account ? num : NULL);
    if (l->has_lid)
        npf_out_kb64(&o, "lid", l->lid, 16);
    if (l->logout_account) {
        snprintf(num, sizeof num, "%llu", (unsigned long long)l->logout_account);
        npf_out_jkey(&o, "logout");
        npf_out_jobj(&o);
        npf_out_kstr(&o, "account", num);
        npf_out_kb64(&o, "lid", l->logout_lid, 16);
        npf_out_jend(&o);
    }
    npf_out_jend(&o);
    npf_out_write(&o, "\n", 1);
    if (l->fail_save && !o.failed) {        /* (tests: a full or read-only disk) */
        l->fail_save--;
        o.failed = 1;
    }
    r = o.failed ? -1 : npf_file_write(l->path, o.p, o.len, 0600);
    npf_out_free(&o);
    if (r < 0 && !l->unsaved)               /* (said once while it fails) */
        npf_loge("cannot write %s", l->path);
    else if (r == 0 && l->unsaved)
        npf_log("%s written", l->path);
    l->unsaved = r < 0;
    if (l->unsaved && !l->t_save && n->loop)
        l->t_save = npf_timer_add(n->loop, SAVE_AGAIN_MS, save_again, n);
    return r;
}

int npf_login_unsaved(npf_t *n)
{
    return n->login && n->login->unsaved;
}

/* account, lid and logout of login.json, or of a terminal.json of before: 1 read */
static int read_file(npf_login_st *l, const char *path)
{
    char *s = NULL, num[24];
    long len = npf_file_read(path, &s);
    npf_json j;
    int t, ok = len > 0 && npf_json_parse_big(&j, s, (size_t)len) == 0;
    if (ok) {
        if (npf_json_get_str(&j, 0, "account", num, sizeof num) > 0)
            l->account = strtoull(num, NULL, 10);
        l->has_lid = npf_json_get_b64(&j, 0, "lid", l->lid, 16) == 16;
        if ((t = npf_json_get(&j, 0, "logout")) >= 0 && npf_json_get_str(&j, t, "account", num, sizeof num) > 0
            && npf_json_get_b64(&j, t, "lid", l->logout_lid, 16) == 16)
            l->logout_account = strtoull(num, NULL, 10);
        npf_json_free(&j);
    }
    if (s)                                  /* (terminal.json holds the account key) */
        npf_wipe_free(s, (size_t)(len > 0 ? len : 0));
    return ok;
}

/* the node's copies: the logout its logins carry */
static void node_logout(npf_t *n)
{
    n->node.logout_account = n->login->logout_account;
    memcpy(n->node.logout_lid, n->login->logout_lid, 16);
}

void npf_login_load(npf_t *n)
{
    npf_login_st *l = calloc(1, sizeof *l);
    size_t pl = strlen(n->data_dir) + 16;
    char *old;
    if (!l || !(l->path = malloc(pl)) || !(old = malloc(pl))) {
        if (l)
            free(l->path);
        free(l);
        npf_loge("no memory for the login's state");
        return;
    }
    snprintf(l->path, pl, "%s/login.json", n->data_dir);
    snprintf(old, pl, "%s/terminal.json", n->data_dir);
    n->login = l;
    if (!read_file(l, l->path) && read_file(l, old))
        npf_login_save(n);
    free(old);
    node_logout(n);
}

void npf_login_free(npf_t *n)
{
    npf_login_st *l = n->login;
    if (!l)
        return;
    n->login = NULL;
    if (n->loop)
        npf_timer_cancel(n->loop, l->t_save);
    free(l->path);
    free(l);
}

uint64_t npf_account_local(npf_t *n)
{
    return n->login ? n->login->account : 0;
}

const npf_acct_sess *npf_account_session(npf_t *n)
{
    return n->node.account_id && n->node.sess.has ? &n->node.sess : NULL;
}

/* ---- the credential: approved or not ---- */

int npf_user_approved(npf_t *n)
{
    return !n->node.account_id ? -1 : n->node.approved;
}

int npf_user_term_key(npf_t *n, uint32_t *gen, uint32_t *kgen, uint8_t apk[32])
{
    npf_login_st *l = n->login;
    uint64_t acc = n->node.account_id ? n->node.account_id : n->lc.account;
    *gen = *kgen = 0;
    memset(apk, 0, 32);
    if (!l || !l->has_cred || !acc || l->cred.account != acc)
        return -1;
    *gen = l->cred.gen;
    *kgen = l->cred.kgen;
    memcpy(apk, l->cred.apk, 32);
    return 0;
}

/* The node's approved and its credentials for calls: the module's
 * credential, while its account's session stands. The application, the
 * modules and the peers are told when it changes; what an approval starts
 * waits for on_login when a welcome's word brought it (login_due: the NAT
 * profile first) */
static void standing(npf_t *n)
{
    npf_login_st *l = n->login;
    int ok = l && l->has_cred && n->node.account_id && l->cred.account == n->node.account_id;
    int was = n->node.approved;
    n->node.acct_keyed = n->node.approved = ok;
    if (ok) {
        memcpy(n->node.acct_apk, l->cred.apk, 32);
        memcpy(n->node.acct_tcert, l->cred.tcert, NPF_ACCT_CRED_LEN);
    }
    if (was == ok)
        return;
    if (n->node.account_id)
        npf_log("this terminal is %s for account %llu", ok ? "approved" : "not approved",
                (unsigned long long)n->node.account_id);
    if (ok && n->started) {
        if (n->login_due) {
            n->login_due = 2;
        } else {
            npf_mods_account(n, 1);         /* what the platform refused it until now (its mappings) */
            npf_peers_retry_now(n->peers);
        }
    }
    npf_ev_account(n);
}

static int cred_same(const npf_account_cred *a, const npf_account_cred *b, int key_only)
{
    return a->account == b->account && a->gen == b->gen && a->kgen == b->kgen && memcmp(a->apk, b->apk, 32) == 0
           && (key_only || memcmp(a->tcert, b->tcert, NPF_ACCT_CRED_LEN) == 0);
}

int npf_account_cred_set(npf_t *n, const npf_account_cred *c)
{
    npf_login_st *l = n->login;
    int key;
    if (!l)
        return -1;
    if (c ? l->has_cred && cred_same(&l->cred, c, 0) : !l->has_cred)
        return 0;
    key = !c || !l->has_cred || !cred_same(&l->cred, c, 1);
    memset(&l->cred, 0, sizeof l->cred);
    if ((l->has_cred = c != NULL))
        l->cred = *c;
    standing(n);
    if (key)
        npf_user_key(n);                    /* the owner's key on this computer's own device side */
    return 0;
}

/* ---- the platform's word on the session ---- */

void npf_login_word(npf_t *n)
{
    npf_login_st *l = n->login;
    const npf_acct_sess *s = npf_account_session(n);
    if (l && s && (l->account != n->node.account_id || !l->has_lid || memcmp(l->lid, s->lid, 16) != 0)) {
        if (l->account != n->node.account_id) {
            if (l->account)
                npf_log("account %llu logged in here: account %llu's key and approval go",
                        (unsigned long long)n->node.account_id, (unsigned long long)l->account);
            l->has_cred = 0;                /* (the one before's: its module drops what it keeps) */
        }
        l->account = n->node.account_id;
        memcpy(l->lid, s->lid, 16);
        l->has_lid = 1;
        npf_login_save(n);
    }
    npf_mods_session(n);
    standing(n);
}

void npf_login_grant_gen(npf_t *n, uint32_t gen, uint32_t kgen)
{
    const npf_acct_sess *s = npf_account_session(n);
    if (!s || gen < s->gen || (gen == s->gen && kgen <= s->kgen))
        return;
    npf_log("a grant names the account's generation %u.%u, the session's last word was %u.%u: asking again", gen,
            kgen, s->gen, s->kgen);
    npf_account_info(n);                    /* account_get: the session's state */
}

/* ---- logging in ---- */

typedef struct reply_arg {
    npf_reply_cb cb;
    void        *user;
    int          unsent;            /* logout_later: the platform not told and nothing kept to tell it */
} reply_arg;

int npf_account_session_take(npf_t *n, const npf_json *j, int d)
{
    npf_acct_sess s;
    char id[24] = "";
    npf_json_get_str(j, d, "account_id", id, sizeof id);
    if (!n->node.account_id || (id[0] && strtoull(id, NULL, 10) != n->node.account_id)
        || npf_acct_sess_parse(j, d, &s) < 0)
        return -1;
    if (npf_acct_sess_older(&s, &n->node.sess)) {
        npf_wipe(&s, sizeof s);         /* (read before what is held: the word held stands) */
        return 0;
    }
    n->node.sess = s;
    npf_wipe(&s, sizeof s);
    npf_login_word(n);
    return 0;
}

static void login_reply(npf_node *node, const npf_env *e, int ok, void *arg)
{
    reply_arg *r = arg;
    if (node->login_asked > 0)
        node->login_asked--;
    if (e && ok)                            /* the answer carries the session's state too (its "account" event came first) */
        npf_account_session_take(node->hook_arg, e->j, e->data);
    npf_plat_relay(r->cb, r->user, e, ok);
    free(r);
}

int npf_login_request(npf_t *n, const char *type, const char *data, npf_reply_cb cb, void *user, npf_out *err)
{
    char *taken = NULL, *proved = NULL;
    reply_arg *r;
    int rc = NPF_OK;
    if (!n->node.online) {
        npf_out_printf(err, "not connected to the platform yet\n");
        return NPF_ESTATE;
    }
    if (!n->node.cfg.hosted_exec && n->node.acct_ver < 3) {
        /* a platform before account-slim.md: nothing is sent (the platform
         * is upgraded first: no way back for a new client on an old one; a
         * hosted client holds no trust of the account: any platform's) */
        npf_out_printf(err, "platform_mismatch: the platform's version does not match this program's: not logged in\n");
        return NPF_EUNAVAIL;
    }
    if (n->by_login) {
        /* an owner reset this connection has yet to ask of the platform would
         * take the new owner with it (asked: it is there before this
         * request; a client's connection of the identity changes no owner) */
        if (n->callee && n->node.cfg.callable && n->callee->owner_reset_pending && !n->callee->owner_reset_asked) {
            npf_out_printf(err, "the logout before is not finished at the platform yet: try again in a moment\n");
            return NPF_EBUSY;
        }
        /* the session was lost, not left: the one who logs in now takes the
         * device (the same account: nothing changes), as its login page said */
        if (npf_user_locked(n) && !(data && strstr(data, "\"takeover\""))) {   /* (the page's own is sent as it is) */
            if (!(taken = npf_json_with(data, "\"takeover\":true"))) {
                npf_out_printf(err, "bad request data\n");
                return NPF_EINVAL;
            }
            data = taken;
        }
    }
    if (!(proved = npf_plat_key_proof(&n->node, data))) {
        npf_out_printf(err, "bad request data\n");
        rc = NPF_EINVAL;
    } else if (!(r = calloc(1, sizeof *r))) {
        rc = NPF_ENOMEM;
    } else {
        r->cb = cb;
        r->user = user;
        if (npf_node_app_request(&n->node, type, proved, login_reply, r) < 0) {
            free(r);
            npf_out_printf(err, "cannot send the request\n");
            rc = NPF_ESTATE;
        } else {
            n->node.login_asked++;
        }
    }
    if (proved)                             /* (a password is in them) */
        npf_wipe_free(proved, strlen(proved));
    if (taken)
        npf_wipe_free(taken, strlen(taken));
    return rc;
}

/* ---- logging out (0.7) ---- */

static void logout_settled(npf_t *n)
{
    npf_login_st *l = n->login;
    if (!l->logout_account)
        return;
    npf_log("the logout of account %llu is settled at the platform", (unsigned long long)l->logout_account);
    l->logout_account = 0;
    memset(l->logout_lid, 0, 16);
    node_logout(n);
    npf_login_save(n);
}

static void logout_reply(npf_node *node, const npf_env *e, int ok, void *arg)
{
    reply_arg *r = arg;
    npf_t *n = node->hook_arg;
    if (n->login)
        n->login->logout_asking = 0;
    if (ok && n->login)
        logout_settled(n);
    if (r)
        npf_plat_relay(r->cb, r->user, e, e && strcmp(e->status, "ok") == 0);
    free(r);
}

/* account_logout{account, lid} of the logout kept (it needs no session),
 * or account_logout{} when none is kept (the login's id is not known here:
 * a session this computer lost): the platform ends whatever session this
 * key's record holds, else it keeps the device the old account's and
 * refuses another's login (device_owned). That one online only, never
 * kept for later, when it could end a newer login. 0: sent */
static int logout_send(npf_t *n, reply_arg *r, int keyed)
{
    npf_login_st *l = n->login;
    char data[96] = "{}", l64[NPF_B64_LEN(16) + 1];
    if (!n->node.online || l->logout_asking || (!l->logout_account && !keyed))
        return -1;
    if (l->logout_account) {
        l64[npf_b64url_encode(l->logout_lid, 16, l64)] = 0;
        snprintf(data, sizeof data, "{\"account\":\"%llu\",\"lid\":\"%s\"}", (unsigned long long)l->logout_account,
                 l64);
    }
    if (npf_node_request(&n->node, "account_logout", data, logout_reply, r) < 0)
        return -1;
    l->logout_asking = 1;
    return 0;
}

void npf_login_online(npf_t *n)
{
    npf_login_st *l = n->login;
    if (!l)
        return;
    if (n->node.logout_sent && l->logout_account)   /* the login carrying it was accepted */
        logout_settled(n);
    l->logout_asking = 0;                   /* (a connection before) */
    logout_send(n, NULL, 0);                /* (not carried: kept since that login went) */
}

static void logout_later(npf_loop *loop, void *arg)
{
    reply_arg *r = arg;
    (void)loop;
    if (r->cb)                              /* (never inside the request's own call) */
        r->cb(r->user, 1, r->unsent ? "{\"v\":1,\"type\":\"account_logout\",\"status\":\"ok\",\"data\":{\"later\":true,\"kept\":false}}"
                                    : "{\"v\":1,\"type\":\"account_logout\",\"status\":\"ok\",\"data\":{\"later\":true,\"kept\":true}}");
    free(r);
}

/* The order (account-slim.md 5): "logged out here, the logout to settle"
 * kept in one write of login.json, or nothing changed and the caller told;
 * then the modules (the account module wipes terminal.json: whatever it
 * keeps of another account than npf_account_local goes on sight, also
 * when the program ended right here); then the account's data; then the
 * platform hears. */
int npf_login_logout(npf_t *n, npf_reply_cb cb, void *user, npf_out *err)
{
    npf_login_st *l = n->login, was;
    uint64_t acc = n->node.account_id ? n->node.account_id : n->lc.account ? n->lc.account : l ? l->account : 0;
    const uint8_t *lid = n->node.sess.has ? n->node.sess.lid : l && l->has_lid ? l->lid : NULL;
    reply_arg *r;
    if (!(r = calloc(1, sizeof *r)))
        return NPF_ENOMEM;
    r->cb = cb;
    r->user = user;
    /* not a device its user logs in on, or nobody here: the platform's session alone */
    if (!n->by_login || (!npf_user_session(n) && !n->lc.account && !npf_user_owner(n) && !(l && l->account))) {
        if (n->node.online && npf_node_app_request(&n->node, "account_logout", NULL, logout_reply, r) == 0)
            return NPF_OK;
        free(r);
        npf_out_printf(err, n->node.online ? "cannot send the request\n" : "not connected to the platform yet\n");
        return NPF_ESTATE;
    }
    if (l) {
        was = *l;
        if (acc && lid) {
            l->logout_account = acc;
            memcpy(l->logout_lid, lid, 16);
        }
        l->account = 0;
        l->has_lid = l->has_cred = 0;
        if (npf_login_save(n) < 0) {
            was.fail_save = l->fail_save;
            was.t_save = l->t_save;         /* (armed: it writes the state as it is again) */
            was.unsaved = l->unsaved;
            *l = was;
            free(r);
            npf_out_printf(err, "cannot write the login's state (%s): not logged out\n", l->path);
            return NPF_EKEEP;
        }
        node_logout(n);
        npf_mods_session(n);
        standing(n);
    }
    npf_user_wipe(n);
    /* the owner this login made goes here now (the platform's with the
     * logout settled; an owner_reset asked before stays asked) */
    if (n->callee && !n->callee->owner_reset_pending)
        npf_callee_owner_said(n->callee, 0, NULL, 0, 1);
    if (l && (logout_send(n, r, 0) == 0 || logout_send(n, r, 1) == 0))
        return NPF_OK;
    if (npf_user_session(n)) {
        npf_forget_account(n);
        npf_mods_account(n, 0);
    }
    /* no login id kept and offline: nothing goes with the next login, the
     * platform may still hold the device the old account's (device_owned):
     * kept false, the caller asks again online */
    r->unsent = l && !l->logout_account;
    npf_log(r->unsent ? "logged out here; the platform is not told (offline, no login id kept): ask again when online"
                      : "logged out here; the platform hears of it at the next login");
    if (!npf_timer_add(n->loop, 0, logout_later, r))
        logout_later(n->loop, r);
    return NPF_OK;
}

void npf_login_finish(npf_t *n)
{
    npf_login_st *l = n->login;
    uint64_t cert = 0;
    npf_cert inter, leaf;
    if (!l || !l->logout_account)
        return;
    if (n->node.account_cert_len
        && npf_cert_chain_parse((const uint8_t (*)[32])n->node.cfg.roots, n->node.cfg.nroots, n->node.account_cert,
                                n->node.account_cert_len, &inter, &leaf, 0) == 0)
        cert = leaf.account;
    if (cert == l->logout_account)
        npf_forget_account(n);
    if (n->by_login && n->lc.account == l->logout_account) {
        npf_log("account %llu was logged out here before the program ended: its data here go now",
                (unsigned long long)l->logout_account);
        npf_user_wipe(n);
    }
}

/* ---- the status ---- */

void npf_login_status(npf_t *n, npf_out *o)
{
    npf_login_st *l = n->login;
    uint64_t acc = n->node.account_id ? n->node.account_id : npf_node_cert_account(&n->node);
    /* approved: the session's; before this run's first session, as kept
     * here for the account (null: nobody, or not this account's record) */
    int ok = n->node.account_id ? n->node.approved
           : !acc || !l || l->account != acc ? -1 : l->has_cred && l->cred.account == acc;
    if (ok < 0)
        npf_out_kstr(o, "approved", NULL);
    else
        npf_out_kbool(o, "approved", ok);
    if (acc)
        npf_out_kbool(o, "account_session", n->node.account_id != 0);
    else
        npf_out_kstr(o, "account_session", NULL);
    if (l && n->node.online && n->node.acct_ver < 3)
        npf_out_kbool(o, "platform_mismatch", 1);   /* (no login here: npf_account_login) */
    if (l && l->logout_account)
        npf_out_kbool(o, "logout_pending", 1);
}
