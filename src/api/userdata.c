/* libnpf: the account's own data on a device its user logs in on (npf_t's
 * by_login; docs/design/libnpf.md 12, docs/protocol/signaling.md
 * "设备的所有者是登录的账户").
 *
 * Such a device has an owner only through the login: the account logged in
 * on it. People connect to devices: which devices the account may use is
 * kept by those devices and the platform (device_list), not here. What is
 * here of an account is what belongs to this machine: the peers its user
 * opened with their forwards, names and the modules' keys (my apps), and
 * what was last heard of them. local.json says whose ("account"). The
 * peers of the program's configuration (NPF_CONFIGURED, their records
 * "conf") are nobody's and are never touched here.
 *
 *   no session, nobody's records      nothing runs, nothing is added
 *   a session begins                  records of nobody (an earlier version's)
 *                                     or of this account: its; another
 *                                     account's: removed first
 *   the session ends at the platform  kept; nothing connects without a
 *     (not a logout)                  session (need_account)
 *   the owner gone or another         removed (the device was taken out of
 *     (a node, as the platform says)  its account elsewhere)
 *   account_logout                    removed (platform.c)
 *
 * Nothing is told to the devices: they list the account, not this
 * terminal; the platform revokes the terminal (signaling.md revoke). */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"

int npf_user_session(npf_t *n)
{
    return n->node.account_id || n->node.account_cert_len;
}

int npf_user_anon(npf_t *n)
{
    return n->by_login && !npf_user_session(n);
}

uint64_t npf_user_owner(npf_t *n)
{
    return n->callee ? n->callee->owner : n->by_login ? n->lc.account : 0;
}

int npf_user_locked(npf_t *n)
{
    return npf_user_anon(n) && npf_user_owner(n);
}

int npf_user_hidden(npf_t *n, const npf_ldev *d)
{
    return npf_user_anon(n) && !d->conf;
}

int npf_user_verified(npf_t *n)
{
    return !n->node.account_id ? -1 : n->node.verified;
}

void npf_user_verified_set(npf_t *n, int verified)
{
    if (!n->node.account_id || n->node.verified == (verified != 0))
        return;
    n->node.verified = verified != 0;
    npf_log("this terminal is %s for account %llu", verified ? "verified" : "no longer verified",
            (unsigned long long)n->node.account_id);
    if (verified) {
        npf_mods_account(n, 1);             /* what the platform refused it until now (its mappings) */
        npf_peers_retry_now(n->peers);
    }
    npf_ev_account(n);
}

/* ---- the account's peers: out of use, back, removed ---- */

/* the peers a user added (not the configuration's, not the platform's
 * mappings') leave the run; their records stay */
static void peers_out(npf_t *n)
{
    npf_peer *p;
    uint32_t *ids;
    int k = 0, i;
    if (!n->peers || !(ids = malloc(((size_t)npf_peers_count(n->peers) + 1) * sizeof *ids)))
        return;
    for (p = npf_peers_first(n->peers); p; p = npf_peer_next(p))
        if (npf_peer_tag(p) != NPF_PLATFORM && !npf_peer_conf(p))
            ids[k++] = npf_peer_id(p);
    for (i = 0; i < k; i++)                 /* (a module may remove others as one goes) */
        if ((p = npf_peers_by_id(n->peers, ids[i])))
            npf_mods_peer_remove(n, p);
    free(ids);
}

/* the saved peers back in the run, as at a start */
static void peers_back(npf_t *n)
{
    npf_peer *p;
    int before;
    if (!n->peers || n->role == NPF_ROLE_CLIENT || (n->opt_flags & NPF_OPT_NO_SAVED_OBJECTS))
        return;
    before = npf_peers_count(n->peers);
    npf_ops_restore(n);
    if (npf_peers_count(n->peers) == before || !n->started)
        return;
    npf_log("the account's %d saved peer(s) are back", npf_peers_count(n->peers) - before);
    for (p = npf_peers_first(n->peers); p; p = npf_peer_next(p))
        if (npf_peer_tag(p) == NPF_PERSIST && !npf_peer_call(p))
            npf_peer_start(p);
}

static void save(npf_t *n)
{
    if (npf_local_save(&n->lc) < 0)
        npf_loge("cannot write %s", n->lc.path);
}

void npf_user_wipe(npf_t *n)
{
    npf_peer *p;
    int i, gone = 0;
    /* a configuration's peer in the run: its record is nobody's */
    for (p = n->peers ? npf_peers_first(n->peers) : NULL; p; p = npf_peer_next(p))
        if (npf_peer_conf(p))
            npf_peer_set_conf(p, 1);
    peers_out(n);                           /* (their sessions end) */
    for (i = n->lc.ndev - 1; i >= 0; i--)
        if (!n->lc.dev[i].conf && npf_local_drop(&n->lc, n->lc.dev[i].target) == 0)
            gone++;
    n->lc.account = 0;
    n->lc.account_login[0] = 0;
    save(n);
    if (gone)
        npf_log("the account's peers, forwards and apps are removed here (%d record(s))", gone);
    npf_emit(n, "user_data", "{}");
}

void npf_user_sync(npf_t *n)
{
    /* the callee of a node's connection: the platform names its owner there
     * (a one-off client run of the same identity hears none) */
    npf_callee *d = n->node.cfg.callable ? n->callee : NULL;
    uint64_t s = n->node.account_id;
    if (!n->by_login)
        return;
    if (d)                                  /* with a session the owner is its account (the platform's rule) */
        npf_callee_owner_is(d, s ? s : n->node.owner, s != 0);
    if (s) {
        if (n->lc.account && n->lc.account != s) {
            npf_log("account %llu logged in on account %llu's device: the peers of the one before go",
                    (unsigned long long)s, (unsigned long long)n->lc.account);
            npf_user_wipe(n);
        }
        if (n->lc.account != s) {           /* nobody's until now: this account's */
            n->lc.account = s;
            n->lc.account_login[0] = 0;
            save(n);
        }
        peers_back(n);
        return;
    }
    if (npf_user_session(n))
        return;                             /* (the certificate of one: the next login says) */
    /* a node hears who its owner is: gone or another, it left the account
     * (removed from its devices elsewhere) */
    if (n->lc.account && d && n->node.online && !d->owner_reset_pending && n->node.owner != n->lc.account) {
        npf_log("this device is no longer account %llu's: its peers go", (unsigned long long)n->lc.account);
        npf_user_wipe(n);
        return;
    }
    peers_out(n);
}
