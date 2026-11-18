/* libnpf: the account's peers on a device its user logs in on (npf_t's
 * by_login; docs/design/libnpf.md 12, docs/protocol/signaling.md
 * "设备的所有者是登录的账户").
 *
 * Such a device has an owner only through the login: the account logged in
 * on it. The peers its user added, with their records in local.json (the
 * pinned keys of the devices it paired with, names, nicks, forwards, the
 * modules' keys), are that account's: local.json says whose ("account").
 * The peers of the program's configuration (NPF_CONFIGURED, their records
 * "conf") are nobody's and are never touched here.
 *
 *   no session, nobody's records      nothing runs, nothing is added
 *   a session begins                  records of nobody (an earlier version's)
 *                                     or of this account: its; another
 *                                     account's: removed first
 *   the session ends at the platform  kept, out of use (locked), while the
 *     (not a logout)                  platform still names the owner
 *   the owner gone or another         removed (the device was taken out of
 *     (a node, as the platform says)  its account elsewhere)
 *   account_logout                    removed (platform.c)
 *
 * Before the records go, each device paired with is asked to forget this
 * one ("leave" in the tunnel): a call of its own on the pinned key, a few
 * seconds, not tried again. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"

#define LEAVE_MS 5000           /* a batch of leaves, from its calls' start to the last answer */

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

/* ---- leave ---- */

typedef struct leave_to {
    uint64_t  number;
    uint8_t   pub[32];
    npf_call *call;             /* on its way; NULL: over, or never started */
} leave_to;

typedef struct npf_leave {
    struct npf_leave *next;
    npf_t     *n;
    npf_timer *t;
    void     (*fn)(void *arg);
    void      *arg;
    int64_t    until;           /* npf_mono_ms */
    int        nto, cap, left, ending;
    leave_to   to[];
} npf_leave_t;

static npf_leave_t *leave_new(int cap)
{
    npf_leave_t *b = calloc(1, sizeof *b + (size_t)(cap > 0 ? cap : 1) * sizeof b->to[0]);
    if (b)
        b->cap = cap > 0 ? cap : 1;
    return b;
}

/* d's device, when a pairing with it may be there: a number with a pinned key */
static void leave_add(npf_leave_t *b, const npf_ldev *d)
{
    uint64_t number = d->has_key ? npf_number_parse(d->target) : 0;
    if (!number || b->nto >= b->cap)
        return;
    b->to[b->nto].number = number;
    memcpy(b->to[b->nto++].pub, d->key, 32);
}

static void leave_over(npf_leave_t *b)
{
    npf_t *n = b->n;
    npf_leave_t **pp;
    void (*fn)(void *arg) = b->fn;
    void *arg = b->arg;
    int i;
    b->ending = 1;
    for (i = 0; i < b->nto; i++)
        if (b->to[i].call)
            npf_call_end(b->to[i].call, "closed");  /* (leave_closed takes it off) */
    npf_timer_cancel(n->node.loop, b->t);
    for (pp = &n->leaves; *pp && *pp != b; pp = &(*pp)->next)
        ;
    if (*pp)
        *pp = b->next;
    npf_wipe_free(b, sizeof *b + (size_t)b->cap * sizeof b->to[0]);
    if (fn)
        fn(arg);
}

static void leave_timer(npf_loop *loop, void *arg)
{
    npf_leave_t *b = arg;
    (void)loop;
    b->t = NULL;
    leave_over(b);
}

static void leave_answered(npf_call *c, const npf_env *e, int ok, void *arg)
{
    leave_to *to = arg;
    if (e)
        npf_log("leave: %llu %s", (unsigned long long)to->number, ok ? "forgot this device" : e->error);
    npf_call_end(c, "closed");
}

static leave_to *leave_of(npf_t *n, npf_call *call, npf_leave_t **batch)
{
    npf_leave_t *b;
    int i;
    for (b = n->leaves; b; b = b->next)
        for (i = 0; i < b->nto; i++)
            if (b->to[i].call == call) {
                *batch = b;
                return &b->to[i];
            }
    return NULL;
}

int npf_leave_call(npf_t *n, npf_call *call)
{
    npf_leave_t *b;
    return leave_of(n, call, &b) != NULL;
}

int npf_leave_call_state(npf_t *n, npf_call *call, int st)
{
    npf_leave_t *b;
    leave_to *to = leave_of(n, call, &b);
    if (!to)
        return 0;
    if (st == NPF_CALL_ESTABLISHED) {
        if (npf_call_ctl_request(call, "leave", NULL, leave_answered, to) < 0)
            npf_call_end(call, "closed");
    } else if (st == NPF_CALL_CLOSED) {
        npf_call_ctl_forget(call, leave_answered, to);
        to->call = NULL;
        if (--b->left == 0 && !b->ending) {
            /* on a turn of its own: this one is the call's */
            npf_timer_cancel(n->node.loop, b->t);
            b->t = npf_timer_add(n->node.loop, 0, leave_timer, b);
        }
    }
    return 1;
}

/* the batch's calls start (those that can: online, with a path to try);
 * fn when they are over, or at once on the next turn */
static void leave_go(npf_t *n, npf_leave_t *b, void (*fn)(void *arg), void *arg)
{
    int i;
    b->n = n;
    b->fn = fn;
    b->arg = arg;
    b->next = n->leaves;
    n->leaves = b;
    if (n->started && n->node.online && npf_node_udp_ready(&n->node))
        for (i = 0; i < b->nto; i++)
            if ((b->to[i].call = npf_call_start(&n->node, b->to[i].number, NULL, b->to[i].pub)))
                b->left++;
    if (b->left)
        npf_log("leave: asking %d device(s) paired with to forget this one", b->left);
    b->until = npf_mono_ms() + (b->left ? LEAVE_MS : 0);
    b->t = npf_timer_add(n->node.loop, b->left ? LEAVE_MS : 0, leave_timer, b);
}

int npf_leave(npf_t *n, const char *target, void (*fn)(void *arg), void *arg)
{
    const npf_ldev *d = npf_local_dev(&n->lc, target, 0);
    npf_leave_t *b = leave_new(1);
    if (!b)
        return -1;
    if (d)
        leave_add(b, d);
    leave_go(n, b, fn, arg);
    return 0;
}

int npf_leave_ms(npf_t *n)
{
    npf_leave_t *b;
    int64_t now = npf_mono_ms(), ms = 0;
    for (b = n->leaves; b; b = b->next)
        if (b->until - now > ms)
            ms = b->until - now;
    return n->leaves ? (int)(ms > 0 ? ms : 1) : 0;
}

void npf_leave_free(npf_t *n)
{
    while (n->leaves) {
        npf_leave_t *b = n->leaves;
        n->leaves = b->next;
        if (n->loop)
            npf_timer_cancel(n->loop, b->t);
        npf_wipe_free(b, sizeof *b + (size_t)b->cap * sizeof b->to[0]);
    }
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

void npf_user_wipe(npf_t *n, void (*fn)(void *arg), void *arg)
{
    npf_leave_t *b = leave_new(n->lc.ndev);
    npf_peer *p;
    int i, gone = 0;
    /* a configuration's peer in the run: its record is nobody's */
    for (p = n->peers ? npf_peers_first(n->peers) : NULL; p; p = npf_peer_next(p))
        if (npf_peer_conf(p))
            npf_peer_set_conf(p, 1);
    for (i = 0; b && i < n->lc.ndev; i++)
        if (!n->lc.dev[i].conf)
            leave_add(b, &n->lc.dev[i]);
    peers_out(n);
    for (i = n->lc.ndev - 1; i >= 0; i--)
        if (!n->lc.dev[i].conf && npf_local_drop(&n->lc, n->lc.dev[i].target) == 0)
            gone++;
    n->lc.account = 0;
    n->lc.account_login[0] = 0;
    save(n);
    if (gone)
        npf_log("the account's peers are removed here (%d record(s))", gone);
    npf_emit(n, "user_data", "{}");
    if (b)
        leave_go(n, b, fn, arg);
    else if (fn)
        fn(arg);                            /* (no memory: nobody is told) */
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
            npf_user_wipe(n, NULL, NULL);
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
    if (n->lc.account && d && n->node.online && !d->owner_reset_pending && !n->logging_out
        && n->node.owner != n->lc.account) {
        npf_log("this device is no longer account %llu's: its peers go", (unsigned long long)n->lc.account);
        npf_user_wipe(n, NULL, NULL);
        return;
    }
    peers_out(n);
}
