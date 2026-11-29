/* libnpf: the node configured in a session by its owner and admins
 * (security.md D25; signaling.md "隧道内控制消息" admin_*): the list of who
 * may call it shown, people removed from it, share codes made and revoked,
 * resources published and removed, the node's own peers and their -L
 * forwards (remote-peers.md).
 * Only a session of the owner's account or of an admin (an account's row;
 * machine to machine, a key's), and only as remote_admin allows (on;
 * members: no resources, no peers; off: nothing). Who may remove whom:
 * device-account.md 2.7 (npf_callee_remove_refused). The owner, roles, the
 * password, hosted trust and the other settings stay local. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"
#include "npf/peers.h"
#include "npf/resources.h"
#include "npf/text.h"
#include "../node/msgs.h"

#define ADMIN_PAGE 100                      /* members in one admin_get reply */

enum { RA_ON, RA_MEMBERS, RA_OFF };         /* remote_admin's values */

static npf_t *of_node(npf_node *node)
{
    return (npf_t *)(void *)((char *)node - offsetof(npf_t, node));
}

/* npf_pub_put / npf_pub_remove's result as the reply's error (NULL: done;
 * not saved yet is done, as for the local command) */
static const char *res_err(int rc)
{
    return rc == NPF_OK || rc == NPF_ESAVE ? NULL : rc == NPF_EINVAL || rc == NPF_ETOOBIG ? "bad_request"
         : rc == NPF_EREADONLY ? "forbidden" : rc == NPF_ENOENT ? "not_found" : rc == NPF_EBUSY ? "rate_limited"
         : "internal_error";
}

/* What the device's state answers a request (callee.h) is said as it is:
 * a change that takes (a row or a code removed, a smaller scope, an earlier
 * expiry) is in force though its write failed (-2): done, ok, the log says
 * it waits; one that gives and could not be written did not happen: an
 * error */
static const char *unsaved(int rc)
{
    return rc == -2 ? " (in force, not written yet)" : "";
}

/* a scope's JSON tokens (the reply's budget: a control message parses into 4096) */
static int scope_toks(const npf_scope *s)
{
    int i, t = s ? 2 : 0;
    for (i = 0; s && i < s->n; i++)
        t += s->g[i].ncan < 0 ? 1 : 5 + s->g[i].ncan;
    return t;
}

#define REPLY_TOKS 3600                     /* tokens of an admin_get reply at most (CTRL_TOKENS 4096) */
#define REPLY_ROOM 2048                     /* bytes left free in it */

/* a code's fields (admin_get's shares, admin_share_new's reply) */
static void share_out(npf_out *o, const npf_share *v)
{
    npf_out_kstr(o, "locator", v->id);
    npf_out_kint(o, "uses", v->uses);
    npf_out_kint(o, "expires", v->expires);
    if (v->scope) {
        npf_out_jkey(o, "resources");
        npf_scope_json(o, v->scope, 0);
    }
    if (v->temp)
        npf_out_kbool(o, "temp", 1);
    if (v->label[0])
        npf_out_kstr(o, "label", v->label);
    if (v->member_ttl)
        npf_out_kint(o, "member_ttl_s", v->member_ttl);
}

/* the share codes, then a page of members from offset: up to 100, fewer
 * when their scopes would not fit the control message (the next page
 * starts after the last one given) */
static void members(npf_callee *d, npf_call *c, int64_t offset, npf_out *o)
{
    const npf_paired *mine = NULL;
    int i, toks = 0, as = npf_callee_as(d, c, &mine);
    char a[24];
    npf_out_kstr(o, "role", as == NPF_AS_OWNER ? "owner" : "admin");
    snprintf(a, sizeof a, "%llu", (unsigned long long)d->owner);
    if (d->owner) {                         /* who owns it: not a row, never removed in a session */
        npf_out_kstr(o, "owner", a);
        if (d->owner_login[0])
            npf_out_kstr(o, "owner_login", d->owner_login);
    }
    /* an admin may bind it to its account (bind_approve): a device nobody
     * logs in on, with no owner yet */
    npf_out_kbool(o, "bindable", !d->by_login && !d->owner);
    npf_out_jkey(o, "shares");              /* never their secrets */
    npf_out_jarr(o);
    for (i = 0; i < d->nshares; i++)
        if (d->shares[i].expires > (int64_t)time(NULL) && d->shares[i].uses > 0 && d->shares[i].fails < 5) {
            npf_out_jobj(o);
            share_out(o, &d->shares[i]);
            npf_out_jend(o);
            toks += 16 + scope_toks(d->shares[i].scope);
        }
    npf_out_jend(o);
    npf_out_kint(o, "total", d->npaired);
    npf_out_jkey(o, "members");
    npf_out_jarr(o);
    for (i = (int)offset; i < d->npaired && i < offset + ADMIN_PAGE; i++) {
        const npf_paired *p = &d->paired[i];
        int admin = npf_callee_row_admin(p);
        toks += 20 + scope_toks(p->scope);
        if (i > offset && (toks > REPLY_TOKS
                           || (o->max && o->len + REPLY_ROOM + 512 * (1 + (p->scope ? p->scope->n : 0)) > o->max)))
            break;                          /* the rest on the next page */
        npf_out_jobj(o);
        npf_out_kint(o, "id", p->id);
        if (p->account) {
            snprintf(a, sizeof a, "%llu", (unsigned long long)p->account);
            npf_out_kstr(o, "account", a);
            if (p->login[0])
                npf_out_kstr(o, "login", p->login);
        } else {
            npf_out_kb64(o, "key", p->pub, 32); /* a configured peer (machine to machine) */
        }
        npf_out_kint(o, "since", p->added);
        npf_out_kstr(o, "role", admin ? "admin" : "member");
        npf_out_kbool(o, "self", p == mine);
        /* may this session remove it (device-account.md 2.7) */
        npf_out_kbool(o, "removable", !npf_callee_remove_refused(d, c, p->id));
        if (p->label[0])
            npf_out_kstr(o, "label", p->label);
        if (!admin && p->until)
            npf_out_kint(o, "until", p->until);
        if (!admin && p->scope) {
            npf_out_jkey(o, "resources");
            npf_scope_json(o, p->scope, 0);
        }
        npf_out_jend(o);
    }
    npf_out_jend(o);
}

static const char *share_err(int rc)
{
    return rc == -1 ? "rate_limited" : rc == -2 ? "forbidden" : rc == -3 ? "offline" : rc == -4 ? "no_owner"
         : rc == -6 ? "bad_request" : "internal_error";
}

/* a request's scope (resources: an array's token, -1 none: every resource), checked against the resources */
static int scope_arg(npf_t *n, const npf_env *e, int t, npf_scope **out, char *what, size_t cap)
{
    *out = NULL;
    if (t < 0)
        return 0;
    if (npf_scope_read(e->j, t, 0, out, what, cap) < 0 || npf_scope_check(*out, n->res, n->nres, what, cap) < 0) {
        free(*out);
        *out = NULL;
        return -1;
    }
    return 0;
}

/* admin_share_new answered when the platform gave the locator */
typedef struct later {
    npf_t  *n;
    char    call[32], id[24];
    uint8_t pub[32];                        /* the admin that asked */
} later;

npf_call *npf_admin_session_again(npf_t *n, const char *call_id, const uint8_t pub[32])
{
    npf_call *c = npf_node_call(&n->node, call_id);
    return c && npf_callee_admin_session(n->callee, c) && npf_ct_eq(npf_call_peer_pub(c), pub, 32) == 0 ? c : NULL;
}

static void share_made(void *arg, int rc, const char *code, const npf_share *v)
{
    later *l = arg;
    npf_call *c = npf_admin_session_again(l->n, l->call, l->pub);
    npf_out o = {.secret = 1};              /* the code: to this admin only, never in the log */
    char what[96] = "";
    npf_out_jobj(&o);
    if (rc == 0) {
        npf_out_kstr(&o, "code", code);
        share_out(&o, v);
        snprintf(what, sizeof what, "share code %s made (%lld uses)%s", v->id, (long long)v->uses,
                 c ? "" : ", revoked: that admin's session ended first");
        if (!c)
            npf_callee_share_del(l->n->callee, v->id);  /* nobody has it */
    }
    npf_callee_admin_log(l->n->callee, l->pub, "admin_share_new", rc ? share_err(rc) : NULL, what);
    npf_out_jend(&o);
    if (c)
        npf_call_ctl_reply_to(c, "admin_share_new", l->id, rc ? "error" : "ok", rc ? share_err(rc) : NULL,
                              o.failed ? NULL : o.p);
    npf_out_free(&o);
    free(l);
}

#ifndef NPF_NO_PEERS
/* ---- the node's own peers and forwards (remote-peers.md) ---- */

#define REMOTE_PEERS 8                      /* peers remote admins added, at most */
#define REMOTE_FWDS  8                      /* forwards they added, per peer */

/* who added p: an admin's fingerprint, "" here */
static const char *peer_by(npf_t *n, const npf_peer *p)
{
    npf_ldev *d = npf_peer_tag(p) == NPF_PERSIST ? npf_local_dev(&n->lc, npf_peer_name(p), 0) : NULL;
    return d ? d->by : "";
}

static void hostport(char *buf, size_t cap, const char *host, int port)
{
    int v6 = strchr(host, ':') != NULL;
    snprintf(buf, cap, "%s%s%s:%d", v6 ? "[" : "", host, v6 ? "]" : "", port);
}

#define PEER_ROOM 400                       /* bytes of a peer in the reply, and of each of its forwards */
#define FWD_ROOM  350

static void peers_ls(npf_t *n, npf_out *o)
{
    npf_peer *p;
    char buf[300];
    int i, more = 0, toks = 8;
    npf_out_jkey(o, "peers");
    npf_out_jarr(o);
    for (p = npf_peers_first(n->peers); p; p = npf_peer_next(p)) {
        if (npf_peer_tag(p) == NPF_PLATFORM)
            continue;                       /* a hosted client's mappings: the account's, not the node's */
        toks += 21 + 17 * npf_peer_nfwd(p);
        if (toks > REPLY_TOKS || (o->max && o->len + PEER_ROOM + FWD_ROOM * (size_t)npf_peer_nfwd(p) > o->max)) {
            more = 1;                       /* the rest would not fit in the control message */
            break;
        }
        npf_out_jobj(o);
        npf_out_kint(o, "id", npf_peer_id(p));
        npf_out_kstr(o, "target", npf_peer_name(p));
        npf_out_kstr(o, "name", npf_peer_label(p));
        npf_out_kstr(o, "remote_name", npf_peer_remote_name(p));
        npf_out_kbool(o, "connected", npf_peer_state(p, NULL, NULL) == NPF_PEER_CONNECTED);
        npf_out_kstr(o, "state", npf_peer_status(p, buf, sizeof buf));
        npf_out_kstr(o, "role", npf_peer_role(p));
        npf_out_kbool(o, "saved", npf_peer_tag(p) == NPF_PERSIST);
        npf_out_kstr(o, "by", peer_by(n, p));
        npf_out_jkey(o, "forwards");
        npf_out_jarr(o);
        for (i = 0; i < npf_peer_nfwd(p); i++) {
            npf_fwd_state st;
            if (npf_peer_forward_state(p, i, &st) < 0)
                continue;
            npf_out_jobj(o);
            npf_out_kint(o, "id", npf_peer_forward_id(p, i));
            npf_out_kstr(o, "spec", st.spec);
            if (st.opt == 'L') {
                hostport(buf, sizeof buf, st.bind, st.lport ? st.lport : st.port);
                npf_out_kstr(o, "listen", buf);
                hostport(buf, sizeof buf, st.host, st.hostport);
                npf_out_kstr(o, "target", buf);
                npf_out_kbool(o, "udp", st.udp);
            }
            npf_out_kbool(o, "up", st.state == NPF_FWD_UP);
            npf_out_kstr(o, "state", st.text);
            npf_out_kstr(o, "by", st.by);
            npf_out_jend(o);
        }
        npf_out_jend(o);
        npf_out_jend(o);
    }
    npf_out_jend(o);
    npf_out_kbool(o, "more", more);
}

static const char *peer_add(npf_t *n, const uint8_t pub[32], const m_admin_peer_add *m, npf_out *o, char *what,
                            size_t cap)
{
    char t[24], err[200];
    npf_peer_opt po;
    npf_ldev *d;
    npf_peer *p;
    uint32_t id = 0;
    int k, nby = 0, rc, had;
    snprintf(t, sizeof t, "%lld", (long long)m->number);
    if (!npf_number_parse(t) || (n->has_number && n->number == (uint64_t)m->number)) {
        snprintf(what, cap, "%s: not another device's number", t);
        return "bad_request";
    }
    if ((p = npf_peers_find(n->peers, t))) {
        npf_out_kint(o, "id", npf_peer_id(p));
        npf_out_kbool(o, "existing", 1);
        snprintf(what, cap, "peer %s: one already", t);
        return NULL;
    }
    /* a share code only: a password would put an admin of that device here */
    if (m->share[0] && npf_share_parse(m->share, NULL, NULL) != 0) {
        snprintf(what, cap, "peer %s: not a share code", t);
        return "bad_request";
    }
    d = npf_local_dev(&n->lc, t, 0);
    if (!m->share[0] && !(d && d->has_key)) {   /* paired here before: that pairing (remote-peers.md 4.2) */
        snprintf(what, cap, "peer %s: the node has not paired with it: its share code is needed", t);
        return "need_share";
    }
    for (k = 0; k < n->lc.ndev; k++)
        nby += n->lc.dev[k].save && n->lc.dev[k].by[0];
    if (nby >= REMOTE_PEERS) {
        snprintf(what, cap, "peer %s: %d added remotely already", t, nby);
        return "limit";
    }
    /* who added it, in its record before the peer is made: its first call
     * is this node's own already (machine to machine: remote-peers.md 10),
     * never one with the identity of the account logged in here (peers.c) */
    had = d != NULL;
    if ((!had && n->lc.ndev >= NPF_PEERS_SAVED_MAX) || !(d = npf_local_dev(&n->lc, t, 1))) {
        snprintf(what, cap, "peer %s: local.json holds as many peers as it may", t);
        return "limit";
    }
    snprintf(d->by, sizeof d->by, "%016llx", (unsigned long long)npf_fp(pub));
    d->added = (int64_t)time(NULL);
    npf_peer_opt_init(&po);
    po.target = NPF_TARGET_NUMBER;
    po.number = (uint64_t)m->number;
    po.password = m->share[0] ? m->share : NULL;
    po.flags = NPF_PERSIST;
    po.name = m->name[0] ? m->name : NULL;
    rc = npf_peer_create(n, &po, &id, err, sizeof err);
    if (rc != NPF_OK && rc != NPF_ESAVE) {
        if (!had)
            npf_local_drop(&n->lc, t);      /* (nothing of it stays) */
        else if ((d = npf_local_dev(&n->lc, t, 0)))
            d->by[0] = 0, d->added = 0;
        snprintf(what, cap, "peer %s: %s", t, err);
        return rc == NPF_EINVAL || rc == NPF_EEXIST ? "bad_request" : rc == NPF_EBUSY ? "limit"
             : rc == NPF_EUNAVAIL ? "unsupported_type" : rc == NPF_EACCOUNT ? "need_account" : "internal_error";
    }
    saved_rc(n);
    npf_out_kint(o, "id", id);
    npf_out_kbool(o, "existing", 0);
    snprintf(what, cap, "peer %s added%s", t, m->share[0] ? " with a share code" : " (paired before)");
    return NULL;
}

/* host:port is one of the services (tcp) the peer published, as last heard */
static int published(const npf_peer *p, const char *host, uint16_t port)
{
    const char *json = npf_peer_resources(p);
    npf_res *r = NULL;
    char err[96], h[64];
    int k, c = json ? npf_res_text(json, &r, err, sizeof err) : 0, yes = 0;
    uint16_t rp;
    for (k = 0; k < c && !yes; k++)
        yes = strcmp(r[k].type, "tcp") == 0 && npf_hostport(r[k].target, h, sizeof h, &rp) == 0 && rp == port
              && strcmp(h, host) == 0;
    free(r);
    return yes;
}

static const char *fwd_add(npf_t *n, const uint8_t pub[32], const m_admin_fwd_add *m, npf_out *o, char *what,
                           size_t cap)
{
    npf_peer *p = peer_of(n, (uint32_t)m->id);
    char host[256], err[200], by[17], buf[300];
    npf_forward_opt fo;
    npf_forward_info fi;
    uint32_t fid = 0;
    uint16_t port;
    int i, nby = 0, rc;
    if (!p)
        return "not_found";
    if (npf_hostport(m->target, host, sizeof host, &port) < 0 || !port || (m->port && m->port < 1024)) {
        snprintf(what, cap, "bad target or port (1024-65535)");
        return "bad_request";
    }
    if (npf_peer_tag(p) != NPF_PERSIST) {
        snprintf(what, cap, "%s: not a saved peer", npf_peer_name(p));
        return "forbidden";
    }
    if (!published(p, host, port)) {
        snprintf(what, cap, "%s: %s is not a service it published", npf_peer_name(p), m->target);
        return "forbidden";
    }
    for (i = 0; i < npf_peer_nfwd(p); i++) {
        npf_fwd_state st;
        nby += npf_peer_forward_state(p, i, &st) == 0 && st.by[0];
    }
    if (nby >= REMOTE_FWDS) {
        snprintf(what, cap, "%s: %d forwards added remotely already", npf_peer_name(p), nby);
        return "limit";
    }
    npf_forward_opt_init(&fo);
    fo.kind = NPF_FWD_LOCAL;
    fo.listen.host = m->lan ? "*" : "127.0.0.1";    /* every address: LAN connections only (by) */
    fo.listen.port = (uint16_t)m->port;
    fo.target.host = host;
    fo.target.port = port;
    fo.flags = NPF_PERSIST;
    rc = npf_forward_create(n, npf_peer_id(p), &fo, &fid, err, sizeof err);
    if (rc != NPF_OK && rc != NPF_ESAVE) {
        snprintf(what, cap, "%s: %s", npf_peer_name(p), err);
        return rc == NPF_EFAIL ? "in_use" : rc == NPF_EBUSY ? "limit" : rc == NPF_EINVAL ? "bad_request"
             : "internal_error";
    }
    snprintf(by, sizeof by, "%016llx", (unsigned long long)npf_fp(pub));
    if (npf_peers_fwd_find(n->peers, (int)fid, &i) == p) {
        npf_peer_forward_set_by(p, i, by, (int64_t)time(NULL));
        npf_ops_record(n, p, 1, NULL);
    }
    npf_out_kint(o, "id", fid);
    if (npf_forward_get(n, fid, &fi) == NPF_OK) {
        hostport(buf, sizeof buf, fi.listen_host, fi.listen_port);
        npf_out_kstr(o, "listen", buf);     /* port 0: not listening yet (no session) */
    }
    snprintf(what, cap, "forward %u added: %s %s:%d -> %s %s", (unsigned)fid, m->lan ? "LAN" : "local", fo.listen.host,
             (int)fo.listen.port, npf_peer_name(p), m->target);
    return NULL;
}

/* admin_peer_*, admin_fwd_*: remote_admin on only; a refusal's reason in its message */
static const char *peer_req(npf_t *n, const uint8_t pub[32], const npf_env *e, const void *msg, npf_out *o, char *what,
                            size_t cap)
{
    const m_admin_id *m = msg;
    npf_peer *p;
    const char *res;
    int i;
    if (!n->peers || no_saved_objects(n)) {
        snprintf(what, cap, "no saved peers here");
        return "unsupported_type";
    }
    if (strcmp(e->type, "admin_peer_ls") == 0) {
        peers_ls(n, o);
        snprintf(what, cap, "the peers");
        return NULL;
    }
    if (strcmp(e->type, "admin_peer_add") == 0)
        return peer_add(n, pub, msg, o, what, cap);
    if (strcmp(e->type, "admin_fwd_add") == 0)
        return fwd_add(n, pub, msg, o, what, cap);
    if (strcmp(e->type, "admin_fwd_del") == 0) {
        npf_fwd_state st;
        if (!(p = npf_peers_fwd_find(n->peers, (int)m->id, &i)) || npf_peer_forward_state(p, i, &st) < 0)
            return "not_found";
        snprintf(what, cap, "forward %lld was added on the node: removed there only", (long long)m->id);
        if (!st.by[0])
            return "forbidden";
        npf_forward_remove(n, (uint32_t)m->id);
        snprintf(what, cap, "forward %lld removed: %s", (long long)m->id, st.spec);
        return NULL;
    }
    if (!(p = peer_of(n, (uint32_t)m->id)) || npf_peer_tag(p) == NPF_PLATFORM)
        return "not_found";
    if (strcmp(e->type, "admin_peer_res") == 0) {
        if (!(res = npf_peer_resources(p)))
            return "offline";               /* never heard */
        npf_out_jkey(o, "resources");
        npf_out_jraw(o, res);
        npf_out_kbool(o, "connected", npf_peer_state(p, NULL, NULL) == NPF_PEER_CONNECTED);
        snprintf(what, cap, "the resources of %s", npf_peer_name(p));
        return NULL;
    }
    snprintf(what, cap, "peer %s was added on the node: removed there only", npf_peer_name(p));    /* admin_peer_del */
    if (!peer_by(n, p)[0])
        return "forbidden";
    snprintf(what, cap, "peer %s removed", npf_peer_name(p));
    npf_peer_remove(n, (uint32_t)m->id);
    return NULL;
}

static const char *peer_op(npf_t *n, const uint8_t pub[32], const npf_env *e, const void *msg, npf_out *o, char *what,
                           size_t cap)
{
    const char *err = peer_req(n, pub, e, msg, o, what, cap);
    if (err && *what)
        npf_out_kstr(o, "message", what);
    return err;
}
#endif

/* the members' requests: unpair, share codes; LATER: the reply comes later */
static const char LATER[] = "";

static const char *member_op(npf_t *n, npf_call *c, const npf_env *e, const uint8_t pub[32], const void *msg,
                             char *what, size_t cap)
{
    npf_callee *d = n->callee;
    const m_admin_id *k = msg;
    const npf_paired *p;
    const char *no;
    char who[48];
    later *l;
    int rc;
    if (strcmp(e->type, "admin_share_new") == 0) {
        const m_admin_share_new *m = msg;
        npf_share v;
        memset(&v, 0, sizeof v);
        if (scope_arg(n, e, m->resources, &v.scope, what, cap) < 0)
            return "bad_request";
        if (npf_callee_share_by(d, c, &v) < 0) {    /* (an admin's session has one: checked before) */
            free(v.scope);
            return "forbidden";
        }
        v.uses = m->uses;
        v.temp = m->temp;
        v.member_ttl = m->member_ttl_s;
        snprintf(v.label, sizeof v.label, "%s", m->label);
        if (!(l = calloc(1, sizeof *l))) {
            free(v.scope);
            return "internal_error";
        }
        *l = (later){.n = n};
        memcpy(l->pub, pub, 32);
        snprintf(l->call, sizeof l->call, "%s", npf_call_id(c));
        snprintf(l->id, sizeof l->id, "%s", e->id);
        if ((rc = npf_callee_share_new(d, &v, m->ttl_s, share_made, l)) < 0) {
            free(l);
            if (rc == -6)
                snprintf(what, cap, "member_ttl_s: up to a year, not with temp");
        }
        return rc < 0 ? share_err(rc) : LATER;
    }
    if (strcmp(e->type, "admin_member_set") == 0 || strcmp(e->type, "admin_label") == 0) {
        const m_admin_member_set *m = msg;
        const m_admin_label *lb = msg;
        int label = e->type[6] == 'l';
        int64_t now = (int64_t)time(NULL);
        npf_scope *sc = NULL;
        uint32_t id = (uint32_t)(label ? lb->id : m->id);
        if (!label && (m->until > now + NPF_MEMBER_TTL || (m->until > 0 && m->until <= now))) {
            snprintf(what, cap, "until: later than now, within a year (0: never)");
            return "bad_request";
        }
        if (!label && scope_arg(n, e, m->resources, &sc, what, cap) < 0)
            return "bad_request";
        rc = label ? npf_callee_member_set(d, id, NULL, 0, -1, lb->label)
                   : npf_callee_member_set(d, id, sc, m->resources >= 0, m->until, NULL);
        snprintf(what, cap, "row %u: %s%s", (unsigned)id, rc == -1 ? "not there" : rc == -3 ? "an admin: no scope or expiry"
                 : rc == -4 ? "the state file would be too big" : rc == -5 ? "not changed: the state cannot be written"
                 : label ? "label set" : "scope or expiry set", unsaved(rc));
        return rc == -1 ? "not_found" : rc == -3 ? "forbidden" : rc == -4 ? "bad_request"
               : rc == -5 ? "internal_error" : NULL;
    }
    if (strcmp(e->type, "admin_share_del") == 0) {
        const m_admin_share_del *m = msg;
        rc = npf_callee_share_del(d, m->locator);
        snprintf(what, cap, "share code %s %s%s", m->locator, rc != -1 ? "revoked" : "unknown", unsaved(rc));
        return rc != -1 ? NULL : "not_found";
    }
    /* admin_unpair: a person off the list, its sessions end (the recheck).
     * The owner removes an admin or a member, an admin a member or itself;
     * a configured peer goes on the device itself only */
    if ((p = npf_callee_row(d, (uint32_t)k->id)) && p->account)
        snprintf(who, sizeof who, "account %llu (row %u)", (unsigned long long)p->account, (unsigned)p->id);
    else
        snprintf(who, sizeof who, "row %u", (unsigned)k->id);
    if ((no = npf_callee_remove_refused(d, c, (uint32_t)k->id))) {
        snprintf(what, cap, "%s: %s", who, strcmp(no, "not_found") == 0 ? "not there"
                 : !p->account ? "a configured peer: removed on the device itself only"
                 : "an admin: only the owner, itself, or the device itself removes it");
        return no;
    }
    rc = npf_callee_unpair(d, (uint32_t)k->id);
    snprintf(what, cap, "%s %s%s", rc != -1 ? "removed" : "not there:", who, unsaved(rc));
    return rc != -1 ? NULL : "not_found";
}

static const char *admin_op(npf_t *n, npf_call *c, const npf_env *e, npf_out *o, char *what, size_t cap)
{
    npf_callee *d = n->callee;
    const uint8_t *pub = npf_call_peer_pub(c);
    int mode = (int)npf_conf_int(&n->conf, "remote_admin"), rc;
    union {
        m_admin_get g; m_admin_share_new sn; m_admin_share_del sd; m_admin_res_put p; m_admin_res_del r;
        m_admin_id id; m_admin_peer_add pa; m_admin_fwd_add fa; m_admin_member_set ms; m_admin_label lb;
    } u;
    static const struct { const char *type; const npf_msgdesc *md; int peers; } reqs[] = {
        {"admin_get", &m_admin_get_d, 0}, {"admin_unpair", &m_admin_id_d, 0},
        {"admin_share_new", &m_admin_share_new_d, 0}, {"admin_share_del", &m_admin_share_del_d, 0},
        {"admin_member_set", &m_admin_member_set_d, 0}, {"admin_label", &m_admin_label_d, 0},
        {"admin_res_put", &m_admin_res_put_d, 0}, {"admin_res_del", &m_admin_res_del_d, 0},
#ifndef NPF_NO_PEERS
        {"admin_peer_ls", &m_admin_get_d, 1}, {"admin_peer_add", &m_admin_peer_add_d, 1},
        {"admin_peer_del", &m_admin_id_d, 1}, {"admin_peer_res", &m_admin_id_d, 1},
        {"admin_fwd_add", &m_admin_fwd_add_d, 1}, {"admin_fwd_del", &m_admin_id_d, 1},
#endif
    };
    const npf_msgdesc *md = NULL;
    int peers = 0;
    char err[200];
    npf_res r;
    size_t i;
    npf_out_jobj(o);
    for (i = 0; i < sizeof reqs / sizeof reqs[0]; i++)
        if (strcmp(e->type, reqs[i].type) == 0) {
            md = reqs[i].md;
            peers = reqs[i].peers;
        }
    if (!md)
        return "unsupported_type";
    if (npf_msg_parse(md, e->j, e->data, &u, what, cap) < 0)
        return "bad_request";
    npf_callee_refresh(d);
    /* someone on the list only: never a direct session or a hosted client */
    if (npf_callee_as(d, c, NULL) == NPF_AS_NONE || mode == RA_OFF || d->damaged) {
        snprintf(what, cap, "%s", mode == RA_OFF ? "remote_admin off" : d->damaged ? "the state is damaged"
                                                                                   : "not a session of the list");
        return "forbidden";
    }
    if (!npf_callee_admin_session(d, c)) {
        if (md == &m_admin_get_d && !peers) {
            npf_out_kstr(o, "role", "member");  /* members do not see each other */
            snprintf(what, cap, "a member: its role");
            return NULL;
        }
        snprintf(what, cap, "not an admin");
        return "forbidden";
    }
    if (md == &m_admin_get_d && !peers) {
        members(d, c, u.g.offset, o);
        snprintf(what, cap, "the members from %lld", (long long)u.g.offset);
        return NULL;
    }
    if (md != &m_admin_res_put_d && md != &m_admin_res_del_d && !peers) {
        const char *why = member_op(n, c, e, pub, &u, what, cap);
        if (why && why != LATER && *what)
            npf_out_kstr(o, "message", what);
        return why;
    }
    if (mode == RA_MEMBERS) {
        snprintf(what, cap, "remote_admin members");
        return "forbidden";
    }
#ifndef NPF_NO_PEERS
    if (peers)
        return peer_op(n, pub, e, &u, o, what, cap);
#endif
    if (md == &m_admin_res_put_d) {
        if (npf_res_obj(e->j, u.p.resource, &r, err, sizeof err) == 0) {
            r.persist = !no_saved_objects(n);
            rc = npf_pub_put(n, &r, err, sizeof err);
        } else {
            rc = NPF_EINVAL;
        }
    } else {
        rc = npf_pub_remove(n, u.r.name, err, sizeof err);
    }
    if (res_err(rc)) {
        npf_out_kstr(o, "message", err);
        snprintf(what, cap, "%s", err);
        return res_err(rc);
    }
    snprintf(what, cap, "resource %s %s", md == &m_admin_res_put_d ? r.name : u.r.name,
             md == &m_admin_res_put_d ? "published" : "deleted");
    return NULL;
}

/* each request, done or refused, one line in the log with the caller's
 * fingerprint (security.md 8.6); admin_share_new's when the code comes */
const char *npf_admin_do(npf_t *n, npf_call *c, const npf_env *e, npf_out *o)
{
    char what[768] = "";
    const char *err = admin_op(n, c, e, o, what, sizeof what);
    if (err != LATER)
        npf_callee_admin_log(n->callee, npf_call_peer_pub(c), e->type, err, what);
    return err;
}

void npf_admin_control(npf_node *node, npf_call *c, const npf_json *j, void *arg)
{
    npf_out o = {.max = NPF_CTRL_JSON_MAX - 256, .secret = 1};      /* a share code */
    const char *err;
    m_env e;
    if (node_env(j, &e) < 0)
        return;
    if (strncmp(e.type, "admin_", 6) != 0) {
        npf_callee_control(node, c, j, arg);
        return;
    }
    err = npf_admin_do(of_node(node), c, &e, &o);
    npf_out_jend(&o);
    if (err != LATER)
        npf_call_ctl_reply(c, e.type, j, err ? "error" : "ok", err, o.failed ? NULL : o.p);
    npf_out_free(&o);
}
