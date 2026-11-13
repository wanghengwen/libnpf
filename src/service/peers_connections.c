/* Connection admission, accounting and sublink completion. */
#define _GNU_SOURCE
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "npf/atomic.h"
#include "npf/out.h"
#include "npf/platform.h"

#include "peers_internal.h"

/* a public connection with no byte either way for this long ends; before
 * its visitor has sent a byte, sooner (a visitor holding a mapping's
 * connections without using them: every protocol's client speaks within
 * seconds) */
#define PUBLIC_IDLE_MS  (10 * 60 * 1000)
#define PUBLIC_HELLO_MS 20000
#define IDLE_CHECK_MS   5000
#define SOURCE_SHARE    16          /* a source holds at most 1/16 of a mapping's connections */
#define IP_SLOTS 1024               /* source addresses tracked at once (the least recently seen give way) */

static int g_open;                  /* public connections open in the process (npf-hosted: all its instances) */

/* ---- public connections: who, how many, how long, how much ---- */

/* an IPv4 visitor on the dual-stack listener (::ffff:a.b.c.d): as IPv4 */
static void unmap_v4(struct sockaddr_storage *ss)
{
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
    struct sockaddr_in s4;
    if (ss->ss_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr))
        return;
    memset(&s4, 0, sizeof s4);
    s4.sin_family = AF_INET;
    s4.sin_port = s6->sin6_port;
    memcpy(&s4.sin_addr, s6->sin6_addr.s6_addr + 12, 4);
    memset(ss, 0, sizeof *ss);
    memcpy(ss, &s4, sizeof s4);
}

/* the address as 16 bytes (IPv4 as v4-mapped); IPv6 by its /64: one
 * customer's network, its 2^64 addresses one source */
static void addr_key(const struct sockaddr_storage *ss, uint8_t a[16])
{
    memset(a, 0, 16);
    if (ss->ss_family == AF_INET) {
        a[10] = a[11] = 0xff;
        memcpy(a + 12, &((const struct sockaddr_in *)ss)->sin_addr, 4);
    } else if (ss->ss_family == AF_INET6) {
        memcpy(a, &((const struct sockaddr_in6 *)ss)->sin6_addr, 8);
    }
}

/* the address's entry (made when missing; the least recently seen without
 * open connections gives way), -1 when the table is full of busy ones */
static int ip_get(npf_peers *ps, const struct sockaddr_storage *from)
{
    uint8_t a[16];
    int k, free_k = -1, old_k = -1;
    int64_t now = npf_mono_ms();
    if (!ps->ips && !(ps->ips = calloc(IP_SLOTS, sizeof *ps->ips)))
        return -1;
    addr_key(from, a);
    for (k = 0; k < IP_SLOTS; k++) {
        ipent *e = &ps->ips[k];
        if (e->used && memcmp(e->a, a, 16) == 0)
            return k;
        if (!e->used && free_k < 0)
            free_k = k;
        else if (e->used && !e->conns && (old_k < 0 || e->at < ps->ips[old_k].at))
            old_k = k;
    }
    k = free_k >= 0 ? free_k : old_k;
    if (k < 0)
        return -1;
    memset(&ps->ips[k], 0, sizeof ps->ips[k]);
    memcpy(ps->ips[k].a, a, 16);
    ps->ips[k].used = 1;
    ps->ips[k].tokens = ps->lim_rate > 1 ? ps->lim_rate / 2.0 : 1;
    ps->ips[k].at = now;
    return k;
}

/* the connections of mapping fid from the source of entry ip */
static int source_conns(const npf_peers *ps, int fid, int ip)
{
    int k, n = 0;
    for (k = 0; k < ps->nconns; k++)
        n += ps->conns[k].fid == fid && ps->conns[k].ip == ip;
    return n;
}

/* NULL and the counts taken, or why it is refused */
static const char *conn_admit(pfwd *f, const struct sockaddr_storage *from, int *ip)
{
    npf_peers *ps = f->p->ps;
    int share = (ps->lim_mapping + SOURCE_SHARE - 1) / SOURCE_SHARE;     /* 0: no mapping limit */
    *ip = -1;
    if (ps->lim_mapping > 0 && f->nconns >= ps->lim_mapping)
        return "mapping_full";
    if (ps->lim_account > 0 && ps->nconns >= ps->lim_account)
        return "account_full";
    if (ps->lim_total > 0 && npf_atomic_get(&g_open) >= ps->lim_total)
        return "service_full";              /* (other threads' instances may pass it by one each) */
    if (ps->lim_address > 0 || ps->lim_rate > 0 || share > 0) {
        ipent *e;
        int64_t now = npf_mono_ms();
        if ((*ip = ip_get(ps, from)) < 0)
            return "address_full";          /* as many sources with connections as tracked: no more */
        e = &ps->ips[*ip];
        if (ps->lim_rate > 0) {
            double burst = ps->lim_rate > 1 ? ps->lim_rate / 2.0 : 1;
            e->tokens += (double)(now - e->at) * ps->lim_rate / 60000.0;
            if (e->tokens > burst)
                e->tokens = burst;
        }
        e->at = now;
        if ((ps->lim_address > 0 && e->conns >= ps->lim_address)
            || (share > 0 && source_conns(ps, f->id, *ip) >= share)) {
            *ip = -1;
            return "address_full";
        }
        if (ps->lim_rate > 0 && e->tokens < 1) {
            *ip = -1;
            return "address_rate";
        }
        if (ps->lim_rate > 0)
            e->tokens -= 1;
        e->conns++;
    }
    f->nconns++;
    npf_atomic_add(&g_open, 1);
    return NULL;
}

static uint64_t conn_add(pfwd *f, const struct sockaddr_storage *from, int ip)
{
    npf_peers *ps = f->p->ps;
    pconn *c;
    if (npf_grow(&ps->conns, &ps->capconns, (size_t)ps->nconns + 1, sizeof *ps->conns, 32) < 0) {
        f->nconns--;                        /* not recorded: nor counted (it would never be uncounted) */
        npf_atomic_add(&g_open, -1);
        if (ip >= 0)
            ps->ips[ip].conns--;
        return 0;
    }
    c = &ps->conns[ps->nconns++];
    memset(c, 0, sizeof *c);
    c->id = ++ps->conn_seq;
    c->p = f->p;
    c->fid = f->id;
    c->port = f->port;
    c->mapping = f->ext;
    c->from = *from;
    c->start = npf_node_time(ps->n);
    c->ip = ip;
    if (ps->cbs.opened)
        ps->cbs.opened(f->p, f->ext, f->port, from, ps->arg);
    return c->id;
}

/* a public connection whose visitor went away (no FIN: off line, a NAT
 * that forgot it) ends within about 4 minutes, not when the idle check
 * finds it */
static void public_keepalive(int fd)
{
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (const char *)&one, sizeof one);
#if defined(TCP_KEEPIDLE) || defined(TCP_KEEPALIVE)
    {
        int idle = 120, intvl = 30, cnt = 4;
#ifdef TCP_KEEPIDLE
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, (const char *)&idle, sizeof idle);
#else
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, (const char *)&idle, sizeof idle);  /* Darwin's name */
#endif
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, (const char *)&intvl, sizeof intvl);
        setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, (const char *)&cnt, sizeof cnt);
    }
#endif
}

uint64_t peers_public_admit(pfwd *f, int fd)
{
    npf_peers *ps = f->p->ps;
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    const char *why = "allow_from";
    char a[80];
    int ip = -1;
    uint64_t cid;
    memset(&ss, 0, sizeof ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &sl) == 0) {
        unmap_v4(&ss);
        if (f->deny && npf_policy_rules_match(f->deny, f->ndeny, (const struct sockaddr *)&ss))
            why = "deny_from";
        else if (!f->acl || npf_policy_rules_match(f->acl, f->nacl, (const struct sockaddr *)&ss))
            why = f->draining ? "quota" : conn_admit(f, &ss, &ip);     /* quota: the account's is used up */
    }
    if (why) {
        npf_sock_close(fd);
        npf_logd("%s: %s: connection from %s refused (%s)", f->p->name, f->spec, npf_addr_str(&ss, a, sizeof a), why);
        if (ps->cbs.refused)
            ps->cbs.refused(f->p, f->ext, f->port, &ss, why, 0, ps->arg);
        return 0;
    }
    if (!(cid = conn_add(f, &ss, ip))) {    /* no memory to track it: not let in untracked (limits, idle) */
        npf_sock_close(fd);
        return 0;
    }
    public_keepalive(fd);
    return cid;
}

/* a connection ends: its counts go back; reported as a connection (it had a
 * session) or as refused (why: it never got one) */
static void conn_end(npf_peers *ps, int k, const npf_sublink_stats *st, const char *why)
{
    pconn c = ps->conns[k];
    pfwd *f = peers_fwd_by_id(ps, c.fid);   /* NULL: gone (a removed peer is not listed) */
    ps->conns[k] = ps->conns[--ps->nconns];
    npf_atomic_add(&g_open, -1);
    if (f && f->nconns > 0)
        f->nconns--;
    if (c.ip >= 0 && ps->ips[c.ip].conns > 0)
        ps->ips[c.ip].conns--;
    if (why) {
        if (ps->cbs.refused)
            ps->cbs.refused(c.p, c.mapping, c.port, &c.from, why, 1, ps->arg);
    } else if (ps->cbs.conn) {
        ps->cbs.conn(c.p, c.call, c.mapping, c.port, &c.from, c.start, npf_node_time(ps->n), st, ps->arg);
    }
}

void peers_conn_gone(npf_peers *ps, uint64_t cid, const char *why)
{
    int k;
    for (k = 0; cid && k < ps->nconns; k++)
        if (ps->conns[k].id == cid) {
            conn_end(ps, k, NULL, why);
            return;
        }
}

/* a forward's connection is in its session now: counted until it ends */
static void sub_add(npf_peers *ps, npf_call *c, uint32_t sid, int fid)
{
    pfwd *f;
    if (npf_grow(&ps->subs, &ps->capsubs, (size_t)ps->nsubs + 1, sizeof *ps->subs, 32) < 0)
        return;
    ps->subs[ps->nsubs].call = c;
    ps->subs[ps->nsubs].sid = sid;
    ps->subs[ps->nsubs].fid = fid;
    ps->nsubs++;
    if ((f = peers_fwd_by_id(ps, fid)))
        f->open++;
}

/* the forward's connection k is no longer counted: its forward, NULL gone */
static pfwd *sub_drop(npf_peers *ps, int k)
{
    pfwd *f = peers_fwd_by_id(ps, ps->subs[k].fid);
    ps->subs[k] = ps->subs[--ps->nsubs];
    if (f && f->open > 0)
        f->open--;
    return f;
}

/* a session's sublink opened here ended: a forward's connection (refused by
 * the peer's policy: counted, npf_forward_get), a public one's */
static void conn_sublink_done(npf_call *c, uint32_t sid, const npf_sublink_stats *st, void *arg)
{
    npf_peers *ps = arg;
    int k;
    for (k = 0; k < ps->nsubs; k++)
        if (ps->subs[k].call == c && ps->subs[k].sid == sid) {
            pfwd *f = sub_drop(ps, k);
            if (f && st && st->end && strcmp(st->end, "target_refused") == 0) {
                f->nrefused++;
                if (f->socks)
                    snprintf(f->refused_why, sizeof f->refused_why, "a target not published by the peer");
                else
                    snprintf(f->refused_why, sizeof f->refused_why, "%.24s:%d not published by the peer", f->host,
                             f->hostport);
            }
            break;
        }
    for (k = 0; k < ps->nconns; k++)
        if (ps->conns[k].call == c && ps->conns[k].sid == sid) {
            conn_end(ps, k, st, NULL);
            return;
        }
}

/* the session ended: its connections are no longer counted */
void peers_subs_call_gone(npf_peers *ps, npf_call *c)
{
    int k;
    for (k = 0; k < ps->nsubs;)
        if (ps->subs[k].call == c)
            sub_drop(ps, k);
        else
            k++;
}

/* the open public connections whose bytes did not move for PUBLIC_IDLE_MS,
 * or PUBLIC_HELLO_MS while nothing came from the visitor, end */
static void idle_check(npf_loop *loop, void *arg)
{
    npf_peers *ps = arg;
    struct { npf_call *call; uint32_t sid; } idle[64];
    int64_t now = npf_mono_ms();
    int k, n = 0, open = 0;
    ps->t_idle = NULL;
    for (k = 0; k < ps->nconns; k++) {
        pconn *c = &ps->conns[k];
        uint64_t in, out;
        if (!c->call || npf_call_sub_bytes(c->call, c->sid, &in, &out) < 0)
            continue;
        open++;
        if (in + out != c->bytes) {
            c->bytes = in + out;
            c->active = now;
        } else if (now - c->active >= (in ? PUBLIC_IDLE_MS : PUBLIC_HELLO_MS) && n < (int)(sizeof idle / sizeof *idle)) {
            idle[n].call = c->call;
            idle[n].sid = c->sid;
            n++;
        }
    }
    /* apart: a reset ends the connection here, its entry moves (conn_end) */
    for (k = 0; k < n; k++)
        npf_call_sub_reset(idle[k].call, idle[k].sid, "idle");
    if (n)
        npf_log("public ports: %d idle connection(s) ended (nothing from the visitor for %d s, or no data for %d min)",
                n, PUBLIC_HELLO_MS / 1000, PUBLIC_IDLE_MS / 60000);
    if (open)
        ps->t_idle = npf_timer_add(loop, IDLE_CHECK_MS, idle_check, ps);
}

/* into the session (fd is its now) */
void peers_conn_open(pfwd *f, int fd, uint64_t cid)
{
    npf_peer *p = f->p;
    int sid = -1, k;
    if (p->call)
        sid = npf_call_open(p->call, fd, f->socks, f->host, (uint16_t)f->hostport, f->pub ? (uint32_t)f->id : 0,
                                  f->rate);
    if (sid < 0) {
        /* no session, one whose transport is not ready, or one that carries
         * as many connections as the other side takes (NPF_MAX_SUBLINKS):
         * full only when it was ready to take one */
        int full = npf_call_ready(p->call);
        npf_sock_close(fd);
        if (cid)
            npf_logd("%s: connection to %s:%d refused (%s)", p->name, f->bind, f->port,
                     full ? "session full" : p->call ? "session not ready" : "no session");
        else
            npf_logw("%s: %s, connection to %s:%d refused", p->name,
                     full ? "the session carries all it can" : p->call ? "the session's transport is not ready" : "no session",
                     f->bind, f->port);
        peers_conn_gone(p->ps, cid, full ? "session_full" : "no_session");
        return;
    }
    sub_add(p->ps, p->call, (uint32_t)sid, f->id);   /* (a TCP listener's: not UDP, not a module's kind) */
    npf_call_on_sublink_done(p->call, conn_sublink_done, p->ps);
    for (k = 0; cid && k < p->ps->nconns; k++)
        if (p->ps->conns[k].id == cid) {
            p->ps->conns[k].call = p->call;
            p->ps->conns[k].sid = (uint32_t)sid;
            p->ps->conns[k].active = npf_mono_ms();     /* (the idle check's start) */
            if (!p->ps->t_idle)
                p->ps->t_idle = npf_timer_add(p->ps->n->loop, IDLE_CHECK_MS, idle_check, p->ps);
            break;
        }
}

void npf_peers_public_json(npf_peers *ps, int close, npf_out *o)
{
    npf_peer *p;
    int k, first = 1;
    if (close && !ps->closing) {
        ps->closing = 1;
        npf_log("public ports: closing (stopping), %d connection(s) open", ps->nconns);
    }
    npf_out_printf(o, "{\"open\":%d,\"closing\":%s,\"mappings\":[", ps->nconns, ps->closing ? "true" : "false");
    for (p = ps->list; p; p = p->next)
        for (k = 0; k < p->nfwd; k++) {
            pfwd *f = p->fwds[k];
            if (!f->used || !f->pub)
                continue;
            if (ps->closing && (f->fd >= 0 || f->st == FS_RETRY)) {
                peers_fwd_stop(f);
                npf_log("%s: %s: closed (stopping)", p->name, f->spec);
            }
            npf_out_printf(o, "%s{\"mapping_id\":\"%llu\",\"port\":%d,\"listening\":%s,\"conns\":%d}", first ? "" : ",",
                           (unsigned long long)f->ext, f->port, f->fd >= 0 ? "true" : "false", f->nconns);
            first = 0;
        }
    npf_out_printf(o, "]}");
}

void npf_peers_set_limits(npf_peers *ps, int per_mapping, int per_address, int per_address_minute, int per_account,
                          int total)
{
    ps->lim_mapping = per_mapping > 0 ? per_mapping : 0;
    ps->lim_address = per_address > 0 ? per_address : 0;
    ps->lim_rate = per_address_minute > 0 ? per_address_minute : 0;
    ps->lim_account = per_account > 0 ? per_account : 0;
    ps->lim_total = total > 0 ? total : 0;
}

void peers_conns_free(npf_peers *ps)
{
    npf_atomic_add(&g_open, -ps->nconns);  /* the instance goes with connections open: the process's count back */
    free(ps->conns);
    free(ps->ips);
}
