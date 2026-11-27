/* Calls: the session's transport, from the keys on (call_internal.h's
 * second half). The AnLiu connection (its callbacks, timer and drain, the
 * conv table, its carriers: UDP or the WS relay), the tunnel's callbacks
 * (npf_tunnel_io) and the control messages in it, the media and UDP
 * forward adapters, the caller key shares and the tunnel made for a
 * session, its end and free, and what the library asks of it: sublinks, UDP
 * flows, application data, media (data-channel.md, security.md 9.5). */
#define _GNU_SOURCE
#include "npf/sys.h"
#include <stdio.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include "call_internal.h"

#define NPF_TAG_TUNNEL     1
#define ANL_MTU            1200
#define ANL_MSG_MAX        (NPF_DATA_HDR + NPF_FRAME_MAX)   /* the largest message on either stream (a data message) */

/* a data message waiting for the stream (callee, data-channel.md 4) */
typedef struct dmsg {
    struct dmsg *next;
    size_t       len;
    uint8_t      d[];
} dmsg;

/* a caller key's share of the node's tunnel limits: its sessions here
 * together get half the node's sublinks and receive window, so one visitor
 * leaves room for the others; the entry is reused once no session holds it
 * and nothing is counted in it */
typedef struct npf_key_share {
    uint8_t pub[32];
    int     calls;
    npf_tunnel_shared sh;
} npf_key_share;

static void call_dpend_free(npf_call *c)
{
    while (c->dpend) {
        dmsg *m = c->dpend;
        c->dpend = m->next;
        free(m);
    }
    c->dpend_tail = &c->dpend;
    c->dpend_bytes = 0;
}
/* ---- AnLiu ---- */
/* AnLiu's datagrams go where the path manager says (path.h) */
static int anl_out(char *buf, int len, anl_t *w, void *user)
{
    (void)w;
    pm_send(&((npf_call *)user)->pm, (const uint8_t *)buf, (size_t)len);
    return 0;
}

/* the accept callback: AnLiu allows only the stream getters and
 * anl_stream_set_user from here (anliu.h), so what needs more waits for the
 * end of the input (anl_drain: the data that waited for the data stream;
 * the UDP stream's frame age comes from the last srtt seen) */
static int anl_accept(anl_t *w, anl_stream_t *s, anl_stream_opt *opt, void *user)
{
    npf_call *c = user;
    (void)w;
    /* the caller's UDP stream (udpfwd.h) */
    if (anl_stream_tag(s) == NPF_TAG_UDP) {
        npf_udpf *u = c->caller ? NULL : call_udp_of(c);
        return u ? npf_udpf_accept(u, s, opt, c->anl_srtt) : -1;
    }
    /* a media stream of the peer (libnpf, media.h) */
    if ((anl_stream_tag(s) & ~NPF_MEDIA_TAG_RDK) >= NPF_TAG_MEDIA) {
        npf_media *m = call_media_of(c);
        return m ? npf_media_accept(m, s, opt) : -1;
    }
    /* the callee takes the caller's data stream (data-channel.md 4): one,
     * reliable, messages; both send on it */
    if (c->caller || c->stream || anl_stream_tag(s) != NPF_TAG_TUNNEL || opt->mode != ANL_RELIABLE || opt->stream)
        return -1;
    if (opt->rcv_wnd > NPF_ANL_DATA_WND) {  /* what it would make this end hold (media.h) */
        npf_logw("call %s: the peer's data stream refused: receive window %d > %d", c->call_id_s, opt->rcv_wnd,
                 NPF_ANL_DATA_WND);
        return -1;
    }
    c->stream = s;                          /* what waited for it goes after the input (dpend_send) */
    return 0;
}

static void anl_kick(void *arg)        /* (also the media's and UDP forwarding's kick) */
{
    npf_call *c = arg;
    if (!c->flush_pending) {
        c->flush_pending = 1;
        call_at(c, npf_mono_ms());
    }
}

static void anl_schedule(npf_call *c)
{
    call_at(c, tr_due(c, npf_mono_ms()));
}

/* the callee's data messages that waited for the data stream, now that it
 * is here (in order: tun_write_data queues behind them until then) */
static void dpend_send(npf_call *c)
{
    const dmsg *m;
    if (!c->stream || !c->dpend)
        return;
    for (m = c->dpend; m; m = m->next)
        anl_stream_send(c->stream, (const char *)m->d, (int)m->len);
    call_dpend_free(c);
    anl_kick(c);
}

/* control units: AnLiu's default stream 0 (strict priority over the data) */
static int tun_write_ctrl(void *arg, const uint8_t *buf, size_t len)
{
    npf_call *c = arg;
    c->tx_bytes += len;
    if (!c->anl || anl_stream_send(anl_default_stream(c->anl), (const char *)buf, (int)len) < 0)
        return -1;
    anl_kick(c);
    return 0;
}

/* data messages: the data stream. The callee may have something to send
 * before the caller's stream reached it (its STREAM_OPEN is retried when
 * lost): that waits here, the tunnel sees it as backlog */
static int tun_write_data(void *arg, const uint8_t *msg, size_t len)
{
    npf_call *c = arg;
    c->tx_bytes += len;
    if ((!c->stream || c->dpend) && !c->caller && c->anl) {
        dmsg *m = malloc(sizeof *m + len);
        if (!m)
            return -1;
        m->next = NULL;
        m->len = len;
        memcpy(m->d, msg, len);
        if (!c->dpend_tail)
            c->dpend_tail = &c->dpend;
        *c->dpend_tail = m;
        c->dpend_tail = &m->next;
        c->dpend_bytes += len;
        return 0;
    }
    if (!c->stream || anl_stream_send(c->stream, (const char *)msg, (int)len) < 0)
        return -1;
    anl_kick(c);
    return 0;
}

static size_t tun_backlog(void *arg)
{
    npf_call *c = arg;
    return (c->stream ? (size_t)anl_stream_waitsnd(c->stream) * ANL_MTU : 0) + c->dpend_bytes;
}

/* where the forwards pause (data-channel.md 6): on AnLiu four
 * bandwidth-delay products of the path (BBR's bottleneck bandwidth, the
 * minimum RTT: queueing does not inflate it), 256 KiB .. 4 MiB, 1 MiB before
 * the first estimate. Four: AnLiu's window is already ~2 BDP and reads resume
 * at half, so with two its queue ran dry, the samples were app-limited and
 * the estimate (and the pause) stayed low (-35 % at 20 Mbit/s); with four the
 * throughput is that of a fixed 4 MiB on a long fat path (~3x 1 MiB at
 * 200 ms / 100 Mbit/s) and of 1 MiB elsewhere, and an interactive sublink
 * behind a bulk one waits less than with 1 MiB except on long slow paths
 * (all sublinks share the data stream; tests/bench/anlws/npf-backlog.sh).
 * The same on the WS relay (AnLiu over TCP there): the backlog counts what
 * is in flight, so a fixed 1 MiB held a 40 ms path to ~10 MB/s (the old
 * record layer counted only what was not yet in TCP's queue) */
#define BACKLOG_MIN   (256 * 1024)
#define BACKLOG_MAX   (4 * 1024 * 1024)
static size_t tun_backlog_max(void *arg)
{
    npf_call *c = arg;
    anl_stats st;
    uint64_t v;
    if (!c->anl || anl_get_stats(c->anl, &st) < 0 || !st.bw_estimate || !st.min_rtt)
        return NPF_TUNNEL_BACKLOG;
    v = 4 * (uint64_t)st.bw_estimate * st.min_rtt / 1000;
    return v < BACKLOG_MIN ? BACKLOG_MIN : v > BACKLOG_MAX ? BACKLOG_MAX : (size_t)v;
}

/* both hellos: the peer's came (ours went before): UP (call_set_state) */
static void tun_ready(void *arg)
{
    npf_call *c = arg;
    /* (a pairing for the account is paired once the device took account_key: the API layer says) */
    if (c->caller && c->auth == AUTH_PAKE && !c->ident_shown && c->n->hooks.on_paired)
        c->n->hooks.on_paired(c->n, c->number, c->peer_pub, c->n->hook_arg);
    if (!call_over(c))
        call_set_state(c, CS_UP, NULL);
}

/* our hello, once the session has a path (sent into nothing it would sit
 * out an RTO): the callee's first, the caller's without waiting for it
 * (data-channel.md 8). A caller whose peer the handshake authenticated
 * (npf_tunnel_open_early) is established with its own: its requests go
 * while the callee's hello is on its way. The time limit waits for that
 * (call_set_state). A first pairing's caller answers the callee's hello
 * (the tunnel does): before it the callee may not have the keys yet
 * (message 3 goes with the signaling), and AnLiu would send ours again
 * only after its first RTO, holding up all that follows */
void call_hello(npf_call *c)
{
    if (!c->tun || call_over(c) || (c->caller && c->auth == AUTH_PAKE))
        return;
    npf_tunnel_start(c->tun);
    if (c->caller && !call_over(c) && c->tun && npf_tunnel_is_ready(c->tun))
        call_set_state(c, CS_HALF, NULL);
}

/* Only ids emitted by ctl_request match a pending request. atoi accepted
 * arbitrary prefixes / suffixes and overflowing numbers from the peer. */
static int ctl_id(const char *s)
{
    int id = 0;
    if (*s++ != 'c' || *s < '1' || *s > '9')
        return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9' || id > (INT_MAX - (*s - '0')) / 10)
            return -1;
        id = id * 10 + (*s - '0');
    }
    return id;
}

/* grant_update{grant}: a hosted client's new target list (signaling.md
 * "隧道内控制消息"): the same caller key and account, issued later */
static void grant_update(npf_call *c, const m_grant_update *m, const npf_json *j)
{
    npf_node *n = c->n;
    npf_grant gr;
    uint64_t acct = 0;
    if (c->auth != AUTH_GRANT || !c->hosted_grant || !n->callee || !n->callee->grant_check
        || n->callee->grant_check(n, c, m->grant, (size_t)m->grant_len, c->peer_pub, &acct, &gr, n->callee_arg) < 0
        || gr.kind != NPF_GRANT_HOSTED || acct != c->grant_account || gr.issued < c->grant_issued) {
        npf_call_ctl_reply(c, "grant_update", j, "error", "forbidden", NULL);
        return;
    }
    if (gr.tlen == c->tlen && (!gr.tlen || memcmp(gr.targets, c->targets, gr.tlen) == 0)) {
        c->grant_issued = gr.issued;    /* the same list (again: no allocation, no log line each time) */
    } else if (call_set_targets(c, &gr) < 0) {
        npf_call_ctl_reply(c, "grant_update", j, "error", "internal_error", NULL);
        return;
    } else {
        npf_log("call %s: platform public mapping: target list updated", c->call_id_s);
    }
    npf_call_ctl_reply(c, "grant_update", j, "ok", NULL, NULL);
}

/* a session waiting for the account's key (npf_call_hold): account_key
 * reaches the callee, any other request is refused (device-account.md 0.5) */
static void key_wait_control(npf_call *c, const m_env *e, const npf_json *j)
{
    if (strcmp(e->type, "account_key") == 0 && c->n->callee && c->n->callee->control)
        c->n->callee->control(c->n, c, j, c->n->callee_arg);
    else if (e->id[0])
        npf_call_ctl_reply(c, e->type, j, "error", "forbidden", NULL);
}

/* a control message: its table's struct to its handler (refused: a
 * request answered bad_request), a reply to its request's callback. What
 * the peer gets wrong is logged at the debug level only (it could fill the
 * log otherwise) */
void call_control(void *arg, const npf_json *j)
{
    npf_call *c = arg;
    m_env e;
    union { m_close cl; m_listen_id li; m_grant_update gu; } u;     /* the messages this reads */
    const npf_msgdesc *d = NULL;
    char err[96];
    int i;
    if (npf_msg_parse(&m_env_d, j, 0, &e, err, sizeof err) < 0) {
        npf_logd("call %s: a control message refused (%s)", c->call_id_s, err);
        return;
    }
    e.j = j;
    if (e.reply_to[0]) {
        int id = ctl_id(e.reply_to);
        for (i = 0; i < NPF_CALL_CTL_MAX; i++) {
            if (c->ctl[i].fn && c->ctl[i].id == id) {
                npf_ctl_fn fn = c->ctl[i].fn;
                c->ctl[i].fn = NULL;
                fn(c, &e, strcmp(e.status, "ok") == 0, c->ctl[i].arg);
                return;
            }
        }
        return;
    }
    if (c->pend && strcmp(e.type, "close") != 0) {
        key_wait_control(c, &e, j);
        return;
    }
    d = strcmp(e.type, "close") == 0 ? &m_close_d : strcmp(e.type, "reverse_closed") == 0 ? &m_listen_id_d
        : strcmp(e.type, "grant_update") == 0 ? &m_grant_update_d : NULL;
    if (d && npf_msg_parse(d, j, e.data, &u, err, sizeof err) < 0) {
        npf_logd("call %s: %s refused (%s)", c->call_id_s, e.type, err);
        if (e.id[0])
            npf_call_ctl_reply(c, e.type, j, "error", "bad_request", NULL);
    } else if (d == &m_close_d) {
        const char *r = u.cl.reason[0] ? u.cl.reason : "closed";
        npf_log("call %s: peer closed the session (%s)", c->call_id_s, r);
        call_close(c, r, CALL_END_PEER);        /* the record names the peer (call_end peer) */
    } else if (!c->caller && (strcmp(e.type, "reverse_listen") == 0 || strcmp(e.type, "reverse_close") == 0)) {
        call_reverse_request(c, &e);
    } else if (c->caller && d == &m_listen_id_d) {
        call_rev_drop(c, (uint32_t)u.li.listen_id);
    } else if (!c->caller && d == &m_grant_update_d) {
        grant_update(c, &u.gu, j);
    } else if (c->caller && strcmp(e.type, "resources") == 0) {
        if (c->n->hooks.on_resources)
            c->n->hooks.on_resources(c->n, c, j, e.data, c->n->hook_arg);
    } else if (!c->caller && strncmp(e.type, "svc_", 4) == 0 && c->n->hooks.on_service) {
        c->n->hooks.on_service(c->n, c, &e, c->n->hook_arg);     /* services (data-channel.md 14) */
    } else if (!c->caller && c->n->callee && c->n->callee->control) {
        c->n->callee->control(c->n, c, j, c->n->callee_arg);    /* requests for the program (bind_approve ...) */
    } else if (e.id[0]) {
        npf_call_ctl_reply(c, e.type, j, "error", "unsupported_type", NULL);
    }
    if (d)
        npf_msg_wipe(d, &u);
}

/* the requests still awaiting a reply get none (the session ended, or its
 * tunnel was replaced): each callback once, with j NULL and ok 0 */
void call_ctl_fail_all(npf_call *c)
{
    int i;
    for (i = 0; i < NPF_CALL_CTL_MAX; i++)
        if (c->ctl[i].fn) {
            npf_ctl_fn fn = c->ctl[i].fn;
            c->ctl[i].fn = NULL;
            fn(c, NULL, 0, c->ctl[i].arg);
        }
}

static int ctl_send(npf_call *c, const char *type, const char *id_key, const char *id,
                    const char *status, const char *error, const char *data_json)
{
    npf_out w = {.max = NPF_CTRL_JSON_MAX};
    int r;
    if (!c->tun)
        return -1;
    npf_out_jobj(&w);
    npf_out_kint(&w, "v", 1);
    npf_out_kstr(&w, "type", type);
    if (id_key)
        npf_out_kstr(&w, id_key, id);
    if (status)
        npf_out_kstr(&w, "status", status);
    if (error)
        npf_out_kstr(&w, "error", error);
    npf_out_jkey(&w, "data");
    npf_out_jraw(&w, data_json ? data_json : "{}");
    npf_out_jend(&w);
    r = w.failed ? -1 : npf_tunnel_control(c->tun, w.p, w.len);
    npf_out_free(&w);
    return r;
}

/* the tunnel of a call not over, once both hellos made it ready; else NULL */
static npf_tunnel *tun_up(const npf_call *c)
{
    return !call_over(c) && c->tun && npf_tunnel_is_ready(c->tun) ? c->tun : NULL;
}

int npf_call_ctl_request(npf_call *c, const char *type, const char *data_json, npf_ctl_fn fn, void *arg)
{
    char id[24];
    int i, k, seq;
    if (!fn || !tun_up(c))
        return -1;
    for (i = 0; i < NPF_CALL_CTL_MAX && c->ctl[i].fn; i++)
        ;
    if (i == NPF_CALL_CTL_MAX)
        return -1;
    do {
        c->ctl_seq = c->ctl_seq == INT_MAX ? 1 : c->ctl_seq + 1;
        for (k = 0; k < NPF_CALL_CTL_MAX; k++)
            if (c->ctl[k].fn && c->ctl[k].id == c->ctl_seq)
                break;
    } while (k != NPF_CALL_CTL_MAX);
    seq = c->ctl_seq;
    snprintf(id, sizeof id, "c%d", seq);
    c->ctl[i].id = seq;
    c->ctl[i].fn = fn;
    c->ctl[i].arg = arg;
    if (ctl_send(c, type, "id", id, NULL, NULL, data_json) < 0) {
        if (c->ctl[i].id == seq)
            c->ctl[i].fn = NULL;
        return -1;
    }
    return 0;
}

void npf_call_ctl_forget(npf_call *c, npf_ctl_fn fn, void *arg)
{
    int i;
    for (i = 0; i < NPF_CALL_CTL_MAX; i++)
        if (c->ctl[i].fn == fn && c->ctl[i].arg == arg)
            c->ctl[i].fn = NULL;
}

int npf_call_ctl_event(npf_call *c, const char *type, const char *data_json)
{
    return tun_up(c) ? ctl_send(c, type, NULL, NULL, NULL, NULL, data_json) : -1;
}

int npf_call_ctl_reply(npf_call *c, const char *type, const npf_json *req, const char *status, const char *error,
                       const char *data_json)
{
    char id[24];
    if (npf_json_get_str(req, 0, "id", id, sizeof id) <= 0)
        return -1;
    return npf_call_ctl_reply_to(c, type, id, status, error, data_json);
}

int npf_call_ctl_reply_to(npf_call *c, const char *type, const char *id, const char *status, const char *error,
                          const char *data_json)
{
    return ctl_send(c, type, "reply_to", id, status, error, data_json);
}

/* the peer told (call_close, the call CLOSED already), out at once: the
 * relay connection goes with the call */
void tr_close(npf_call *c, const char *reason)
{
    char d[64];
    if (!c->tun || !npf_tunnel_is_ready(c->tun))
        return;
    snprintf(d, sizeof d, "{\"reason\":\"%s\"}", reason);
    ctl_send(c, "close", NULL, NULL, NULL, NULL, d);
    if (c->anl) {
        anl_update(c->anl, (uint32_t)npf_mono_ms());
        anl_flush(c->anl);
    }
    if (call_has_ws(c) && c->pw.wsr)
        npf_wsr_flush(c->pw.wsr);
}
/* the target policy of this session's tunnel: a callee's, the published
 * resources; a caller's, none (its -R reaches what it registered, 7.1) */
struct npf_policy *call_policy(npf_call *c)
{
    if (c->caller)
        return NULL;
    return c->own ? c->own : c->policy ? c->policy : c->n->callee ? c->n->callee->policy : NULL;
}

int npf_call_policy_update(npf_call *c)
{
    npf_policy *p;
    if (c->caller || (!c->pend && !c->n->hooks.session_policy))
        return 0;
    if (!(p = c->own ? c->own : calloc(1, sizeof *p)))
        return -1;
    if (c->pend) {                          /* waiting for the account's key: it reaches nothing */
        npf_policy_clear(p);
        c->own = p;
    } else if (c->n->hooks.session_policy(c->n, c, p, c->n->hook_arg))
        c->own = p;
    else {
        free(p);
        c->own = NULL;
    }
    if (c->tun)
        npf_tunnel_set_policy(c->tun, call_policy(c));
    if (c->udp)
        npf_udpf_set_policy(c->udp, call_policy(c));
    return 0;
}
static void tun_broken(void *arg, const char *why)
{
    npf_call *c = arg;
    npf_log("call %s: tunnel %s", c->call_id_s, why);
    npf_call_end(c, "error");
}
static void anl_drain_with(npf_call *c, char *buf, size_t cap)
{
    anl_stream_t *rd[64];                   /* every stream at once (8: the rest waited for the next datagram) */
    int n, i;
    unsigned gen = npf_media_gen(c->media);
    n = anl_readable(c->anl, rd, 64);
    for (i = 0; i < n && i < 64; i++) {
        int ctrl;
        if (npf_media_gen(c->media) != gen) {
            /* an application's callback closed a stream (npf_media_close,
             * npf_channel_close): rd may hold its released handle. The list
             * again (from the start: what was read has nothing left); each
             * stream closes once, so this ends */
            gen = npf_media_gen(c->media);
            n = anl_readable(c->anl, rd, 64);
            i = -1;
            continue;
        }
        ctrl = rd[i] == anl_default_stream(c->anl);
        if (!ctrl && rd[i] != c->stream) {
            if (npf_udpf_is_stream(c->udp, rd[i])) {
                npf_udpf_drain(c->udp, rd[i]);
                if (call_over(c))
                    return;
            } else if (npf_media_is_stream(c->media, rd[i])) {
                if (npf_media_drain(c->media, rd[i]) < 0 || call_over(c))
                    return;
            } else if (anl_stream_peeksize(rd[i]) == ANL_ECLOSED) {
                anl_stream_close(rd[i]);
            }
            continue;
        }
        for (;;) {
            int r = anl_stream_recv(rd[i], buf, cap);   /* data stream: one message */
            if (r > 0) {
                c->rx_bytes += (uint64_t)r;
                if (!c->tun)
                    continue;
                if (ctrl ? npf_tunnel_input_ctrl(c->tun, (uint8_t *)buf, (size_t)r) < 0
                         : npf_tunnel_input_data(c->tun, (uint8_t *)buf, (size_t)r) < 0)
                    return;
                if (call_over(c))               /* the peer's close: nothing more goes to the tunnel */
                    return;
                continue;
            }
            if (r == ANL_ECLOSED && rd[i] == c->stream) {
                npf_log("call %s: tunnel stream closed", c->call_id_s);
                npf_call_end(c, "closed");
                return;
            }
            if (r == ANL_EBUFSIZE) {        /* larger than any message of the protocol: it would never be read */
                npf_logw("call %s: a message of the peer's over %d bytes: the session ends", c->call_id_s, (int)cap);
                npf_call_end(c, "error");
                return;
            }
            break;
        }
    }
    if (c->tun)
        npf_tunnel_kick(c->tun);
}

static void anl_drain(npf_call *c)
{
    char *buf;
    if (!c->anl)
        return;
    dpend_send(c);
    if (c->media && npf_media_poll(c->media) < 0)  /* the peer's new streams taken or not, channels' room */
        return;
    if (!(buf = npf_scratch(ANL_MSG_MAX)))     /* kept by the thread between uses (sys.h): no larger than needed */
        return;
    anl_drain_with(c, buf, ANL_MSG_MAX);
    npf_scratch_done(buf);
}

/* datagrams that named this session's conv and failed authentication: a
 * datagram of another session sharing the conv now and then (two sessions'
 * convs collide one time in 2^32 per pair), else forged or replayed ones.
 * The conv goes in the clear (masked): someone on the path can send them,
 * and each costs a decryption; they never touch the session (no reply, no
 * state: AnLiu SECURITY_AUDIT.md 3). Told at most once a minute. */
#define AUTH_FAIL_WARN     100
#define AUTH_FAIL_EVERY_MS 60000

static void auth_fail_check(npf_call *c)
{
    anl_stats st;
    int64_t now = npf_mono_ms();
    if (!c->anl || anl_get_stats(c->anl, &st) < 0)
        return;
    c->anl_srtt = (int)st.srtt;             /* for the accept callback (anl_accept) */
    if (st.rx_auth_fail < c->auth_fail_seen + AUTH_FAIL_WARN
        || (c->auth_fail_at && now - c->auth_fail_at < AUTH_FAIL_EVERY_MS))
        return;
    npf_logw("call %s: %llu datagram(s) with this session's conv failed authentication (forged or replayed: dropped)",
             c->call_id_s, (unsigned long long)(st.rx_auth_fail - c->auth_fail_seen));
    c->auth_fail_seen = st.rx_auth_fail;
    c->auth_fail_at = now;
}

/* the session's part of the call's tick (call_tick): AnLiu's timers, the
 * flush a send asked for, what came in */
void tr_tick(npf_call *c, int64_t now)
{
    anl_update(c->anl, (uint32_t)now);
    if (c->flush_pending) {
        c->flush_pending = 0;
        anl_flush(c->anl);
    }
    if (anl_state(c->anl) < 0) {
        npf_logw("call %s: connection dead", c->call_id_s);
        npf_call_end(c, "transport_lost");
        return;
    }
    auth_fail_check(c);
    anl_drain(c);
}

int64_t tr_due(const npf_call *c, int64_t now)
{
    uint32_t n32 = (uint32_t)now;
    int32_t d;
    if (!c->anl)
        return INT64_MAX;
    d = c->flush_pending ? 0 : (int32_t)(anl_check(c->anl, n32) - n32);
    return now + (d > 0 ? d : 0);
}

static void conv_link(npf_call *c)
{
    npf_call **slot = &c->n->conv_tab[CONV_SLOT(c->conv)];
    c->conv_next = *slot;
    *slot = c;
}

static void call_conv_unlink(npf_call *c)
{
    npf_call **pp;
    for (pp = &c->n->conv_tab[CONV_SLOT(c->conv)]; *pp; pp = &(*pp)->conv_next)
        if (*pp == c) {
            *pp = c->conv_next;
            c->conv_next = NULL;
            return;
        }
}

/* the session's transport goes (call_free), sending nothing: its tunnel,
 * UDP forwarding and media, each off the call before it is freed (the
 * sublinks' ends call back), then the AnLiu connection their streams are on */
void tr_free(npf_call *c)
{
    npf_tunnel *t = c->tun;
    npf_udpf *u = c->udp;
    npf_media *m = c->media;
    anl_t *a;
    c->tun = NULL;
    c->udp = NULL;
    c->media = NULL;
    npf_udpf_free(u);
    npf_media_free(m);
    npf_tunnel_free(t);
    if (c->kshare)
        c->kshare->calls--;                 /* its counts went with the tunnel (or go when it does) */
    if ((a = c->anl)) {
        call_conv_unlink(c);
        c->anl = NULL;
        anl_release(a);                     /* releases the stream handles too */
    }
    call_dpend_free(c);
}

/* one datagram for this call's connection; 0 when it was authentic. The
 * timer moves only when AnLiu wants to be called sooner (call_at) */
int call_anl_feed(npf_call *c, const uint8_t *buf, size_t len)
{
    int r;
    int64_t now = npf_mono_ms();
    if (!c->anl || len > 65535)             /* no datagram is longer (AnLiu's sizes are int) */
        return -1;
    anl_update(c->anl, (uint32_t)now);
    r = anl_input(c->anl, (const char *)buf, (int)len);
    if (r < 0)
        return r;
    c->pm.peer_rx = now;                    /* the peer's, whatever the path */
    anl_drain(c);
    if (c->pm.peer_silent && !call_over(c))
        call_peer_watch(c, now, 0);         /* back: the platform told at once */
    if (!call_over(c))
        anl_schedule(c);
    return 0;
}

/* ---- libnpf media streams (media.h) ---- */

static int m_open(void *arg, uint32_t id, int svc, int tag)
{
    npf_call *c = arg;
    return !c->pend && c->n->hooks.on_media_open && c->n->hooks.on_media_open(c->n, c, id, svc, tag, c->n->hook_arg);
}

static void m_frame(void *arg, uint32_t id, const uint8_t *buf, size_t len, uint32_t fno, int flags, uint32_t lost)
{
    npf_call *c = arg;
    c->rx_bytes += len;
    if (c->n->hooks.on_media_frame)
        c->n->hooks.on_media_frame(c->n, c, id, buf, len, fno, flags, lost, c->n->hook_arg);
}

static void m_closed(void *arg, uint32_t id)
{
    npf_call *c = arg;
    if (c->n->hooks.on_media_closed)
        c->n->hooks.on_media_closed(c->n, c, id, c->n->hook_arg);
}

static int m_ended(void *arg)
{
    return call_over(arg);
}

static int m_chan_open(void *arg, uint32_t id, int svc, int tag)
{
    npf_call *c = arg;
    return !c->pend && c->n->hooks.on_chan_open && c->n->hooks.on_chan_open(c->n, c, id, svc, tag, c->n->hook_arg);
}

static void m_chan_data(void *arg, uint32_t id, const uint8_t *buf, size_t len)
{
    npf_call *c = arg;
    c->rx_bytes += len;
    if (c->n->hooks.on_chan_data)
        c->n->hooks.on_chan_data(c->n, c, id, buf, len, c->n->hook_arg);
}

static void m_chan_writable(void *arg, uint32_t id)
{
    npf_call *c = arg;
    if (c->n->hooks.on_chan_writable)
        c->n->hooks.on_chan_writable(c->n, c, id, c->n->hook_arg);
}

static void m_svc_end(void *arg, int svc)
{
    npf_call *c = arg;
    if (c->n->hooks.on_svc_end)
        c->n->hooks.on_svc_end(c->n, c, svc, c->n->hook_arg);
}

static const npf_media_io media_io = {anl_kick, m_open, m_frame, m_closed, m_ended,
                                      m_chan_open, m_chan_data, m_chan_writable, m_svc_end};

/* the session's media streams, made on first use */
npf_media *call_media_of(npf_call *c)
{
    if (!c->media && !call_over(c) && c->tun && c->anl)
        c->media = npf_media_new(c->anl, !c->caller, &media_io, c);
    return c->media;
}

/* ---- UDP forwards (udpfwd.h) ---- */

static int u_unit(void *arg, const uint8_t *buf, size_t len)
{
    npf_call *c = arg;
    return c->tun ? npf_tunnel_unit_send(c->tun, NPF_CU_UDP, buf, len) : -1;
}

/* a hosted client (a public mapping) has no UDP flows (data-channel.md 15) */
static int u_allowed(void *arg)
{
    return !((npf_call *)arg)->hosted_grant;
}

static const char *u_rev(void *arg, uint32_t lid, uint16_t *port)
{
    const struct rev_map *r = call_rev_target(arg, 1, lid, NULL, 0);
    return r ? (*port = r->port, r->host) : NULL;
}

static const npf_udpf_io udp_io = {u_unit, anl_kick, u_allowed, u_rev};

npf_udpf *call_udp_of(npf_call *c)
{
    if (!c->udp && !call_over(c) && c->tun && c->anl) {
        c->udp = npf_udpf_new(c->n->loop, c->anl, c->caller, call_policy(c), &udp_io, c, (int)c->n->th.udp_idle_ms);
        if (c->udp)
            npf_udpf_set_shared(c->udp, &c->n->tun_shared, c->kshare ? &c->kshare->sh : NULL);
    }
    return c->udp;
}

static void tun_unit(void *arg, int type, const uint8_t *buf, size_t len)
{
    npf_call *c = arg;
    if (type == NPF_CU_UDP) {
        npf_udpf *u = call_udp_of(c);
        if (u)
            npf_udpf_unit_input(u, buf, len);
        return;
    }
    if (type == NPF_CU_APP && !c->pend && c->n->hooks.on_app_data)
        c->n->hooks.on_app_data(c->n, c, buf, len, c->n->hook_arg);
}

/* the caller: a reverse sublink reaches what a -R registered only
 * (data-channel.md 7.1); the callee: a hosted client the targets of its
 * grant only (security.md 8.4) */
static int tun_target_ok(void *arg, const char *host, uint16_t port)
{
    npf_call *c = arg;
    npf_grant g;
    if (c->caller)
        return call_rev_target(c, 0, 0, host, port) != NULL;
    if (!c->hosted_grant)
        return 1;
    memset(&g, 0, sizeof g);
    g.targets = c->targets;
    g.tlen = c->tlen;
    if (npf_grant_target_allowed(&g, host, port))
        return 1;
    npf_logw("call %s: platform public mapping: %s:%u is not one of its targets, refused", c->call_id_s, host, port);
    return 0;
}

static void tun_sublink_done(void *arg, uint32_t id, const npf_sublink_stats *st)
{
    npf_call *c = arg;
    if (c->sub_done)
        c->sub_done(c, id, st, c->sub_arg);
}

/* the callee: what a resource with capabilities is told (the node's hook) */
static size_t tun_target_preface(void *arg, const struct sockaddr *to, uint8_t *buf, size_t cap)
{
    npf_call *c = arg;
    if (c->caller || !c->n->hooks.target_preface)
        return 0;
    return c->n->hooks.target_preface(c->n, c, to, buf, cap, c->n->hook_arg);
}

static const npf_tunnel_io tun_io = {tun_write_ctrl, tun_write_data, tun_backlog, tun_ready, call_control, tun_broken,
                                     tun_unit, tun_target_ok, tun_sublink_done, tun_backlog_max, tun_target_preface};

static npf_key_share *key_share(npf_node *n, const uint8_t pub[32])
{
    npf_key_share *e, *idle = NULL, **ns;
    int i;
    for (i = 0; i < n->nkshares; i++) {
        e = n->kshares[i];
        if (memcmp(e->pub, pub, 32) == 0)
            return e;
        if (!idle && !e->calls && !e->sh.subs && !e->sh.rx)
            idle = e;
    }
    if (!(e = idle)) {
        if (!(e = calloc(1, sizeof *e)))
            return NULL;
        if (!(ns = realloc(n->kshares, (size_t)(n->nkshares + 1) * sizeof *ns))) {
            free(e);
            return NULL;
        }
        n->kshares = ns;
        n->kshares[n->nkshares++] = e;
    }
    memset(e, 0, sizeof *e);
    memcpy(e->pub, pub, 32);
    e->sh.subs_max = n->tun_shared.subs_max / 2;
    e->sh.rx_max = n->tun_shared.rx_max / 2;
    return e;
}

void call_key_shares_free(npf_node *n)
{
    int i, k = 0;
    for (i = 0; i < n->nkshares; i++)
        if (n->kshares[i]->calls || n->kshares[i]->sh.subs || n->kshares[i]->sh.rx)
            n->kshares[k++] = n->kshares[i];    /* a tunnel still going: kept, not freed under it */
        else
            free(n->kshares[i]);
    n->nkshares = k;
    if (!k) {
        free(n->kshares);
        n->kshares = NULL;
    }
}

/* the session's tunnel (call_start_transport), NULL: no memory;
 * a callee's counts in the node's limits and its caller key's */
npf_tunnel *call_tunnel_new(npf_call *c)
{
    static const uint8_t zero[32] = {0};
    npf_tunnel *t;
    if (npf_call_policy_update(c) < 0 || !(t = npf_tunnel_new(c->n->loop, c->caller, &tun_io, c, call_policy(c))))
        return NULL;
    if (c->n->budget)
        npf_tunnel_set_budget(t, c->n->budget);   /* a hosted client: its quota */
    if (!c->caller && !c->direct && !c->kshare && memcmp(c->peer_pub, zero, 32) != 0
        && (c->kshare = key_share(c->n, c->peer_pub)))
        c->kshare->calls++;
    npf_tunnel_set_shared(t, &c->n->tun_shared, c->kshare ? &c->kshare->sh : NULL);
    if (c->caller && c->auth != AUTH_PAKE)
        npf_tunnel_open_early(t);           /* a first pairing waits for the callee's hello (call_hello) */
    return t;
}

/* the session's keys from k1 | k2 (security.md 9.5), the handshake freed, the AnLiu connection */
int call_start_transport(npf_call *c)
{
    const uint8_t *k12 = c->hs->k12;
    anl_config cfg;
    uint8_t cv[32], pk[32];
    anl_config_default(&cfg, c->caller ? ANL_ROLE_CLIENT : ANL_ROLE_SERVER);
    npf_kdf(cfg.psk, k12, 64, "npf anliu psk v1", 16);
    npf_kdf(cv, k12, 64, "npf anliu conv v1", 17);
    npf_kdf(c->nominate_key, k12, 64, "npf nominate v1", 15);
    npf_kdf(pk, k12, 64, "npf path v1", 11);
    npf_siv_derive(&c->pd.keys, pk, LABEL_PATH);
    npf_wipe(pk, sizeof pk);
    c->conv = npf_rd32(cv);
    npf_wipe(cv, sizeof cv);
    if (c->conv == 0)
        c->conv = 1;
    c->keys_ready = 1;
    call_hs_free(c);                        /* k1 | k2 with it: nothing of the handshake is needed from here on */
    cfg.mtu = ANL_MTU;
    cfg.default_rcv_wnd = NPF_ANL_CTRL_WND;
    cfg.keepalive_ms = 15000;
    /* 7 keepalives lost in a row (at 60 s 3 were enough, the 4th just on
     * time: an idle session on a lossy Wi-Fi ended now and then); a dead
     * path is the path manager's, in seconds (path_mgr.c) */
    cfg.idle_timeout_ms = 120000;
    c->anl = anl_create(c->conv, &cfg, c);
    npf_wipe(&cfg, sizeof cfg);
    if (!c->anl)
        return -1;
    conv_link(c);
    anl_setoutput(c->anl, anl_out);
    anl_set_accept(c->anl, anl_accept);
    anl_update(c->anl, (uint32_t)npf_mono_ms());
    c->tun = call_tunnel_new(c);
    if (!c->tun)
        return -1;
    if (c->caller) {
        /* one data stream, both directions: the caller opens it, the callee
         * takes it in the accept callback (its STREAM_OPEN goes at once,
         * before any data); control goes on the default stream 0 */
        anl_stream_opt opt;
        int err = 0;
        anl_stream_opt_default(&opt, ANL_RELIABLE);
        opt.rcv_wnd = NPF_ANL_DATA_WND;     /* what the callee takes (media.h) */
        opt.tag = NPF_TAG_TUNNEL;
        opt.stream = 0;                     /* messages: the data header needs no length */
        opt.prio = 2;
        c->stream = anl_stream_open(c->anl, &opt, &err);
        if (!c->stream)
            return -1;
    }
    /* hello waits for a path (sent into nothing it would sit out an RTO):
     * the direct one, the UDP relay as soon as it is ours (not bound yet:
     * the relay forwards what our key seals from an address it has not
     * bound, call_relay_setup), or the WS relay once paired */
    if (call_has_ws(c))
        call_ws_carrier(c);
    else if (c->pm.primary)
        call_hello(c);
    anl_schedule(c);
    if (c->punch_st == PN_WAIT_KEYS)
        call_punch_go(c);
    return 0;
}
/* a path became usable: direct, the relay taken (call_relay_setup) or bound */
void call_path_up(npf_call *c)
{
    if (!c->anl)
        return;
    if (c->tun && !npf_tunnel_is_ready(c->tun))
        call_hello(c);
    if (call_over(c) || !c->anl)
        return;
    anl_update(c->anl, (uint32_t)npf_mono_ms());
    anl_flush(c->anl);
    anl_schedule(c);
}

/* ---- the sessions' transport seen from outside: npf_call_info (call.c), the dump ---- */

void tr_info(const npf_call *c, npf_call_info *i)
{
    anl_stats st;
    npf_udpf_stats us;
    i->tx_bytes = c->tx_bytes;
    i->rx_bytes = c->rx_bytes;
    i->srtt_ms = -1;
    if (c->anl && anl_get_stats(c->anl, &st) == 0) {
        i->srtt_ms = (int)st.srtt;
        i->retrans = st.retrans;
    }
    i->sublinks = c->tun ? npf_tunnel_count(c->tun) : 0;
    i->streams = npf_media_count(c->media);
    npf_udpf_get_stats(c->udp, &us);
    i->udp_flows = us.flows;
    i->udp_out = us.dgrams_out;
    i->udp_in = us.dgrams_in;
    i->udp_dropped = us.dropped;
    i->udp_split = us.split;
    memcpy(i->udp_ends, us.ends + NPF_UDP_R_REFUSED, sizeof i->udp_ends);
}

void npf_node_dump(npf_node *n)
{
    const npf_call *c;
    for (c = n->calls; c; c = c->next) {
        anl_stats st;
        anl_stream_stats ss;
        fprintf(stderr, "%lld call %s caller=%d state=%d path=%s\n", (long long)npf_mono_ms(), c->call_id_s, c->caller,
                npf_call_state(c), npf_call_path(c));
        if (c->anl && anl_get_stats(c->anl, &st) == 0) {
            memset(&ss, 0, sizeof ss);
            if (c->stream)
                anl_stream_get_stats(c->stream, &ss);
            fprintf(stderr, "  anl: waitsnd=%d state=%d srtt=%u rto=%u min_rtt=%u cwnd=%u inflight=%u pace=%u bw=%u cc=%d "
                    "retrans=%u tx=%llu rx=%llu authfail=%llu stale=%llu rcv_bytes=%u t_due=%d | stream state=%d "
                    "rmt_wnd=%u backlog=%u\n",
                    c->stream ? anl_stream_waitsnd(c->stream) : -1, anl_state(c->anl), st.srtt, st.rto, st.min_rtt, st.cwnd,
                    st.inflight, st.pace_rate, st.bw_estimate, st.cc_state, st.retrans, (unsigned long long)st.tx_datagrams,
                    (unsigned long long)st.rx_datagrams, (unsigned long long)st.rx_auth_fail,
                    (unsigned long long)st.rx_stale, st.rcv_bytes, npf_timer_pending(&c->t_due), ss.state, ss.rmt_wnd,
                    ss.backlog_bytes);
        }
        npf_media_dump(c->media);
        if (c->tun)
            npf_tunnel_dump(c->tun);
    }
}

/* ---- what the library asks of a session (npf_node.h): sublinks, UDP flows, application data, media ---- */

int npf_call_ready(const npf_call *c) { return c && call_up(c) && tun_up(c); }

int npf_call_open(npf_call *c, int fd, int passthrough, const char *host, uint16_t port, uint32_t group,
                  uint32_t rate)
{
    return tun_up(c) ? npf_tunnel_open_rated(c->tun, fd, passthrough, host, port, group, rate) : -1;
}

int npf_call_open_v(npf_call *c, const npf_vend_io *v, void *varg, const char *host, uint16_t port,
                    npf_tunnel **tun)
{
    if (!npf_call_ready(c) || !c->caller)
        return -1;
    *tun = c->tun;
    return npf_tunnel_open_v(c->tun, v, varg, host, port);
}

void npf_call_on_sublink_done(npf_call *c, npf_sublink_fn fn, void *arg)
{
    c->sub_done = fn;
    c->sub_arg = arg;
}

int npf_call_group_count(const npf_call *c, uint32_t group)
{
    return c->tun ? npf_tunnel_group_count(c->tun, group) : 0;
}

int npf_call_group_reset(npf_call *c, uint32_t group, const char *why)
{
    return c->tun ? npf_tunnel_group_reset(c->tun, group, why) : 0;
}

int npf_call_sub_bytes(npf_call *c, uint32_t sid, uint64_t *in, uint64_t *out)
{
    return c->tun ? npf_tunnel_sub_bytes(c->tun, sid, in, out) : -1;
}

int npf_call_sub_reset(npf_call *c, uint32_t sid, const char *why)
{
    return c->tun ? npf_tunnel_sub_reset(c->tun, sid, why) : -1;
}

void npf_call_usage_take(npf_call *c, uint64_t *tx, uint64_t *rx)
{
    uint64_t in = 0, out = 0;
    if (c->tun)
        npf_tunnel_local_bytes(c->tun, &in, &out);
    *tx = in > c->rep_tx ? in - c->rep_tx : 0;
    *rx = out > c->rep_rx ? out - c->rep_rx : 0;
    c->rep_tx = in > c->rep_tx ? in : c->rep_tx;
    c->rep_rx = out > c->rep_rx ? out : c->rep_rx;
}

/* the caller's UDP flows (peers.c): an established session's */
static npf_udpf *caller_udp(npf_call *c)
{
    return call_up(c) && c->caller ? call_udp_of(c) : NULL;
}

int npf_call_udp_send(npf_call *c, int lfd, const struct sockaddr_storage *src, socklen_t srclen, const char *host,
                      uint16_t port, const uint8_t *buf, size_t len)
{
    npf_udpf *u = caller_udp(c);
    return u ? npf_udpf_send(u, lfd, src, srclen, host, port, buf, len) : -1;
}

int npf_call_udp_send_v(npf_call *c, void *key, void (*deliver)(void *key, const uint8_t *buf, size_t len),
                        const char *host, uint16_t port, const uint8_t *buf, size_t len)
{
    npf_udpf *u = caller_udp(c);
    return u ? npf_udpf_send_v(u, key, deliver, host, port, buf, len) : -1;
}

int npf_call_udp_flows(const npf_call *c, int lfd) { return npf_udpf_flows_fd(c->udp, lfd); }
void npf_call_udp_forget(npf_call *c, int lfd) { npf_udpf_forget_fd(c->udp, lfd); }

void npf_node_udp_forget_v(npf_node *n, const void *key)
{
    npf_call *c;
    for (c = n->calls; c; c = c->next)
        npf_udpf_forget_v(c->udp, key);
}

int npf_call_app_send(npf_call *c, const void *buf, size_t len)
{
    if (call_over(c) || !c->tun || len > NPF_CTRL_MAX)
        return -1;
    return npf_tunnel_unit_send(c->tun, NPF_CU_APP, buf, len);
}

uint32_t npf_call_media_open(npf_call *c, const npf_call_media_opt *o, int *err)
{
    npf_media *m;
    if (!call_up(c) || !(m = call_media_of(c))) {
        *err = NPF_CALL_ESTATE;
        return 0;
    }
    return npf_media_open_stream(m, o, err);
}

static int media_err(const npf_call *c)
{
    return call_over(c) ? NPF_CALL_ESTATE : !c->media ? NPF_CALL_ENOENT : 0;
}

int npf_call_media_send(npf_call *c, uint32_t media, int flags, const void *buf, size_t len, int64_t t_submit)
{
    int r = media_err(c);
    if (!r && (r = npf_media_send_frame(c->media, media, flags, buf, len, t_submit)) == 0)
        c->tx_bytes += len;
    return r;
}

int npf_call_media_get_stats(npf_call *c, uint32_t media, npf_call_media_stats *out)
{
    int r = media_err(c);
    return r ? r : npf_media_stream_stats(c->media, media, out);
}

int npf_call_media_close(npf_call *c, uint32_t media)
{
    int r = media_err(c);
    return r ? r : npf_media_close_stream(c->media, media);
}

uint32_t npf_call_chan_open(npf_call *c, const npf_call_chan_opt *o, int *err)
{
    npf_media *m;
    if (!call_up(c) || !(m = call_media_of(c))) {
        *err = NPF_CALL_ESTATE;
        return 0;
    }
    return npf_media_open_chan(m, o, err);
}

int npf_call_chan_send(npf_call *c, uint32_t chan, const void *buf, size_t len)
{
    int r = media_err(c);
    if (!r && (r = npf_media_chan_send(c->media, chan, buf, len)) == 0)
        c->tx_bytes += len;
    return r;
}

int npf_call_chan_pause(npf_call *c, uint32_t chan, int paused)
{
    int r = media_err(c);
    return r ? r : npf_media_chan_pause(c->media, chan, paused);
}

int npf_call_chan_close(npf_call *c, uint32_t chan)
{
    return npf_call_media_close(c, chan);   /* the same table (media.h) */
}

/* ---- services (media.h) ---- */

int npf_call_svc_ask(npf_call *c)
{
    npf_media *m = call_up(c) ? call_media_of(c) : NULL;
    return m ? npf_media_svc_ask(m) : NPF_CALL_ESTATE;
}

int npf_call_svc_take(npf_call *c, int svc)
{
    npf_media *m = call_up(c) ? call_media_of(c) : NULL;
    return m ? npf_media_svc_take(m, svc) : NPF_CALL_ESTATE;
}

uint32_t npf_call_svc_answer(npf_call *c, int svc, const npf_call_slot *slots, int nslots, int *err)
{
    *err = media_err(c);
    return *err ? 0 : npf_media_svc_answer(c->media, svc, slots, nslots, err);
}

int npf_call_svc_live(npf_call *c, int svc, const npf_call_slot *slots, int nslots)
{
    int r = media_err(c);
    return r ? r : npf_media_svc_live(c->media, svc, slots, nslots);
}

void npf_call_svc_end(npf_call *c, int svc)
{
    if (!media_err(c))
        npf_media_svc_end(c->media, svc);
}
