/* The relays the platform may put this node's sessions on, and how far each
 * is (signaling.md "relays", data-channel.md "RELAY_PROBE"): the table of
 * welcome's "relays" and the event of that name (relay servers of every
 * region, and the signaling servers' own relays), each one's round trip
 * measured from the main socket, reported with relay_report. The platform
 * puts a session of two nodes that both reported on the relay with the
 * smallest sum.
 *
 *   RELAY_PROBE      rand(4) | tag(12) | ChaCha20(header | padding)   type 12, 64-95 bytes
 *   RELAY_PROBE_ACK            tag(12) | ChaCha20(header | padding)   type 13, 40 .. request - 4
 *
 * npf/bind.h's packet under the relay's probe key of the day (the table's
 * pkey, label NPF-RPROBE-1); the answer has the request's txid, which says
 * here which probe it was and when it went: no state per probe.
 *
 * A round: three probes 100 ms apart to each entry's first address, all
 * entries at once, a second to wait for each; entries that stayed silent
 * get two to each of their other addresses (the same machine's other
 * ports). An entry's round trip is the smallest of the round; silent for
 * two rounds in a row, it is out of the report. No round while the NAT is
 * probed or a punching round runs (a probe takes a new mapping on a NAT
 * that allocates by port, and spoils the prediction): it starts, or what
 * it had not finished is measured again, when they are over. */
#include <stdlib.h>
#include <string.h>

#include "npf/bind.h"
#include "npf/crypto.h"
#include "npf/json.h"
#include "npf/log.h"
#include "npf/platform.h"

#include "home.h"
#include "node_internal.h"

#define RS_MAX          32
#define RS_ADDRS        4
#define RS_LABEL        "NPF-RPROBE-1"
#define RS_PROBE        12
#define RS_PROBE_ACK    13
#define RS_REQ_MIN      64
#define RS_REQ_MAX      95
#define RS_ACK_MIN      (NPF_SIV_TAG_SIZE + NPF_PKT_HDR_SIZE + 8)
#define RS_ACK_MAX      (RS_REQ_MAX - 4)

#define RS_GAP_MS       100     /* between an entry's probes */
#define RS_WAIT_MS      1000    /* for a probe's answer */
#define RS_EVERY_MS     (30 * 60 * 1000)    /* a round of all, +- RS_JITTER_MS */
#define RS_JITTER_MS    (5 * 60 * 1000)
#define RS_NEW_MS       60000   /* an entry new in a "relays" event: measured within this (the nodes do not all probe at once) */
#define RS_BUSY_MS      1000    /* a punching round runs: looked at again */
#define RS_LOGIN_MS     150     /* the first login waits this long for the first answers */
#define RS_MISSES       2       /* rounds without an answer: out of the report */
#define RS_RTT_MAX      5000

enum { RS_TODO = 1, RS_IN = 2 };            /* to measure; in the round running */

typedef struct rs_ent {
    int32_t  id;
    uint8_t  key[32];
    struct { uint32_t ip; uint16_t port; } a[RS_ADDRS];     /* network order */
    uint8_t  na;
    uint8_t  flags;
    uint8_t  miss;              /* rounds without an answer in a row */
    uint8_t  idx, cur_idx, told_idx;    /* the address that answered: of rtt, cur, told */
    int16_t  rtt;               /* ms; -1: none */
    int16_t  cur;               /* the round's smallest so far; -1: no answer yet */
    int16_t  told;              /* in the last report on this connection; -1: not in it */
} rs_ent;

struct npf_rs {
    npf_node *n;
    rs_ent    e[RS_MAX];
    int       ne;
    npf_timer t;
    int       stage;            /* 0: no round; 1: first addresses; 2: the others */
    int       step;             /* probes of the stage sent */
    int64_t   step_at;          /* the next probe, or the stage's end */
    int64_t   full_at;          /* the next round of all */
    int64_t   todo_at;          /* entries to measure: not before */
    uint8_t   nonce[6];         /* the round's: in its probes' txids */
    int       measured;         /* a round was finished since the process started */
    int       told_any;         /* a report went on this connection */
    int       login_waits;      /* hooks.on_login waits for the first answers */
    int64_t   login_at;
};

static void rs_arm(struct npf_rs *rs);

static void addr_of(const rs_ent *e, int i, struct sockaddr_in *sa)
{
    memset(sa, 0, sizeof *sa);
    sa->sin_family = AF_INET;
    sa->sin_addr.s_addr = e->a[i].ip;
    sa->sin_port = e->a[i].port;
}

/* ---- the report ---- */

static void report(struct npf_rs *rs, int force)
{
    npf_node *n = rs->n;
    npf_out w = {0};
    int i, change = force || !rs->told_any;
    if (!n->online)
        return;
    /* on the same connection: only when an entry came or went, or moved by
     * more than 10 ms and 20 % */
    for (i = 0; i < rs->ne && !change; i++) {
        const rs_ent *e = &rs->e[i];
        int d = e->rtt - e->told;
        if (d < 0)
            d = -d;
        change = (e->rtt < 0) != (e->told < 0) || (e->rtt >= 0 && d > 10 && d * 5 > e->told);
    }
    if (!change)
        return;
    npf_out_jobj(&w);
    npf_out_jkey(&w, "rtt");
    npf_out_jarr(&w);
    for (i = 0; i < rs->ne; i++) {
        rs_ent *e = &rs->e[i];
        e->told = e->rtt;
        e->told_idx = e->idx;
        if (e->rtt < 0)
            continue;
        npf_out_jarr(&w);
        npf_out_jint(&w, e->id);
        npf_out_jint(&w, e->rtt);
        if (e->idx)
            npf_out_jint(&w, e->idx);
        npf_out_jend(&w);
    }
    npf_out_jend(&w);
    npf_out_jend(&w);
    if (!w.failed && npf_node_send(n, "relay_report", 0, w.p) >= 0)
        rs->told_any = 1;
    npf_out_free(&w);
}

/* ---- a round ---- */

/* what keeps a round from running now: 0 none; 1 until the NAT is measured
 * (nat_settled comes here); 2 a punching round (looked at again) */
static int blocked(const npf_node *n)
{
    if (n->udp_fd < 0 || n->cfg.secure || n->probe || !n->nat_valid || !n->nat_udp || n->th.no_udp)
        return 1;
    return node_calls_punching(n) ? 2 : 0;
}

static void probe_send(struct npf_rs *rs, int ei, int ai, int64_t now)
{
    npf_node *n = rs->n;
    const rs_ent *e = &rs->e[ei];
    npf_siv_keys keys;
    struct sockaddr_in to;
    uint8_t txid[NPF_TXID_SIZE], wire[RS_REQ_MAX];
    uint32_t at = (uint32_t)now;
    size_t len = npf_rand_range(RS_REQ_MIN, RS_REQ_MAX);
    memcpy(txid, rs->nonce, 6);
    txid[6] = (uint8_t)ei;
    txid[7] = (uint8_t)ai;
    memcpy(txid + 8, &at, 4);
    npf_siv_derive(&keys, e->key, RS_LABEL);
    npf_random(wire, 4);
    if (npf_pkt_seal(&keys, NPF_DIR_REQ, RS_PROBE, txid, (uint32_t)npf_node_time(n), NULL, 0, len - 4, wire + 4) > 0) {
        addr_of(e, ai, &to);
        (void)npf_udp_send(n->udp_fd, wire, len, &to);
        node_home_probed(n, &to);
    }
    npf_wipe(&keys, sizeof keys);
}

/* the round's entries all answered */
static int all_in(const struct npf_rs *rs)
{
    int i;
    for (i = 0; i < rs->ne; i++)
        if (rs->e[i].flags & RS_IN && rs->e[i].cur < 0)
            return 0;
    return 1;
}

/* the login that waited for the first answers goes on: what answered is reported first */
static void login_go(struct npf_rs *rs)
{
    npf_node *n = rs->n;
    int i;
    if (!rs->login_waits)
        return;
    rs->login_waits = 0;
    for (i = 0; i < rs->ne; i++) {
        rs_ent *e = &rs->e[i];
        if (e->flags & RS_IN && e->cur >= 0 && e->rtt < 0) {
            e->rtt = e->cur;
            e->idx = e->cur_idx;
        }
    }
    node_touch(n);
    report(rs, 0);
    if (n->online && n->hooks.on_login)
        n->hooks.on_login(n, n->hook_arg);
}

/* the round is over, or (cut) broken off: what answered counts, what was
 * silent counts as silent only in a round that ran to its end, and is
 * measured again after one that did not */
static void round_end(struct npf_rs *rs, int cut)
{
    int i, got = 0, in = 0;
    for (i = 0; i < rs->ne; i++) {
        rs_ent *e = &rs->e[i];
        if (!(e->flags & RS_IN))
            continue;
        in++;
        e->flags &= (uint8_t)~RS_IN;
        if (e->cur >= 0) {
            got++;
            e->rtt = e->cur;
            e->idx = e->cur_idx;
            e->miss = 0;
            e->flags &= (uint8_t)~RS_TODO;
        } else if (!cut) {
            e->flags &= (uint8_t)~RS_TODO;
            if (e->miss < 255 && ++e->miss >= RS_MISSES)
                e->rtt = -1;
        }
    }
    rs->stage = 0;
    if (!cut)
        rs->measured = 1;
    npf_logd("relays: %d of %d answered%s", got, in, cut ? " (broken off: the NAT is probed or a punching round runs)" : "");
    node_touch(rs->n);              /* (status's "relays") */
    login_go(rs);
    report(rs, 0);
}

/* the round's next probes, its next stage, its end */
static void round_step(struct npf_rs *rs, int64_t now)
{
    int i, a, more = 0;
    if (blocked(rs->n)) {
        round_end(rs, 1);
        rs->todo_at = now;
        return;
    }
    if (rs->stage == 1 && rs->step < 3) {
        for (i = 0; i < rs->ne; i++)
            if (rs->e[i].flags & RS_IN && (rs->step == 0 || rs->e[i].cur < 0))
                probe_send(rs, i, 0, now);
        rs->step_at = now + (++rs->step < 3 ? RS_GAP_MS : RS_WAIT_MS);
        return;
    }
    if (rs->stage == 1) {               /* silent on the first address: the others */
        rs->stage = 2;
        rs->step = 0;
    }
    if (rs->step < 2) {
        for (i = 0; i < rs->ne; i++)
            if (rs->e[i].flags & RS_IN && rs->e[i].cur < 0)
                for (a = 1; a < rs->e[i].na; a++, more = 1)
                    probe_send(rs, i, a, now);
        if (more) {
            rs->step_at = now + (++rs->step < 2 ? RS_GAP_MS : RS_WAIT_MS);
            return;
        }
    }
    round_end(rs, 0);
}

/* a round of the entries to measure, if there are any and it may run */
static void round_start(struct npf_rs *rs, int64_t now)
{
    int i, k = 0, b;
    if (rs->stage)
        return;
    for (i = 0; i < rs->ne; i++)
        k += rs->e[i].flags & RS_TODO;
    if (!k || now < rs->todo_at)
        return;
    if ((b = blocked(rs->n)) != 0) {
        rs->todo_at = b == 2 ? now + RS_BUSY_MS : INT64_MAX;    /* (1: node_rs_nat_settled) */
        return;
    }
    for (i = 0; i < rs->ne; i++) {
        rs_ent *e = &rs->e[i];
        if (e->flags & RS_TODO) {
            e->flags |= RS_IN;
            e->cur = -1;
        }
    }
    npf_random(rs->nonce, sizeof rs->nonce);
    rs->stage = 1;
    rs->step = 0;
    round_step(rs, now);
}

static void rs_timer(npf_loop *loop, void *arg)
{
    struct npf_rs *rs = arg;
    int64_t now = npf_mono_ms();
    int i;
    (void)loop;
    if (rs->login_waits && now >= rs->login_at)
        login_go(rs);
    if (rs->stage && now >= rs->step_at)
        round_step(rs, now);
    if (!rs->stage && now >= rs->full_at) {
        for (i = 0; i < rs->ne; i++)
            rs->e[i].flags |= RS_TODO;
        rs->full_at = now + RS_EVERY_MS - RS_JITTER_MS + (int64_t)npf_rand_range(0, 2 * RS_JITTER_MS);
        if (rs->todo_at == INT64_MAX || rs->todo_at > now)
            rs->todo_at = now;
    }
    round_start(rs, now);
    rs_arm(rs);
}

static void rs_arm(struct npf_rs *rs)
{
    int64_t now = npf_mono_ms(), due = rs->full_at;
    int i, todo = 0;
    for (i = 0; i < rs->ne; i++)
        todo |= rs->e[i].flags & RS_TODO;
    if (rs->stage)
        due = rs->step_at;
    else if (todo && rs->todo_at < due)
        due = rs->todo_at;
    if (rs->login_waits && rs->login_at < due)
        due = rs->login_at;
    if (!rs->ne) {
        npf_timer_cancel(rs->n->loop, &rs->t);
        return;
    }
    npf_timer_set(rs->n->loop, &rs->t, due > now ? due - now : 0);
}

/* ---- the datagrams ---- */

/* tests: NPF_TEST_RS_RTT "id=ms,...": relay id measured ms farther than it is */
static uint32_t test_extra(const npf_node *n, int id)
{
    const char *p = n->th.rs_rtt;
    char *end;
    while (p && *p) {
        long k = strtol(p, &end, 10);
        if (*end != '=')
            break;
        if (k == id)
            return (uint32_t)strtol(end + 1, NULL, 10);
        if (!(p = strchr(end, ',')))
            break;
        p++;
    }
    return 0;
}

int node_rs_input(npf_node *n, int fd, const uint8_t *buf, size_t len, const struct sockaddr_storage *from)
{
    struct npf_rs *rs = n->rs;
    const struct sockaddr_in *f = (const struct sockaddr_in *)from;
    npf_siv_keys keys;
    npf_pkt pk;
    uint8_t plain[RS_ACK_MAX];
    uint32_t at;
    int64_t now;
    rs_ent *e;
    int i, ai = -1, ok;
    if (!rs || !rs->stage || fd != n->udp_fd || len < RS_ACK_MIN || len > RS_ACK_MAX || from->ss_family != AF_INET)
        return 0;
    /* only from an address a probe of this round went to; the same address
     * may hold an allocation of this node's: what the entry's key does not
     * open is the binder's or the data's */
    for (i = 0; i < rs->ne; i++) {
        e = &rs->e[i];
        if (!(e->flags & RS_IN))
            continue;
        for (ai = e->na - 1; ai >= 0; ai--)
            if (e->a[ai].ip == f->sin_addr.s_addr && e->a[ai].port == f->sin_port)
                break;
        if (ai < 0)
            continue;
        npf_siv_derive(&keys, e->key, RS_LABEL);
        ok = npf_pkt_open(&keys, NPF_DIR_RESP, buf, len, plain, &pk) == 0;
        npf_wipe(&keys, sizeof keys);
        if (!ok)
            continue;
        if (pk.type != RS_PROBE_ACK || memcmp(pk.txid, rs->nonce, 6) != 0 || pk.txid[6] != i || pk.txid[7] != ai)
            return 1;               /* another round's, another entry's: late or replayed */
        now = npf_mono_ms();
        memcpy(&at, pk.txid + 8, 4);
        at = (uint32_t)now - at;
        if (at > RS_WAIT_MS + 3 * RS_GAP_MS)
            return 1;
        if ((at += test_extra(n, e->id)) > RS_RTT_MAX)
            at = RS_RTT_MAX;
        if (e->cur < 0 || (int)at < e->cur) {
            e->cur = (int16_t)at;
            e->cur_idx = (uint8_t)ai;
        }
        if (rs->login_waits && all_in(rs)) {
            login_go(rs);
            rs_arm(rs);
        }
        return 1;
    }
    return 0;
}

/* ---- the table ---- */

static int ent_read(const npf_json *j, int t, rs_ent *e)
{
    int udp = npf_json_get(j, t, "udp"), i, at;
    int64_t id;
    char s[64];
    struct sockaddr_storage ss;
    memset(e, 0, sizeof *e);
    if (npf_json_get_int(j, t, "id", 1, INT32_MAX, &id) < 0 || npf_json_get_b64(j, t, "pkey", e->key, 32) != 32)
        return -1;
    e->id = (int32_t)id;
    e->rtt = e->cur = e->told = -1;
    for (i = 0; e->na < RS_ADDRS && (at = npf_json_item(j, udp, i)) >= 0; i++) {
        if (npf_json_str(j, at, s, sizeof s) < 0 || npf_addr_parse(s, &ss) < 0 || ss.ss_family != AF_INET
            || !((struct sockaddr_in *)&ss)->sin_port)
            continue;
        e->a[e->na].ip = ((struct sockaddr_in *)&ss)->sin_addr.s_addr;
        e->a[e->na++].port = ((struct sockaddr_in *)&ss)->sin_port;
    }
    return e->na ? 0 : -1;
}

static void rs_free(npf_node *n)
{
    if (n->rs) {
        npf_timer_cancel(n->loop, &n->rs->t);
        npf_wipe_free(n->rs, sizeof *n->rs);
        n->rs = NULL;
        node_touch(n);
    }
}

/* no table any more: a login that waited for its answers goes on */
static void rs_drop(npf_node *n)
{
    if (n->rs)
        login_go(n->rs);
    rs_free(n);
}

/* the table of "relays" (t: the array's token; -1: the message had none,
 * the table in hand stays). Entries there before keep what was measured;
 * new ones, and those at other addresses, are measured: now (welcome: the
 * logins are spread already) or within RS_NEW_MS (the event: every node
 * gets it at once). A changed key alone measures nothing. */
static void table_in(npf_node *n, const npf_json *j, int t, int event)
{
    struct npf_rs *rs, *old = n->rs;
    int i, k, it, fresh = 0;
    int64_t now = npf_mono_ms();
    if (t < 0)
        return;
    if (n->cfg.udp_on_demand || n->cfg.secure || !(rs = calloc(1, sizeof *rs))) {
        rs_drop(n);                 /* no main socket to measure from; relays only: nothing of its addresses */
        return;
    }
    rs->n = n;
    npf_timer_init(&rs->t, rs_timer, rs);
    for (i = 0; rs->ne < RS_MAX && (it = npf_json_item(j, t, i)) >= 0; i++) {
        rs_ent *e = &rs->e[rs->ne];
        if (ent_read(j, it, e) < 0)
            continue;
        for (k = 0; k < rs->ne && rs->e[k].id != e->id; k++)
            ;
        if (k < rs->ne)
            continue;               /* an id twice: the first */
        for (k = 0; old && k < old->ne && old->e[k].id != e->id; k++)
            ;
        if (old && k < old->ne && old->e[k].na == e->na && memcmp(old->e[k].a, e->a, sizeof e->a) == 0) {
            const rs_ent *o = &old->e[k];
            e->rtt = o->rtt, e->idx = o->idx, e->miss = o->miss;
            e->told = o->told, e->told_idx = o->told_idx;
            e->flags = o->flags & RS_TODO;
        } else {
            e->flags = RS_TODO;
            fresh = 1;
        }
        rs->ne++;
    }
    if (!rs->ne) {                  /* an empty table: nothing to measure, nothing to report */
        npf_wipe_free(rs, sizeof *rs);
        rs_drop(n);
        return;
    }
    rs->full_at = old ? old->full_at : now + RS_EVERY_MS - RS_JITTER_MS + (int64_t)npf_rand_range(0, 2 * RS_JITTER_MS);
    rs->todo_at = old ? old->todo_at : now;
    if (fresh) {
        int64_t at = event ? now + (int64_t)npf_rand_range(0, RS_NEW_MS) : now;
        if (rs->todo_at == INT64_MAX || at < rs->todo_at || !old)
            rs->todo_at = at;
    }
    if (old) {                      /* (a round running is broken off: its entries stay to measure) */
        rs->measured = old->measured;
        rs->told_any = old->told_any;
        if (old->stage && (rs->todo_at == INT64_MAX || rs->todo_at > now))
            rs->todo_at = now;
        if (old->login_waits) {
            old->login_waits = 0;
            rs->login_waits = 1;
            rs->login_at = old->login_at;
        }
    }
    rs_free(n);
    n->rs = rs;
    npf_logd("relays: %d in the table%s", rs->ne, fresh ? ", new ones to measure" : "");
    node_touch(n);
    rs_arm(rs);
}

/* welcome's "relays": the table; and on every new connection what is
 * measured goes at once, changed or not (the platform keeps a report with
 * the connection). A welcome without one: the platform has no relay server
 * (or is one of before): nothing to measure */
void node_rs_welcome(npf_node *n, const npf_json *j, int data)
{
    int t = npf_json_get(j, data, "relays"), i, any = 0;
    if (t < 0)
        rs_drop(n);
    else
        table_in(n, j, t, 0);
    if (!n->rs)
        return;
    n->rs->told_any = 0;
    for (i = 0; i < n->rs->ne; i++) {
        n->rs->e[i].told = -1;
        any |= n->rs->e[i].rtt >= 0;
    }
    if (any)
        report(n->rs, 1);
}

/* the event "relays" */
void node_on_relays(npf_node *n, const m_env *e, const void *m)
{
    (void)m;
    table_in(n, e->j, npf_json_get(e->j, e->data, "relays"), 1);
}

/* ---- the node's events ---- */

/* the NAT is measured (the first profile, a network change's, a retry's
 * that found UDP): the entries to measure, now. login: hooks.on_login is
 * due; 1 when it waits here for the first answers (RS_LOGIN_MS at most): a
 * program calls the moment it hears of the login, and a first call with
 * nothing measured goes where it goes today */
int node_rs_nat_settled(npf_node *n, int login)
{
    struct npf_rs *rs = n->rs;
    int64_t now = npf_mono_ms();
    if (!rs)
        return 0;
    if (rs->todo_at == INT64_MAX)
        rs->todo_at = now;
    round_start(rs, now);
    if (login && !rs->measured && rs->stage) {
        rs->login_waits = 1;
        rs->login_at = now + RS_LOGIN_MS;
    }
    rs_arm(rs);
    return rs->login_waits;
}

/* the network changed: what was measured is of the network before. An
 * empty report now, the round after the NAT is measured again */
void node_rs_net_change(npf_node *n)
{
    struct npf_rs *rs = n->rs;
    int i, any = 0;
    if (!rs)
        return;
    if (rs->stage)
        round_end(rs, 1);
    for (i = 0; i < rs->ne; i++) {
        rs_ent *e = &rs->e[i];
        any |= e->rtt >= 0;
        e->rtt = -1;
        e->miss = 0;
        e->flags |= RS_TODO;
    }
    rs->todo_at = INT64_MAX;        /* (node_rs_nat_settled) */
    if (any) {
        node_touch(n);
        report(rs, 0);
    }
    rs_arm(rs);
}

/* a session could not bind its allocation on relay id (a relay server's:
 * the allocation's "rs"): out of the report at once, so that the next
 * sessions are not put there to wait for the same; measured again with the
 * next round */
void node_rs_unreachable(npf_node *n, int id)
{
    struct npf_rs *rs = n->rs;
    int i;
    for (i = 0; rs && i < rs->ne; i++)
        if (rs->e[i].id == id && rs->e[i].rtt >= 0) {
            rs->e[i].rtt = -1;
            npf_log("relays: relay server %d cannot be bound from here: out of the report until measured again", id);
            node_touch(n);
            report(rs, 0);
        }
}

void node_rs_stop(npf_node *n) { rs_free(n); }

/* status's "relays": [{id, addr, rtt}] (rtt -1: no answer) */
int npf_node_rs_status(npf_node *n, npf_out *w)
{
    struct npf_rs *rs = n->rs;
    int i;
    char a[64];
    struct sockaddr_in sa;
    npf_out_jarr(w);
    for (i = 0; rs && i < rs->ne; i++) {
        const rs_ent *e = &rs->e[i];
        addr_of(e, e->rtt >= 0 ? e->idx : 0, &sa);
        npf_out_jobj(w);
        npf_out_kint(w, "id", e->id);
        npf_out_kstr(w, "addr", npf_addr_str(&sa, a, sizeof a));
        npf_out_kint(w, "rtt", e->rtt);
        npf_out_jend(w);
    }
    npf_out_jend(w);
    return rs ? rs->ne : 0;
}
