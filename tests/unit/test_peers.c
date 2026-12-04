/* Public mappings and the application's callbacks, on an offline node (a
 * direct peer on demand: its session never comes up here):
 * - a connection whose admission (the opened callback) removed the mapping
 *   is closed at once and reported refused (mapping_closed), not left to
 *   wait for the session on the forward no longer used;
 * - a waiting connection refused when its mapping goes, whose refusal's
 *   callback removes the peer (the waiting queue dropped again from inside
 *   its own drop): each told once and closed once (a descriptor the
 *   callback opened, taking the number, stays open);
 * - direct peers by name: looked up off the loop thread (npf/resolve.h), a
 *   name with an IPv6 address only connects from the IPv6 main socket, a
 *   name without an address (or only IPv6 and no IPv6 socket) ends the peer
 *   "unreachable", a peer removed during its lookup hears nothing of it;
 * - the peer's and its forwards' states and their one timer (architecture.md
 *   3.9), by the test's clock (peer_tick): retry with backoff, retry_now,
 *   ONCE, a wake, on demand, the login's spread, a forward retried, drained,
 *   -R waiting, the network change; removal (again, from its done callback)
 *   freed at the next turn. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "npf.h"
#include "npf/cert.h"
#include "npf/crypto.h"
#include "npf/escrow.h"
#include "npf/json.h"
#include "npf/node.h"
#include "npf/peers.h"
#include "npf/platform.h"
#include "npf/resolve.h"
#include "call_internal.h"
#include "msgs.h"
#include "peers_internal.h"
#include "test.h"

#ifdef NPF_NO_PEERS
int test_peers(void) { return 0; }
#else
static npf_peers *ps;
static int opened, refused, refused_opened, del_in_opened, canary = -1;
static char refused_why[32];
static int done;
static char done_why[32];

static void on_done(npf_peer *p, const char *why, void *arg)
{
    (void)p, (void)arg;
    done++;
    snprintf(done_why, sizeof done_why, "%s", why);
}

/* the fake DNS (on the resolver's threads): v6.example has ::1 only,
 * slow.example answers once let go, the rest have no address */
static int g_hold;
static int fake_gai(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res)
{
    struct addrinfo h = *hints;
    h.ai_flags |= AI_NUMERICHOST;
    if (strcmp(node, "v6.example") == 0)
        return getaddrinfo("::1", service, &h, res);
    while (strcmp(node, "slow.example") == 0 && __atomic_load_n(&g_hold, __ATOMIC_SEQ_CST))
        npf_sleep_ms(2);
    *res = NULL;
    return EAI_NONAME;
}

/* a direct peer to host:port, ONCE, started */
static npf_peer *direct_peer(const char *host, int port)
{
    static const uint8_t psk[32] = {9};
    npf_peer_new pn = {.host = host, .port = (uint16_t)port, .psk = psk, .connect = NPF_CONNECT_ONCE};
    char err[128];
    npf_peer *p = npf_peers_create(ps, &pn, err, sizeof err, NULL);
    CHECK(p != NULL, "a direct peer at %s (%s)", host, p ? "" : err);
    if (p)
        npf_peer_start(p);
    return p;
}

static void test_names(npf_loop *loop, npf_node *node)
{
    static npf_node L;
    static const uint8_t psk[32] = {9};
    npf_resolve_gai_fn saved = npf_resolve_gai;
    npf_direct *dl = NULL;
    npf_peer *p;
    char spec[32];
    int port = 20000 + (int)npf_rand_range(0, 20000), fd6 = node->udp6_fd, i;
    npf_resolve_gai = fake_gai;

    /* v6.example: ::1, from the IPv6 main socket, to a listener there */
    snprintf(spec, sizeof spec, "[::1]:%d", port);
    if (offline_node(&L, loop, NULL, NULL) == 0)
        dl = npf_direct_listen(&L, spec, psk, NULL);
    if (!dl || fd6 < 0) {
        printf("  note: no IPv6 loopback here: the name's IPv6 session not tried\n");
    } else if ((p = direct_peer("v6.example", port))) {
        CHECK(npf_peer_state(p, NULL, NULL) == NPF_PEER_CONNECTING && p->st == PS_ASKING && !p->call,
              "the name being looked up: connecting, no session yet");
        LOOP_UNTIL(loop, npf_peer_state(p, NULL, NULL) == NPF_PEER_CONNECTED, 3000);
        CHECK(npf_peer_state(p, NULL, NULL) == NPF_PEER_CONNECTED && p->call && p->call->pd.fd == fd6,
              "v6.example: a session from the IPv6 socket");
        npf_peers_remove(ps, p);
    }

    /* no IPv6 socket: v6.example has no address it can reach */
    done = 0;
    node->udp6_fd = -1;
    p = direct_peer("v6.example", port);
    LOOP_UNTIL(loop, done, 3000);
    CHECK(done == 1 && strcmp(done_why, "unreachable") == 0 && p && npf_peer_state(p, NULL, NULL) == NPF_PEER_ENDED,
          "no IPv6 socket: ended unreachable (%d %s)", done, done_why);
    if (p)
        npf_peers_remove(ps, p);
    node->udp6_fd = fd6;

    /* no address: ended unreachable */
    done = 0;
    p = direct_peer("none.example", port);
    LOOP_UNTIL(loop, done, 3000);
    CHECK(done == 1 && strcmp(done_why, "unreachable") == 0 && p && p->ends == 1,
          "no address: ended unreachable, one attempt ended (%d %s)", done, done_why);
    if (p)
        npf_peers_remove(ps, p);

    /* removed while its lookup runs: the lookup cancelled, nothing heard */
    done = 0;
    __atomic_store_n(&g_hold, 1, __ATOMIC_SEQ_CST);
    p = direct_peer("slow.example", port);
    CHECK(p && p->rs && p->st == PS_ASKING, "a lookup running");
    if (p)
        npf_peers_remove(ps, p);
    __atomic_store_n(&g_hold, 0, __ATOMIC_SEQ_CST);
    for (i = 0; i < 500 && npf_resolve_active() > 0; i++)
        npf_loop_once(loop, 2);
    npf_loop_once(loop, 10);
    CHECK(npf_resolve_active() == 0 && done == 0, "removed during its lookup: nothing heard of it");

    npf_resolve_gai = saved;
    npf_direct_close(dl);
    npf_node_stop(&L);
}

static void on_opened(npf_peer *p, uint64_t mapping, int port, const struct sockaddr_storage *from, void *arg)
{
    (void)mapping; (void)port; (void)from; (void)arg;
    opened++;
    if (del_in_opened)
        npf_peer_forward_del_at(p, 0);      /* the mapping goes meanwhile */
}

static void on_refused(npf_peer *p, uint64_t mapping, int port, const struct sockaddr_storage *from,
                       const char *why, int was_opened, void *arg)
{
    (void)mapping; (void)port; (void)from; (void)arg;
    refused++;
    refused_opened = was_opened;
    snprintf(refused_why, sizeof refused_why, "%s", why);
    if (!del_in_opened && p) {
        canary = socket(AF_INET, SOCK_DGRAM, 0);    /* the descriptor just closed, most likely */
        npf_peers_remove(ps, p);            /* the application lets the peer go */
    }
}

/* the client sees its connection's end (EOF): on loopback Linux delivers the
 * FIN within the close, macOS a moment later (its network input thread) */
static int eof_seen(int fd)
{
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    char b;
    return fd >= 0 && poll(&pfd, 1, 2000) == 1 && recv(fd, &b, 1, MSG_DONTWAIT) == 0;
}

/* a peer with a public mapping, and a connection to it (its fd) */
static int mapped(npf_loop *loop, npf_peer **pp, int port)
{
    static const uint8_t psk[32] = {7};
    npf_peer_new pn = {.host = "127.0.0.1", .port = (uint16_t)port, .psk = psk, .connect = NPF_CONNECT_ON_DEMAND};
    npf_fwd_new fn = {.opt = 'L', .port = 0, .host = "127.0.0.1", .hostport = 80};
    npf_fwd_state st = {0};
    struct sockaddr_in a;
    char err[128];
    int code, fd;
    npf_peer *p = npf_peers_create(ps, &pn, err, sizeof err, &code);
    CHECK(p && npf_peer_forward_add_parts(p, &fn, 0, 42, err, sizeof err) == 0
              && npf_peer_forward_set_public(p, 0, NULL, 0, 0) == 0, "a public mapping (%s)", p ? err : "");
    if (!p)
        return -1;
    npf_peer_start(p);
    LOOP_UNTIL(loop, npf_peer_forward_state(p, 0, &st) >= 0 && st.lport, 250);
    CHECK(st.lport > 0, "it listens");
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((uint16_t)st.lport);
    fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0, "connected");
    LOOP_UNTIL(loop, opened, 250);
    *pp = p;
    return fd;
}

/* ---- the peer's and its forwards' states (architecture.md 3.9) ---- */

static npf_peers *sps;
static int remove_in_done;

static void st_hook(npf_node *n, npf_call *c, int st, const char *why, void *arg)
{
    (void)n, (void)arg;
    npf_peers_on_call_state(sps, c, st, why);
}

static void st_done(npf_peer *p, const char *why, void *arg)
{
    on_done(p, why, arg);
    if (remove_in_done)
        npf_peers_remove(sps, p);
}

/* after each step: a state waiting for a time has its deadline, and the
 * peer's one timer is no later than its earliest deadline */
static void due_ok(const npf_peer *p, const char *step)
{
    int64_t d = peer_due(p);
    CHECK(!peer_waits(p) || (p->retry_at && d <= p->retry_at),
          "%s: waiting to (re)start, with its deadline", step);
    CHECK(d == INT64_MAX || (npf_timer_pending(&p->t_due) && p->due_at <= d), "%s: the timer no later than the deadline", step);
}

/* the session ends (the peer hears it closed) */
static void end_call(npf_peer *p, const char *why)
{
    CHECK(p->st == PS_CALL && p->call, "%s: a session to end (%d)", why, p->st);
    if (p->call)
        npf_call_end(p->call, why);
}

static void test_states(npf_loop *loop)
{
    static npf_node node;
    static const uint8_t psk[32] = {5};
    static const npf_node_hooks hooks = {.on_call_state = st_hook};
    static const npf_peers_cbs cbs = {.done = st_done};
    struct sockaddr_in a, b;
    npf_peer_new pn = {.host = "127.0.0.1", .psk = psk, .connect = NPF_CONNECT_KEEP};
    npf_fwd_new fn = {.opt = 'L', .host = "127.0.0.1", .hostport = 80};
    npf_peer_new pp = {.number = 4242, .connect = NPF_CONNECT_KEEP};
    npf_fwd_state fs;
    npf_peer *p, *q, *r;
    char err[128];
    int ms, i, n0;
    int64_t at, d1;
    uint32_t e;
    int sink = lo_socket(SOCK_DGRAM, 0, &a, sizeof a);   /* the direct peer: never answers */
    int block = lo_socket(SOCK_STREAM, 4, &b, sizeof b); /* a port taken */

    CHECK(sink >= 0 && block >= 0 && offline_node(&node, loop, &hooks, NULL) == 0, "states: set-up");
    if (sink < 0 || block < 0 || !(sps = npf_peers_new(&node, NULL, &cbs, NULL)))
        return;
    pn.port = ntohs(a.sin_port);

    /* a platform peer, offline: waits for the login, no deadline */
    q = npf_peers_create(sps, &pp, err, sizeof err, NULL);
    CHECK(q != NULL, "a platform peer (%s)", err);
    if (!q)
        return;
    npf_peer_start(q);
    CHECK(q->st == PS_IDLE && npf_peer_state(q, NULL, NULL) == NPF_PEER_WAITING && peer_due(q) == INT64_MAX,
          "offline: idle, waiting for the server, no deadline");

    /* a direct one, kept: a session at once */
    p = npf_peers_create(sps, &pn, err, sizeof err, NULL);
    CHECK(p != NULL, "a direct peer (%s)", err);
    if (!p)
        return;
    npf_peer_start(p);
    CHECK(p->st == PS_CALL && npf_peer_state(p, NULL, NULL) == NPF_PEER_CONNECTING, "started: a session, connecting");

    /* it ends: reconnecting after 1 s +-25 % */
    end_call(p, "transport_lost");
    CHECK(p->st == PS_RETRY && !p->call && npf_peer_state(p, NULL, &ms) == NPF_PEER_RETRY && ms > 0 && ms <= 1250
              && strcmp(p->last_why, "transport_lost") == 0, "ended: retry in %d ms (%s)", ms, p->last_why);
    due_ok(p, "retry");
    d1 = p->retry_at;
    peer_tick(p, d1 - 1);
    CHECK(p->st == PS_RETRY, "1 ms before: still waiting");
    peer_tick(p, d1);
    CHECK(p->st == PS_CALL, "at the deadline: a session again");
    due_ok(p, "again");

    /* the second time the delay doubles; an account session tries now */
    end_call(p, "closed");
    CHECK(p->st == PS_RETRY && p->retry_at - npf_mono_ms() > 1250, "backoff: about 2 s now");
    npf_peers_retry_now(sps);
    CHECK(p->st == PS_CALL && q->st == PS_IDLE, "retry_now: the waiting one tries at once (the offline one waits)");

    /* waiting to retry, made ONCE: ended now, told once */
    end_call(p, "closed");
    done = 0;
    npf_peer_connect_put(p, NPF_CONNECT_ONCE, 0, 1);
    CHECK(p->st == PS_ENDED && done == 1 && strcmp(done_why, "closed") == 0 && peer_due(p) == INT64_MAX
              && npf_peer_state(p, NULL, NULL) == NPF_PEER_ENDED, "ONCE while waiting: ended (%d %s)", done, done_why);
    npf_peer_connect_put(p, NPF_CONNECT_ONCE, 0, 1);
    CHECK(done == 1, "ended once");

    /* woken: one more try; ONCE: its end ends the peer */
    npf_peer_wake_now(p);
    CHECK(p->st == PS_CALL, "woken: a session");
    end_call(p, "closed");
    CHECK(p->st == PS_ENDED && done == 2, "ONCE: its session's end ends it");

    /* KEEP again: a session now; on demand: no reconnecting, the idle check runs */
    npf_peer_connect_put(p, NPF_CONNECT_KEEP, 0, 1);
    CHECK(p->st == PS_CALL, "KEEP: a session again");
    npf_peer_connect_put(p, NPF_CONNECT_ON_DEMAND, 60000, 1);
    CHECK(p->st == PS_CALL && p->demand_at, "on demand with a session: the idle check set");
    due_ok(p, "on demand");
    e = p->ends;
    end_call(p, "closed");
    CHECK(p->st == PS_IDLE && npf_peer_state(p, NULL, NULL) == NPF_PEER_IDLE && !(peer_due(p) < INT64_MAX && !p->demand_at),
          "on demand: idle after its session, no retry");
    /* idle again as before: only the count tells the session ended (who waited on it) */
    CHECK(p->ends == e + 1 && strcmp(p->last_why, "closed") == 0, "on demand: its end counted (%u)", p->ends);
    npf_peer_wake_now(p);
    CHECK(p->st == PS_CALL && !p->woken_at, "on demand, woken: a session, the wake used (a login does not start another)");

    /* forwards: a name to listen on is refused when the forward is made (no
     * DNS on the loop thread) */
    fn.bind = "localhost.example";
    i = npf_peer_forward_add_parts(p, &fn, 0, 0, err, sizeof err);
    CHECK(i < 0 && strstr(err, "not a name") && p->nfwd == 0, "a name to listen on: refused (%s)", err);
    fn.bind = NULL;

    /* the port taken, retried with backoff by the peer's tick */
    fn.port = ntohs(b.sin_port);
    i = npf_peer_forward_add_parts(p, &fn, 0, 0, err, sizeof err);
    CHECK(i >= 0 && npf_peer_forward_state(p, i, &fs) == 0 && fs.state == NPF_FWD_FAILED
              && fs.why_code == NPF_FWD_WHY_PORT_IN_USE && p->fwds[i]->st == FS_RETRY,
          "a forward on a taken port: failed, to retry (%s)", i < 0 ? err : fs.why);
    if (i < 0)
        return;
    due_ok(p, "forward retry");
    CHECK(peer_due(p) <= p->fwds[i]->retry_at, "the forward's retry is the peer's deadline");
    close(block);
    peer_tick(p, p->fwds[i]->retry_at - 1);
    CHECK(p->fwds[i]->st == FS_RETRY, "1 ms before: still waiting");
    peer_tick(p, p->fwds[i]->retry_at);
    CHECK(p->fwds[i]->st == FS_UP && npf_peer_forward_state(p, i, &fs) == 0 && fs.state == NPF_FWD_UP && fs.lport == fn.port,
          "at its deadline: up on the freed port");

    /* a public mapping drained: suspended, then up again */
    CHECK(npf_peer_forward_set_public(p, i, NULL, 0, 0) == 0 && npf_peer_forward_drain(p, i, 1) == 0, "drain on");
    CHECK(npf_peer_forward_drained(p, i) == 1 && p->fwds[i]->st == FS_SUSPENDED && p->fwds[i]->fd < 0
              && npf_peer_forward_state(p, i, &fs) == 0 && fs.state == NPF_FWD_WAITING, "drained: suspended, closed");
    npf_peer_forward_drain(p, i, 0);
    CHECK(p->fwds[i]->st == FS_UP && p->fwds[i]->fd >= 0, "drain off: listening again");

    /* -R waits for an established session; the network change retries a
     * failed forward at once */
    fn.opt = 'R';
    fn.port = 0;
    npf_peer_connect_put(p, NPF_CONNECT_KEEP, 0, 1);
    i = npf_peer_forward_add_parts(p, &fn, 0, 0, err, sizeof err);
    CHECK(i >= 0 && p->fwds[i]->st == FS_WAIT && npf_peer_forward_state(p, i, &fs) == 0
              && strcmp(fs.text, "waiting for the session") == 0, "-R: waiting for the session (%s)", i < 0 ? err : fs.text);
    block = lo_socket(SOCK_STREAM, 4, &b, sizeof b);
    fn.opt = 'L';
    fn.port = ntohs(b.sin_port);
    i = npf_peer_forward_add_parts(p, &fn, 0, 0, err, sizeof err);
    CHECK(i >= 0 && p->fwds[i]->st == FS_RETRY, "another on a taken port: to retry");
    if (i >= 0) {
        at = p->fwds[i]->retry_at;
        close(block);
        npf_peers_net_changed(sps);
        CHECK(p->fwds[i]->st == FS_UP, "the network changed: tried now, up (was due in %lld ms)",
              (long long)(at - npf_mono_ms()));
    }

    /* NPF_PEER_MAX_FWD forwards and no more; one removed leaves its slot to the next */
    fn.port = 0;
    for (i = 0; i >= 0 && p->nfwd < NPF_PEER_MAX_FWD; fn.hostport++)
        i = npf_peer_forward_add_parts(p, &fn, 0, 0, err, sizeof err);
    CHECK(i == NPF_PEER_MAX_FWD - 1 && npf_peer_forward_add_parts(p, &fn, 0, 0, err, sizeof err) == -2
              && strstr(err, "at most 64 mappings"), "the forwards full: one more is refused (%s)", err);
    CHECK(npf_peer_forward_del_at(p, 3) == 0 && npf_peer_forward_add_parts(p, &fn, 0, 0, err, sizeof err) == 3
              && p->nfwd == NPF_PEER_MAX_FWD, "one removed: the next in its slot (%s)", err);

    /* at the login, several platform peers start spread over 2 s */
    r = npf_peers_create(sps, &(npf_peer_new){.number = 4343, .connect = NPF_CONNECT_KEEP}, err, sizeof err, NULL);
    CHECK(r != NULL, "a second platform peer (%s)", err);
    node.online = 1;
    node.th.no_spread = 0;
    npf_peers_on_login(sps);
    node.online = 0;
    CHECK(q->st == PS_START && r && r->st == PS_START && npf_peer_state(q, NULL, NULL) == NPF_PEER_WAITING
              && q->retry_at - npf_mono_ms() <= 2000, "login: both start spread, still waiting for the server");
    due_ok(q, "spread");
    peer_tick(q, q->retry_at);
    CHECK(q->st == PS_IDLE, "its time, offline again: idle until the next login");
    npf_peers_retry_now(sps);
    CHECK(r && r->st == PS_IDLE, "retry_now: the spread one tried now (offline: idle)");

    /* removed: freed at the next turn, once; a callback's removal too */
    n0 = npf_peers_count(sps);
    npf_peers_remove(sps, q);
    CHECK(q->st == PS_REMOVED && peer_due(q) == 0 && npf_timer_pending(&q->t_due) && npf_peers_count(sps) == n0 - 1,
          "removed: its timer due now");
    npf_peers_remove(sps, q);
    CHECK(sps->gone == q && !q->gone_next, "removed again: nothing more");
    npf_peer_wake_now(q);
    npf_peer_connect_put(q, NPF_CONNECT_KEEP, 0, 1);
    CHECK(q->st == PS_REMOVED, "removed: nothing starts it again");
    npf_peer_connect_put(p, NPF_CONNECT_ONCE, 0, 1);
    remove_in_done = 1;
    end_call(p, "closed");
    remove_in_done = 0;
    CHECK(p->st == PS_REMOVED && done == 3, "removed in its done callback");
    for (i = 0; i < 5 && sps->gone; i++)
        npf_loop_once(loop, 1);
    CHECK(!sps->gone && npf_peers_count(sps) == 1, "freed at the next turn (%d left)", npf_peers_count(sps));

    /* on demand, woken while offline (a phone back from the background, its
     * signaling not up again yet): the login starts the session; a wake older
     * than DEMAND_WAIT_MS, or none, leaves it idle */
    q = npf_peers_create(sps, &(npf_peer_new){.number = 4444, .connect = NPF_CONNECT_KEEP}, err, sizeof err, NULL);
    CHECK(q != NULL, "an on-demand platform peer (%s)", err);
    if (!q)
        return;
    npf_peer_connect_put(q, NPF_CONNECT_ON_DEMAND, 60000, 1);
    node.th.no_spread = 1;
    node.online = 1;
    npf_peers_on_login(sps);
    CHECK(q->st == PS_IDLE && !q->woken_at, "on demand, not woken: the login leaves it idle");
    node.online = 0;
    npf_peer_wake_now(q);
    CHECK(q->st == PS_IDLE && q->woken_at, "woken offline: idle, the wake kept for the login");
    q->woken_at -= DEMAND_WAIT_MS;
    node.online = 1;
    npf_peers_on_login(sps);
    CHECK(q->st == PS_IDLE, "a wake %d s old: the login leaves it idle", DEMAND_WAIT_MS / 1000);
    node.online = 0;
    npf_peer_wake_now(q);
    node.online = 1;
    npf_peers_on_login(sps);
    CHECK(q->st != PS_IDLE && !q->woken_at, "woken offline, then the login: its session starts (state %d)", q->st);
    node.online = 0;

    npf_peers_free(sps);
    sps = NULL;
    close(sink);
    npf_node_stop(&node);
}

/* a pairing session of q, ended with why; message 3 sent or not */
static void pake_session(npf_peers *qs, npf_peer *q, int sent3, const char *why)
{
    npf_call *c = call_new(qs->n, 1);
    if (!c)
        return;
    c->auth = AUTH_PAKE;
    q->st = PS_CALL;
    q->call = c;
    if (sent3)
        npf_peers_on_call_state(qs, c, NPF_CALL_CONNECTING, NULL);
    npf_peers_on_call_state(qs, c, NPF_CALL_CLOSED, why);
    call_free(c);
}

/* a pairing session that sent message 3 and never came up is a guess the
 * platform, as the callee, checks offline: PAKE_TRIES (2) of them end the
 * peer needing the password, wiped, whatever the end reason (lib-core
 * audit 1); one ended before message 3 is none; a new password counts anew */
static void test_pake_tries(npf_loop *loop)
{
    static npf_node node;
    static const npf_peers_cbs cbs = {.done = on_done};
    static const char *const whys[] = {"timeout", "busy", "closed", "transport_lost", "no_path", "error"};
    npf_peer_new pp = {.number = 4242, .password = "weak-pass-1", .connect = NPF_CONNECT_KEEP};
    npf_peers *qs;
    npf_peer *q = NULL;
    char err[128];
    size_t i;
    int k;
    CHECK(offline_node(&node, loop, NULL, NULL) == 0 && (qs = npf_peers_new(&node, NULL, &cbs, NULL)), "pake: set-up");
    if (!qs)
        return;
    for (i = 0; i < sizeof whys / sizeof whys[0]; i++) {
        if (q)
            npf_peers_remove(qs, q);
        if (!(q = npf_peers_create(qs, &pp, err, sizeof err, NULL)))
            break;
        for (k = 0; k < 3; k++) {       /* the second ends before message 3 */
            pake_session(qs, q, k != 1, whys[i]);
            if (k < 2)
                CHECK(q->st == PS_RETRY && q->password[0], "pake %s: try %d retried with the password", whys[i], k + 1);
        }
        CHECK(q->st == PS_ENDED && !q->password[0] && (npf_peer_needs(q) & NPF_NEED_PASSWORD)
                  && strcmp(q->last_why, "not_paired") == 0,
              "pake %s: the second guess ends it, the password wiped (%d %s)", whys[i], q->st, q->last_why);
    }
    CHECK(q && npf_peer_password_try(q, "weak-pass-2") == 0, "pake: a new password");
    if (q) {
        pake_session(qs, q, 1, "timeout");
        CHECK(q->st == PS_RETRY && q->password[0], "pake: a new password's first guess retried");
        npf_peers_remove(qs, q);
    }
    for (k = 0; k < 5 && qs->gone; k++)
        npf_loop_once(loop, 1);
    npf_peers_free(qs);
    npf_node_stop(&node);
}

/* a callee with remote access off, tried again and again: the platform's
 * limit on unpaired tries answers unavailable, which keeps the callee's
 * remote_access_off for 2 min; later, or after a session, unavailable is
 * itself again */
static void test_remote_off(npf_loop *loop)
{
    static npf_node node;
    static const npf_peers_cbs cbs = {.done = on_done};
    npf_peer_new pp = {.number = 4545, .connect = NPF_CONNECT_KEEP};
    npf_peers *qs;
    npf_peer *q;
    char err[128];
    int k;
    CHECK(offline_node(&node, loop, NULL, NULL) == 0 && (qs = npf_peers_new(&node, NULL, &cbs, NULL)), "off: set-up");
    if (!qs)
        return;
    if ((q = npf_peers_create(qs, &pp, err, sizeof err, NULL))) {
        pake_session(qs, q, 0, "remote_access_off");
        for (k = 0; k < 3; k++)
            pake_session(qs, q, 0, "unavailable");
        CHECK(q->st == PS_RETRY && strcmp(q->last_why, "remote_access_off") == 0,
              "off: the limit's unavailable keeps the device's reason (%s)", q->last_why);
        q->off_at = npf_mono_ms() - 121000;
        pake_session(qs, q, 0, "unavailable");
        CHECK(strcmp(q->last_why, "unavailable") == 0, "off: 2 min later unavailable is itself (%s)", q->last_why);
        pake_session(qs, q, 0, "remote_access_off");
        q->off_at = 0;                  /* (a session came up since) */
        pake_session(qs, q, 0, "unavailable");
        CHECK(strcmp(q->last_why, "unavailable") == 0, "off: after a session unavailable is itself (%s)", q->last_why);
        npf_peers_remove(qs, q);
    } else
        CHECK(0, "off: peer (%s)", err);
    for (k = 0; k < 5 && qs->gone; k++)
        npf_loop_once(loop, 1);
    npf_peers_free(qs);
    npf_node_stop(&node);
}

/* share codes given to a peer (npf_peer_code, npf_peer_code_session):
 * told apart by the whole code, never by its locator alone (a wrong code of
 * the locator of the session's code is not that session); each code given
 * the next number, the same code while its pairing goes on the same one, so
 * a caller takes only its own code's outcome */
static void test_codes(npf_loop *loop)
{
    static npf_node node;
    static const npf_node_hooks hooks = {.on_call_state = st_hook};
    static const npf_peers_cbs cbs = {.done = on_done};
    npf_peer_new pp = {.number = 4747, .password = "K7Q2-ABCD-EFGH", .connect = NPF_CONNECT_KEEP};
    npf_peer *q = NULL;
    npf_call *c;
    const char *why;
    char err[128];
    uint32_t g = 0;
    int k;
    CHECK(offline_node(&node, loop, &hooks, NULL) == 0 && (sps = npf_peers_new(&node, NULL, &cbs, NULL)), "codes: set-up");
    if (sps && (q = npf_peers_create(sps, &pp, err, sizeof err, NULL)))
        CHECK(npf_peer_code(q, &g, &why) == NPF_CODE_GIVEN && g == 1, "codes: the first code given: number 1 (%u)", g);
    if (q && (c = call_new(&node, 1))) {   /* its pairing comes up */
        c->auth = AUTH_PAKE;
        c->number = 4747;
        c->st = CS_UP;
        q->st = PS_CALL;
        q->call = c;
        npf_peers_on_call_state(sps, c, NPF_CALL_ESTABLISHED, NULL);
        CHECK(npf_peer_code(q, &g, &why) == NPF_CODE_USED && g == 1 && npf_peer_code_live(q), "codes: it paired the session");
        CHECK(npf_peer_code_session(q, "k7q2 abcd efgh") && npf_peer_code_session(q, "K7Q2ABCDEFGH"),
              "codes: the same code in another spelling: its session");
        CHECK(!npf_peer_code_session(q, "K7Q2-ABCD-EFGJ") && !npf_peer_code_session(q, "K7Q2-2345-6789")
                  && !npf_peer_code_session(q, "K7Q2"),
              "codes: another code of the same locator: not its session");
        CHECK(npf_peer_password_try(q, "k7q2-abcd-efgh") == 1 && npf_peer_code(q, &g, &why) == NPF_CODE_USED && g == 1,
              "codes: the same code again: its session (EEXIST), the same number");
        CHECK(npf_peer_password_try(q, "K7Q2-ABCD-EFGJ") == 0 && npf_peer_code(q, &g, &why) == NPF_CODE_GIVEN && g == 2
                  && !npf_peer_code_live(q) && !q->call && q->st == PS_RETRY,
              "codes: a wrong code of that locator goes to the device: the next number, the session ended for its "
              "pairing (%u, %d)", g, q->st);
        CHECK(npf_peer_password_try(q, "K7Q2ABCDEFGJ") == 0 && npf_peer_code(q, &g, &why) == NPF_CODE_GIVEN && g == 2,
              "codes: the same code while its pairing waits: the same number (%u)", g);
        pake_session(sps, q, 1, "auth_failed");
        CHECK(npf_peer_code(q, &g, &why) == NPF_CODE_REFUSED && g == 2 && strcmp(why, "wrong_share_code") == 0
                  && !npf_peer_code_session(q, "K7Q2-ABCD-EFGH"),
              "codes: refused (%s), its number kept; the first code's session gone", why);
        CHECK(npf_peer_password_try(q, "M2M2-ABCD-EFGH") == 0 && npf_peer_code(q, &g, &why) == NPF_CODE_GIVEN && g == 3,
              "codes: another code: number 3 (%u)", g);
    }
    if (q)
        npf_peers_remove(sps, q);
    for (k = 0; k < 5 && sps && sps->gone; k++)
        npf_loop_once(loop, 1);
    npf_peers_free(sps);
    sps = NULL;
    npf_node_stop(&node);
}

/* the quick retry while something waits (peers_fast_retry): only while a
 * connection or datagram younger than DEMAND_WAIT_MS waits, never after a
 * refusal, for DEMAND_WAIT_MS at most in DEMAND_FAST_GAP_MS */
static void test_fast_retry(void)
{
    static npf_peer p;
    static struct pend_conn pc[1];
    int64_t t = 1000000;
    p.pend = pc;
    CHECK(!peers_fast_retry(&p, "offline", t), "fast retry: nothing waits, none");
    p.npend = 1;
    pc[0].at = t - DEMAND_WAIT_MS;
    CHECK(!peers_fast_retry(&p, "offline", t), "fast retry: one waited out, none");
    pc[0].at = t;
    CHECK(!peers_fast_retry(&p, "forbidden", t) && !peers_fast_retry(&p, "busy", t)
              && !peers_fast_retry(&p, "rate_limited", t) && !peers_fast_retry(&p, "quota", t) && !p.fast_since,
          "fast retry: never after a refusal");
    CHECK(peers_fast_retry(&p, "offline", t) && p.fast_since == t, "fast retry: the peer offline, a run begins");
    pc[0].at = t + 20000;
    CHECK(peers_fast_retry(&p, "transport_lost", t + 20000) && peers_fast_retry(&p, "closed", t + 25000)
              && peers_fast_retry(&p, "no reply", t + 26000), "fast retry: within the run");
    pc[0].at = t + DEMAND_WAIT_MS;
    CHECK(!peers_fast_retry(&p, "offline", t + DEMAND_WAIT_MS), "fast retry: the run over (a trickle keeps nothing up)");
    pc[0].at = t + DEMAND_FAST_GAP_MS - 1;
    CHECK(!peers_fast_retry(&p, "offline", t + DEMAND_FAST_GAP_MS - 1), "fast retry: none until the gap is over");
    pc[0].at = t + DEMAND_FAST_GAP_MS;
    CHECK(peers_fast_retry(&p, "offline", t + DEMAND_FAST_GAP_MS) && p.fast_since == t + DEMAND_FAST_GAP_MS,
          "fast retry: a new run after the gap");
    p.npend = 0;
    p.pend = NULL;
}

/* a peer's own name and role as its session said (UT-72): made safe,
 * changed or not, a role other than admin or member is none */
static void test_remote_name(void)
{
    npf_peer_new pp = {.number = 4343, .connect = NPF_CONNECT_KEEP};
    char err[128], big[600];
    npf_peer *q = npf_peers_create(ps, &pp, err, sizeof err, NULL);
    CHECK(q && !npf_peer_remote_name(q)[0] && !npf_peer_role(q)[0], "remote name: none at first (%s)", err);
    if (!q)
        return;
    CHECK(npf_peer_remote_name_set(q, "\xe2\x80\xae" "NAS" "\x1b") == 1 && strcmp(npf_peer_remote_name(q), "NAS") == 0,
          "remote name: made safe, changed");
    CHECK(npf_peer_remote_name_set(q, "NAS") == 0, "remote name: the same again");
    memset(big, 'x', sizeof big - 1);
    big[sizeof big - 1] = 0;
    CHECK(npf_peer_remote_name_set(q, big) == 1 && strlen(npf_peer_remote_name(q)) == NPF_PEER_NAME_MAX,
          "remote name: cut to %d bytes", NPF_PEER_NAME_MAX);
    CHECK(npf_peer_remote_name_set(q, "a" "\xff") == 1 && !npf_peer_remote_name(q)[0], "remote name: not UTF-8, none");
    npf_peer_role_set(q, "member");
    CHECK(strcmp(npf_peer_role(q), "member") == 0, "role: member");
    npf_peer_role_set(q, "owner");
    CHECK(strcmp(npf_peer_role(q), "owner") == 0, "role: owner");
    npf_peer_role_set(q, "root");
    CHECK(!npf_peer_role(q)[0], "role: anything else is none");
    npf_peers_remove(ps, q);
}

static int ctrl_sink(void *arg, const uint8_t *buf, size_t len)
{
    (void)arg, (void)buf, (void)len;
    return 0;
}

/* a web page's forward: its first request's Host (security.md, DNS
 * rebinding): the head's verdicts, then a forward of a peer's tcp/http
 * resource refusing a page's name with 421 and letting localhost's in */
static void test_web_host(npf_loop *loop)
{
    static const struct { const char *head; int v; } heads[] = {
        {"GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", 1},
        {"GET / HTTP/1.1\r\nHost: localhost:8080\r\n\r\n", 1},
        {"GET / HTTP/1.1\r\nhost:LocalHost\r\n\r\n", 1},
        {"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n", 1},
        {"GET / HTTP/1.1\r\nHost: 192.168.1.20:8080\r\n\r\n", 1},
        {"GET / HTTP/1.1\r\nUser-Agent: x\r\nHost: r1a2b.localhost:8080\r\n\r\n", 1},
        {"GET / HTTP/1.1\r\nHost: evil.example:8080\r\n\r\n", 0},
        {"GET / HTTP/1.1\r\nHost: localhost.evil.example\r\n\r\n", 0},
        {"GET / HTTP/1.1\r\nHost: .localhost\r\n\r\n", 0},
        {"GET / HTTP/1.1\r\nHost: [fe80::zz]\r\n\r\n", 0},
        {"GET / HTTP/1.1\r\nHost: 127.0.0.1.nip.io\r\n\r\n", 0},
        {"GET / HTTP/1.0\r\n\r\n", 1},                  /* no Host: not a browser's */
        {"SSH-2.0-OpenSSH_9.6\r\n", 1},                 /* not http */
        {"\x16\x03\x01\x02\x10\x01\x11\x01\xfc\x03\x03\x10\x10\x10\x10\x10", 1},   /* TLS's: 16 bytes, no space */
        {"GET / HTTP/1.1\r\nHost: evil.exa", -1},       /* in parts: more */
        {"GET / HTTP/1.1\r\nAccept: */*\r\n", -1},
        {"GE", -1},
    };
    static const char res[] = "[{\"name\":\"web\",\"target\":\"localhost:80\",\"type\":\"tcp\",\"svc\":\"http\"},"
                              "{\"name\":\"ssh\",\"target\":\"127.0.0.1:22\",\"type\":\"tcp\"}]";
    static const uint8_t psk[32] = {5};
    npf_peer_new pn = {.host = "127.0.0.1", .port = 13, .psk = psk, .connect = NPF_CONNECT_ON_DEMAND};
    npf_fwd_new web = {.opt = 'L', .host = "127.0.0.1", .hostport = 80}, ssh = {.opt = 'L', .host = "127.0.0.1", .hostport = 22};
    char host[256], err[128], b[256], big[HTTP_HEAD_MAX];
    npf_fwd_state st = {0};
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    npf_peer *p;
    size_t k;
    int i, r = 0;
    for (k = 0; k < sizeof heads / sizeof heads[0]; k++) {
        int v = npf_http_host_ok(heads[k].head, strlen(heads[k].head), host, sizeof host);
        CHECK(v == heads[k].v, "Host check: %d for head %zu (%s), %d expected", v, k, host, heads[k].v);
    }
    memcpy(big, "GET / HTTP/1.1\r\n", 16);
    memset(big + 16, 'a', sizeof big - 16);
    CHECK(npf_http_host_ok(big, sizeof big, host, sizeof host) == 0, "Host check: 8 KB without a Host: refused");

    p = npf_peers_create(ps, &pn, err, sizeof err, NULL);
    CHECK(p && npf_peer_resources_set(p, res) == 0 && npf_peer_forward_add_parts(p, &web, 0, 0, err, sizeof err) == 0
              && npf_peer_forward_add_parts(p, &ssh, 0, 0, err, sizeof err) == 1, "web host: a peer, two forwards (%s)", err);
    if (!p)
        return;
    CHECK(peers_fwd_http(p->fwds[0]) && !peers_fwd_http(p->fwds[1]), "web host: the tcp/http resource's forward only");
    npf_peer_start(p);
    LOOP_UNTIL(loop, npf_peer_forward_state(p, 0, &st) >= 0 && st.lport, 250);
    a.sin_port = htons((uint16_t)st.lport);
    for (i = 0; i < 2; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0), n0 = p->npend;
        const char *req = i ? "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n" : "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n";
        CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0, "web host: connected");
        LOOP_UNTIL(loop, ps->nhw == 1, 250);
        CHECK(ps->nhw == 1 && p->npend == n0, "web host: waiting for its first request, not for the session");
        if (i) {                            /* sent in two parts: looked at again */
            send(fd, req, 20, 0);
            LOOP_UNTIL(loop, 0, 60);
            CHECK(ps->nhw == 1, "web host: half a head: still waiting");
            send(fd, req + 20, strlen(req) - 20, 0);
            LOOP_UNTIL(loop, p->npend == n0 + 1, 500);
            CHECK(ps->nhw == 0 && p->npend == n0 + 1, "web host: localhost let in (waits for the session)");
        } else {
            struct pollfd pfd = {.fd = fd, .events = POLLIN};
            send(fd, req, strlen(req), 0);
            LOOP_UNTIL(loop, ps->nhw == 0, 500);
            r = poll(&pfd, 1, 1000) == 1 ? (int)recv(fd, b, sizeof b - 1, 0) : -1;
            b[r > 0 ? r : 0] = 0;
            CHECK(ps->nhw == 0 && strncmp(b, "HTTP/1.1 421 ", 13) == 0 && eof_seen(fd),
                  "web host: evil.example answered 421 and closed (%.20s)", b);
        }
        close(fd);
    }
    {   /* one that says nothing: closed when the forward goes */
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0, "web host: a silent one");
        LOOP_UNTIL(loop, ps->nhw == 1, 250);
        npf_peers_remove(ps, p);
        for (i = 0; i < 5; i++)
            npf_loop_once(loop, 1);
        CHECK(ps->nhw == 0 && eof_seen(fd), "web host: its forward gone: closed with it");
        close(fd);
    }
    {   /* the peer's list not known (never heard, or not readable): never
         * "not a web page". The forward's connections wait for the session
         * and the list it brings, then go on as the list says: here a page's
         * request of a web page, refused (finding 5 of the third-party
         * review: it went through unchecked) */
        static const npf_tunnel_io io = {.write_ctrl = ctrl_sink};
        npf_peer_new un = {.host = "127.0.0.1", .port = 14, .psk = psk, .connect = NPF_CONNECT_ON_DEMAND};
        const char *req = "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n";
        struct pollfd pfd = {.events = POLLIN};
        npf_tunnel *t = npf_tunnel_new(loop, 1, &io, NULL, NULL);
        npf_peer *u = npf_peers_create(ps, &un, err, sizeof err, NULL);
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(u && t && npf_peer_forward_add_parts(u, &web, 0, 0, err, sizeof err) == 0 && peers_fwd_http(u->fwds[0]) == -1,
              "web host: no list heard from the peer: not known (%s)", err);
        if (!u || !t)
            return;
        CHECK(npf_peer_resources_set(u, "[{") == 0 && peers_fwd_http(u->fwds[0]) == -1, "web host: a list that cannot be read: not known");
        CHECK(npf_peer_resources_set(u, "[]") == 0 && peers_fwd_http(u->fwds[0]) == 0
                  && npf_peer_resources_set(u, res) == 0 && peers_fwd_http(u->fwds[0]) == 1 && peers_fwd_http(u->fwds[0]) == 1,
              "web host: a list of nothing: not a web page; the list again with the page: one (read when it changed)");
        free(u->resources);
        u->resources = NULL;
        npf_peer_start(u);
        LOOP_UNTIL(loop, npf_peer_forward_state(u, 0, &st) >= 0 && st.lport, 250);
        a.sin_port = htons((uint16_t)st.lport);
        CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0 && send(fd, req, strlen(req), 0) > 0,
              "web host: a page's request before the peer's list is known");
        LOOP_UNTIL(loop, u->npend == 1, 250);
        CHECK(u->npend == 1 && u->pend[0].ask && ps->nhw == 0 && u->call, "web host: held for the session and its list");
        if (u->npend == 1 && u->call) {
            int was = u->call->st;
            npf_tunnel_start(t);
            npf_tunnel_open_early(t);
            u->call->st = CS_UP;            /* the session ready (its tunnel takes connections) */
            u->call->tun = t;
            CHECK(npf_call_ready(u->call), "(a session ready)");
            peers_ready(u);
            CHECK(u->npend == 1 && ps->nhw == 0, "web host: the session ready, the list not here yet: still held");
            npf_peer_resources_set(u, res);
            peers_ready(u);
            CHECK(u->npend == 0 && ps->nhw == 1, "web host: the list came, a web page's: its first request's Host looked at");
            u->call->tun = NULL;
            u->call->st = was;
            LOOP_UNTIL(loop, ps->nhw == 0, 500);
            pfd.fd = fd;
            r = poll(&pfd, 1, 1000) == 1 ? (int)recv(fd, b, sizeof b - 1, 0) : -1;
            b[r > 0 ? r : 0] = 0;
            CHECK(strncmp(b, "HTTP/1.1 421 ", 13) == 0 && eof_seen(fd), "web host: evil.example answered 421 (%.20s)", b);
        }
        close(fd);
        npf_peers_remove(ps, u);
        for (i = 0; i < 5; i++)
            npf_loop_once(loop, 1);
        npf_tunnel_free(t);
    }
}

/* the node's calls told to its peers, as the engine does (a peer is
 * connected once it heard) */
static void ps_hook(npf_node *n, npf_call *c, int st, const char *why, void *arg)
{
    (void)n, (void)arg;
    npf_peers_on_call_state(ps, c, st, why);
}

/* ---- the devices' certificates kept (peers_certs.c, call-grant.md 4.1) ---- */

/* a certificate (security.md 3.2) of type for subject, signed by isk
 * (ipub), valid until not_after, with perms (0: none): its length */
static size_t mk_cert(uint8_t *out, int type, uint64_t subject, uint32_t not_after, const uint8_t isk[64],
                      const uint8_t ipub[32], const uint8_t sign[32], const uint8_t dh[32], unsigned perms)
{
    size_t p = 32;
    memset(out, 0, 32);
    out[0] = 1;
    out[1] = (uint8_t)type;
    npf_le32(out + 2, (uint32_t)npf_fp(ipub));
    npf_le64(out + 6, 7);
    npf_le64(out + 14, subject);
    npf_le32(out + 26, not_after);
    if (perms) {
        out[p] = 5, out[p + 1] = 2;
        npf_le16(out + p + 2, (uint16_t)perms);
        p += 4;
    }
    npf_le16(out + 30, (uint16_t)(p - 32));
    memcpy(out + p, sign, 32);
    memcpy(out + p + 32, dh, 32);
    npf_sign2(out + p + 64, isk, "npf-cert-v1", 11, out, p + 64);
    return p + 128;
}

static uint8_t rsk[64], rpub[32], isk[64], ipub[32];

/* number's chain (intermediate | node certificate) with dh as its key */
static size_t mk_chain(uint8_t *out, uint64_t number, const uint8_t dh[32], uint32_t not_after)
{
    size_t il = mk_cert(out, NPF_CERT_INTERMEDIATE, 0, 0xffffffffu, rsk, rpub, ipub, ipub, 1u << NPF_CERT_NODE);
    return il + mk_cert(out + il, NPF_CERT_NODE, number, not_after, isk, ipub, dh, dh, 0);
}

static int file_there(const char *path)
{
    return access(path, F_OK) == 0;
}

static void test_certs(npf_loop *loop)
{
    static npf_node node;
    static npf_local lc;
    char dir[] = "/tmp/npf-certs-XXXXXX", path[1100];
    uint8_t seed[32], dh[32], got[32], chain[1024];
    size_t cl;
    npf_peers *qs;
    uint64_t i;
    int ok;
    CHECK(offline_node(&node, loop, NULL, NULL) == 0 && mkdtemp(dir), "certs: set-up");
    if (fails)
        return;
    memset(seed, 1, 32);
    npf_acct_key(rsk, rpub, seed);
    memset(seed, 2, 32);
    npf_acct_key(isk, ipub, seed);
    memcpy(node.cfg.roots[0], rpub, 32);
    node.cfg.nroots = 1;
    snprintf(lc.path, sizeof lc.path, "%s/local.json", dir);
    snprintf(path, sizeof path, "%s/callee-certs.json", dir);
    if (!(qs = npf_peers_new(&node, &lc, NULL, NULL)))
        return;
    memset(dh, 9, 32);
    cl = mk_chain(chain, 4242, dh, 0xffffffffu);
    peers_cert_put(qs, 4242, chain, cl);
    CHECK(!file_there(path) && peers_cert_key(qs, 4242, got) < 0, "certs: none kept without an account session");
    node.account_id = 77;
    peers_cert_put(qs, 4242, chain, cl);
    CHECK(file_there(path) && peers_cert_key(qs, 4242, got) == 0 && memcmp(got, dh, 32) == 0,
          "certs: kept for the account, its key given back");
    peers_certs_free(qs);                   /* read again from the file */
    CHECK(peers_cert_key(qs, 4242, got) == 0 && memcmp(got, dh, 32) == 0, "certs: read back from callee-certs.json");
    /* another device's valid chain under this number: not its key, dropped */
    cl = mk_chain(chain, 4343, dh, 0xffffffffu);
    peers_cert_put(qs, 4242, chain, cl);
    CHECK(peers_cert_key(qs, 4242, got) < 0, "certs: another device's chain under the number: "
          "not used, dropped");
    /* expired: not used */
    cl = mk_chain(chain, 4242, dh, 1000);
    peers_cert_put(qs, 4242, chain, cl);
    CHECK(peers_cert_key(qs, 4242, got) < 0, "certs: an expired certificate is not used");
    /* a root taken away: not used */
    cl = mk_chain(chain, 4242, dh, 0xffffffffu);
    peers_cert_put(qs, 4242, chain, cl);
    node.cfg.roots[0][0] ^= 1;
    ok = peers_cert_key(qs, 4242, got) < 0;
    node.cfg.roots[0][0] ^= 1;
    CHECK(ok, "certs: a chain of a root no longer here is not used");
    /* at most 128, the oldest goes */
    for (i = 1; i <= 129; i++) {
        cl = mk_chain(chain, 5000 + i, dh, 0xffffffffu);
        peers_cert_put(qs, 5000 + i, chain, cl);
    }
    CHECK(peers_cert_key(qs, 5001, got) < 0 && peers_cert_key(qs, 5129, got) == 0
              && peers_cert_key(qs, 5002, got) == 0, "certs: 128 kept, the oldest went");
    peers_cert_drop(qs, 5002);
    CHECK(peers_cert_key(qs, 5002, got) < 0, "certs: dropped (callee_dh)");
    /* another account logged in: the table is dropped whole */
    node.account_id = 78;
    CHECK(peers_cert_key(qs, 5129, got) < 0 && !file_there(path), "certs: another account's session: none kept");
    peers_cert_put(qs, 5129, chain, cl);
    CHECK(file_there(path), "certs: the new account's written");
    npf_peers_certs_wipe(qs);
    CHECK(!file_there(path) && peers_cert_key(qs, 5129, got) < 0, "certs: a logout removes them");
    npf_peers_free(qs);
    npf_node_stop(&node);
    remove(path);
    rmdir(dir);
}

/* a session to the kept key, without a grant, ended with why; refused: the
 * call request's error reply, else a call_rejected (call-grant.md 4.3) */
static void cached_session(npf_peers *qs, npf_peer *q, int refused, const char *why)
{
    npf_call *c = call_new(qs->n, 1);
    if (!c)
        return;
    c->auth = AUTH_GRANT;
    c->refused = refused;
    q->st = PS_CALL;
    q->call = c;
    q->by_cache = 1;
    q->by_account = 1;
    npf_peers_on_call_state(qs, c, NPF_CALL_CLOSED, why);
    call_free(c);
}

static void test_signing_refused(npf_loop *loop)
{
    static npf_node node;
    static const npf_peers_cbs cbs = {.done = on_done};
    npf_peer_new pp = {.number = 4646, .connect = NPF_CONNECT_KEEP};
    npf_peer_new pd = {.number = 4747, .connect = NPF_CONNECT_ON_DEMAND, .idle_ms = 60000};
    npf_peers *qs;
    npf_peer *q, *d;
    char err[128];
    int k;
    CHECK(offline_node(&node, loop, NULL, NULL) == 0 && (qs = npf_peers_new(&node, NULL, &cbs, NULL)), "signing: set-up");
    if (!qs)
        return;
    q = npf_peers_create(qs, &pp, err, sizeof err, NULL);
    d = npf_peers_create(qs, &pd, err, sizeof err, NULL);
    CHECK(q && d, "signing: peers (%s)", err);
    if (!q || !d)
        return;
    /* the key not the device's: grant_get at once (soon), once; on demand too, not dropped */
    cached_session(qs, q, 1, "callee_dh");
    CHECK(q->st == PS_RETRY && q->key_stale && !q->by_cache && q->retry_at <= npf_mono_ms() && q->by_account,
          "callee_dh: at once, grant_get next (%d)", q->st);
    cached_session(qs, d, 1, "callee_dh");
    CHECK(d->st == PS_RETRY && d->key_stale, "callee_dh on demand: tried again at once, not left idle (%d)", d->st);
    /* the device's unavailable (call_rejected): as before, the account's access untouched */
    q->key_stale = 0;
    cached_session(qs, q, 0, "unavailable");
    CHECK(q->st == PS_RETRY && q->by_account && strcmp(q->last_why, "unavailable") == 0,
          "call_rejected unavailable: retried, still the account's (%s)", q->last_why);
    /* the platform: no access */
    done = 0;
    cached_session(qs, q, 1, "unavailable");
    CHECK(!q->by_account && done == 1 && strcmp(done_why, "not_paired") == 0,
          "refused unavailable: no access, a password asked (%s)", done_why);
    /* the session gone */
    done = 0;
    npf_peer_connect_put(q, NPF_CONNECT_KEEP, 0, 1);
    cached_session(qs, q, 1, "unauthenticated");
    CHECK(done == 1 && strcmp(done_why, "no_account") == 0, "refused unauthenticated: no_account (%s)", done_why);
    /* the terminal not approved: ended with that need, not retried */
    done = 0;
    npf_peer_connect_put(q, NPF_CONNECT_KEEP, 0, 1);
    q->st = PS_IDLE;
    cached_session(qs, q, 1, "terminal_unverified");
    CHECK(done == 1 && q->st == PS_ENDED && strcmp(done_why, "terminal_unverified") == 0 && q->by_account,
          "refused terminal_unverified: ended with it, until the terminal is approved (%s, %d)", done_why, q->st);
    /* a store failure: tried again, nothing asked */
    npf_peer_connect_put(q, NPF_CONNECT_KEEP, 0, 1);
    q->st = PS_IDLE;
    cached_session(qs, q, 1, "internal_error");
    CHECK(q->st == PS_RETRY && q->by_account, "refused internal_error: retried (%d)", q->st);
    npf_peers_remove(qs, q);
    npf_peers_remove(qs, d);
    for (k = 0; k < 5 && qs->gone; k++)
        npf_loop_once(loop, 1);
    npf_peers_free(qs);
    npf_node_stop(&node);
}

/* the call's reply: a grant's generations to the account layer, an error
 * reply marks the request refused (call-grant.md 4.3) */
static uint32_t gen_seen, kgen_seen;
static int gens;

static void on_gen(npf_node *n, uint32_t gen, uint32_t kgen, void *arg)
{
    (void)n, (void)arg;
    gen_seen = gen, kgen_seen = kgen, gens++;
}

static void reply_in(npf_node *n, const char *s)
{
    static npf_jtok tok[64];
    npf_json j;
    if (npf_json_parse(&j, s, strlen(s), tok, 64) == 0)
        node_msg(n, &j);
}

static void test_call_reply(npf_loop *loop)
{
    static npf_node node;
    npf_call *c;
    CHECK(offline_node(&node, loop, NULL, NULL) == 0, "reply: set-up");
    if (fails)
        return;
    node.on_grant_gen = on_gen;
    if (!(c = call_new(&node, 1)))
        return;
    c->call_req = 5;
    c->st = CS_CALLING;
    reply_in(&node, "{\"v\":1,\"type\":\"call\",\"reply_to\":\"r5\",\"status\":\"ok\",\"data\":{\"gen\":3,\"kgen\":2}}");
    CHECK(gens == 1 && gen_seen == 3 && kgen_seen == 2 && !npf_call_refused(c), "reply: ok with the grant's generations");
    reply_in(&node, "{\"v\":1,\"type\":\"call\",\"reply_to\":\"r5\",\"status\":\"ok\",\"data\":{}}");
    CHECK(gens == 1, "reply: none without them (a grant the caller brought)");
    reply_in(&node, "{\"v\":1,\"type\":\"call\",\"reply_to\":\"r5\",\"status\":\"error\",\"error\":\"offline\","
                    "\"data\":{\"gen\":4,\"kgen\":2}}");
    CHECK(gens == 2 && gen_seen == 4 && npf_call_refused(c), "reply: an error after the signing: its generations, "
          "the request refused");
    npf_node_stop(&node);
}

int test_peers(void)
{
    static npf_node node;
    static const npf_node_hooks hooks = {.on_call_state = ps_hook};
    static const npf_peers_cbs cbs = {.done = on_done, .refused = on_refused, .opened = on_opened};
    npf_loop *loop = npf_loop_new();
    npf_peer *p = NULL;
    int fd, i;

    CHECK(offline_node(&node, loop, &hooks, NULL) == 0, "peers: set-up");
    if (fails || !(ps = npf_peers_new(&node, NULL, &cbs, NULL)))
        return fails + 1;

    del_in_opened = 1;
    fd = mapped(loop, &p, 9);
    LOOP_UNTIL(loop, refused, 250);
    CHECK(opened == 1 && refused == 1 && refused_opened && strcmp(refused_why, "mapping_closed") == 0,
          "removed by opened: refused once, as opened, mapping_closed (%d, %d, %s)", opened, refused, refused_why);
    CHECK(eof_seen(fd), "the connection closed");
    CHECK(ps->nconns == 0 && p && p->npend == 0, "not waiting for the session, not counted (%d, %d)", ps->nconns,
          p ? p->npend : -1);
    if (fd >= 0)
        close(fd);

    del_in_opened = opened = refused = 0;
    fd = mapped(loop, &p, 10);
    CHECK(opened == 1 && p && p->npend == 1, "a connection waits for the session (%d)", p ? p->npend : -1);
    if (p)
        npf_peer_forward_del_at(p, 0);      /* refused: its callback removes the peer */
    CHECK(refused == 1 && ps->nconns == 0 && npf_peers_count(ps) == 1, "the mapping gone, the peer removed in its "
          "refusal: told once (%d), not counted (%d)", refused, ps->nconns);
    CHECK(eof_seen(fd), "the waiting connection closed");
    CHECK(canary >= 0 && fcntl(canary, F_GETFD) >= 0, "closed once: a descriptor opened in the callback stays");
    if (canary >= 0)
        close(canary);
    if (fd >= 0)
        close(fd);
    for (i = 0; i < 5; i++)
        npf_loop_once(loop, 1);             /* the removed peer freed */
    test_names(loop, &node);
    for (i = 0; i < 5; i++)
        npf_loop_once(loop, 1);
    test_states(loop);
    test_pake_tries(loop);
    test_remote_off(loop);
    test_codes(loop);
    test_remote_name();
    test_fast_retry();
    test_web_host(loop);
    test_certs(loop);
    test_signing_refused(loop);
    test_call_reply(loop);
    for (i = 0; i < 5; i++)
        npf_loop_once(loop, 1);
    npf_peers_free(ps);
    npf_node_stop(&node);
    npf_loop_free(loop);
    return fails;
}
#endif
