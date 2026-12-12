/* The relays' round trips (rprobe.c): the table as the platform sends it
 * (bad entries left out, 32 at most, what was measured kept for the entries
 * that stay), and the node against a fake relay on loopback: no probe while
 * the NAT is not measured; a round's probes (64-95 bytes, the entry's key);
 * only an answer to a probe of the round counts (the address, the key, the
 * round's nonce, the entry), and one of the right length; the login that
 * waits for the first answers goes on when they are all in; an entry silent
 * on its first address is found on its second; silent for two rounds it is
 * out; a round broken off counts nobody as silent. */
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "npf/bind.h"
#include "npf/json.h"
#include "npf/crypto.h"
#include "npf/node.h"
#include "npf/platform.h"
/* rprobe.c itself: its static parts (the table, a round's steps at a given
 * moment) with no test entry points in the library */
#include "../../src/node/rprobe.c"
#include "test.h"

static int logins;
static void on_login(npf_node *n, void *arg) { (void)n; (void)arg; logins++; }

typedef struct probe {
    uint8_t txid[NPF_TXID_SIZE];
    uint32_t ts;
    int len;
} probe;

/* the next RELAY_PROBE under key on fd within ms: 1, 0 none */
static int next_probe(int fd, const uint8_t key[32], int ms, probe *p)
{
    uint8_t wire[2048], plain[NPF_PKT_MAX];
    struct pollfd pf = {fd, POLLIN, 0};
    npf_siv_keys keys;
    npf_pkt pk;
    ssize_t n;
    npf_siv_derive(&keys, key, RS_LABEL);
    while (poll(&pf, 1, ms) > 0) {
        n = recv(fd, wire, sizeof wire, 0);
        if (n <= 4 || npf_pkt_open(&keys, NPF_DIR_REQ, wire + 4, (size_t)n - 4, plain, &pk) < 0 || pk.type != RS_PROBE || pk.body_len)
            continue;
        memcpy(p->txid, pk.txid, NPF_TXID_SIZE);
        p->ts = pk.ts_ms;
        p->len = (int)n;
        return 1;
    }
    return 0;
}

static void drain(int fd)
{
    uint8_t b[2048];
    struct pollfd pf = {fd, POLLIN, 0};
    while (poll(&pf, 1, 0) > 0 && recv(fd, b, sizeof b, 0) >= 0)
        ;
}

/* an answer of len bytes to p under key, as from the relay at from: what node_rs_input says */
static int answer(npf_node *n, const uint8_t key[32], const struct sockaddr_in *from, const probe *p, int type, int len)
{
    struct sockaddr_storage ss;
    npf_siv_keys keys;
    uint8_t out[256];
    int r;
    memset(&ss, 0, sizeof ss);
    memcpy(&ss, from, sizeof *from);
    npf_siv_derive(&keys, key, RS_LABEL);
    r = npf_pkt_seal(&keys, NPF_DIR_RESP, (uint8_t)type, p->txid, p->ts, NULL, 0, (size_t)len, out);
    return r > 0 ? node_rs_input(n, n->udp_fd, out, (size_t)r, &ss) : -1;
}

/* {"relays":[...]} into the node: welcome's (event 0) or the event's */
static void table(npf_node *n, const char *arr, int event)
{
    static npf_jtok tok[1024];
    static char m[16384];
    npf_json j;
    snprintf(m, sizeof m, "{\"relays\":%s}", arr);
    CHECK(npf_json_parse(&j, m, strlen(m), tok, 1024) >= 0, "JSON %s", m);
    table_in(n, &j, npf_json_get(&j, 0, "relays"), event);
}

static const char *ent(char *out, size_t cap, int id, const uint8_t key[32], const char *udp)
{
    char kb[48];
    npf_b64url_encode(key, 32, kb);
    snprintf(out, cap, "{\"id\":%d,\"udp\":[%s],\"pkey\":\"%s\"}", id, udp, kb);
    return out;
}

static rs_ent *of(npf_node *n, int id)
{
    int i;
    for (i = 0; n->rs && i < n->rs->ne; i++)
        if (n->rs->e[i].id == id)
            return &n->rs->e[i];
    return NULL;
}

/* the round's next step now, whatever its clock says */
static void step(npf_node *n)
{
    n->rs->step_at = 0;
    rs_timer(n->loop, n->rs);
}

static void test_table(void)
{
    static npf_node node;
    static char m[16384];
    npf_loop *loop = npf_loop_new();
    uint8_t key[32];
    char a[400], b[200], c[200], d[200], e3[200], kb[48];
    size_t len;
    int i;
    CHECK(offline_node(&node, loop, NULL, NULL) == 0, "set-up");
    if (fails)
        return;
    npf_random(key, 32);
    npf_b64url_encode(key, 16, kb);
    /* a short key, id 0, an id twice, IPv6 only, a port 0, no addresses: left out; five addresses: four */
    snprintf(m, sizeof m, "[%s,{\"id\":7,\"udp\":[\"192.0.2.1:9\"],\"pkey\":\"%s\"},%s,%s,%s,"
             "{\"id\":9,\"udp\":[\"192.0.2.1:0\"],\"pkey\":\"x\"},{\"id\":10},17,%s]",
             ent(a, sizeof a, 1001, key, "\"192.0.2.1:9920\",\"192.0.2.1:9921\",\"192.0.2.1:9922\",\"192.0.2.1:9923\",\"192.0.2.1:9924\""),
             kb, ent(b, sizeof b, 0, key, "\"192.0.2.1:9\""), ent(c, sizeof c, 1001, key, "\"192.0.2.9:9\""),
             ent(d, sizeof d, 8, key, "\"[2001:db8::1]:9\",\"192.0.2.1:0\",\"nonsense\""), ent(e3, sizeof e3, 3, key, "\"192.0.2.3:9920\""));
    table(&node, m, 0);
    CHECK(node.rs && node.rs->ne == 2 && of(&node, 1001) && of(&node, 1001)->na == 4 && of(&node, 3) && of(&node, 3)->na == 1
          && of(&node, 1001)->a[0].ip == inet_addr("192.0.2.1") && of(&node, 1001)->rtt == -1,
          "the table: %d entries", node.rs ? node.rs->ne : -1);
    /* what was measured stays with an entry that stays as it was; not at other addresses */
    of(&node, 1001)->rtt = 40;
    of(&node, 1001)->flags = 0;
    of(&node, 3)->rtt = 50;
    snprintf(m, sizeof m, "[%s,%s]",
             ent(a, sizeof a, 1001, key, "\"192.0.2.1:9920\",\"192.0.2.1:9921\",\"192.0.2.1:9922\",\"192.0.2.1:9923\""),
             ent(b, sizeof b, 3, key, "\"192.0.2.3:9999\""));
    table(&node, m, 1);
    CHECK(of(&node, 1001) && of(&node, 1001)->rtt == 40 && !(of(&node, 1001)->flags & RS_TODO)
          && of(&node, 3) && of(&node, 3)->rtt == -1 && of(&node, 3)->flags & RS_TODO, "an entry kept, an entry at another address");
    /* more than the table holds: the first 32 */
    len = (size_t)snprintf(m, sizeof m, "[");
    for (i = 0; i < 40; i++) {
        snprintf(b, sizeof b, "\"192.0.2.1:%d\"", 1000 + i);
        len += (size_t)snprintf(m + len, sizeof m - len, "%s%s", i ? "," : "", ent(a, sizeof a, 2000 + i, key, b));
    }
    snprintf(m + len, sizeof m - len, "]");
    table(&node, m, 0);
    CHECK(node.rs && node.rs->ne == RS_MAX && of(&node, 2031) && !of(&node, 2032) && !of(&node, 1001), "40 entries: %d", node.rs ? node.rs->ne : -1);
    /* an empty table, a welcome without one: nothing to measure */
    table(&node, "[]", 1);
    CHECK(!node.rs, "an empty table kept");
    node.th.rs_rtt = "1=80,1002=30";
    CHECK(test_extra(&node, 1) == 80 && test_extra(&node, 1002) == 30 && test_extra(&node, 100) == 0, "NPF_TEST_RS_RTT");
    node.th.rs_rtt = NULL;
    npf_node_stop(&node);
    npf_loop_free(loop);
}

static void test_round(void)
{
    static npf_node node;
    npf_node_hooks hooks;
    npf_loop *loop = npf_loop_new();
    struct sockaddr_in r1, r2, dead, me, stranger;
    uint8_t k1[32], k2[32], other[32];
    char m[1024], a[400], b[400], s1[64], s2[64], u1[80], u2[160], js[512];
    struct sockaddr_storage ss;
    probe p1, p2, q;
    npf_out o = {0};
    int f1, f2, fd, fc, fs, i;

    memset(&hooks, 0, sizeof hooks);
    hooks.on_login = on_login;
    f1 = lo_socket(SOCK_DGRAM, 0, &r1, sizeof r1);
    f2 = lo_socket(SOCK_DGRAM, 0, &r2, sizeof r2);
    fd = lo_socket(SOCK_DGRAM, 0, &dead, sizeof dead);
    fc = lo_socket(SOCK_DGRAM, 0, &me, sizeof me);
    fs = lo_socket(SOCK_DGRAM, 0, &stranger, sizeof stranger);
    CHECK(f1 >= 0 && f2 >= 0 && fd >= 0 && fc >= 0 && fs >= 0 && offline_node(&node, loop, &hooks, NULL) == 0, "set-up");
    if (fails)
        return;
    node.udp_fd = fc;
    npf_random(k1, 32);
    npf_random(k2, 32);
    npf_random(other, 32);
    /* relay 1 at r1; relay 2's first address is dead, its second r2 */
    memset(&ss, 0, sizeof ss);
    memcpy(&ss, &r1, sizeof r1);
    snprintf(u1, sizeof u1, "\"%s\"", npf_addr_str(&ss, s1, sizeof s1));
    memcpy(&ss, &dead, sizeof dead);
    npf_addr_str(&ss, s1, sizeof s1);
    memcpy(&ss, &r2, sizeof r2);
    snprintf(u2, sizeof u2, "\"%s\",\"%s\"", s1, npf_addr_str(&ss, s2, sizeof s2));
    snprintf(m, sizeof m, "[%s,%s]", ent(a, sizeof a, 1001, k1, u1), ent(b, sizeof b, 1002, k2, u2));

    /* the NAT not measured: the table waits, nothing is sent */
    table(&node, m, 0);
    rs_timer(loop, node.rs);
    CHECK(node.rs && node.rs->ne == 2 && !node.rs->stage && node.rs->todo_at == INT64_MAX && !next_probe(f1, k1, 50, &p1), "a probe before the NAT is measured");
    CHECK(node_rs_nat_settled(&node, 1) == 0, "a login waiting with no round running");

    /* measured: the round starts, the login waits for its first answers */
    node.nat_valid = node.nat_udp = 1;
    node.online = 1;
    node.rs->todo_at = INT64_MAX;
    CHECK(node_rs_nat_settled(&node, 1) == 1 && node.rs->stage == 1 && node.rs->login_waits, "the first login does not wait for the round");
    CHECK(next_probe(f1, k1, 300, &p1) == 1 && p1.len >= RS_REQ_MIN && p1.len <= RS_REQ_MAX, "relay 1's probe: %d bytes", p1.len);
    CHECK(next_probe(fd, k2, 300, &p2) == 1 && !next_probe(f2, k2, 20, &q), "relay 2's probe goes to its first address");
    CHECK(memcmp(p1.txid, p2.txid, 6) == 0 && p1.txid[6] != p2.txid[6] && p1.txid[7] == 0, "the round's txids");

    /* what is not an answer to a probe of the round */
    CHECK(answer(&node, k1, &stranger, &p1, RS_PROBE_ACK, 48) == 0, "an answer from another address taken");
    CHECK(answer(&node, other, &r1, &p1, RS_PROBE_ACK, 48) == 0, "an answer under another key taken");
    CHECK(answer(&node, k1, &r1, &p1, RS_PROBE_ACK, RS_ACK_MAX + 1) == 0 && answer(&node, k1, &r1, &p1, RS_PROBE_ACK, RS_ACK_MIN - 1) <= 0,
          "an answer of another length taken");
    CHECK(answer(&node, k1, &r1, &p2, RS_PROBE_ACK, 48) == 1 && answer(&node, k1, &r1, &p1, RS_PROBE, 48) == 1, "another entry's txid, another type: not dropped");
    q = p1;
    q.txid[0] ^= 1;
    CHECK(answer(&node, k1, &r1, &q, RS_PROBE_ACK, 48) == 1 && of(&node, 1001)->cur < 0 && logins == 0, "another round's answer counted");

    /* relay 1 answers: measured; the login still waits for relay 2, 150 ms at most */
    node.rs->step_at = INT64_MAX;       /* (the round's steps: when this test says) */
    usleep(20 * 1000);
    CHECK(answer(&node, k1, &r1, &p1, RS_PROBE_ACK, RS_ACK_MIN) == 1 && of(&node, 1001)->cur >= 20 && of(&node, 1001)->cur < 500
          && logins == 0 && node.rs->login_waits, "relay 1's answer: %d ms", of(&node, 1001)->cur);
    node.rs->login_at = 0;
    rs_timer(loop, node.rs);
    CHECK(logins == 1 && !node.rs->login_waits && of(&node, 1001)->rtt >= 20, "the login after its wait, with what answered");

    /* the second and third probes go only to what is silent; then the other addresses */
    drain(f1);
    drain(fd);
    step(&node);
    CHECK(!next_probe(f1, k1, 20, &q) && next_probe(fd, k2, 100, &q) == 1 && node.rs->step == 2, "the second probe");
    step(&node);
    step(&node);
    CHECK(node.rs->stage == 2 && next_probe(f2, k2, 300, &p2) == 1 && p2.txid[7] == 1, "the entry's second address is not tried");
    CHECK(answer(&node, k2, &dead, &p2, RS_PROBE_ACK, 60) == 1 && of(&node, 1002)->cur < 0, "an answer from the address it was not sent to");
    CHECK(answer(&node, k2, &r2, &p2, RS_PROBE_ACK, 60) == 1 && of(&node, 1002)->cur >= 0 && of(&node, 1002)->cur_idx == 1, "relay 2's answer on its second address");
    step(&node);
    step(&node);
    CHECK(!node.rs->stage && node.rs->measured && of(&node, 1002)->rtt >= 0 && of(&node, 1002)->idx == 1
          && !(of(&node, 1001)->flags & (RS_TODO | RS_IN)), "the round's end");
    CHECK(answer(&node, k2, &r2, &p2, RS_PROBE_ACK, 60) == 0, "an answer after the round taken");
    npf_node_rs_status(&node, &o);
    snprintf(js, sizeof js, "%s", o.failed ? "" : o.p);
    npf_out_free(&o);
    CHECK(strstr(js, "\"id\":1001") && strstr(js, "\"id\":1002") && strstr(js, s2), "status: %s", js);
    /* a later login waits for nothing */
    CHECK(node_rs_nat_settled(&node, 1) == 0, "a login waits again after a round was measured");

    /* a round broken off (the NAT is probed again) counts nobody as silent, and is run again */
    node.rs->full_at = 0;
    rs_timer(loop, node.rs);
    CHECK(node.rs->stage == 1, "the round of all");
    node.nat_valid = 0;
    step(&node);
    CHECK(!node.rs->stage && of(&node, 1001)->miss == 0 && of(&node, 1001)->rtt >= 0 && of(&node, 1001)->flags & RS_TODO, "a round broken off");
    node.nat_valid = 1;
    /* silent for one round: still reported; for two: out */
    for (i = 0; i < 2; i++) {
        node.rs->todo_at = 0;
        rs_timer(loop, node.rs);
        CHECK(node.rs->stage == 1, "round %d", i);
        while (node.rs->stage)
            step(&node);
        CHECK((of(&node, 1001)->rtt >= 0) == (i == 0) && of(&node, 1001)->miss == i + 1, "silent for %d rounds: rtt %d", i + 1, of(&node, 1001)->rtt);
        of(&node, 1001)->flags |= RS_TODO;
        of(&node, 1002)->flags |= RS_TODO;
    }
    /* a relay server that cannot be bound; a network change */
    of(&node, 1002)->rtt = 30;
    node_rs_unreachable(&node, 1002);
    CHECK(of(&node, 1002)->rtt == -1, "unreachable and still reported");
    of(&node, 1002)->rtt = 30;
    node_rs_net_change(&node);
    CHECK(of(&node, 1002)->rtt == -1 && of(&node, 1002)->flags & RS_TODO && node.rs->todo_at == INT64_MAX, "a network change keeps what was measured");
    node.udp_fd = -1;
    npf_node_stop(&node);
    CHECK(!node.rs, "the table after the stop");
    npf_loop_free(loop);
    close(f1), close(f2), close(fd), close(fc), close(fs);
}

/* connect_mode secure (relays only): the table is kept and measured as any
 * node's, the mode alone holds no round back; UDP on demand has no socket
 * to measure from and keeps no table */
static void test_secure(void)
{
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    struct sockaddr_in r1, me;
    uint8_t key[32];
    char m[512], a[400], s1[64], u1[80];
    struct sockaddr_storage ss;
    probe p;
    int f1 = lo_socket(SOCK_DGRAM, 0, &r1, sizeof r1), fc = lo_socket(SOCK_DGRAM, 0, &me, sizeof me);
    CHECK(f1 >= 0 && fc >= 0 && offline_node(&node, loop, NULL, NULL) == 0, "set-up");
    if (fails)
        return;
    node.cfg.secure = 1;
    node.udp_fd = fc;
    npf_random(key, 32);
    memset(&ss, 0, sizeof ss);
    memcpy(&ss, &r1, sizeof r1);
    snprintf(u1, sizeof u1, "\"%s\"", npf_addr_str(&ss, s1, sizeof s1));
    snprintf(m, sizeof m, "[%s]", ent(a, sizeof a, 1001, key, u1));
    table(&node, m, 0);
    CHECK(node.rs && of(&node, 1001), "secure: the table is kept");
    if (!node.rs)
        return;
    CHECK(blocked(&node) == 1, "secure: no round before the NAT is measured");
    node.nat_valid = node.nat_udp = 1;
    CHECK(blocked(&node) == 0, "secure: nothing in a round's way once UDP is known to work");
    CHECK(node_rs_nat_settled(&node, 0) == 0 && node.rs->stage == 1, "secure: the round starts when the NAT is measured");
    CHECK(next_probe(f1, key, 300, &p) == 1, "secure: the relay is probed");
    CHECK(answer(&node, key, &r1, &p, RS_PROBE_ACK, 48) == 1 && of(&node, 1001)->cur >= 0, "secure: the answer is the round trip");
    node.cfg.secure = 0;
    node.cfg.udp_on_demand = 1;
    table(&node, m, 1);
    CHECK(!node.rs, "UDP on demand: no table");
    node.udp_fd = -1;
    npf_node_stop(&node);
    npf_loop_free(loop);
    close(f1), close(fc);
}

int test_rprobe(void)
{
    test_table();
    test_round();
    test_secure();
    return fails;
}
