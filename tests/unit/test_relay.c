/* The UDP relay client's RELAY_BIND_ACKs (data-channel.md 9.2, 9.3): only
 * an answer to one of its last binds counts (its txid, ts_ms and kseq echoed), and
 * each once; a challenge to its RELAY_DATA (no txid) only when newer than the
 * last one taken and of about now. A replayed or foreign BIND_ACK makes the
 * client send nothing (it would burn the allocation's bind tokens) and
 * binds nothing. A fake relay on loopback: the
 * client's binds read from its socket, the answers fed to call_relay_input.
 * First the binder's table (architecture.md 3.3) at a fake time: binding
 * from the first address, the data along; probing from the address in
 * use, the data staying on it until another answers (Q2); the keepalive;
 * giving up. */
#define _GNU_SOURCE
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "npf/bind.h"
#include "npf/crypto.h"
#include "npf/json.h"
#include "npf/node.h"
#include "npf/platform.h"
#include "call_internal.h"
#include "test.h"

typedef struct bind_seen {
    uint8_t txid[NPF_TXID_SIZE];
    uint32_t ts;
    uint64_t kseq;
    uint8_t cookie[RELAY_COOKIE_SIZE];
    int flags;
} bind_seen;

/* the next RELAY_BIND the client sent within ms: 1, 0 none */
static int next_bind(int fd, const npf_siv_keys *keys, int ms, bind_seen *b)
{
    uint8_t wire[2048], plain[NPF_PKT_MAX];
    struct pollfd p = {fd, POLLIN, 0};
    npf_pkt pk;
    ssize_t n;
    while (poll(&p, 1, ms) > 0) {
        n = recv(fd, wire, sizeof wire, 0);
        if (n <= RELAY_HINT_SIZE || npf_pkt_open(keys, 0, wire + RELAY_HINT_SIZE, (size_t)n - RELAY_HINT_SIZE, plain, &pk) < 0
            || pk.type != PKT_RELAY_BIND || pk.body_len < RELAY_BIND_BODY)
            continue;
        memcpy(b->txid, pk.txid, NPF_TXID_SIZE);
        b->ts = pk.ts_ms;
        memcpy(b->cookie, pk.body, RELAY_COOKIE_SIZE);
        b->kseq = npf_rd64(pk.body + 8);
        b->flags = pk.body[16];
        return 1;
    }
    return 0;
}

/* the next datagram on fd within ms (lo_socket's are non-blocking, and
 * macOS hands a loopback datagram over after the send returns): its
 * length, -1 none */
static ssize_t recv_within(int fd, uint8_t *buf, size_t cap, int ms)
{
    struct pollfd p = {fd, POLLIN, 0};
    return poll(&p, 1, ms) > 0 ? recv(fd, buf, cap, 0) : -1;
}

/* a RELAY_BIND_ACK as the relay sends it: body = family | port | addr |
 * srv_time_ms | state | cookie | kseq | flags | t_s | learn */
static int ack_f(npf_call *c, const npf_siv_keys *keys, const struct sockaddr_storage *relay, const uint8_t *txid,
                 uint32_t ts, uint64_t kseq, int64_t srv_ms, int state, const uint8_t cookie[RELAY_COOKIE_SIZE],
                 int flags)
{
    uint8_t body[3 + 4 + 8 + 1 + RELAY_COOKIE_SIZE + 8 + 1 + 3] = {4, 0x12, 0x34, 127, 0, 0, 1}, out[128];
    int n;
    npf_le64(body + 7, (uint64_t)srv_ms);
    body[15] = (uint8_t)state;
    memcpy(body + 16, cookie, RELAY_COOKIE_SIZE);
    npf_le64(body + 24, kseq);
    body[32] = (uint8_t)flags;
    n = npf_pkt_seal(keys, 1, PKT_RELAY_BIND_ACK, txid, ts, body, sizeof body, 80, out);
    return n > 0 ? call_relay_input(c, out, (size_t)n, relay) : -1;
}

static int ack(npf_call *c, const npf_siv_keys *keys, const struct sockaddr_storage *relay, const uint8_t *txid,
               uint32_t ts, uint64_t kseq, int64_t srv_ms, int state, const uint8_t cookie[RELAY_COOKIE_SIZE])
{
    return ack_f(c, keys, relay, txid, ts, kseq, srv_ms, state, cookie, 0);
}

/* a run's binds, each at its deadline, until it gives up: their addresses
 * and the address in use at each; their number */
static int run_binds(relay_c *r, int seq[16], int cur[16])
{
    int n = 0;
    do {
        seq[n] = r->bi;
        cur[n] = r->cur;
    } while (++n < 16 && relay_bind_tick(r, r->at, RELAY_KEEPALIVE_MS) == 1);
    return n;
}

/* The binder's table (architecture.md 3.3) row by row, a fake clock, no
 * socket (the challenge's echo and which BIND_ACKs count: below, against a
 * relay on loopback) */
static void bind_table(void)
{
    relay_c r;
    int seq[16], cur[16], n, k;
    int64_t t = 1000000, ka = RELAY_KEEPALIVE_MS;
    static const int run3[] = {0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2};
    static const int probe3[] = {1, 1, 1, 1, 0, 0, 0, 0, 2, 2, 2, 2};
    memset(&r, 0, sizeof r);
    r.naddr = 3;
    r.cur = r.bi = 2;
    /* NONE, an allocation: BINDING(0, 0), a bind now and the next 700 ms on */
    relay_bind_begin(&r, 0, t);
    CHECK(r.state == RB_BINDING && r.bi == 0 && r.cur == 0 && r.at == t + RELAY_BIND_MS, "binding: %d at %d",
          r.state, r.bi);
    CHECK(relay_bind_tick(&r, t + RELAY_BIND_MS - 1, ka) == 0 && r.at == t + RELAY_BIND_MS, "a bind before its time");
    /* BINDING at its deadline: k < 3 the same address, k = 3 the next, the
     * data along; every address tried: GAVE_UP, no deadline */
    n = run_binds(&r, seq, cur);
    CHECK(n == 12 && r.state == RB_GAVE_UP && !r.at, "a run of %d binds, then %d", n, r.state);
    for (k = 0; k < 12 && k < n; k++)
        CHECK(seq[k] == run3[k] && cur[k] == run3[k], "run: bind %d to %d (data to %d)", k, seq[k], cur[k]);
    CHECK(relay_bind_tick(&r, t + 3600000, ka) == 0, "given up: a bind");
    /* GAVE_UP: a late answer of any address makes it the one in use; BOUND
     * the keepalive 25 s on */
    CHECK(relay_addr_take(&r, 1) == 1 && r.cur == 1 && r.bi == 1, "given up: a late answer");
    CHECK(relay_bind_up(&r, t, ka) == 1 && r.state == RB_BOUND && r.at == t + ka, "bound: %d at %lld", r.state,
          (long long)r.at);
    CHECK(relay_bind_up(&r, t, ka) == 0, "bound twice");
    CHECK(relay_addr_take(&r, 0) == 0 && relay_addr_take(&r, 1) == 1 && r.cur == 1, "bound: another address taken");
    /* BOUND at the keepalive: a bind to the address in use, 25 s on */
    CHECK(relay_bind_tick(&r, t + ka - 1, ka) == 0 && relay_bind_tick(&r, t + ka, ka) == 1 && r.state == RB_BOUND
          && r.at == t + 2 * ka && r.bi == 1, "the keepalive");
    /* the spare's BOUND: no keepalive (its relay pings) */
    relay_bind_up(&r, t, 0);
    CHECK(!r.at && relay_bind_tick(&r, t + 10 * ka, 0) == 0, "a spare's keepalive");
    /* BOUND, in doubt: PROBING from the address in use, then the others in
     * order, the data staying on it; none answers: GAVE_UP */
    relay_bind_begin(&r, 1, t);
    CHECK(r.state == RB_PROBING && r.bi == 1 && r.cur == 1 && r.at == t + RELAY_BIND_MS, "probing");
    n = run_binds(&r, seq, cur);
    CHECK(n == 12 && r.state == RB_GAVE_UP, "a probe of %d binds", n);
    for (k = 0; k < 12 && k < n; k++)
        CHECK(seq[k] == probe3[k] && cur[k] == 1, "probe: bind %d to %d (data to %d)", k, seq[k], cur[k]);
    /* PROBING: the first address answers: the one in use, the binds there; BOUND */
    r.cur = 1;
    relay_bind_begin(&r, 1, t);
    for (k = 0; k < 5; k++)
        relay_bind_tick(&r, r.at, ka);
    CHECK(r.state == RB_PROBING && r.bi == 0 && r.cur == 1, "probing the first address (%d, %d)", r.bi, r.cur);
    CHECK(relay_addr_take(&r, 0) == 1 && r.cur == 0 && r.bi == 0, "the answer of the first");
    CHECK(relay_bind_up(&r, t, ka) == 1 && r.state == RB_BOUND, "a probe answered");
    /* PROBING: the one in use answers late, the binds at the next: back to it */
    r.cur = 1;
    relay_bind_begin(&r, 1, t);
    for (k = 0; k < 9; k++)
        relay_bind_tick(&r, r.at, ka);
    CHECK(r.bi == 2 && relay_addr_take(&r, 1) == 1 && r.cur == 1 && r.bi == 1, "a late answer of the one in use");
    /* released, or handed to a call: NONE, no deadline, only the address in use */
    r.state = RB_NONE;
    r.at = 0;
    CHECK(r.state == RB_NONE && !r.at && relay_bind_tick(&r, t + 3600000, ka) == 0 && relay_addr_take(&r, 0) == 0
          && relay_addr_take(&r, 1) == 1, "released");
    /* an address in use beyond the addresses: binding from the first */
    r.cur = 3;
    relay_bind_begin(&r, 1, t);
    CHECK(r.state == RB_BINDING && r.cur == 0, "probing no address");
    /* one address: its 4 binds */
    memset(&r, 0, sizeof r);
    r.naddr = 1;
    relay_bind_begin(&r, 1, t);
    n = run_binds(&r, seq, cur);
    CHECK(n == 4 && seq[3] == 0 && cur[3] == 0, "one address: %d binds", n);
}

/* The node's time is the welcome's on this machine's clock, held within
 * what a relay's answers say (srv_ms .. srv_ms + rtt), by a thousandth of
 * the time since the welcome at most (2026-12-09: 6.2 s off after 16 h) */
static void clock_held(void)
{
    npf_node n;
    int64_t t;
    memset(&n, 0, sizeof n);
    node_clock_seen(&n, 5000, 100);
    CHECK(!n.clock_known && n.clock_base_ms == 0, "no welcome yet: a relay set the time");
    n.clock_known = 1;
    n.clock_base_ms = 1000000;
    n.clock_at = npf_mono_ms() - 3600000;       /* an hour ago: 3.6 s at most */
    t = npf_node_time(&n);
    node_clock_seen(&n, t - 50, 100);
    CHECK(n.clock_moved == 0, "within the answer's round trip: moved %lld", (long long)n.clock_moved);
    node_clock_seen(&n, t + 400, 3000);
    CHECK(n.clock_moved == 0, "an answer 3 s late taken");
    node_clock_seen(&n, t + 400, 100);
    CHECK(n.clock_moved > 380 && n.clock_moved <= 400 && n.clock_base_ms == 1000000 + n.clock_moved,
          "behind the relay's stamp: moved %lld", (long long)n.clock_moved);
    node_clock_seen(&n, t - 9000, 100);
    CHECK(n.clock_moved == -3600 && n.clock_base_ms == 1000000 - 3600, "9 s ahead after an hour: moved %lld",
          (long long)n.clock_moved);
}

int test_relay(void)
{
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    npf_siv_keys keys;
    struct sockaddr_storage relay, me;
    uint8_t rid[8], akey[32], foreign[NPF_TXID_SIZE], zero[NPF_TXID_SIZE] = {0};
    uint8_t ck1[RELAY_COOKIE_SIZE] = {1, 1, 1, 1, 1, 1, 1, 1}, ck2[RELAY_COOKIE_SIZE] = {2, 2, 2, 2, 2, 2, 2, 2},
            ck3[RELAY_COOKIE_SIZE] = {3, 3, 3, 3, 3, 3, 3, 3};
    char js[512], rb[16], kb[48], ra[64];
    npf_jtok tok[32];
    npf_json j;
    int64_t t1;
    m_relay rel;
    bind_seen b1, b2, b3;
    npf_call *c;
    int fr, fc, len;

    bind_table();
    fr = lo_socket(SOCK_DGRAM, 0, &relay, sizeof relay);
    fc = lo_socket(SOCK_DGRAM, 0, &me, sizeof me);
    CHECK(fr >= 0 && fc >= 0 && offline_node(&node, loop, NULL, NULL) == 0, "set-up");
    if (fails)
        return fails;
    node.udp_fd = fc;                   /* the node's main socket: the test's */
    c = call_new(&node, 1);
    CHECK(c != NULL, "call");
    if (!c)
        return fails;
    snprintf(c->call_id_s, sizeof c->call_id_s, "relay-test");
    npf_random(rid, 8);
    npf_random(akey, 32);
    npf_random(foreign, sizeof foreign);
    npf_siv_derive(&keys, akey, LABEL_RELAY);
    npf_b64url_encode(rid, 8, rb);
    npf_b64url_encode(akey, 32, kb);
    len = snprintf(js, sizeof js, "{\"relay\":{\"mode\":\"udp\",\"relay_id\":\"%s\",\"alloc_key\":\"%s\",\"udp\":[\"%s\"]}}",
                   rb, kb, npf_addr_str(&relay, ra, sizeof ra));
    CHECK(npf_json_parse(&j, js, (size_t)len, tok, 32) >= 0
          && npf_msg_parse(&m_relay_d, &j, npf_json_get(&j, 0, "relay"), &rel, NULL, 0) == 0, "relay JSON");
    call_relay_setup(c, &rel);
    CHECK(call_has_relay(c) && c->pu.r.state == RB_BINDING, "the relay taken");

    /* the first bind; a challenge to a txid it never sent, and ones with its
     * txid but another ts_ms or kseq: nothing sent */
    CHECK(next_bind(fr, &keys, 500, &b1) == 1, "the first RELAY_BIND");
    ack(c, &keys, &relay, foreign, b1.ts, b1.kseq, npf_node_time(&node), 0, ck1);
    ack(c, &keys, &relay, b1.txid, b1.ts - 5000, b1.kseq, npf_node_time(&node), 0, ck1);
    ack(c, &keys, &relay, b1.txid, b1.ts, b1.kseq + 1, npf_node_time(&node), 0, ck1);
    CHECK(next_bind(fr, &keys, 100, &b2) == 0, "a foreign challenge answered");
    /* its own: echoed at once with the cookie */
    ack(c, &keys, &relay, b1.txid, b1.ts, b1.kseq, npf_node_time(&node), 0, ck1);
    CHECK(next_bind(fr, &keys, 300, &b2) == 1 && memcmp(b2.cookie, ck1, sizeof ck1) == 0, "the challenge echoed");
    /* the same challenge again (a replay, past the 200 ms between echoes): nothing */
    usleep(250 * 1000);
    ack(c, &keys, &relay, b1.txid, b1.ts, b1.kseq, npf_node_time(&node), 0, ck1);
    CHECK(next_bind(fr, &keys, 100, &b3) == 0, "a replayed challenge answered");
    /* "bound" for a txid it did not send, or for none: not bound */
    ack(c, &keys, &relay, foreign, b2.ts, b2.kseq, npf_node_time(&node), RELAY_ACK_BOUND, ck1);
    ack(c, &keys, &relay, zero, b2.ts, 0, npf_node_time(&node), RELAY_ACK_BOUND, ck1);
    CHECK(c->pu.r.state == RB_BINDING, "bound by a foreign BIND_ACK");
    /* the answer to the echo binds */
    ack(c, &keys, &relay, b2.txid, b2.ts, b2.kseq, npf_node_time(&node), RELAY_ACK_BOUND, ck1);
    CHECK(c->pu.r.state == RB_BOUND, "not bound by its own BIND_ACK");
    CHECK(c->pu.r.had && c->pu.p.rt_ok > 0, "bound: no round trip, or not marked bound once");

    /* The node measured no UDP on the network it came to: the WS relay is
     * asked for at once, unless a path had a round trip over UDP since */
    node.nat_valid = 1;
    node.nat_udp = 0;
    c->keys_ready = 1;
    node.net_ms = node.nat_ms = c->pu.p.rt_ok;
    pm_check(c);
    CHECK(c->pm.need != PM_NEED_WS, "a BIND_ACK since the network changed: the WS relay asked for");
    node.net_ms = c->pu.p.rt_ok + 1;
    pm_check(c);
    CHECK(c->pm.need != PM_NEED_WS, "the profile is the old network's: the WS relay asked for");
    node.nat_ms = node.net_ms;
    pm_check(c);
    CHECK(c->pm.need == PM_NEED_WS, "no UDP since the network changed: need %d", c->pm.need);
    c->pm.need = 0;
    node.nat_udp = 1;
    node.net_ms = node.nat_ms = 0;

    /* what a path starts with: its kind's value; a relay with none yet not
     * the direct path's; a direct path with none, or the same kind again,
     * the old path's (0) */
    CHECK(pm_start_rate(&c->pm, PK_DIRECT, PK_UDP_RELAY) == PM_RELAY_START, "a first relay's start");
    CHECK(pm_start_rate(&c->pm, PK_UDP_RELAY, PK_DIRECT) == 0 && pm_start_rate(&c->pm, PK_UDP_RELAY, PK_UDP_RELAY) == 0,
          "a first direct path, another allocation: not the old path's");
    c->pm.left[PK_UDP_RELAY] = 300000;
    c->pm.left[PK_DIRECT] = 5000000;
    CHECK(pm_start_rate(&c->pm, PK_DIRECT, PK_UDP_RELAY) == 300000 && pm_start_rate(&c->pm, PK_UDP_RELAY, PK_DIRECT) == 5000000
          && pm_start_rate(&c->pm, PK_DIRECT, PK_DIRECT) == 0, "a kind's own value not given");
    c->pm.left[PK_UDP_RELAY] = c->pm.left[PK_DIRECT] = 0;

    /* a challenge to its RELAY_DATA (no txid: the NAT gave a new port):
     * answered when newer than the last one and of about now, once */
    usleep(250 * 1000);
    t1 = npf_node_time(&node);
    ack(c, &keys, &relay, zero, (uint32_t)t1, 0, t1, 0, ck2);
    CHECK(next_bind(fr, &keys, 300, &b3) == 1 && memcmp(b3.cookie, ck2, sizeof ck2) == 0, "a data challenge echoed");
    /* not newer than the last one; newer but 2 minutes ahead of now */
    usleep(250 * 1000);
    ack(c, &keys, &relay, zero, (uint32_t)npf_node_time(&node), 0, t1, 0, ck3);
    ack(c, &keys, &relay, zero, (uint32_t)npf_node_time(&node), 0, npf_node_time(&node) + 120000, 0, ck3);
    ack(c, &keys, &relay, b1.txid, b1.ts, b1.kseq, npf_node_time(&node), 0, ck3);
    CHECK(next_bind(fr, &keys, 100, &b3) == 0, "an old data challenge answered");
    /* the cookie of what was refused was not taken */
    CHECK(memcmp(c->pu.r.cookie, ck2, sizeof ck2) == 0, "cookie of a refused BIND_ACK taken");

    call_free(c);
    node.udp_fd = -1;
    npf_node_stop(&node);
    clock_held();
    npf_loop_free(loop);
    close(fr);
    close(fc);
    return fails;
}

/* ---- RELAY_DATA (data-channel.md 9.2) ---- */

#include "vectors_go.h"

static size_t unhex2(const char *hex, uint8_t *out, size_t cap)
{
    size_t n = 0;
    unsigned v;
    while (hex[0] && hex[1] && n < cap && sscanf(hex, "%2x", &v) == 1) {
        out[n++] = (uint8_t)v;
        hex += 2;
    }
    return n;
}

/* the Go relay's vectors (npfcrypto vectors_test.go): the keys of an
 * alloc_key, a datagram each way, the hint unmasked; and SipHash-2-4-64's
 * reference vector */
static void rdata_vectors(void)
{
    static const char *pkts[2] = {V_RDATA_PKT0, V_RDATA_PKT1};
    static const char *ktag[2] = {V_RDATA_KTAG0, V_RDATA_KTAG1}, *kmask[2] = {V_RDATA_KMASK0, V_RDATA_KMASK1};
    static const uint32_t seqs[2] = {V_RDATA_SEQ0, V_RDATA_SEQ1};
    static const int lens[2] = {40, RDATA_ATAG};
    uint8_t key[32], rid[8], want[128], w[128], k16[16], m[15], hint[3];
    rdata_keys k;
    uint32_t seq;
    int i, dir;
    size_t n;
    for (i = 0; i < 16; i++) k16[i] = (uint8_t)i;
    for (i = 0; i < 15; i++) m[i] = (uint8_t)i;
    CHECK(npf_siphash64(k16, m, 15) == 0xa129ca6149be45e5ULL, "SipHash-2-4-64 reference vector");
    for (i = 0; i < 32; i++) key[i] = (uint8_t)(0x20 + i);
    unhex2(V_RDATA_RELAY_ID, rid, 8);
    rdata_derive(&k, key);
    for (dir = 0; dir < 2; dir++) {
        CHECK(unhex2(ktag[dir], want, 16) == 16 && memcmp(k.tag[dir], want, 16) == 0, "k_tag[%d]", dir);
        CHECK(unhex2(kmask[dir], want, 16) == 16 && memcmp(k.mask[dir], want, 16) == 0, "k_mask[%d]", dir);
        n = unhex2(pkts[dir], want, sizeof want);
        CHECK(n == (size_t)(RDATA_HDR + lens[dir]), "vector %d length", dir);
        for (i = 0; i < lens[dir]; i++)
            w[RDATA_HDR + i] = (uint8_t)(0x30 + i + dir);
        rdata_seal(&k, dir, rid, seqs[dir], w, (size_t)lens[dir]);
        CHECK(memcmp(w, want, n) == 0, "RELAY_DATA dir %d differs from the Go relay's", dir);
        CHECK(rdata_hint(want, n, hint) == 0 && memcmp(hint, rid, 3) == 0, "hint of dir %d", dir);
        CHECK(rdata_open(&k, dir, hint, want, n, &seq) == 0 && seq == seqs[dir], "open dir %d", dir);
        CHECK(rdata_open(&k, 1 - dir, hint, want, n, &seq) < 0, "opened with the other direction's keys");
        CHECK(rdata_open(&k, dir, hint, want, n - 1, &seq) < 0, "a cut datagram opened");
        want[RDATA_HDR + 2] ^= 1;
        CHECK(rdata_open(&k, dir, hint, want, n, &seq) < 0, "a changed AnLiu tag opened");
    }
    CHECK(rdata_hint(want, RDATA_HDR + RDATA_ATAG - 1, hint) < 0, "a too short RELAY_DATA");

    /* hop repair: the RELAY_NACK as the Go relay opens it, the RELAY_DATA it sends again */
    n = unhex2(V_RNACK_PKT, want, sizeof want);
    rdata_nack_seal(&k, NPF_DIR_REQ, rid, V_RNACK_SEQ, V_RNACK_FIRST, V_RNACK_MASK, w);
    CHECK(n == RDATA_NACK_LEN && memcmp(w, want, n) == 0, "RELAY_NACK differs from the Go relay's");
    CHECK(rdata_hint(want, n, hint) == 0 && memcmp(hint, rid, 3) == 0 && rdata_open(&k, NPF_DIR_REQ, hint, want, n, &seq) < 0,
          "a RELAY_NACK opened as a RELAY_DATA");
    n = unhex2(V_RDATA_RESENT_PKT, want, sizeof want);
    CHECK(n == RDATA_HDR + RDATA_ATAG && rdata_open(&k, NPF_DIR_RESP, hint, want, n, &seq) == 1 && seq == 7,
          "the Go relay's RELAY_DATA sent again");
    for (i = 0; i < RDATA_ATAG; i++)
        w[RDATA_HDR + i] = (uint8_t)(0x31 + i);
    rdata_seal_tf(&k, NPF_DIR_RESP, rid, RDATA_TF | RDATA_RESENT, 7, w, RDATA_ATAG);
    CHECK(memcmp(w, want, n) == 0, "a RELAY_DATA sent again differs from the Go relay's");
    rdata_seal_tf(&k, NPF_DIR_RESP, rid, RDATA_TF | 2, 7, w, RDATA_ATAG);
    CHECK(rdata_open(&k, NPF_DIR_RESP, hint, w, n, &seq) < 0, "a RELAY_DATA with an unknown flag opened");
}

/* the RELAY_NACKs due at t: their number; the first one's in first and mask */
static int nacks_at(relay_hop *h, int64_t t, uint32_t *first, uint64_t *mask)
{
    uint32_t f;
    uint64_t m;
    int n = 0;
    while (relay_hop_due(h, t, &f, &m))
        if (n++ == 0) {
            *first = f;
            *mask = m;
        }
    return n;
}

/* Hop repair's table of the seqs missed (relay_hop.c, hop-repair.md 5) at a fake time */
static void hop_table(void)
{
    relay_hop h;
    uint32_t first = 0;
    uint64_t mask = 0;
    int64_t t = 5000000;
    int i, w150 = HOP_WAIT(150);

    /* the relay has not said HOP: only nxt moves; from where it says so, gaps count */
    relay_hop_reset(&h);
    relay_hop_rx(&h, 1, 0, 1, t);
    relay_hop_rx(&h, 3, 0, 1, t);
    CHECK(h.n == 0 && h.nxt == 4 && !h.at && h.rtt == HOP_RTT_INIT, "no HOP: %d missed, next %u", h.n, h.nxt);
    relay_hop_ack(&h, 10, 1, 150);
    CHECK(h.on && h.rtt == 150 && !h.sampled, "HOP said: rtt %d", h.rtt);
    relay_hop_ack(&h, 9, 0, 150);
    CHECK(h.on, "an older bind's answer took HOP back");
    relay_hop_rx(&h, 6, 0, 1, t);
    CHECK(h.n == 2 && h.miss[0].seq == 4 && h.miss[1].seq == 5 && h.at == t + HOP_REORDER_MS && h.nxt == 7, "a gap of two");
    /* reported when HOP_REORDER_MS old, in one RELAY_NACK; again after 1.25 rtt + 30 */
    CHECK(nacks_at(&h, t + HOP_REORDER_MS - 1, &first, &mask) == 0, "reported early");
    t += HOP_REORDER_MS;
    CHECK(nacks_at(&h, t, &first, &mask) == 1 && first == 4 && mask == 1 && h.at == t + w150 && h.named == 2 && h.nacks == 1,
          "the first report: first %u mask %llx", first, (unsigned long long)mask);
    CHECK(nacks_at(&h, t + w150 - 1, &first, &mask) == 0, "reported again early");
    /* 4 comes again after 180 ms: the first sample is the estimate; 5 itself, late: none */
    relay_hop_rx(&h, 4, 1, 1, t + 180);
    CHECK(h.n == 1 && h.repaired == 1 && h.sampled && h.rtt == 180, "repaired: rtt %d", h.rtt);
    relay_hop_rx(&h, 5, 0, 1, t + 181);
    CHECK(h.n == 0 && h.late == 1 && h.rtt == 180, "the original, late: rtt %d", h.rtt);
    relay_hop_rx(&h, 5, 1, 1, t + 190);
    relay_hop_rx(&h, 5, 0, 1, t + 191);
    CHECK(h.wasted == 1 && h.n == 0 && h.rtt == 180, "one sent again that had come: %u", h.wasted);
    relay_hop_ack(&h, 11, 1, 20);
    CHECK(h.rtt == 180, "a bind's round trip over a sample");
    /* the next samples weigh 1/8; one given up after two reports, its second answer no sample */
    t += 1000;
    relay_hop_rx(&h, 9, 0, 1, t);                    /* 7 and 8 missed */
    CHECK(nacks_at(&h, t + 5, &first, &mask) == 1 && first == 7 && mask == 1, "the next gap");
    relay_hop_rx(&h, 7, 1, 1, t + 5 + 100);
    CHECK(h.rtt == 170 && h.n == 1, "the second sample: rtt %d", h.rtt);
    i = HOP_WAIT(180);                              /* (8's wait: of the estimate when it was reported) */
    CHECK(nacks_at(&h, t + 5 + i, &first, &mask) == 1 && first == 8 && mask == 0 && h.miss[0].reports == 2, "the second report");
    relay_hop_rx(&h, 8, 1, 1, t + 5 + i + 400);
    CHECK(h.n == 0 && h.rtt == 170 && h.repaired == 3, "the answer to one of two reports sampled: rtt %d", h.rtt);
    t += 2000;
    relay_hop_rx(&h, 11, 0, 1, t);                   /* 10 */
    CHECK(nacks_at(&h, t + 5, &first, &mask) == 1 && nacks_at(&h, t + 5 + HOP_WAIT(170), &first, &mask) == 1 && first == 10,
          "two reports");
    CHECK(nacks_at(&h, t + 5 + 2 * HOP_WAIT(170), &first, &mask) == 0 && h.n == 0 && !h.at && h.lost == 1,
          "given up after two: %d left, %u lost", h.n, h.lost);
    relay_hop_rx(&h, 10, 0, 1, t + 3000);
    CHECK(h.late == 1 && h.wasted == 1 && h.nxt == 12, "one given up, then come: nothing");

    /* a gap of HOP_JUMP counts, a longer one does not */
    relay_hop_reset(&h);
    relay_hop_ack(&h, 1, 1, 5);
    CHECK(h.rtt == HOP_RTT_MIN, "the floor: %d", h.rtt);
    relay_hop_ack(&h, 2, 1, HOP_RTT_BIND + 1);
    CHECK(h.rtt == HOP_RTT_MIN, "a bind's round trip of over a second taken");
    relay_hop_rx(&h, HOP_JUMP, 0, 1, t);             /* 0..63: the first of all too */
    CHECK(h.n == HOP_JUMP && h.miss[0].seq == 0, "the allocation's first datagrams: %d", h.n);
    relay_hop_rx(&h, 2 * HOP_JUMP + 2, 0, 1, t);     /* 65 skipped */
    CHECK(h.n == HOP_JUMP && h.nxt == 2 * HOP_JUMP + 3, "a jump of %d counted", HOP_JUMP + 1);
    /* the table full: the oldest go */
    relay_hop_rx(&h, 3 * HOP_JUMP + 3, 0, 1, t);
    relay_hop_rx(&h, 3 * HOP_JUMP + 6, 0, 1, t + 1);
    CHECK(h.n == HOP_MISS && h.lost == 2 && h.miss[0].seq == 2 && h.miss[HOP_MISS - 1].seq == 3 * HOP_JUMP + 5,
          "full: %d, %u lost, from %u", h.n, h.lost, h.miss[0].seq);
    /* a RELAY_NACK reaches 65 seqs: 2..63 in one, the next 64 in another, the last 2 a millisecond later */
    CHECK(nacks_at(&h, t + HOP_REORDER_MS, &first, &mask) == 2 && first == 2 && mask == ((uint64_t)1 << 61) - 1
          && h.named == HOP_MISS - 2, "two RELAY_NACKs: first %u mask %llx, %u named", first, (unsigned long long)mask, h.named);
    CHECK(nacks_at(&h, t + HOP_REORDER_MS + 1, &first, &mask) == 1 && first == 3 * HOP_JUMP + 4 && mask == 1, "the last two");
    /* the allocation no longer in use: nothing missed, only nxt moves; in use again: from there */
    relay_hop_off(&h);
    relay_hop_rx(&h, 3 * HOP_JUMP + 10, 0, 0, t);
    relay_hop_rx(&h, 3 * HOP_JUMP + 8, 1, 0, t);
    CHECK(h.n == 0 && !h.at && h.nxt == 3 * HOP_JUMP + 11 && h.on, "not in use: %d missed", h.n);
    relay_hop_rx(&h, 3 * HOP_JUMP + 12, 0, 1, t);
    CHECK(h.n == 1 && h.miss[0].seq == 3 * HOP_JUMP + 11, "in use again");
    /* HOP taken back by a newer bind's answer */
    relay_hop_ack(&h, 3, 0, 20);
    relay_hop_rx(&h, 3 * HOP_JUMP + 20, 0, 1, t);
    CHECK(!h.on && h.n == 0 && !h.at, "HOP taken back: %d missed", h.n);

    /* seq wraps */
    relay_hop_reset(&h);
    relay_hop_ack(&h, 1, 1, 100);
    h.nxt = 0xfffffffeu;
    relay_hop_rx(&h, 1, 0, 1, t);
    CHECK(h.n == 3 && h.nxt == 2 && nacks_at(&h, t + 5, &first, &mask) == 1 && first == 0xfffffffeu && mask == 3,
          "across the wrap: first %x mask %llx", first, (unsigned long long)mask);
    relay_hop_rx(&h, 0xffffffffu, 1, 1, t + 105);
    relay_hop_rx(&h, 0, 0, 1, t + 106);
    CHECK(h.n == 1 && h.miss[0].seq == 0xfffffffeu && h.rtt == 100, "repaired across the wrap");

    /* a round trip above 400 ms: one report; above 900: none */
    relay_hop_reset(&h);
    relay_hop_ack(&h, 1, 1, HOP_RTT_ONCE + 1);
    relay_hop_rx(&h, 1, 0, 1, t);
    CHECK(nacks_at(&h, t + 5, &first, &mask) == 1 && first == 0 && h.n == 1
          && nacks_at(&h, t + 5 + HOP_WAIT(HOP_RTT_ONCE + 1), &first, &mask) == 0 && h.n == 0 && h.named == 1 && h.lost == 1,
          "rtt %d: one report", HOP_RTT_ONCE + 1);
    relay_hop_ack(&h, 2, 1, HOP_RTT_ONCE);
    relay_hop_rx(&h, 3, 0, 1, t);
    CHECK(nacks_at(&h, t + 5, &first, &mask) == 1 && nacks_at(&h, t + 5 + HOP_WAIT(HOP_RTT_ONCE), &first, &mask) == 1
          && first == 2 && h.named == 3, "rtt %d: two reports", HOP_RTT_ONCE);
    relay_hop_reset(&h);
    relay_hop_ack(&h, 1, 1, HOP_RTT_NONE + 1);
    relay_hop_rx(&h, 1, 0, 1, t);
    CHECK(h.n == 1 && nacks_at(&h, t + 5, &first, &mask) == 0 && h.n == 0 && !h.named && h.lost == 1,
          "rtt %d: no report", HOP_RTT_NONE + 1);
    relay_hop_ack(&h, 2, 1, HOP_RTT_NONE);
    relay_hop_rx(&h, 3, 0, 1, t);
    CHECK(nacks_at(&h, t + 5, &first, &mask) == 1 && first == 2 && nacks_at(&h, t + 5 + HOP_WAIT(HOP_RTT_NONE), &first, &mask) == 0
          && h.named == 1, "rtt %d: one report", HOP_RTT_NONE);
}

/* a RELAY_DATA from the relay (seq, a 40-byte datagram) */
static size_t rdata_from(const rdata_keys *k, const uint8_t rid[8], uint32_t seq, uint8_t *w)
{
    memset(w + RDATA_HDR, 0x5a, 40);
    rdata_seal(k, NPF_DIR_RESP, rid, seq, w, 40);
    return RDATA_HDR + 40;
}

/* a RELAY_NACK as the relay opens it: 0 and its seq, first and mask */
static int nack_open(const rdata_keys *k, const uint8_t rid[8], const uint8_t *w, uint32_t *seq, uint32_t *first,
                     uint64_t *mask)
{
    uint8_t in[9], b[12], again[RDATA_NACK_LEN];
    uint64_t m = npf_siphash64(k->mask[NPF_DIR_REQ], w, 8);
    if ((uint8_t)(w[11] ^ (uint8_t)m) != RDATA_NACK_TF)
        return -1;
    *seq = npf_rd32(w + 12) ^ (uint32_t)(m >> 8);
    memcpy(in, w, 8);
    memcpy(b, w + RDATA_HDR, sizeof b);
    in[8] = 1;
    npf_le64(b, npf_rd64(b) ^ npf_siphash64(k->mask[NPF_DIR_REQ], in, sizeof in));
    in[8] = 2;
    npf_le32(b + 8, npf_rd32(b + 8) ^ (uint32_t)npf_siphash64(k->mask[NPF_DIR_REQ], in, sizeof in));
    *first = npf_rd32(b);
    *mask = npf_rd64(b + 4);
    rdata_nack_seal(k, NPF_DIR_REQ, rid, *seq, *first, *mask, again);
    return memcmp(again, w, sizeof again) == 0 ? 0 : -1;
}

/* a call with the relay object of a UDP allocation at addr */
static npf_call *relay_call(npf_node *n, npf_json *j, npf_jtok *tok, const uint8_t rid[8], const uint8_t key[32],
                            const struct sockaddr_storage *addr)
{
    static char js[2][512];
    static int k;
    char rb[16], kb[48], ra[64];
    char *s = js[k++ & 1];
    m_relay rel;
    npf_call *c = call_new(n, 1);
    int len;
    if (!c)
        return NULL;
    snprintf(c->call_id_s, sizeof c->call_id_s, "rdata-%d", k);
    npf_b64url_encode(rid, 8, rb);
    npf_b64url_encode(key, 32, kb);
    len = snprintf(s, 512, "{\"relay\":{\"mode\":\"udp\",\"relay_id\":\"%s\",\"alloc_key\":\"%s\",\"udp\":[\"%s\"]}}",
                   rb, kb, npf_addr_str(addr, ra, sizeof ra));
    if (npf_json_parse(j, s, (size_t)len, tok, 32) < 0
        || npf_msg_parse(&m_relay_d, j, npf_json_get(j, 0, "relay"), &rel, NULL, 0) < 0)
        return NULL;
    call_relay_setup(c, &rel);
    return c;
}

/* the node's demux: a RELAY_DATA finds its call by the hint (two calls on
 * two relays with the same 3-byte hint: the source and the tag decide),
 * nothing else takes it; one in the SIV encapsulation of before 2026-10-28
 * is not taken. What goes out has 16 bytes before the datagram. */
int test_relay_data(void)
{
    static npf_node node;
    npf_loop *loop = npf_loop_new();
    struct sockaddr_storage r1, r2, me;
    uint8_t rid1[8], rid2[8], key1[32], key2[32], w[2048], got[2048], dgram[40], hint[3];
    npf_jtok tok[2][32];
    npf_json j[2];
    rdata_keys k1, k2;
    npf_siv_keys siv1;
    npf_call *c1, *c2;
    int f1, f2, fc;
    ssize_t n;
    uint32_t seq;
    size_t len;

    fails = 0;
    rdata_vectors();
    hop_table();
    f1 = lo_socket(SOCK_DGRAM, 0, &r1, sizeof r1);
    f2 = lo_socket(SOCK_DGRAM, 0, &r2, sizeof r2);
    fc = lo_socket(SOCK_DGRAM, 0, &me, sizeof me);
    CHECK(f1 >= 0 && f2 >= 0 && fc >= 0 && offline_node(&node, loop, NULL, NULL) == 0, "set-up");
    if (fails)
        return fails;
    node.udp_fd = fc;
    npf_random(rid1, 8);
    memcpy(rid2, rid1, 3);              /* the same 3-byte hint on another relay */
    rid2[3] = (uint8_t)~rid1[3];
    npf_random(key1, 32);
    npf_random(key2, 32);
    rdata_derive(&k1, key1);
    rdata_derive(&k2, key2);
    npf_siv_derive(&siv1, key1, LABEL_RELAY);
    c1 = relay_call(&node, &j[0], tok[0], rid1, key1, &r1);
    c2 = relay_call(&node, &j[1], tok[1], rid2, key2, &r2);
    CHECK(c1 && c2, "the calls");
    if (fails)
        return fails;

    /* to the relay: 16 bytes more than the datagram */
    memset(dgram, 0x11, sizeof dgram);
    while (recv_within(f1, got, sizeof got, 50) > 0)          /* the binds */
        ;
    path_udp_tx(&c1->pu.p, dgram, sizeof dgram);
    path_udp_tx(&c1->pu.p, dgram, sizeof dgram);
    n = recv_within(f1, got, sizeof got, 1000);
    CHECK(n == RDATA_HDR + (ssize_t)sizeof dgram && rdata_hint(got, (size_t)n, hint) == 0 && memcmp(hint, rid1, 3) == 0
          && rdata_open(&k1, NPF_DIR_REQ, hint, got, (size_t)n, &seq) == 0 && seq == 0
          && memcmp(got + RDATA_HDR, dgram, sizeof dgram) == 0, "a RELAY_DATA to the relay");
    n = recv_within(f1, got, sizeof got, 1000);
    CHECK(n > 0 && rdata_open(&k1, NPF_DIR_REQ, hint, got, (size_t)n, &seq) == 0 && seq == 1, "the next seq");
    path_udp_tx(&c1->pu.p, dgram, RDATA_ATAG - 1);           /* no AnLiu datagram is this short */
    CHECK(recv_within(f1, got, sizeof got, 50) < 0, "a datagram shorter than its tag sent");

    /* pm_send over the call's own paths: the primary by its kind (the direct
     * path, the UDP relay, the WS relay: here with no relay connection, so
     * nothing on UDP), the second to the UDP relay */
    {
        struct sockaddr_storage pa;
        int fp = lo_socket(SOCK_DGRAM, 0, &pa, sizeof pa);
        c1->pd.fd = fc;
        c1->pd.addr = pa;
        c1->pd.p.health = PH_UP;
        pm_add(&c1->pm, &c1->pu.p);
        pm_add(&c1->pm, &c1->pd.p);
        pm_send(&c1->pm, dgram, sizeof dgram);
        CHECK(recv_within(fp, got, sizeof got, 1000) == (ssize_t)sizeof dgram && recv_within(f1, got, sizeof got, 50) < 0,
              "pm_send: the direct path primary");
        pm_health(&c1->pm, &c1->pd.p, PH_SUSPECT);
        pm_send(&c1->pm, dgram, sizeof dgram);
        CHECK(recv_within(fp, got, sizeof got, 1000) == (ssize_t)sizeof dgram
              && recv_within(f1, got, sizeof got, 1000) == RDATA_HDR + (ssize_t)sizeof dgram,
              "pm_send: the direct path in doubt, the UDP relay second");
        pm_del(&c1->pm, &c1->pd.p);
        pm_send(&c1->pm, dgram, sizeof dgram);
        CHECK(recv_within(f1, got, sizeof got, 1000) == RDATA_HDR + (ssize_t)sizeof dgram
              && recv_within(fp, got, sizeof got, 50) < 0, "pm_send: the UDP relay primary");
        c1->pw.p.health = PH_UP;
        pm_add(&c1->pm, &c1->pw.p);
        pm_send(&c1->pm, dgram, sizeof dgram);
        CHECK(recv_within(f1, got, sizeof got, 50) < 0 && recv_within(fp, got, sizeof got, 50) < 0,
              "pm_send: the WS relay primary, alone");
        pm_del(&c1->pm, &c1->pw.p);
        c1->pd.fd = -1;
        close(fp);
    }

    /* from the relays: by the hint, the source and the tag (the caller has
     * no keys yet: the datagram is kept for them, relay_early_keep) */
    len = rdata_from(&k2, rid2, 5, w);
    CHECK(node_udp_input(&node, fc, w, len, &r2) == 1 && c2->nrearly == 1 && c1->nrearly == 0, "to the second call");
    len = rdata_from(&k1, rid1, 5, w);
    CHECK(node_udp_input(&node, fc, w, len, &r1) == 1 && c1->nrearly == 1 && c2->nrearly == 1, "to the first call");
    CHECK(node_udp_input(&node, fc, w, len, &r2) == 0 && c1->nrearly == 1 && c2->nrearly == 1,
          "a RELAY_DATA from the other relay's address taken");
    w[RDATA_HDR + 20] ^= 1;    /* past the AnLiu tag: the node's AnLiu decides (here: kept for it) */
    CHECK(node_relay_data_input(&node, w, len, &r1) == 1 && c1->nrearly == 2, "a same-length change");
    w[RDATA_HDR + 1] ^= 1;     /* the AnLiu tag */
    CHECK(node_relay_data_input(&node, w, len, &r1) == 0 && c1->nrearly == 2, "a changed AnLiu tag taken");
    len = rdata_from(&k1, rid1, 6, w);
    CHECK(node_relay_data_input(&node, w, len + 1, &r1) == 0 && node_relay_data_input(&node, w, len - 1, &r1) == 0
          && c1->nrearly == 2, "a longer or shorter datagram taken");
    w[11] ^= 0x10;              /* tf */
    CHECK(node_relay_data_input(&node, w, len, &r1) == 0, "another type taken");

    /* the SIV encapsulation of before 2026-10-28, with the allocation's key: not taken */
    {
        uint8_t *p = w + NPF_SIV_TAG_SIZE;
        p[0] = PKT_RELAY_DATA;
        p[1] = 0;
        npf_le32(p + 2, 1);
        memset(p + 6, 0x77, 40);
        npf_siv_seal(&siv1, NPF_DIR_RESP, w, 46);
        node_udp_input(&node, fc, w, NPF_SIV_TAG_SIZE + 46, &r1);
        CHECK(c1->nrearly == 2, "a RELAY_DATA in the old format taken");
    }

    /* Hop repair against the relay (relay_hop.h): until the relay says HOP
     * only the next seq is kept; every UDP bind asks, the WS relay's does not */
    {
        relay_c *r = &c1->pu.r, rc;
        uint8_t ck[RELAY_COOKIE_SIZE] = {7, 7, 7, 7, 7, 7, 7, 7}, plain[NPF_PKT_MAX];
        bind_seen b;
        npf_pkt pk;
        uint32_t first = 0, sq = 0, s0;
        uint64_t mask = 0;
        int nr = c1->nrearly, wl, w1;
        CHECK(!r->hop.on && r->hop.n == 0 && r->hop.nxt == 6 && !r->hop.at, "no HOP yet: %d missed, next %u", r->hop.n,
              r->hop.nxt);
        while (recv_within(f1, got, sizeof got, 50) > 0)
            ;
        node.th.no_hop = 1;
        relay_bind_send(r, &node, 0, 0);
        CHECK(next_bind(f1, &siv1, 300, &b) == 1 && b.flags == 0, "NPF_TEST_NO_HOP: flags %d", b.flags);
        node.th.no_hop = 0;
        wl = relay_ws_bind(&node, &siv1, rid1, 5, w);
        CHECK(wl > 8 && npf_pkt_open(&siv1, 0, w + 8, (size_t)wl - 8, plain, &pk) == 0 && pk.type == PKT_RELAY_BIND
              && pk.body_len >= RELAY_BIND_BODY && pk.body[16] == 0, "the WS relay's bind says HOP");
        /* a challenge to our RELAY_DATA (no txid) saying HOP: not the relay's word; the answer to our bind is */
        {
            static const uint8_t zero[NPF_TXID_SIZE] = {0};
            ack_f(c1, &siv1, &r1, zero, 0, 0, npf_node_time(&node), 0, ck, RELAY_F_HOP);
            CHECK(!r->hop.on, "HOP taken from a challenge to our data");
            while (recv_within(f1, got, sizeof got, 50) > 0)    /* (its echo) */
                ;
        }
        relay_bind_send(r, &node, 0, 0);
        CHECK(next_bind(f1, &siv1, 300, &b) == 1 && b.flags == RELAY_F_HOP, "a RELAY_BIND's flags %d", b.flags);
        ack_f(c1, &siv1, &r1, b.txid, b.ts, b.kseq, npf_node_time(&node), RELAY_ACK_BOUND, ck, RELAY_F_HOP);
        CHECK(r->state == RB_BOUND && r->hop.on && r->hop.rtt >= HOP_RTT_MIN && r->hop.rtt < HOP_RTT_INIT && !r->hop.sampled,
              "HOP: on %d rtt %d", r->hop.on, r->hop.rtt);
        w1 = HOP_WAIT(r->hop.rtt);              /* (the bind's round trip: the wait of the first report) */
        /* 8 comes: 6 and 7 missed, the call's timer armed for them; the datagram goes where it went */
        len = rdata_from(&k1, rid1, 8, w);
        CHECK(node_relay_data_input(&node, w, len, &r1) == 1 && r->hop.n == 2 && r->hop.at && c1->nrearly == nr + 1
              && npf_timer_pending(&c1->t_due) && c1->due_at <= r->hop.at
              && call_due(c1, npf_mono_ms()) <= r->hop.at, "a gap: %d missed", r->hop.n);
        usleep((HOP_REORDER_MS + 2) * 1000);
        s0 = r->seq;
        path_udp_hop_tick(c1);
        n = recv_within(f1, got, sizeof got, 1000);
        CHECK(n == RDATA_NACK_LEN && nack_open(&k1, rid1, got, &sq, &first, &mask) == 0 && sq == s0 && r->seq == s0 + 1
              && first == 6 && mask == 1, "the RELAY_NACK: %zd bytes, seq %u (%u), first %u mask %llx", n, sq, s0, first,
              (unsigned long long)mask);
        CHECK(n > 0 && rdata_hint(got, (size_t)n, hint) == 0 && rdata_open(&k1, NPF_DIR_REQ, hint, got, (size_t)n, &seq) < 0,
              "a RELAY_NACK that opens as a RELAY_DATA");
        /* 6 sent again: taken as any datagram, a round trip sampled; 7 named once more, then given up */
        memset(w + RDATA_HDR, 0x5a, 40);
        rdata_seal_tf(&k1, NPF_DIR_RESP, rid1, RDATA_TF | RDATA_RESENT, 6, w, 40);
        CHECK(node_relay_data_input(&node, w, RDATA_HDR + 40, &r1) == 1 && r->hop.n == 1 && r->hop.repaired == 1
              && r->hop.sampled && c1->nrearly == nr + 2, "the one sent again: %d missed", r->hop.n);
        usleep((useconds_t)(w1 + 8) * 1000);
        path_udp_hop_tick(c1);
        n = recv_within(f1, got, sizeof got, 1000);
        CHECK(n == RDATA_NACK_LEN && nack_open(&k1, rid1, got, &sq, &first, &mask) == 0 && sq == s0 + 1 && first == 7
              && mask == 0, "the second report: first %u mask %llx", first, (unsigned long long)mask);
        usleep((useconds_t)(HOP_WAIT(r->hop.rtt) + 8) * 1000);
        path_udp_hop_tick(c1);
        CHECK(recv_within(f1, got, sizeof got, 50) < 0 && r->hop.n == 0 && !r->hop.at && r->hop.lost == 1
              && r->hop.nacks == 2 && r->hop.named == 3, "given up: %d missed, %u lost", r->hop.n, r->hop.lost);
        /* the relay given up for the direct path: nothing missed, only the next seq moves */
        len = rdata_from(&k1, rid1, 12, w);
        node_relay_data_input(&node, w, len, &r1);
        CHECK(r->hop.n == 3, "a gap again: %d", r->hop.n);
        path_udp_off(c1);
        len = rdata_from(&k1, rid1, 20, w);
        CHECK(r->hop.n == 0 && !r->hop.at && relay_data_open(r, rid1, w, len, &r1, npf_mono_ms()) == 1 && r->hop.n == 0
              && r->hop.nxt == 21, "not in use: %d missed, next %u", r->hop.n, r->hop.nxt);
        rdata_seal_tf(&k1, NPF_DIR_RESP, rid1, RDATA_TF | RDATA_RESENT, 19, w, 40);
        CHECK(relay_data_open(r, rid1, w, len, &r1, npf_mono_ms()) == 2, "one sent again not told from a first one");
        /* the same allocation taken again: its state kept (the relay's seqs go on); another: none */
        rc = *r;
        relay_bind_take(&rc, &node, rid1, key1, &r1, 1);
        CHECK(rc.hop.nxt == 21 && rc.hop.on && rc.hop.sampled, "the same allocation again: next %u", rc.hop.nxt);
        relay_bind_take(&rc, &node, rid2, key2, &r1, 1);
        CHECK(rc.hop.nxt == 0 && !rc.hop.on && !rc.hop.sampled && rc.hop.rtt == HOP_RTT_INIT && !rc.hop.nacks,
              "another allocation: next %u", rc.hop.nxt);
    }

    call_free(c1);
    call_free(c2);
    node.udp_fd = -1;
    npf_node_stop(&node);
    npf_loop_free(loop);
    close(f1);
    close(f2);
    close(fc);
    return fails;
}
