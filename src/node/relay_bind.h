/* Binding a relay allocation (data-channel.md 9.2), a call's (path_udp.c)
 * or the node's spare (home.c): zero-cookie RELAY_BIND, the challenge with
 * our address's cookie, a RELAY_BIND echoing it; only BIND_ACKs answering
 * our last binds count (txid, ts_ms, kseq); the relay drops a kseq not above
 * the last it took. */
#ifndef NPF_RELAY_BIND_H
#define NPF_RELAY_BIND_H

#include "npf/sys.h"
#include <stdint.h>

#include "npf/bind.h"
#include "npf/json.h"
#include "npf/node.h"
#include "npf/siv.h"

#include "relay_hop.h"

#define LABEL_RELAY        "NPF-RELAY-v1"
#define PKT_RELAY_BIND     7
#define PKT_RELAY_BIND_ACK 8
#define PKT_RELAY_DATA     9
#define PKT_RELAY_PING     10        /* a spare's keepalive (home-binding.md 9.4) */
#define PKT_RELAY_NACK     11        /* under RELAY_DATA's header: the seqs missed (hop repair, relay_hop.h) */
#define RELAY_HINT_SIZE    4         /* relay_id[0..3] in the clear before every control packet to the relay */
#define RELAY_COOKIE_SIZE  8
#define RELAY_BIND_BODY    21        /* cookie(8) | kseq(8) | flags(1) | ping_id(4) */
#define RELAY_F_PONG       1         /* RELAY_BIND flags: the answer to the ping ping_id (a spare) */
#define RELAY_F_OTHER      2         /* ... the main socket sent elsewhere since the last ping */
#define RELAY_F_NEWNET     4         /* ... the network changed: the relay learns again */
#define RELAY_F_HOP        8         /* RELAY_BIND flags: we send RELAY_NACKs; BIND_ACK flags: the relay takes them */
#define RELAY_ACK_BOUND    1         /* RELAY_BIND_ACK state: the relay sends to this address (0: a challenge) */
#define RELAY_BIND_MS      700       /* binding: a RELAY_BIND every 700 ms, 4 to an address, then the next */
#define RELAY_SENT         8         /* the last RELAY_BINDs whose BIND_ACK is taken */
enum { RELAY_LEARNING, RELAY_LEARNED, RELAY_UNSTABLE };   /* a spare's learning (RELAY_PING, BIND_ACK) */

/* RELAY_DATA (data-channel.md 9.2, relay_data.c): a 16-byte header, the AnLiu datagram after it */
#define LABEL_RDATA        "NPF-RDATA-v2"
#define RDATA_HINT         3         /* relay_id[0..2], masked in the header */
#define RDATA_HDR          16        /* tag(8) | hint(3) | tf(1) | seq(4), before the AnLiu datagram */
#define RDATA_ATAG         12        /* the AnLiu datagram's tag, its first bytes, covered by the header's */
#define RDATA_TF           (PKT_RELAY_DATA << 4)    /* tf: type (high 4 bits) | flags (low 4) */
#define RDATA_RESENT       1         /* tf flags: sent again by the relay, for a RELAY_NACK (it never takes one) */
#define RDATA_NACK_TF      (PKT_RELAY_NACK << 4)
#define RDATA_NACK_LEN     (RDATA_HDR + 12)         /* a RELAY_NACK: the header, then (first(4) | mask(8)) masked */

/* RELAY_DATA's keys: k_tag[dir], k_mask[dir] (SipHash), bytes 0..15 and 16..31 of
 * the KDF block dir of alloc_key under LABEL_RDATA (npf_siv_derive's enc[dir]) */
typedef struct rdata_keys {
    uint8_t tag[2][16], mask[2][16];
} rdata_keys;

void rdata_derive(rdata_keys *k, const uint8_t alloc_key[32]);
/* w = header(RDATA_HDR) | the datagram (dlen >= RDATA_ATAG): the header filled in for dir, hint, seq;
 * rdata_seal_tf: under another tf (RDATA_TF | RDATA_RESENT: as the relay sends one again) */
void rdata_seal(const rdata_keys *k, int dir, const uint8_t hint[RDATA_HINT], uint32_t seq, uint8_t *w, size_t dlen);
void rdata_seal_tf(const rdata_keys *k, int dir, const uint8_t hint[RDATA_HINT], uint8_t tf, uint32_t seq, uint8_t *w,
                   size_t dlen);
/* the hint of a RELAY_DATA, unmasked (no key needed): 0, or -1 too short to be one */
int  rdata_hint(const uint8_t *w, size_t len, uint8_t hint[RDATA_HINT]);
/* w (RDATA_NACK_LEN bytes): the RELAY_NACK of first and mask (bit i: first + 1 + i too) under the sender's seq */
void rdata_nack_seal(const rdata_keys *k, int dir, const uint8_t hint[RDATA_HINT], uint32_t seq, uint32_t first,
                     uint64_t mask, uint8_t *w);
/* verify a RELAY_DATA of dir whose unmasked hint is hint: its seq and 0, or
 * 1 one sent again (RDATA_RESENT); -1 not one */
int  rdata_open(const rdata_keys *k, int dir, const uint8_t hint[RDATA_HINT], const uint8_t *w, size_t len,
                uint32_t *seq);

/* The binding's states (architecture.md 3.3): BINDING from the first
 * address, the data going along; PROBING from the address in use, the data
 * staying on it until another answers; BOUND; GAVE_UP, every address tried.
 * Its owner sends the binds (relay_bind_send) and keeps the deadline, at */
enum { RB_NONE, RB_BINDING, RB_PROBING, RB_BOUND, RB_GAVE_UP };

typedef struct relay_c {
    int      state;             /* RB_* */
    int64_t  at;                /* the next bind (mono ms): BINDING, PROBING the run's next; BOUND the keepalive; 0 none */
    uint8_t  relay_id[8];
    uint8_t  alloc_key[32];
    npf_siv_keys keys;          /* the control packets */
    rdata_keys dkeys;           /* RELAY_DATA */
    struct sockaddr_storage addr[4];
    int      naddr;
    int      cur;               /* the address in use: the data goes there */
    int      bi;                /* the address the binds go to (cur, but while a probe tries the others) */
    int      nth, first;        /* the run: its nth address (0..naddr-1), and the one it began with */
    int      tries;             /* binds to bi in this run after the first */
    uint32_t seq;
    uint8_t  cookie[8];         /* the relay's cookie for our address (RELAY_BIND_ACK), echoed in RELAY_BIND */
    uint64_t kseq;              /* the last bind's */
    int64_t  echo_ms;           /* when a challenge was last answered at once (mono ms) */
    struct {                    /* the last binds: a BIND_ACK counts once, for one of them */
        uint8_t  txid[NPF_TXID_SIZE];
        uint32_t ts;
        uint64_t kseq;
        int64_t  at;            /* sent (mono ms); 0: answered */
    } sent[RELAY_SENT];
    int      nsent;
    uint64_t chal_srv;          /* srv_time_ms of the last challenge to our RELAY_DATA taken */
    int64_t  last_tx;           /* the last bind sent (mono ms) */
    int      had;               /* bound once: the relay has (had) an address of ours on this allocation */
    relay_hop hop;              /* what the relay sent and did not come (relay_hop.h); the allocation's: kept by a call that takes a spare */
} relay_c;

/* a RELAY_BIND_ACK body: family | port | addr | srv_time_ms | state | cookie | kseq | flags | t_s(2) | learn(1) */
typedef struct relay_ack {
    struct sockaddr_storage addr;   /* the source the relay saw (R); IPv4 only */
    int64_t  srv_ms;
    int      state;
    uint8_t  cookie[8];
    uint64_t kseq;
    int      flags;             /* RELAY_F_HOP */
    int      t_s, learn;        /* a spare's: the silence after which the relay pings, its learning */
    int64_t  rtt;               /* since the bind it answers (-1: a challenge to RELAY_DATA) */
} relay_ack;
/* a RELAY_PING body: family | port | addr (R) | srv_time_ms(8) | ping_id(4) | t_s(2) | learn(1) | try(1) */
typedef struct relay_ping {
    struct sockaddr_storage addr;
    int64_t  srv_ms;
    uint32_t ping_id;
    int      t_s, learn;
} relay_ping;

/* a RELAY_PING (plain: pl bytes opened, the header first): 0, or -1 */
int  relay_ping_parse(const uint8_t *plain, size_t pl, relay_ping *p);
/* an allocation (NONE -> BINDING from its first address, relay_bind_begin):
 * no cookie, no binds answered; another one than r had: no hop repair
 * state either (the same one again: the relay's seqs go on) */
void relay_bind_take(relay_c *r, npf_node *n, const uint8_t id[8], const uint8_t key[32],
                     const struct sockaddr_storage *addr, int naddr);
/* a RELAY_BIND to the address binds go to (RELAY_BIND_DST) from the main
 * socket, unless the tests block it (NPF_TEST_BLOCK_RELAY); flags
 * RELAY_F_PONG: the answer to ping_id. Every one says RELAY_F_HOP
 * (NPF_TEST_NO_HOP: none) */
void relay_bind_send(relay_c *r, npf_node *n, int flags, uint32_t ping_id);
/* The transitions: a run from now (BINDING, or PROBING from the address in
 * use), a bind now and one each RELAY_BIND_MS, 4 to an address; the
 * deadline at now: 1 a bind to send (BOUND: the keepalive every ka ms), -1
 * GAVE_UP, 0 nothing due; BOUND, the keepalive every ka ms (0 none): 1 when
 * it was not. Released, or handed to a call: the owner sets NONE */
void relay_bind_begin(relay_c *r, int probe, int64_t now);
int  relay_bind_tick(relay_c *r, int64_t now, int ka);
int  relay_bind_up(relay_c *r, int64_t now, int ka);
/* the WS relay's bind (data-channel.md 10.1) in wire (256 bytes): id(8),
 * then a RELAY_BIND as the UDP relay's after its hint (no cookie, flags 0;
 * kseq the allocation's next): its length, or -1 */
int  relay_ws_bind(npf_node *n, const npf_siv_keys *k, const uint8_t id[8], uint64_t kseq, uint8_t *wire);
/* where the binds go */
#define RELAY_BIND_DST(r) (&(r)->addr[(r)->bi])
/* tests: NPF_TEST_BLOCK_RELAY="addr,url,..." makes these relay endpoints unreachable (path_udp.c) */
int  call_relay_blocked(const npf_node *n, const char *what);
int  call_relay_addr_blocked(const npf_node *n, const struct sockaddr_storage *a);
/* a datagram from one of the relay's addresses opened (plain: 2048 bytes):
 * its length; 0 from an address given up on (consumed); -1 not ours */
int  relay_bind_open(relay_c *r, const uint8_t *buf, size_t len, const struct sockaddr_storage *from, uint8_t *plain);
/* from: which of the relay's addresses (-1 none) */
int  relay_addr_index(const relay_c *r, const struct sockaddr_storage *from);
/* an authenticated datagram from the relay's address i: 1 to take, 0 from
 * an address given up on (consumed); not bound, the address that answers
 * is the one in use from now on */
int  relay_addr_take(relay_c *r, int i);
/* a RELAY_DATA from the relay to r (hint: its unmasked hint): 1 to take
 * (the datagram at RDATA_HDR), 2 one the relay sent again, 0 consumed, -1
 * not ours. Its seq noted whichever (r->hop: the deadline r->hop.at may be
 * new) */
int  relay_data_open(relay_c *r, const uint8_t hint[RDATA_HINT], const uint8_t *buf, size_t len,
                     const struct sockaddr_storage *from, int64_t now);
/* the RELAY_NACKs due at now (relay_hop_due) to the address in use, from
 * the main socket (not one the tests block) */
void relay_nack_send(relay_c *r, npf_node *n, int64_t now);
/* a RELAY_DATA to the relay: dgram (len bytes) into wire (2048 bytes),
 * its length; 0 too long or too short (RDATA_ATAG at least) */
size_t relay_data_pack(relay_c *r, const uint8_t *dgram, size_t len, uint8_t *wire);
/* a RELAY_BIND_ACK: 1 when it answers one of our last binds (or is a new
 * challenge to our RELAY_DATA), its cookie taken, 2 a challenge to answer
 * at once (200 ms apart at most); 0 not ours */
int  relay_bind_ack(relay_c *r, npf_node *n, const uint8_t *plain, size_t pl, relay_ack *a);

#endif
