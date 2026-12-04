/* Hop repair on the UDP relay, the receiving side (data-channel.md 9.5):
 * what the relay sends us has our allocation's consecutive seq, so a gap
 * is a datagram this hop lost. A relay that said HOP in the answer to our
 * bind keeps what it sent for a second: the seqs missed are named to it in
 * RELAY_NACKs (relay_data.c), twice a datagram at most, and come again
 * flagged RESENT. This layer only watches the seqs: every datagram goes
 * where it went before, and what is not repaired is AnLiu's as before. */
#ifndef NPF_RELAY_HOP_H
#define NPF_RELAY_HOP_H

#include <stdint.h>

#define HOP_MISS       128      /* seqs missed and not given up on, at most */
#define HOP_JUMP       64       /* a gap longer than this is not hop loss (an outage, a state that does not match) */
#define HOP_REORDER_MS 5        /* a gap is reported when this old: the relay's sockets may swap neighbours */
#define HOP_REPORTS    2
#define HOP_RTT_INIT   200      /* ms, before a bind's round trip or a sample */
#define HOP_RTT_MIN    10
#define HOP_RTT_BIND   1000     /* a bind's round trip above this is no estimate */
#define HOP_RTT_ONCE   400      /* above: one report (the second would find the datagram gone, a second old) */
#define HOP_RTT_NONE   900      /* above: none */
#define HOP_WAIT(rtt)  ((rtt) * 5 / 4 + 30)     /* the second report, then giving up, after the report before */

typedef struct relay_hop {
    uint8_t  on;                /* the relay's word in the answer to our newest bind answered (kseq) */
    uint8_t  sampled;           /* rtt has a sample (else: a bind's round trip, or HOP_RTT_INIT) */
    int      rtt;               /* this hop's round trip, ms */
    uint32_t nxt;               /* the next seq expected (serial arithmetic), from 0 */
    uint64_t kseq;
    int64_t  at;                /* the earliest due of miss (mono ms; 0: none), maybe early */
    int      n;
    struct {                    /* ascending seq */
        uint32_t seq;
        uint8_t  reports;
        int64_t  due;           /* reports 0: when to report; else when to report again, or give up */
        int64_t  rep;           /* the last report */
    } miss[HOP_MISS];
    /* counted: RELAY_NACKs sent and seqs named in them (a seq twice at
     * most); missed seqs that came again (RESENT), came late themselves,
     * were given up; RESENT ones that had come already (a report for nothing) */
    uint32_t nacks, named, repaired, late, lost, wasted;
} relay_hop;

/* a new allocation */
void relay_hop_reset(relay_hop *h);
/* the answer to our bind kseq: the relay's word, and the bind's round trip */
void relay_hop_ack(relay_hop *h, uint64_t kseq, int on, int64_t rtt);
/* an authenticated RELAY_DATA's seq (resent: flagged RESENT); live: the
 * allocation is in use (not: only nxt moves) */
void relay_hop_rx(relay_hop *h, uint32_t seq, int resent, int live, int64_t now);
/* what is due at now: 1 and a RELAY_NACK's first and mask (bit i: first +
 * 1 + i too); 0 no more (h->at the next deadline). Called until 0 */
int  relay_hop_due(relay_hop *h, int64_t now, uint32_t *first, uint64_t *mask);
/* the allocation no longer in use: nothing missed any more */
void relay_hop_off(relay_hop *h);

#endif
