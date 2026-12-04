/* Hop repair on the UDP relay, the receiving side (relay_hop.h): the
 * table of the seqs missed */
#include <string.h>

#include "relay_hop.h"

void relay_hop_reset(relay_hop *h)
{
    memset(h, 0, sizeof *h);
    h->rtt = HOP_RTT_INIT;
}

void relay_hop_off(relay_hop *h)
{
    h->n = 0;
    h->at = 0;
}

void relay_hop_ack(relay_hop *h, uint64_t kseq, int on, int64_t rtt)
{
    if (!h->rtt)
        h->rtt = HOP_RTT_INIT;              /* (an allocation never reset: zeroed) */
    if (!h->sampled && rtt >= 0 && rtt <= HOP_RTT_BIND)
        h->rtt = rtt < HOP_RTT_MIN ? HOP_RTT_MIN : (int)rtt;
    if (kseq < h->kseq)
        return;                             /* an older bind's, late */
    h->kseq = kseq;
    h->on = (uint8_t)(on != 0);
    if (!h->on)
        relay_hop_off(h);
}

static void miss_del(relay_hop *h, int i)
{
    memmove(&h->miss[i], &h->miss[i + 1], (size_t)(--h->n - i) * sizeof h->miss[0]);
}

void relay_hop_rx(relay_hop *h, uint32_t seq, int resent, int live, int64_t now)
{
    int32_t d = (int32_t)(seq - h->nxt);
    int i;
    if (d >= 0) {
        if (d <= HOP_JUMP && h->on && live)
            for (; h->nxt != seq; h->nxt++) {
                if (h->n == HOP_MISS) {     /* full: the oldest given up */
                    miss_del(h, 0);
                    h->lost++;
                }
                h->miss[h->n].seq = h->nxt;
                h->miss[h->n].reports = 0;
                h->miss[h->n].due = now + HOP_REORDER_MS;
                h->miss[h->n++].rep = 0;
                if (!h->at || now + HOP_REORDER_MS < h->at)
                    h->at = now + HOP_REORDER_MS;
            }
        h->nxt = seq + 1;
        return;
    }
    for (i = 0; i < h->n && h->miss[i].seq != seq; i++)
        ;
    if (i == h->n) {
        if (resent)
            h->wasted++;                    /* it had come: reported for nothing */
        return;
    }
    if (!resent) {
        h->late++;
    } else {
        h->repaired++;
        /* the round trip of a report answered: of the only one (after two, which one?) */
        if (h->miss[i].reports == 1) {
            int s = (int)(now - h->miss[i].rep);
            h->rtt = h->sampled ? h->rtt + (s - h->rtt) / 8 : s;
            if (h->rtt < HOP_RTT_MIN)
                h->rtt = HOP_RTT_MIN;
            h->sampled = 1;
        }
    }
    miss_del(h, i);
}

int relay_hop_due(relay_hop *h, int64_t now, uint32_t *first, uint64_t *mask)
{
    int i, k = 0, any = 0;
    int64_t at = 0;
    *mask = 0;
    for (i = 0; i < h->n; i++) {
        if (h->miss[i].due <= now) {
            uint32_t d = any ? h->miss[i].seq - *first : 0;
            if (h->miss[i].reports >= HOP_REPORTS || (h->miss[i].reports && h->rtt > HOP_RTT_ONCE)
                || (!h->miss[i].reports && h->rtt > HOP_RTT_NONE)) {
                h->lost++;
                continue;                   /* given up */
            }
            if (d <= HOP_JUMP) {            /* (beyond this RELAY_NACK's reach: the next one's) */
                if (!any)
                    *first = h->miss[i].seq;
                else
                    *mask |= (uint64_t)1 << (d - 1);
                any = 1;
                h->miss[i].reports++;
                h->miss[i].rep = now;
                h->miss[i].due = now + HOP_WAIT(h->rtt);
                h->named++;
            }
        }
        if (!at || h->miss[i].due < at)
            at = h->miss[i].due;
        if (k != i)
            h->miss[k] = h->miss[i];
        k++;
    }
    h->n = k;
    h->at = at;
    if (any)
        h->nacks++;
    return any;
}
