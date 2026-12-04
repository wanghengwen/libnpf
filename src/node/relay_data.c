/* RELAY_DATA (data-channel.md 9.2, 2026-10-28), both ways:
 *
 *   wire = tag(8) | hint(3) ^ hm(3) | tf(1) ^ m[0] | seq(4) ^ m[1..4] | AnLiu datagram
 *   tag  = SipHash-2-4-64(k_tag[dir], hint | tf | seq | len(2) | atag(12))
 *   m    = SipHash-2-4-64(k_mask[dir], tag)[0..4]
 *   hm   = tag[1 + (tag[0] & 3) ..][0..2]
 *
 * Only the header is authenticated: the AnLiu datagram is sealed end to end
 * already, and its first 12 bytes (its tag, over all of it) and its length
 * are under the header's tag, so the relay drops a datagram cut or extended
 * under a kept header. hm is unkeyed (as AnLiu's conv mask): the receiver
 * finds the allocation without a key. No ChaCha20 per datagram (until
 * 2026-10-28 RELAY_DATA was SIV-sealed whole, as the control packets are).
 *
 * Hop repair (relay_hop.h) under the same header: tf 0x91, a RELAY_DATA
 * the relay sends again (RDATA_RESENT) under the seq it had; tf 0xB0, a
 * RELAY_NACK to the relay, 28 bytes:
 *
 *   wire = header (seq: the sender's next, as a RELAY_DATA's) | (first(4) | mask(8)) ^ n
 *   n    = SipHash-2-4-64(k_mask[dir], tag | 1)[0..7] | SipHash-2-4-64(k_mask[dir], tag | 2)[0..3]
 *
 * its 12 bytes the tag's atag, taken in the clear: all of it authenticated. */
#include "npf/sys.h"
#include <string.h>

#include "npf/crypto.h"
#include "npf/platform.h"

#include "node_internal.h"
#include "relay_bind.h"

void rdata_derive(rdata_keys *k, const uint8_t alloc_key[32])
{
    npf_siv_keys t;
    int dir;
    npf_siv_derive(&t, alloc_key, LABEL_RDATA);
    for (dir = 0; dir < 2; dir++) {
        memcpy(k->tag[dir], t.enc[dir], 16);
        memcpy(k->mask[dir], t.enc[dir] + 16, 16);
    }
    npf_wipe(&t, sizeof t);
}

/* hm: where in the tag the hint's mask is */
static const uint8_t *hm_of(const uint8_t *tag)
{
    return tag + 1 + (tag[0] & 3);
}

/* the tag over hint | tf | seq | len | atag */
static uint64_t mac(const rdata_keys *k, int dir, const uint8_t hint[RDATA_HINT], uint8_t tf, uint32_t seq,
                    const uint8_t *dg, size_t dlen)
{
    uint8_t in[RDATA_HINT + 1 + 4 + 2 + RDATA_ATAG];
    memcpy(in, hint, RDATA_HINT);
    in[3] = tf;
    npf_le32(in + 4, seq);
    in[8] = (uint8_t)dlen;
    in[9] = (uint8_t)(dlen >> 8);
    memcpy(in + 10, dg, RDATA_ATAG);
    return npf_siphash64(k->tag[dir], in, sizeof in);
}

void rdata_seal_tf(const rdata_keys *k, int dir, const uint8_t hint[RDATA_HINT], uint8_t tf, uint32_t seq, uint8_t *w,
                   size_t dlen)
{
    uint64_t t = mac(k, dir, hint, tf, seq, w + RDATA_HDR, dlen), m;
    const uint8_t *hm;
    int i;
    npf_le64(w, t);
    m = npf_siphash64(k->mask[dir], w, 8);
    hm = hm_of(w);
    for (i = 0; i < RDATA_HINT; i++)
        w[8 + i] = hint[i] ^ hm[i];
    w[11] = (uint8_t)(tf ^ (uint8_t)m);
    npf_le32(w + 12, seq ^ (uint32_t)(m >> 8));
}

void rdata_seal(const rdata_keys *k, int dir, const uint8_t hint[RDATA_HINT], uint32_t seq, uint8_t *w, size_t dlen)
{
    rdata_seal_tf(k, dir, hint, RDATA_TF, seq, w, dlen);
}

void rdata_nack_seal(const rdata_keys *k, int dir, const uint8_t hint[RDATA_HINT], uint32_t seq, uint32_t first,
                     uint64_t mask, uint8_t *w)
{
    uint8_t in[9], *b = w + RDATA_HDR;
    npf_le32(b, first);
    npf_le64(b + 4, mask);
    rdata_seal_tf(k, dir, hint, RDATA_NACK_TF, seq, w, RDATA_NACK_LEN - RDATA_HDR);
    memcpy(in, w, 8);
    in[8] = 1;
    npf_le64(b, npf_rd64(b) ^ npf_siphash64(k->mask[dir], in, sizeof in));
    in[8] = 2;
    npf_le32(b + 8, npf_rd32(b + 8) ^ (uint32_t)npf_siphash64(k->mask[dir], in, sizeof in));
}

int rdata_hint(const uint8_t *w, size_t len, uint8_t hint[RDATA_HINT])
{
    const uint8_t *hm;
    int i;
    if (len < RDATA_HDR + RDATA_ATAG)
        return -1;
    hm = hm_of(w);
    for (i = 0; i < RDATA_HINT; i++)
        hint[i] = w[8 + i] ^ hm[i];
    return 0;
}

int rdata_open(const rdata_keys *k, int dir, const uint8_t hint[RDATA_HINT], const uint8_t *w, size_t len,
                uint32_t *seq)
{
    uint64_t m, t;
    uint8_t tf, tb[8];
    if (len < RDATA_HDR + RDATA_ATAG || len - RDATA_HDR > 0xffff)
        return -1;
    m = npf_siphash64(k->mask[dir], w, 8);
    tf = (uint8_t)(w[11] ^ (uint8_t)m);
    if ((tf & ~RDATA_RESENT) != RDATA_TF)
        return -1;
    *seq = npf_rd32(w + 12) ^ (uint32_t)(m >> 8);
    t = mac(k, dir, hint, tf, *seq, w + RDATA_HDR, len - RDATA_HDR);
    npf_le64(tb, t);
    return npf_ct_eq(tb, w, 8) == 0 ? tf & RDATA_RESENT : -1;
}

int relay_data_open(relay_c *r, const uint8_t hint[RDATA_HINT], const uint8_t *buf, size_t len,
                    const struct sockaddr_storage *from, int64_t now)
{
    uint32_t seq;
    int i, resent;
    if (memcmp(hint, r->relay_id, RDATA_HINT) != 0 || (i = relay_addr_index(r, from)) < 0
        || (resent = rdata_open(&r->dkeys, NPF_DIR_RESP, hint, buf, len, &seq)) < 0)
        return -1;
    /* the outer seq is not checked: the AnLiu datagram's own is (its
     * replay window). Hop repair notes it, whatever becomes of the
     * datagram (one not taken is not missed) */
    relay_hop_rx(&r->hop, seq, resent, r->state != RB_NONE, now);
    return relay_addr_take(r, i) ? 1 + resent : 0;
}

void relay_nack_send(relay_c *r, npf_node *n, int64_t now)
{
    uint8_t w[RDATA_NACK_LEN];
    uint32_t first;
    uint64_t mask;
    while (relay_hop_due(&r->hop, now, &first, &mask)) {
        rdata_nack_seal(&r->dkeys, NPF_DIR_REQ, r->relay_id, r->seq++, first, mask, w);
        if (n->udp_fd >= 0 && !call_relay_addr_blocked(n, &r->addr[r->cur]))
            (void)npf_udp_send(n->udp_fd, w, sizeof w, &r->addr[r->cur]);
    }
}

size_t relay_data_pack(relay_c *r, const uint8_t *dgram, size_t len, uint8_t *wire)
{
    if (len < RDATA_ATAG || len + RDATA_HDR > 2048)
        return 0;
    memcpy(wire + RDATA_HDR, dgram, len);
    rdata_seal(&r->dkeys, NPF_DIR_REQ, r->relay_id, r->seq++, wire, len);
    return len + RDATA_HDR;
}
