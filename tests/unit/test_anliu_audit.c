/* Include the receive queue internals to construct a full window of broken
 * frame starts without depending on packet scheduling / retransmission. */
#include "../../third_party/anliu/anliu.c"
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "media.h"
#include "udpfwd.h"
#include "test.h"
/* the steps counted with an ANL_RATE_* bit */
#define WHYN(w, bit) ((w).rate.n_why[__builtin_ctz(bit)])

typedef struct heap { int until_fail, live; } heap;
static void *alloc(void *arg, size_t n)
{
    heap *h = arg;
    void *p;
    if (h->until_fail == 0) return NULL;
    if (h->until_fail > 0) h->until_fail--;
    p = malloc(n);
    if (p) h->live++;
    return p;
}
static void release(void *arg, void *p) { ((heap *)arg)->live--; free(p); }

static int send_failure(int mode, int bytes)
{
    heap h = {-1, 0};
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *w;
    anl_stream_t *s;
    anl_stream_stats before, after;
    uint32_t frame = 12345;
    char data[5000] = {0};
    int err, live, r;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    cfg.malloc_fn = alloc; cfg.free_fn = release; cfg.alloc_user = &h;
    w = anl_create(123, &cfg, NULL);
    REQUIRE(w);
    anl_stream_opt_default(&opt, mode);
    opt.stream = bytes;
    opt.flush_on_send = 0;
    opt.fec = 0;
    s = anl_stream_open(w, &opt, &err);
    REQUIRE(s);
    if (bytes) REQUIRE(anl_stream_send(s, "prefix", 6) == ANL_OK);
    REQUIRE(anl_stream_get_stats(s, &before) == ANL_OK);
    live = h.live;
    h.until_fail = 1;   /* first segment / byte-stream replacement succeeds */
    r = mode == ANL_SEMI ? anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, &frame)
                        : anl_stream_send(s, data, sizeof data);
    REQUIRE(r == ANL_ENOMEM);
    REQUIRE(anl_stream_get_stats(s, &after) == ANL_OK);
    REQUIRE(after.wait_snd == before.wait_snd && after.backlog_bytes == before.backlog_bytes && h.live == live);
    if (mode == ANL_SEMI) REQUIRE(frame == 12345);
    h.until_fail = -1;
    r = mode == ANL_SEMI ? anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, &frame)
                        : anl_stream_send(s, data, sizeof data);
    REQUIRE(r == ANL_OK);
    if (mode == ANL_SEMI) REQUIRE(frame == 0);
    anl_release(w);
    REQUIRE(h.live == 0);
    return 0;
}
/* sizes are int since AnLiu 39fa5f1: a negative one, or one above
 * mtu_max, is refused before anything is read */
static int input_length(void)
{
    anl_config cfg;
    anl_t *w;
    char tiny[64] = {0};
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    w = anl_create(123, &cfg, NULL);
    REQUIRE(w);
    REQUIRE(anl_input(w, tiny, -1) == ANL_EFORMAT);
    REQUIRE(anl_input(w, tiny, INT_MAX) == ANL_EFORMAT);
    REQUIRE(anl_peek_conv(tiny, -1, &(uint32_t){0}) != ANL_OK);
    anl_release(w);
    return 0;
}
static int option_limits(void)
{
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *w;
    anl_stream *s;
    int err;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    w = anl_create(123, &cfg, NULL);
    REQUIRE(w);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.max_age_ms = INT_MAX;
    s = anl_stream_open(w, &opt, &err);
    REQUIRE(s && s->sm->rcv_deadline_ms == (int)((int64_t)INT_MAX * RCV_WAIT_PCT / 100));
    anl_release(w);
    return 0;
}
static void *peek_thread(void *arg)
{
    int r = anl_stream_peeksize(arg);
    return (void *)(intptr_t)r;
}
static int broken_frames(void)
{
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *w;
    anl_stream *s;
    pthread_attr_t attr;
    pthread_t thread;
    void *result;
    unsigned i;
    int err;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    w = anl_create(123, &cfg, NULL);
    REQUIRE(w);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    opt.rcv_wnd = ANL_MAX_WND;
    s = anl_stream_open(w, &opt, &err);
    REQUIRE(s);
    for (i = 0; i < ANL_MAX_WND; i++) {
        anl_seg *seg = seg_new(w, 1);
        REQUIRE(seg);
        seg->sn = i;
        seg->frg = 1;                       /* the next frame starts where this tail should be */
        seg->frame_no = i;
        seg->flags = F_HAS_FRAME | F_KEY;
        qadd_tail(&seg->node, &s->rcv_queue);
        s->nrcv_que++;
        rcv_bytes_add(w, 1);
    }
    REQUIRE(pthread_attr_init(&attr) == 0);
    REQUIRE(pthread_attr_setstacksize(&attr, 1 << 20) == 0);
    REQUIRE(pthread_create(&thread, &attr, peek_thread, s) == 0);
    pthread_attr_destroy(&attr);
    REQUIRE(pthread_join(thread, &result) == 0);
    REQUIRE((intptr_t)result == ANL_EAGAIN && s->nrcv_que == 1 && s->frames_skipped == ANL_MAX_WND - 1);
    anl_release(w);
    return 0;
}

static int media_frames, media_closed;
static int take_media(void *arg, uint32_t id, int svc, int tag)
{
    (void)arg; (void)id; (void)svc; (void)tag;
    return 1;
}
static void got_media(void *arg, uint32_t id, const uint8_t *p, size_t n, uint32_t fno, int flags, uint32_t lost)
{
    (void)arg; (void)id; (void)p; (void)n; (void)fno; (void)flags; (void)lost;
    media_frames++;
}
static void closed_media(void *arg, uint32_t id) { (void)arg; (void)id; media_closed++; }

/* Build a completed frame directly, isolating the application's copy limit
 * from packet scheduling and the transport's receive-window limit. */
static int queue_frame(anl_stream *s, uint32_t len)
{
    anl_seg *seg = seg_new(s->w, len);
    if (!seg) return -1;
    memset(seg->data, 0, len);
    seg->flags = F_HAS_FRAME | F_KEY;
    qadd_tail(&seg->node, &s->rcv_queue);
    s->nrcv_que++;
    rcv_bytes_add(s->w, len);
    return 0;
}

static int receive_limits(void)
{
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *w;
    anl_stream *s;
    npf_media *m;
    npf_udpf *u;
    npf_udpf_stats stats;
    npf_media_io mio = {0};
    npf_udpf_io uio = {0};
    int err;
    anl_config_default(&cfg, ANL_ROLE_SERVER);
    w = anl_create(123, &cfg, NULL);
    REQUIRE(w);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.tag = NPF_TAG_MEDIA + 1;            /* service 0, the requester's slot of tag 1 */
    opt.rcv_wnd = NPF_ANL_MEDIA_WND;
    s = anl_stream_open(w, &opt, &err);
    REQUIRE(s);
    mio.on_open = take_media; mio.on_frame = got_media; mio.on_closed = closed_media;
    m = npf_media_new(w, 1, &mio, NULL);
    {
        npf_call_slot sl = {1, 1};
        REQUIRE(m && npf_media_svc_take(m, 0) == 0 && npf_media_svc_answer(m, 0, &sl, 1, &err));
    }
    REQUIRE(npf_media_accept(m, s, &opt) == 0 && npf_media_poll(m) == 0);
    REQUIRE(queue_frame(s, NPF_MEDIA_FRAME_MAX + 1) == 0);
    REQUIRE(npf_media_drain(m, s) == 0);
    REQUIRE(npf_media_count(m) == 1 && media_closed == 1 && media_frames == 0);   /* the main channel left */
    npf_media_free(m);

    opt.tag = NPF_TAG_UDP;
    s = anl_stream_open(w, &opt, &err);
    REQUIRE(s);
    u = npf_udpf_new(NULL, w, 0, NULL, &uio, NULL, 0);
    REQUIRE(u && npf_udpf_accept(u, s, &opt, 0) == 0);
    REQUIRE(queue_frame(s, 65536) == 0);
    npf_udpf_drain(u, s);
    npf_udpf_get_stats(u, &stats);
    REQUIRE(!npf_udpf_is_stream(u, s) && stats.dropped == 1 && stats.flows == 0);
    npf_udpf_free(u);
    anl_release(w);
    return 0;
}
/* a media stream's receiver waits for the repair of a hole or the sender's
 * FWD (AnLiu DESIGN 7.3: drop_until_key keeps key frames): no deadline of
 * its own, whatever the tag says */
static int no_deadline(void)
{
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *w;
    npf_media *m;
    npf_media_io mio = {0};
    npf_call_slot sl = {1, 2};
    int err, rdk;
    anl_config_default(&cfg, ANL_ROLE_SERVER);
    w = anl_create(123, &cfg, NULL);
    REQUIRE(w);
    mio.on_open = take_media; mio.on_frame = got_media; mio.on_closed = closed_media;
    m = npf_media_new(w, 1, &mio, NULL);
    REQUIRE(m && npf_media_svc_take(m, 0) == 0 && npf_media_svc_answer(m, 0, &sl, 1, &err));
    for (rdk = 0; rdk <= 1; rdk++) {
        anl_stream *s;
        anl_stream_opt_default(&opt, ANL_SEMI);
        opt.tag = NPF_TAG_MEDIA + 1 + (rdk ? NPF_MEDIA_TAG_RDK : 0);
        opt.rcv_wnd = NPF_ANL_MEDIA_WND;
        s = anl_stream_open(w, &opt, &err);
        REQUIRE(s);
        REQUIRE(npf_media_accept(m, s, &opt) == 0);
        REQUIRE(opt.rcv_deadline_ms == 0 && opt.rcv_drop_until_key == rdk);
    }
    npf_media_free(m);
    anl_release(w);
    return 0;
}
/* the sender's wait per frame (AnLiu patch video-frames): a frame counts once, when
 * its first segment goes out, with the time since anl_stream_send_frame */
static int sink(char *buf, int len, anl_t *w, void *user) { (void)buf; (void)len; (void)w; (void)user; return 0; }
static int send_wait(void)
{
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *w;
    anl_stream_t *s;
    anl_stream_stats st;
    char data[3000] = {0};
    int err;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    w = anl_create(123, &cfg, NULL);
    REQUIRE(w);
    anl_setoutput(w, sink);
    anl_update(w, 1000);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    s = anl_stream_open(w, &opt, &err);
    REQUIRE(s);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 0 && st.wait_out_ms == 0);
    anl_update(w, 1070);
    anl_flush(w);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 1 && st.wait_out_ms == 70);
    REQUIRE(anl_stream_send_frame(s, 0, data, 100, NULL) == ANL_OK);
    anl_update(w, 1100);
    anl_flush(w);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 2 && st.wait_out_ms == 100);
    anl_release(w);
    return 0;
}
/* video frames (drop_until_key) are given up when a key frame is the shorter
 * way (AnLiu patch video-frames). A sender alone: nothing is acknowledged. */
static anl_stream_t *video_sender(anl_t **w, int max_age_ms)
{
    anl_config cfg;
    anl_stream_opt opt;
    int err;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    *w = anl_create(123, &cfg, NULL);
    if (*w == NULL) return NULL;
    anl_setoutput(*w, sink);
    anl_update(*w, 1000);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    opt.drop_until_key = 1;
    opt.max_age_ms = max_age_ms;
    return anl_stream_open(*w, &opt, &err);
}
/* a frame that waited past max_age goes out all the same; lost, it is sent
 * again once whatever its age, and given up at the next retransmission,
 * max_age after its first send */
static int one_retransmission(void)
{
    anl_t *w;
    anl_stream_t *s = video_sender(&w, 100);
    anl_stream_stats st;
    char data[300] = {0};
    uint32_t t, again = 0;
    REQUIRE(s);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
    anl_update(w, 1300);                /* waited 300 ms: three times max_age */
    anl_flush(w);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 1 && st.wait_out_ms == 300 && st.frames_dropped == 0);
    for (t = 1310; t < 9000; t += 10) {
        anl_update(w, t);
        anl_flush(w);
        REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK);
        if (st.retrans && !again) {     /* the first retransmission: long past max_age, nothing given up */
            again = t;
            REQUIRE(t > 1300 + 100 && st.retrans == 1 && st.frames_dropped == 0);
        }
        if (st.frames_dropped) break;
    }
    REQUIRE(again && st.frames_dropped == 1 && st.retrans == 1 && t > again);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_EDROPPED);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    anl_release(w);
    return 0;
}
/* ... and past max_age it is still sent again while all that waits is less
 * than the key frame giving it up would cost: a still desktop's small frames
 * on a path gone for a moment (the last key frame, 1000 bytes, acknowledged
 * long ago: set by hand, the sender is alone). Kept no longer than
 * KEEP_MAX_MS; with more waiting than a key frame, given up as above */
static int small_frames_kept(void)
{
    char data[300] = {0};
    int more, before = fails;
    for (more = 0; more <= 1; more++) {
        anl_t *w;
        anl_stream_t *s = video_sender(&w, 100);
        anl_stream_stats st;
        uint32_t t;
        int i;
        REQUIRE(s);
        s->sm->key_bytes = 1000;
        for (i = 0; i < (more ? 4 : 1); i++) REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
        for (t = 1010; t < 60000; t += 10) {
            anl_update(w, t);
            anl_flush(w);
            REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK);
            if (st.frames_dropped) break;
        }
        if (more) {
            CHECK(st.frames_dropped >= 1 && t < 9000, "1200 bytes waiting, a key frame is 1000: given up at %u (%u frames)", t, (unsigned)st.frames_dropped);
        } else {
            CHECK(st.frames_dropped == 1 && st.retrans >= 3 && t > 1000 + KEEP_MAX_MS,
                  "300 bytes waiting, a key frame is 1000: given up at %u, sent again %u times", t, (unsigned)st.retrans);
            REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_EDROPPED);
        }
        anl_release(w);
    }
    return fails != before;
}
/* AnLiu patch video-frames: a frame over the window on a video stream is dropped,
 * the rest refused up to a key frame (ANL_ETOOBIG still tells why); frames
 * queued before it stay. Elsewhere only refused. */
static int oversized_frame(void)
{
    static char big[512 * 1500];
    char data[300] = {0};
    anl_t *w;
    anl_stream_t *s = video_sender(&w, 500);
    anl_stream_stats st;
    REQUIRE(s);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    anl_flush(w);                       /* out: a new key frame would replace it */
    REQUIRE(anl_stream_send_frame(s, 0, big, sizeof big, NULL) == ANL_ETOOBIG);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_dropped == 1);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_EDROPPED);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, big, sizeof big, NULL) == ANL_ETOOBIG);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_EDROPPED);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
    anl_flush(w);
    REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_dropped == 4 && st.frames_out == 3);
    anl_release(w);
    {
        anl_config cfg;
        anl_stream_opt opt;
        int err;
        anl_config_default(&cfg, ANL_ROLE_CLIENT);
        w = anl_create(124, &cfg, NULL);
        REQUIRE(w);
        anl_setoutput(w, sink);
        anl_update(w, 1000);
        anl_stream_opt_default(&opt, ANL_SEMI);
        s = anl_stream_open(w, &opt, &err);
        REQUIRE(s);
        REQUIRE(anl_stream_send_frame(s, 0, big, sizeof big, NULL) == ANL_ETOOBIG);
        REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
        REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_dropped == 0);
        anl_release(w);
    }
    return 0;
}
/* frames waiting to go: kept past max_age while they are less to send than
 * the last key frame, cut (and refused until a key frame) once they are more */
static int waiting_frames(void)
{
    char data[1000] = {0};
    int more;
    for (more = 0; more <= 1; more++) {
        anl_t *w;
        anl_stream_t *s = video_sender(&w, 500);
        anl_stream_stats st;
        int i, n = more ? 4 : 3;        /* 1200 or 900 bytes behind a key frame of 1000 */
        REQUIRE(s);
        REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, 1000, NULL) == ANL_OK);
        anl_flush(w);
        REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK && st.frames_out == 1);
        anl_update(w, 1010);
        for (i = 0; i < n; i++) REQUIRE(anl_stream_send_frame(s, 0, data, 300, NULL) == ANL_OK);
        anl_update(w, 1520);            /* nothing ran meanwhile: they waited 510 ms */
        anl_flush(w);
        REQUIRE(anl_stream_get_stats(s, &st) == ANL_OK);
        if (more) {
            REQUIRE(st.frames_dropped == 4 && st.frames_out == 1);
            REQUIRE(anl_stream_send_frame(s, 0, data, 300, NULL) == ANL_EDROPPED);
            REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, 1000, NULL) == ANL_OK);
            REQUIRE(anl_stream_send_frame(s, 0, data, 300, NULL) == ANL_OK);
        } else {
            REQUIRE(st.frames_dropped == 0 && st.frames_out == 4);
        }
        anl_release(w);
    }
    return 0;
}
/* AnLiu patch repaired-datagrams. The datagrams one side put out, for the other to take
 * in, in any order */
typedef struct wire { char d[32][1500]; int len[32], n; } wire;
static int capture(char *buf, int len, anl_t *w, void *user)
{
    wire *x = user;
    (void)w;
    if (x->n < 32 && len <= 1500) { memcpy(x->d[x->n], buf, (size_t)len); x->len[x->n++] = len; }
    return 0;
}
static void deliver(anl_t *to, wire *x, int from, int end)
{
    int i;
    for (i = from; i < end; i++) anl_input(to, x->d[i], x->len[i]);
}
/* the echo of a datagram that arrived behind one sent after it (repaired on
 * the way) is not a round-trip sample; the RTO waits for the next such one */
static int late_echo(void)
{
    static wire ab, ba;
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *a, *b;
    anl_stream_t *s;
    char data[100] = {0};
    int err, first;
    ab.n = ba.n = 0;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    a = anl_create(123, &cfg, &ab);
    anl_config_default(&cfg, ANL_ROLE_SERVER);
    b = anl_create(123, &cfg, &ba);
    REQUIRE(a && b);
    anl_setoutput(a, capture);
    anl_setoutput(b, capture);
    anl_update(a, 1000);
    anl_update(b, 1000);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    s = anl_stream_open(a, &opt, &err);
    REQUIRE(s);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
    anl_flush(a);
    first = ab.n;                           /* the frame's datagram, and the connection's own first ones */
    REQUIRE(first >= 1);
    anl_update(a, 1020);
    REQUIRE(anl_stream_send_frame(s, 0, data, sizeof data, NULL) == ANL_OK);
    anl_flush(a);
    REQUIRE(ab.n == first + 1);
    anl_update(b, 1100);                    /* the second frame arrives first */
    deliver(b, &ab, first, ab.n);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1200);
    deliver(a, &ba, 0, ba.n);
    ba.n = 0;
    REQUIRE(a->last_rtt == 180 && a->rx_srtt == 180);
    anl_update(b, 1300);                    /* the first, 300 ms after it was sent */
    deliver(b, &ab, 0, first);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1400);
    deliver(a, &ba, 0, ba.n);
    REQUIRE(a->last_rtt == 180 && a->rx_srtt == 180);    /* not 400 */
    REQUIRE(((anl_stream *)s)->nsnd_buf == 0);           /* both acknowledged all the same */
    /* ... but the RTO waits as long as that one took, while such datagrams come */
    REQUIRE(a->rx_late == 220 && a->rx_rto >= 400);
    a->rx_rttval = 0;
    rto_set(a);
    REQUIRE(a->rx_rto == 180 + 220 + 2 * (int32_t)a->interval);
    anl_update(a, 1400 + LATE_KEEP_MS + 1);
    rto_set(a);
    REQUIRE(a->rx_late == 0 && a->rx_rto < 400);
    anl_release(a);
    anl_release(b);
    return 0;
}
/* After a path switch (ANL_OPT_PATH) the echo of a datagram sent before it
 * is the old path's round trip: what sat in that path's queue arrives late,
 * and is no sample of the new path, nor a datagram repaired on the way. The
 * mark does not outlive RTO_MAX (the clock would wrap it into the future). */
static int old_path_echo(void)
{
    static wire ab, ba;
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *a, *b;
    anl_stream_t *s;
    char data[100] = {0};
    int err, first, second;
    ab.n = ba.n = 0;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    a = anl_create(123, &cfg, &ab);
    anl_config_default(&cfg, ANL_ROLE_SERVER);
    b = anl_create(123, &cfg, &ba);
    REQUIRE(a && b);
    anl_setoutput(a, capture);
    anl_setoutput(b, capture);
    anl_update(a, 1000);
    anl_update(b, 1000);
    anl_stream_opt_default(&opt, ANL_RELIABLE);
    opt.flush_on_send = 0;
    s = anl_stream_open(a, &opt, &err);
    REQUIRE(s);
    REQUIRE(anl_stream_send(s, data, sizeof data) == ANL_OK);
    anl_flush(a);
    first = ab.n;
    REQUIRE(first >= 1);
    anl_update(b, 1010);
    deliver(b, &ab, 0, first);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1020);
    deliver(a, &ba, 0, ba.n);
    ba.n = 0;
    REQUIRE(a->rx_srtt == 20 && ((anl_stream *)s)->nsnd_buf == 0);
    anl_update(a, 1040);                    /* sent into the old path's queue */
    REQUIRE(anl_stream_send(s, data, sizeof data) == ANL_OK);
    anl_flush(a);
    second = ab.n;
    REQUIRE(second > first && ((anl_stream *)s)->nsnd_buf == 1);
    anl_update(a, 1100);
    REQUIRE(anl_set_option(a, ANL_OPT_PATH, 0) == 0);
    REQUIRE(a->rx_srtt == 0 && a->path_ts != 0);
    anl_update(b, 1500);                    /* the old path delivers it 460 ms late */
    deliver(b, &ab, first, second);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1510);
    deliver(a, &ba, 0, ba.n);
    ba.n = 0;
    REQUIRE(((anl_stream *)s)->nsnd_buf == 0);                              /* acknowledged all the same */
    REQUIRE(a->rx_srtt == 0 && a->last_rtt == 0 && a->rx_late == 0);        /* not 470 */
    ab.n = 0;
    anl_update(a, 1600);                    /* the new path's own round trip is taken */
    REQUIRE(anl_stream_send(s, data, sizeof data) == ANL_OK);
    anl_flush(a);
    REQUIRE(ab.n >= 1);
    anl_update(b, 1610);
    deliver(b, &ab, 0, ab.n);
    anl_flush(b);
    REQUIRE(ba.n >= 1);
    anl_update(a, 1620);
    deliver(a, &ba, 0, ba.n);
    REQUIRE(a->last_rtt == 20 && a->rx_srtt == 20);
    REQUIRE(echo_old_path(a, 1040) && !echo_old_path(a, 1100) && a->path_ts != 0);
    anl_update(a, 1100 + RTO_MAX + 2);
    REQUIRE(!echo_old_path(a, 1040) && a->path_ts == 0);
    anl_release(a);
    anl_release(b);
    return 0;
}
/* The receiver's base transit (the minimum of 5..10 s) starts again with the
 * path: a slower path's propagation time is not queueing, and its frames
 * are not late by the difference. */
static int path_transit(void)
{
    static wire ab, ba;
    anl_config cfg;
    anl_stream_opt opt;
    anl_t *a, *b;
    anl_stream_t *s;
    anl_stream *r;
    char data[100] = {0};
    int err, i, from;
    uint32_t t = 1000;
    ab.n = ba.n = 0;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    a = anl_create(123, &cfg, &ab);
    anl_config_default(&cfg, ANL_ROLE_SERVER);
    b = anl_create(123, &cfg, &ba);
    REQUIRE(a && b);
    anl_setoutput(a, capture);
    anl_setoutput(b, capture);
    anl_update(a, t);
    anl_update(b, t);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    s = anl_stream_open(a, &opt, &err);
    REQUIRE(s);
    for (i = 0; i < 6; i++, t += 40) {      /* 5 ms one way, then (i >= 3) another path: 200 ms */
        int owd = i < 3 ? 5 : 200;
        if (i == 3) REQUIRE(anl_set_option(b, ANL_OPT_PATH, 0) == 0);
        if (i == 5) owd += 30;              /* and this path's own queue shows above it */
        anl_update(a, t);
        from = ab.n;
        REQUIRE(anl_stream_send_frame(s, i ? 0 : ANL_FRAME_KEY, data, sizeof data, NULL) == ANL_OK);
        anl_flush(a);
        REQUIRE(ab.n > from);
        anl_update(b, t + (uint32_t)owd);
        deliver(b, &ab, from, ab.n);
        r = sget(b, ((anl_stream *)s)->sid);
        REQUIRE(r != NULL && r->rpm != NULL);
        /* (the first frame closed an interval of its own) */
        if (i == 2) { REQUIRE(r->rpm->rp_fn == 2 && r->rpm->rp_fmax == 0); r->rpm->rp_fsum = r->rpm->rp_fn = r->rpm->rp_fmax = 0; }
        if (i == 4) REQUIRE(r->rpm->rp_fn == 2 && r->rpm->rp_fmax == 0);        /* not 195 */
        if (i == 5) REQUIRE(r->rpm->rp_fn == 3 && r->rpm->rp_fmax == 30);
        ba.n = 0;
    }
    anl_release(a);
    anl_release(b);
    return 0;
}
/* a burst's rate is measured from the segments acknowledged in the order
 * sent: one acknowledged behind a later one (repaired on the way) says when
 * its repair came. White box: the burst's segments are made by hand. */
static int burst_order(void)
{
    anl_t *w;
    anl_stream_t *s = video_sender(&w, 500);
    anl_seg seg[3];
    uint32_t counted;
    int i;
    REQUIRE(s);
    memset(seg, 0, sizeof seg);
    w->burst_id = 7;
    w->disp_ts = 0;
    ST_CLR(w->bbr_f, BBR_F_BURST_DONE);
    for (i = 0; i < 3; i++) {
        seg[i].burst_id = 7;
        seg[i].xmit = 1;
        seg[i].len = 1000;
    }
    seg[0].rs_sent = 1000;
    seg[1].rs_sent = 3000;
    seg[2].rs_sent = 2000;                  /* sent before seg[1] */
    burst_on_acked(w, &seg[0]);
    REQUIRE(w->disp_ts != 0 && w->disp_bytes == 0);
    anl_update(w, 1010);
    burst_on_acked(w, &seg[1]);
    counted = w->disp_bytes;
    REQUIRE(counted == seg_wire(&seg[1]));
    anl_update(w, 1250);                    /* a hop's round trip later */
    burst_on_acked(w, &seg[2]);
    REQUIRE(w->disp_bytes == counted && !ST_ON(w->bbr_f, BBR_F_BURST_DONE));
    seg[2].rs_sent = 4000;                  /* in order: counted */
    burst_on_acked(w, &seg[2]);
    REQUIRE(w->disp_bytes == 2 * counted);
    anl_release(w);
    return 0;
}
/* A burst after a quiet spell (a desktop that changes after standing
 * still): its delivery shows a round trip later, two rate steps at 400 ms,
 * and is no shortage then - the target stays; four fifths of it lost is:
 * capped at what the path delivers, again once the first cap shows. While
 * still, the target does not grow (patch target-rate) */
static int quiet_burst(void)
{
    anl_t w;
    uint32_t start = 200000, cap = 0;
    int i, before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 300000; w.net_sample_ts = 1;
    w.rx_srtt = 400; w.rate.rtt_min = w.rate.rtt_old = 400;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = start;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 8000;     /* audio alone */
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 8000;
    w.app_limited = 1;
    w.current += 200;                           /* still: the target holds */
    w.sent_wire += 1600; w.tx_payload += 1600;
    w.delivered += 1600; w.rate.delivered_pay += 1600;
    rate_update(&w);
    CHECK(w.rate.target == start, "still: target %u", w.rate.target);
    for (i = 0; i < 4; i++) {                   /* video at 110 KB/s */
        uint32_t got = i < 2 ? 1600 : 22000;
        w.current += 200;
        w.sent_wire += 22000; w.tx_payload += 22000;
        w.delivered += got; w.rate.delivered_pay += got;
        rate_update(&w);
        CHECK(w.rate.target == start, "burst step %d: target %u", i, w.rate.target);
    }
    for (i = 0; i < 16; i++) {                  /* a fifth of it delivered, the rest lost */
        w.current += 200;
        w.sent_wire += 22000; w.tx_payload += 22000;
        w.delivered += 4400; w.rate.delivered_pay += 4400;
        w.lost_bytes += 17600;
        rate_update(&w);
        if (i == 5) cap = w.rate.target;
    }
    CHECK(cap < start / 2 && cap >= 22000 * 9 / 10, "four fifths lost: capped at what arrives, target %u", cap);
    CHECK(w.rate.target < cap, "... and still at the lower rate: target %u of %u", w.rate.target, cap);
    return fails != before;
}

/* A queue in the round trip: the target is under what the path delivers by
 * the queue's share (a quarter at most), so that the queue drains (patch target-rate) */
static int standing_queue(void)
{
    anl_t w;
    int i, before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 300000; w.net_sample_ts = 1;
    w.rx_srtt = 800; w.rate.rtt_min = w.rate.rtt_old = 400;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 200000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 200000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 200000;
    w.current += 200;
    w.sent_wire += 40000; w.tx_payload += 40000;
    w.delivered += 40000; w.rate.delivered_pay += 40000;
    rate_update(&w);
    /* no evidence yet that the queue is ours: held */
    CHECK(w.rate.target == 200000, "queue 400 of 800 ms, first step: target %u", w.rate.target);
    /* loaded rounds with a queue in a row (bbr_round_end): the queue's share too */
    w.qsig_rounds = 2; w.qsig_ts = w.current | 1; w.qsig_first = w.qsig_ts - 600;
    w.rate.target = 200000;
    w.current += 200;
    w.sent_wire += 40000; w.tx_payload += 40000;
    w.delivered += 40000; w.rate.delivered_pay += 40000;
    w.qsig_ts = w.current | 1;
    rate_update(&w);
    CHECK(w.rate.target >= 80000 && w.rate.target <= 100000, "queue 400 of 800 ms: target %u", w.rate.target);
    w.rate.rtt_min = w.rate.rtt_old = 50;       /* a short path: a quarter, but half at most a step */
    w.qsig_ts = (w.current + 200) | 1;
    w.rate.target = 200000;
    w.current += 200;
    w.sent_wire += 40000; w.tx_payload += 40000;
    w.delivered += 40000; w.rate.delivered_pay += 40000;
    rate_update(&w);
    CHECK(w.rate.target == 100000, "queue 750 of 800 ms, at most half a step: target %u", w.rate.target);
    return fails != before;
}

/* A receiver's radio dozing between a still desktop's packets: srtt 300 ms
   on a 6 ms path while a segment or two is in flight - the target holds
   (patch target-rate); the same round trip under a busy sender with loaded rounds
   behind it is still cut */
static int dozing_receiver(void)
{
    anl_t w;
    int before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 6000000; w.net_sample_ts = 1;
    w.rx_srtt = 300; w.rate.rtt_min = w.rate.rtt_old = 6;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 2000000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 300;
    w.app_limited = 1; w.inflight_segs = 1;
    w.current += 200;
    w.sent_wire += 60; w.tx_payload += 60;
    w.delivered += 60; w.rate.delivered_pay += 60;
    rate_update(&w);
    CHECK(w.rate.target == 2000000, "still desktop, dozing receiver: target %u", w.rate.target);
    w.inflight_segs = 10;                       /* busy: 40 KB/s, many in flight */
    w.current += 200;
    w.qsig_rounds = 2; w.qsig_ts = w.current | 1; w.qsig_first = w.qsig_ts - 600;   /* loaded rounds behind the queue (light, without them: held) */
    w.sent_wire += 8000; w.tx_payload += 8000;
    w.delivered += 8000; w.rate.delivered_pay += 8000;
    rate_update(&w);
    CHECK(w.rate.target < 2000000, "busy sender, same round trip: target %u", w.rate.target);
    return fails != before;
}

/* Wi-Fi jitter on a 3 ms path: srtt 40 ms. Sending light (a still desktop)
 * the target holds; loaded (motion) without evidence the queue is ours it
 * holds too;
 * with loaded rounds in a row behind a queue it takes the queue's share.
 * A first target is still set */
static int jitter_step(anl_t *w, uint32_t bytes)
{
    w->current += 200;
    w->sent_wire += bytes; w->tx_payload += bytes;
    w->delivered += bytes; w->rate.delivered_pay += bytes;
    rate_update(w);
    return 0;
}

static int wifi_jitter(void)
{
    anl_t w;
    int before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 6000000; w.net_sample_ts = 1;
    w.rx_srtt = 40; w.rate.rtt_min = w.rate.rtt_old = 3; w.min_rtt = 3;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 2000000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 5000;
    for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 5000;
    jitter_step(&w, 1000);                     /* 5 kB/s */
    CHECK(w.rate.target == 2000000, "light, jitter: target %u", w.rate.target);
    CHECK(WHYN(w, ANL_RATE_NOEV) == 1, "light, jitter: counted %u", WHYN(w, ANL_RATE_NOEV));
    /* motion: 16 Mbit/s, the target, all delivered (a quarter of it is above
       the floor, BBR's smallest window at 40 ms: 120 kB/s) */
    w.rate.pay_avg = w.rate.dlv_avg = 2000000;
    for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 2000000;
    jitter_step(&w, 400000);
    CHECK(w.rate.target == 2000000, "loaded, jitter: target %u", w.rate.target);
    w.rate.target = 2000000;
    w.qsig_rounds = 2; w.qsig_ts = (w.current + 200) | 1; w.qsig_first = w.qsig_ts - 600;
    jitter_step(&w, 400000);
    CHECK(w.rate.target == 1000000, "loaded, a queue two rounds: half a step, target %u", w.rate.target);
    /* light, but the queue lasts: no hold */
    w.rate.target = 2000000;
    w.rate.pay_avg = w.rate.dlv_avg = 5000;
    for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 5000;
    w.qsig_ts = (w.current + 200) | 1;
    jitter_step(&w, 1000);
    CHECK(w.rate.target < 2000000, "light, a queue two rounds: target %u", w.rate.target);
    /* delivery short one step (ACKs held back): no evidence yet; two in a
       row are - and no cap: that goes by loss */
    {
        uint32_t ev = WHYN(w, ANL_RATE_EV_SHORT), dlv = WHYN(w, ANL_RATE_CAP);
        w.rate.target = 20000; w.qsig_rounds = 0;      /* sending a quarter of it: loaded */
        w.rate.pay_avg = 5000; w.rate.dlv_avg = 1000;
        for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 5000;
        jitter_step(&w, 1000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev && w.rate.short_steps == 1, "delivery short one step: evidence %u", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        CHECK(w.rate.target == 20000, "delivery short one step: not capped, target %u", w.rate.target);
        w.rate.dlv_avg = 1000; w.rate.target = 20000;
        jitter_step(&w, 1000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev + 1, "delivery short two steps: evidence %u", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        dlv = WHYN(w, ANL_RATE_CAP);
        /* ... sending a 400th of the target (an app in the background, a
           still desktop): the few bytes are no evidence - held,
           not cut, not capped */
        w.rate.target = 2000000;
        w.rate.pay_avg = 5000; w.rate.dlv_avg = 1000;
        for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 5000;
        ev = WHYN(w, ANL_RATE_EV_SHORT);
        jitter_step(&w, 1000);
        w.rate.dlv_avg = 1000;
        jitter_step(&w, 1000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev && w.rate.short_steps == 0, "delivery short, the app near idle: no evidence (%u)", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        CHECK(w.rate.target == 2000000 && WHYN(w, ANL_RATE_CAP) == dlv, "delivery short, the app near idle: held, target %u", w.rate.target);
    }
    /* loaded, delivery short two steps in a row, no queue and nothing lost
       (ACKs held back for longer): evidence, and no cap */
    {
        w.rx_srtt = 3; w.qsig_rounds = 0; w.rate.short_steps = 0;
        w.rate.target = 2000000; w.rate.pre_cut = 0; w.rate.restore_ts = 0;
        uint32_t dlv0 = WHYN(w, ANL_RATE_CAP), ev0 = WHYN(w, ANL_RATE_EV_SHORT);
        for (int k = 0; k < 2; k++) {
            w.rate.pay_avg = 1800000; w.rate.dlv_avg = 600000;
            for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 1800000;
            w.current += 200;                   /* 360 kB sent, 120 kB arrived */
            w.sent_wire += 360000; w.tx_payload += 360000;
            w.delivered += 120000; w.rate.delivered_pay += 120000;
            rate_update(&w);
        }
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev0 + 1 && WHYN(w, ANL_RATE_CAP) == dlv0 && w.rate.ceil_ts == 0 && w.rate.target >= 2000000,
              "loaded, delivery short two steps, nothing lost: no cap, target %u", w.rate.target);
        ST_CLR(w.rate.f, CS_F_SHORT);
        w.rx_srtt = 40;
    }
    /* the same with a queue (a bottleneck that got slower): capped at what
       arrived, no ceiling; once delivery keeps up again and the queue is
       gone, back to the target before the cap */
    {
        w.qsig_rounds = 0; w.rate.short_steps = 0;
        w.rate.target = 2000000; w.rate.pre_cut = 0; w.rate.restore_ts = 0;
        uint32_t dlv0 = WHYN(w, ANL_RATE_CAP);
        for (int k = 0; k < 2; k++) {
            w.rate.pay_avg = 1800000; w.rate.dlv_avg = 600000;
            for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 1800000;
            w.current += 200;                   /* 360 kB sent, 120 kB arrived */
            w.sent_wire += 360000; w.tx_payload += 360000;
            w.delivered += 120000; w.rate.delivered_pay += 120000;
            rate_update(&w);
        }
        CHECK(w.rate.target <= 600000 && WHYN(w, ANL_RATE_CAP) > dlv0 && w.rate.ceil_ts == 0 && w.rate.pre_cut == 2000000,
              "queued, delivery short two steps: capped, target %u, back to %u", w.rate.target, w.rate.pre_cut);
        ST_CLR(w.rate.f, CS_F_SHORT);           /* the capacity test over (it set it: frames waited) */
        w.rx_srtt = 3;
        for (int k = 0; k < 3; k++) {
            w.rate.pay_avg = w.rate.dlv_avg = 400000;
            for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 400000;
            jitter_step(&w, 80000);
        }
        CHECK(w.rate.target >= 2000000 && w.rate.pre_cut == 0, "delivery keeping up again: back, target %u", w.rate.target);
        w.rx_srtt = 40;
    }
    /* over a quarter lost on one step: no evidence yet; two in a row are.
       A packet a step and one lost (a still desktop): under BBR's smallest
       window a step there is no telling */
    {
        uint32_t ev = WHYN(w, ANL_RATE_EV_SHORT);
        w.rate.target = 2000000; w.qsig_rounds = 0; w.rate.short_steps = 0;
        w.rate.pay_avg = w.rate.dlv_avg = 100000;
        for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 100000;
        w.rate.lost_avg = w.rate.wire_avg = 0;
        w.lost_bytes += 20000;                          /* 100 kB/s through, as much lost */
        jitter_step(&w, 20000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev && w.rate.lossy_steps == 1, "a quarter lost one step: evidence %u", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        CHECK(w.rate.target == 2000000, "a quarter lost one step: target %u", w.rate.target);
        w.lost_bytes += 20000;
        jitter_step(&w, 20000);
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev + 1, "a quarter lost two steps: evidence %u", WHYN(w, ANL_RATE_EV_SHORT) - ev);
        CHECK(w.rate.target < 2000000, "a quarter lost two steps: target %u", w.rate.target);
        w.rate.target = 2000000;
        w.rate.pay_avg = w.rate.dlv_avg = 6000;
        for (int i = 0; i < 8; i++) w.rate.pay_hist[i] = 6000;
        w.rate.lost_avg = w.rate.wire_avg = 0; w.rate.ceil_ts = 0; w.rate.ceil_ms = 0;
        for (int k = 0; k < 20; k++) {
            w.lost_bytes += 1200;
            jitter_step(&w, 1200);
        }
        CHECK(WHYN(w, ANL_RATE_EV_SHORT) == ev + 1 && w.rate.lossy_steps == 0, "a packet a step, one lost: no evidence (%u)", WHYN(w, ANL_RATE_EV_SHORT) - ev - 1);
        CHECK(w.rate.target == 2000000, "a packet a step, one lost: held, target %u", w.rate.target);
    }
    /* the first target after the model was measured: set, not held at 0 */
    w.rate.target = 0; w.qsig_rounds = 0;
    ST_CLR(w.rate.f, RATE_F_MEASURED);
    jitter_step(&w, 1000);
    CHECK(w.rate.target != 0, "first target: %u", w.rate.target);
    return fails != before;
}

/* The window over a jittery round trip: the model's rate over srtt, as far
 * as BBR_JITTER_MS above the model's RTT - on Wi-Fi (min_rtt 8 ms, srtt
 * 60 ms) 2 x bw x min_rtt is 13 segments and holds a 6 Mbit/s model to
 * 2.6. Not past the bound when srtt is a real queue's (300 ms), nothing on
 * a long path (2 x BDP is more already), and PROBE_RTT still drains */
static int jitter_window(void)
{
    anl_t w;
    int before = fails;
    uint32_t short_path;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.avg_seg = 1200; w.interval = 5; w.init_cwnd = 10;
    w.btl_bw = 750000; w.net_sample_ts = 1; w.net_round = 1; w.round_count = 2;
    w.cwnd_gain = BBR_CWND_GAIN; w.bbr_state = ANL_BBR_PROBE_BW; w.lt.state = LT_WATCH;
    w.min_rtt = 8; w.rx_srtt = 8;
    bbr_set_cwnd(&w);
    short_path = w.cwnd;
    CHECK(short_path == 2 * 750000 * 8 / 1000 / 1200 + 3, "srtt at min_rtt: 2 x BDP + quanta, cwnd %u", short_path);
    w.rx_srtt = 60;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd == 750000 * 58 / 1000 / 1200 + 3, "srtt 60 ms on a minimum of 8: the model's rate over %u ms, cwnd %u", 8 + BBR_JITTER_MS, w.cwnd);
    w.rx_srtt = 40;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd == 750000 * 40 / 1000 / 1200 + 3, "srtt 40 ms: the model's rate over srtt, cwnd %u", w.cwnd);
    w.rx_srtt = 300;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd == 750000 * 58 / 1000 / 1200 + 3, "srtt 300 ms: bounded, cwnd %u", w.cwnd);
    w.bbr_state = ANL_BBR_PROBE_RTT;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd < short_path, "PROBE_RTT: half the BDP still, cwnd %u", w.cwnd);
    w.bbr_state = ANL_BBR_PROBE_BW;
    w.min_rtt = 400; w.rx_srtt = 700;
    bbr_set_cwnd(&w);
    CHECK(w.cwnd == 2 * 750000 * 400 / 1000 / 1200 + 3, "a 400 ms path: 2 x BDP as before, cwnd %u", w.cwnd);
    return fails != before;
}

/* A 1 Mbit/s policer on a 400 ms path, 2 Mbit/s sent: half is lost and no
 * queue shows. Two steps of it cap the target at what the path delivers,
 * and that is the ceiling: no target above it while it holds, no cap again
 * before the first shows, no return to the target before it. After
 * RATE_CEIL_MS the target grows again; the policer met again holds twice as
 * long, and a still desktop does not age that one */
static void loss_step(anl_t *w, uint32_t bytes, uint32_t lost)
{
    w->current += 200;
    w->sent_wire += bytes + lost; w->tx_payload += bytes + lost;
    w->delivered += bytes; w->rate.delivered_pay += bytes;
    w->lost_bytes += lost;
    rate_update(w);
}

static int loss_ceiling(void)
{
    anl_t w;
    uint32_t ceil;
    int i, before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 400000; w.net_sample_ts = 1;
    w.rx_srtt = 400; w.rate.rtt_min = w.rate.rtt_old = 400; w.min_rtt = 400;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 250000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 250000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 250000;
    loss_step(&w, 25000, 25000);
    CHECK(w.rate.target >= 250000 && w.rate.ceil_ts == 0, "half lost one step: target %u", w.rate.target);
    loss_step(&w, 25000, 25000);
    ceil = w.rate.ceil;
    CHECK(WHYN(w, ANL_RATE_CAP) == 1 && w.rate.target == ceil && ceil < 250000 && ceil >= 125000 * 9 / 10,
          "half lost two steps: capped, target %u, ceiling %u", w.rate.target, ceil);
    CHECK(w.rate.ceil_ms == RATE_CEIL_MS && w.rate.pre_cut == 0, "the ceiling holds %u ms, nothing to come back to (%u)", w.rate.ceil_ms, w.rate.pre_cut);
    for (i = 0; i < 5; i++) loss_step(&w, 25000, 25000);       /* its effect not shown yet: 1 s */
    CHECK(WHYN(w, ANL_RATE_CAP) == 1 && w.rate.target == ceil, "still losing within a round trip and a second: one cap, target %u", w.rate.target);
    for (i = 0; i < 10; i++) loss_step(&w, ceil / 5, 0);        /* sending the ceiling, all delivered */
    CHECK(w.rate.target == ceil && WHYN(w, ANL_RATE_CEIL) >= 10, "delivering: held under the ceiling, target %u", w.rate.target);
    for (i = 0; i < RATE_CEIL_MS / 200; i++) loss_step(&w, 1000, 0);   /* a still desktop, RATE_CEIL_MS */
    for (i = 0; i < 5; i++) loss_step(&w, ceil / 4, 0);
    CHECK(w.rate.target > ceil, "RATE_CEIL_MS on: growing again, target %u of %u", w.rate.target, ceil);
    for (i = 0; i < 10 && WHYN(w, ANL_RATE_CAP) == 1; i++) loss_step(&w, 25000, 25000);
    ceil = w.rate.ceil;
    CHECK(WHYN(w, ANL_RATE_CAP) == 2 && w.rate.ceil_ms == 2 * RATE_CEIL_MS, "the policer again: capped (%u), held %u ms",
          WHYN(w, ANL_RATE_CAP), w.rate.ceil_ms);
    for (i = 0; i < 600; i++) loss_step(&w, 1000, 0);           /* a still desktop, two minutes */
    for (i = 0; i < 10; i++) loss_step(&w, ceil / 4, 0);
    CHECK(w.rate.target == ceil, "after two still minutes: the ceiling kept, target %u of %u", w.rate.target, ceil);
    for (i = 0; i < 2 * RATE_CEIL_MS / 200; i++) loss_step(&w, ceil / 5, 0);
    for (i = 0; i < 5; i++) loss_step(&w, ceil / 4, 0);
    CHECK(w.rate.target > ceil, "2 x RATE_CEIL_MS of sending near it: growing again, target %u of %u", w.rate.target, ceil);
    return fails != before;
}

/* A phone leaves Wi-Fi (8 ms) for 4G (50 ms): five seconds nothing is
 * acknowledged, then what was sent into the dead path is declared lost while
 * the new one delivers. That loss is no policer's: no cap, no ceiling (it was
 * 454 kbit/s for 15 s), the RTT minimum is the new path's (against 8 ms
 * every step read as queued) and the target before the outage is come back
 * to. A silence of two steps is no outage: loss after it caps as ever */
static int path_gone(void)
{
    anl_t w;
    int i, before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 1000000; w.net_sample_ts = 1;
    w.rx_srtt = 8; w.rate.rtt_min = w.rate.rtt_old = 8; w.min_rtt = 8;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 500000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 250000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 250000;
    for (i = 0; i < 5; i++) loss_step(&w, 50000, 0);
    CHECK(w.rate.target >= 500000, "before the outage: target %u", w.rate.target);
    w.inflight_segs = 100;
    loss_step(&w, 0, 0);
    w.sent_wire += 50000; w.tx_payload += 50000;                /* sent into the dead path */
    for (i = 0; i < 24; i++) loss_step(&w, 0, 0);
    CHECK(w.rate.silent_ts != 0 && w.rate.pre_cut >= 500000 && WHYN(w, ANL_RATE_GONE) >= 18, "gone 5 s: silent since %u, the target kept %u, steps %u",
          w.rate.silent_ts, w.rate.pre_cut, WHYN(w, ANL_RATE_GONE));
    w.rx_srtt = 50;
    w.btl_bw = 2000;                                            /* the estimate restarted from the first sample */
    for (i = 0; i < 3; i++) { w.lost_bytes += 40000; loss_step(&w, 10000, 0); }
    CHECK(w.rate.ceil_ts == 0 && WHYN(w, ANL_RATE_CAP) == 0 && w.rate.lossy_steps == 0,
          "back, the outage's loss declared: no cap (%u), no ceiling, lossy steps %u", WHYN(w, ANL_RATE_CAP), w.rate.lossy_steps);
    CHECK(w.rate.rtt_min == 50, "the RTT minimum is the new path's: %u", w.rate.rtt_min);
    w.btl_bw = 1000000;
    for (i = 0; i < 5; i++) loss_step(&w, 50000, 0);
    CHECK(w.rate.target >= 500000 && WHYN(w, ANL_RATE_RESTORE) != 0, "a second on: back at the target before, %u", w.rate.target);
    CHECK(WHYN(w, ANL_RATE_QUEUE) == 0 && WHYN(w, ANL_RATE_NOEV) == 0, "no step read as queued: %u, %u", WHYN(w, ANL_RATE_QUEUE), WHYN(w, ANL_RATE_NOEV));
    for (i = 0; i < 10; i++) loss_step(&w, 50000, 0);
    loss_step(&w, 0, 0); loss_step(&w, 0, 0);                   /* a silence of two steps */
    for (i = 0; i < 6 && WHYN(w, ANL_RATE_CAP) == 0; i++) loss_step(&w, 25000, 25000);
    CHECK(WHYN(w, ANL_RATE_CAP) == 1 && w.rate.ceil_ts != 0, "half lost after 400 ms of silence: capped (%u), a ceiling", WHYN(w, ANL_RATE_CAP));
    return fails != before;
}

/* Into a path that is gone the application is told the floor (4 segments a
 * round trip), not the rate of the path before: an encoder following the
 * target sent 20 s of full-rate frames into the outage, and they met the
 * path's return stale. The target itself holds, and is told again with the
 * first delivery - or when the session moves to another path */
static uint32_t told_last;
static void told_cb(anl_t *w, uint32_t target, void *user) { (void)w; (void)user; told_last = target; }

static int path_silent(void)
{
    anl_t w;
    uint32_t floor = 4u * 1200 * 1000 / 40, target;
    int i, before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 1000000; w.net_sample_ts = 1;
    w.rx_srtt = 40; w.rate.rtt_min = w.rate.rtt_old = 40; w.min_rtt = 40;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 500000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 250000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 250000;
    w.rate_cb = told_cb;
    for (i = 0; i < 5; i++) loss_step(&w, 50000, 0);
    target = w.rate.target;
    CHECK(target >= 500000 && rate_told(&w) == target, "before the outage: target %u, told %u", target, rate_told(&w));
    w.inflight_segs = 100;
    for (i = 0; i < 5; i++) loss_step(&w, 0, 0);                /* silent since the first of them: 0.8 s */
    CHECK(rate_told(&w) == w.rate.target, "silent 0.8 s, a lost tail may be: told %u", rate_told(&w));
    for (i = 0; i < 3; i++) loss_step(&w, 0, 0);                /* 1.4 s: over a round trip and a second */
    CHECK(rate_told(&w) == floor && told_last == floor && w.rate.target >= target,
          "silent 1.4 s: told %u (callback %u, floor %u), the target holds %u", rate_told(&w), told_last, floor, w.rate.target);
    for (i = 0; i < 200; i++) loss_step(&w, 0, 0);
    CHECK(rate_told(&w) == floor && w.rate.target >= target, "silent 41 s: told %u, target %u", rate_told(&w), w.rate.target);
    loss_step(&w, 50000, 0);
    CHECK(rate_told(&w) == w.rate.target && told_last == w.rate.target && w.rate.target >= target,
          "the first delivery: told %u (callback %u), target %u", rate_told(&w), told_last, w.rate.target);

    for (i = 0; i < 10; i++) loss_step(&w, 50000, 0);
    target = w.rate.target;
    for (i = 0; i < 8; i++) loss_step(&w, 0, 0);
    CHECK(rate_told(&w) == floor, "silent again: told %u", rate_told(&w));
    CHECK(anl_set_option(&w, ANL_OPT_PATH, 0) == 0 && rate_told(&w) == w.rate.target && w.rate.target >= target,
          "another path: told the target kept, %u (%u)", rate_told(&w), w.rate.target);
    return fails != before;
}

/* The session moves to another path (ANL_OPT_PATH: libnpf's call layer, when
 * the peer's datagrams come in on a relay for the direct path or the
 * reverse). The model starts over and with it what the target rate learned:
 * no ceiling, no target to come back to, not capacity short. The target
 * stays - of a path that ended in a stall, the target before it - until the
 * new path is measured, and is the model's then, up or down, not a quarter
 * a second from the old; the old path's flight declared lost on the new one
 * caps nothing. Measured: by samples the network limited, STARTUP over -
 * over a still desktop the restarted filter holds a control message's bytes
 * a round trip, and STARTUP's first sample is the restarted window's: the
 * target is not taken down to either, and up by what STARTUP finds */
static void path_before(anl_t *w, uint32_t target)
{
    int i;
    memset(w, 0, sizeof *w);
    QINIT(&w->slist);
    w->mss = 1200; w->btl_bw = 1000000; w->net_sample_ts = 1;
    w->rx_srtt = 8; w->rate.rtt_min = w->rate.rtt_old = 8; w->min_rtt = 8;
    w->current = w->rate.ts = w->rate.rtt_ts = 10000;
    w->rate.share = 256; w->rate.steps = 20; w->rate.target = target;
    ST_SET(w->rate.f, RATE_F_MEASURED | CS_F_SHORT);
    w->rate.pay_avg = w->rate.dlv_avg = target / 2;
    for (i = 0; i < 8; i++) w->rate.pay_hist[i] = target / 2;
    w->rate.ceil = target; w->rate.ceil_ms = RATE_CEIL_MS; w->rate.ceil_ts = ts_mark(w);
}

static int path_change(void)
{
    anl_t w;
    int i, before = fails;
    path_before(&w, 850000);                                    /* Wi-Fi, 6.8 Mbit/s; then a relay, 2 Mbit/s at 370 ms */
    CHECK(anl_set_option(&w, ANL_OPT_PATH, 0) == 0, "the option is taken");
    CHECK(w.btl_bw == 0 && w.rx_srtt == 0 && w.bbr_state == ANL_BBR_STARTUP && ST_ON(w.rate.f, RATE_F_KEPT),
          "the model starts over: bw %u, srtt %d", (unsigned)w.btl_bw, (int)w.rx_srtt);
    CHECK(w.rate.target == 850000 && w.rate.ceil_ts == 0 && w.rate.pre_cut == 0 && !ST_ON(w.rate.f, CS_F_SHORT) && w.rate.steps == 0,
          "the target stays (%u); no ceiling, nothing to come back to (%u), not capacity short", w.rate.target, w.rate.pre_cut);
    loss_step(&w, 0, 0);
    CHECK(w.rate.target == 850000, "not measured yet: target %u", w.rate.target);
    w.rx_srtt = 370; w.min_rtt = 370; w.btl_bw = 15000; w.net_sample_ts = 1; ST_SET(w.bbr_f, BBR_F_PATH_NET);
    loss_step(&w, 3000, 0);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT), "STARTUP's first sample (120 kbit/s): target %u", w.rate.target);
    w.btl_bw = 250000; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    for (i = 0; i < 3; i++) { w.lost_bytes += 60000; loss_step(&w, 20000, 0); }
    CHECK(w.rate.target < 250000 && w.rate.target > 125000, "measured: the target is the relay's model, %u", w.rate.target);
    CHECK(WHYN(w, ANL_RATE_CAP) == 0 && w.rate.ceil_ts == 0 && w.rate.pre_cut <= w.rate.target && WHYN(w, ANL_RATE_RESTORE) == 0,
          "the old flight's loss: no cap (%u), no ceiling, the Wi-Fi's target none to come back to (%u)", WHYN(w, ANL_RATE_CAP),
          w.rate.pre_cut);
    for (i = 0; i < 10; i++) loss_step(&w, 20000, 0);
    CHECK(w.rate.target < 250000 && w.rate.target > 125000 && WHYN(w, ANL_RATE_RESTORE) == 0 && w.rate.pre_cut == 0 && w.rate.restore_ts == 0,
          "... nor after the change's first second: target %u, %u steps back, noted %u", w.rate.target, WHYN(w, ANL_RATE_RESTORE),
          w.rate.pre_cut);
    path_before(&w, 55000);                                     /* the relay at 0.44 Mbit/s; then the direct path, 20 Mbit/s */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 25; w.min_rtt = 25; w.btl_bw = 300000; w.net_sample_ts = 1; ST_SET(w.bbr_f, BBR_F_PATH_NET);
    loss_step(&w, 20000, 0);
    CHECK(w.rate.target > 250000 && ST_ON(w.rate.f, RATE_F_KEPT), "STARTUP's first sample above it: up with it, %u", w.rate.target);
    w.btl_bw = 2500000; w.app_limited = 1;
    loss_step(&w, 20000, 0);
    CHECK(w.rate.target > 1250000, "... and with what STARTUP finds, a step on, whatever the application sends: %u", w.rate.target);
    ST_SET(w.bbr_f, BBR_F_FULL_BW);
    loss_step(&w, 20000, 0);
    CHECK(w.rate.target > 1250000 && !ST_ON(w.rate.f, RATE_F_KEPT), "measured: the target is the direct path's model, %u", w.rate.target);
    path_before(&w, 850000);                                    /* Wi-Fi; then another Wi-Fi path, the desktop still */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 15; w.min_rtt = 15; w.btl_bw = 34000; w.net_sample_ts = 1;      /* small samples: 269 kbit/s */
    w.app_limited = 1;
    for (i = 0; i < 10; i++) loss_step(&w, 400, 0);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT), "small samples only: the target stays, %u", w.rate.target);
    {
        rate_step s;
        memset(&s, 0, sizeof s);
        s.from = w.rate.target;
        w.rate.restore_ts = 0;
        rate_note_cut(&w, &s);
        CHECK(w.rate.pre_cut == 850000, "a cut now: the kept target is the one to come back to (%u)", w.rate.pre_cut);
    }
    w.app_limited = 0;
    w.btl_bw = 6000000; ST_SET(w.bbr_f, BBR_F_PATH_NET | BBR_F_FULL_BW);       /* the next key frame measures it */
    loss_step(&w, 100000, 0);
    CHECK(w.rate.target > 3000000 && !ST_ON(w.rate.f, RATE_F_KEPT), "measured: the target is the model's, %u", w.rate.target);
    CHECK(w.rate.pre_cut == 0, "... and the kept one none to come back to any more (%u)", w.rate.pre_cut);
    /* a Wi-Fi that faded out, 49.8 Mbit/s cut to 197 kbit/s over its last 8 s; then a relay, then 4G, the desktop still */
    path_before(&w, 24600);
    w.rate.pre_cut = 6225000; w.rate.pre_cut_ts = ts_mark(&w);
    w.current += 8000; w.rate.ts = w.current;
    anl_set_option(&w, ANL_OPT_PATH, 0);
    CHECK(w.rate.target == 6225000 && w.rate.pre_cut == 0 && ST_ON(w.rate.f, RATE_F_KEPT),
          "a path that ended in a stall: the target before it is the one kept, %u", w.rate.target);
    w.rx_srtt = 390; w.min_rtt = 390; w.btl_bw = 34000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) loss_step(&w, 400, 0);
    anl_set_option(&w, ANL_OPT_PATH, 0);                        /* the relay for 3 s, nothing measured on it */
    w.rx_srtt = 55; w.min_rtt = 55; w.btl_bw = 120000; w.net_sample_ts = 1;
    for (i = 0; i < 50; i++) loss_step(&w, 400, 0);
    CHECK(w.rate.target == 6225000, "... over the relay and 10 s of a still desktop on the next path: %u", w.rate.target);
    path_before(&w, 24600);                                     /* the stall 40 s back: its target is no longer kept */
    w.rate.pre_cut = 6225000; w.rate.pre_cut_ts = ts_mark(&w);
    w.current += 40000; w.rate.ts = w.current;
    anl_set_option(&w, ANL_OPT_PATH, 0);
    CHECK(w.rate.target == 24600, "a stall long over: the target stays, %u", w.rate.target);
    return fails != before;
}

/* A one-second stall on a short path (srtt 140 over 3 ms, queued rounds over
 * 500 ms): the target halves a step, not more; once the stall is over (no
 * queue, no evidence) it doubles a step back to where it was, even while
 * the desktop stands still and the estimate is low. A second stall soon
 * after coming back gets no second restore */
static int stall_restore(void)
{
    anl_t w;
    int i, before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 6000000; w.net_sample_ts = 1;
    w.rx_srtt = 140; w.rate.rtt_min = w.rate.rtt_old = 3; w.min_rtt = 3;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 480000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 400000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 400000;
    w.qsig_rounds = 5; w.qsig_ts = (w.current + 200) | 1; w.qsig_first = w.qsig_ts - 600;
    jitter_step(&w, 80000);
    CHECK(w.rate.target == 240000, "stall: half a step, target %u", w.rate.target);
    w.qsig_ts = (w.current + 200) | 1;
    jitter_step(&w, 80000);
    CHECK(w.rate.target == 120000, "stall on: half again, target %u", w.rate.target);
    /* over: srtt back to 5 ms, the estimate pulled down, a still desktop */
    w.rx_srtt = 5; w.qsig_rounds = 0; w.btl_bw = 100000;
    w.rate.pay_avg = w.rate.dlv_avg = 2000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 2000;
    w.app_limited = 1;
    jitter_step(&w, 400);
    CHECK(w.rate.target == 240000, "over: doubling back, target %u", w.rate.target);
    jitter_step(&w, 400);
    CHECK(w.rate.target == 480000 && w.rate.pre_cut == 0, "back where it was: target %u", w.rate.target);
    /* a stall again 1 s later: cut, but no second restore */
    w.current += 1000; w.rate.ts = w.current;
    w.rx_srtt = 140; w.btl_bw = 6000000;
    w.rate.pay_avg = w.rate.dlv_avg = 400000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 400000;
    w.app_limited = 0;
    w.qsig_rounds = 5; w.qsig_ts = (w.current + 200) | 1; w.qsig_first = w.qsig_ts - 600;
    jitter_step(&w, 80000);
    CHECK(w.rate.target == 240000 && w.rate.pre_cut == 0, "a stall again: target %u, restore to %u", w.rate.target, w.rate.pre_cut);
    return fails != before;
}

/* A stall after a path change is come back from as any other (2026-12-08: a
 * phone on 4G after its Wi-Fi, slow for 3 s, the desktop still after - the
 * target at the floor until the picture moved, 40 s).
 * - Under an encoder that sends less than the path takes STARTUP does not
 *   end and the target stays the kept one: that one is come back to. The
 *   target noted over the change's first second (rate_gone's window) and
 *   dropped unused starts no gap.
 * - A path found (the model's target): a stall in its first 10 s is noted
 *   too - the gap after the old path's last return ended with that path.
 * - A path found during the stall: the model is the one to come back to.
 * - A loss ceiling is the path's own measure: the kept target is none to
 *   come back to over it */
static void stall_steps(anl_t *w, int n)
{
    w->rx_srtt = 600; w->app_limited = 0;
    w->qsig_rounds = 5; w->qsig_first = ((w->current + 200) | 1) - 600;
    while (n-- > 0) {
        w->qsig_ts = (w->current + 200) | 1;
        jitter_step(w, 20000);
    }
}

static void still_steps(anl_t *w, int n)
{
    int i;
    w->rx_srtt = 52; w->qsig_rounds = 0; w->app_limited = 1;
    w->rate.pay_avg = w->rate.dlv_avg = 2000;
    for (i = 0; i < 8; i++) w->rate.pay_hist[i] = 2000;
    ST_CLR(w->rate.f, CS_F_SHORT);
    while (n-- > 0) jitter_step(w, 400);
}

static int path_stall(void)
{
    anl_t w;
    int i, before = fails;
    path_before(&w, 850000);                                    /* Wi-Fi, 6.8 Mbit/s; then 4G under a 3.8 Mbit/s encoder */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 50; w.min_rtt = 50; w.btl_bw = 600000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) jitter_step(&w, 95000);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT), "app-limited samples only: the kept target stays, %u", w.rate.target);
    CHECK(w.rate.pre_cut == 0 && w.rate.restore_ts == 0, "what the first second noted is dropped (%u), no gap started (%u)",
          w.rate.pre_cut, w.rate.restore_ts);
    stall_steps(&w, 3);
    CHECK(w.rate.target == 106250 && w.rate.pre_cut == 850000, "a stall: three half steps to %u, back to %u", w.rate.target, w.rate.pre_cut);
    still_steps(&w, 3);
    CHECK(w.rate.target == 850000 && w.rate.pre_cut == 0 && WHYN(w, ANL_RATE_RESTORE) == 3,
          "over, the desktop still: back to the kept target in three steps, %u", w.rate.target);
    CHECK(w.rate.restore_ts != 0, "the target came back: the gap starts");
    stall_steps(&w, 1);
    CHECK(w.rate.target == 425000 && w.rate.pre_cut == 0, "a stall again within it: the path is slower, nothing noted (%u)", w.rate.pre_cut);

    path_before(&w, 850000);                                    /* ... 4G found at 3.4 Mbit/s, slow 6 s after the change */
    w.rate.restore_ts = ts_mark(&w);                            /* (the Wi-Fi's last return: its gap ends with it) */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 50; w.min_rtt = 50; w.btl_bw = 472000; w.net_sample_ts = 1; ST_SET(w.bbr_f, BBR_F_PATH_NET | BBR_F_FULL_BW);
    for (i = 0; i < 30; i++) jitter_step(&w, 95000);
    CHECK(w.rate.target == 424800 && !ST_ON(w.rate.f, RATE_F_KEPT) && w.rate.pre_cut == 0, "found: the model's target, %u", w.rate.target);
    stall_steps(&w, 3);
    CHECK(w.rate.target < 110000 && w.rate.pre_cut == 424800, "a stall 6 s after the change: to %u, back to %u", w.rate.target, w.rate.pre_cut);
    w.btl_bw = 40000;                                           /* (the estimate is the stall's) */
    still_steps(&w, 3);
    CHECK(w.rate.target == 424800 && w.rate.pre_cut == 0, "over, the desktop still: back to %u", w.rate.target);

    path_before(&w, 850000);                                    /* ... 4G not found yet when the stall starts */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 50; w.min_rtt = 50; w.btl_bw = 472000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) jitter_step(&w, 95000);
    stall_steps(&w, 1);
    CHECK(w.rate.target == 425000 && w.rate.pre_cut == 850000 && ST_ON(w.rate.f, RATE_F_KEPT), "a stall: half a step to %u, back to %u",
          w.rate.target, w.rate.pre_cut);
    ST_SET(w.bbr_f, BBR_F_PATH_NET | BBR_F_FULL_BW);            /* its backlog makes the samples the network's: STARTUP ends */
    stall_steps(&w, 2);
    CHECK(!ST_ON(w.rate.f, RATE_F_KEPT) && w.rate.target < 110000 && w.rate.pre_cut == 424800,
          "found in the stall: to what it delivers (%u), back to the model (%u), not the kept target", w.rate.target, w.rate.pre_cut);
    still_steps(&w, 4);
    CHECK(w.rate.target == 424800 && w.rate.pre_cut == 0, "over, the desktop still: back to %u", w.rate.target);

    path_before(&w, 6000000);                                   /* ... a relay behind a policer, the Wi-Fi's 48 Mbit/s kept */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 220; w.min_rtt = 220; w.btl_bw = 600000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) jitter_step(&w, 95000);
    stall_steps(&w, 1);
    CHECK(w.rate.pre_cut == 6000000 && ST_ON(w.rate.f, RATE_F_KEPT), "a queue's cut: the kept target noted (%u)", w.rate.pre_cut);
    for (i = 0; i < 6 && !WHYN(w, ANL_RATE_CAP); i++) {         /* three quarters lost, the queue standing */
        w.qsig_ts = (w.current + 200) | 1;
        loss_step(&w, 20000, 60000);
    }
    CHECK(WHYN(w, ANL_RATE_CAP) == 1 && ST_ON(w.rate.f, RATE_F_KEPT) && w.rate.ceil < 750000 && w.rate.pre_cut == 0,
          "heavy loss: the path's ceiling (%u, step %d), and the kept target none to come back to over it (%u)", w.rate.ceil, i,
          w.rate.pre_cut);
    return fails != before;
}

/* Paths by kind (libnpf keeps what each kind was left with: call_ran_on). A
 * relay behind a policer is no direct path: what the direct path is left
 * with - in a stall, the target before it - is not what the relay starts
 * with the second time, and the reverse (2026-12-08: the Wi-Fi's 35 Mbit/s
 * into a 1..2.6 Mbit/s relay each time a phone went out) */
static int path_start(void)
{
    anl_t w;
    int i, v = -1, before = fails;
    path_before(&w, 850000);                                    /* Wi-Fi, measured */
    CHECK(anl_get_option(&w, ANL_OPT_PATH, &v) == ANL_OK && v == 850000, "a measured path is left with its target (%d)", v);
    stall_steps(&w, 3);
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(w.rate.target < 110000 && v == 850000, "... in a stall, with the one before it (%d, target %u)", v, w.rate.target);
    anl_set_option(&w, ANL_OPT_PATH, 0);                        /* the relay, the first time */
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT) && v == 0,
          "no start given: the old path's target stays (%u), and is nothing the new one has shown (%d)", w.rate.target, v);
    w.rx_srtt = 220; w.min_rtt = 220; w.btl_bw = 600000; w.net_sample_ts = 1; w.app_limited = 1;
    for (i = 0; i < 15; i++) jitter_step(&w, 95000);
    stall_steps(&w, 2);
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(w.rate.target == 212500 && v == 212500 && w.rate.pre_cut == 850000,
          "cut on the relay: it is left with the cut target (%d), not the kept one it would come back to (%u)", v, w.rate.pre_cut);
    anl_set_option(&w, ANL_OPT_PATH, 850000);                   /* Wi-Fi again: what it was left with */
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(w.rate.target == 850000 && ST_ON(w.rate.f, RATE_F_KEPT) && w.rate.pre_cut == 0 && v == 0, "the start given: %u", w.rate.target);
    anl_set_option(&w, ANL_OPT_PATH, 212500);                   /* ... and the relay again: its own */
    CHECK(w.rate.target == 212500, "the relay the second time starts with what it was left with, %u", w.rate.target);
    CHECK(anl_set_option(&w, ANL_OPT_PATH, -1) == ANL_EINVAL && w.rate.target == 212500, "a negative start is refused");
    /* a path that is gone (nothing acknowledged for a round trip and a
     * second) is left with the target noted before, or with nothing: what
     * the cuts made of it is not the path's (2026-12-09: 57 kbit/s) */
    path_before(&w, 850000);
    w.rate.target = 7000; w.rate.silent_ts = (w.current - 5000) | 1;
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(v == 0, "gone, nothing noted: left with nothing (%d)", v);
    w.rate.pre_cut = 850000; w.rate.pre_cut_ts = w.current | 1;
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(v == 850000, "gone, the target before noted: that one (%d)", v);
    w.rate.pre_cut = 0; w.rate.silent_ts = (w.current - 500) | 1;
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(v == 7000, "silent for less than that: its target (%d)", v);
    w.rate.kept = 850000; ST_SET(w.rate.f, RATE_F_KEPT); w.rate.silent_ts = (w.current - 5000) | 1;
    anl_get_option(&w, ANL_OPT_PATH, &v);
    CHECK(v == 0, "gone, the kept target cut: nothing (%d)", v);
    return fails != before;
}

/* The path gone for a minute (a phone in a dead spot): the stall's cut
 * target is kept while nothing is delivered, and once the path is back
 * (no queue, no evidence, bytes delivered) the target doubles a step back
 * to it - steps that delivered still age it out after RATE_RESTORE_MS */
static int outage_restore(void)
{
    anl_t w;
    int i, before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.btl_bw = 6000000; w.net_sample_ts = 1;
    w.rx_srtt = 140; w.rate.rtt_min = w.rate.rtt_old = 3; w.min_rtt = 3;
    w.current = w.rate.ts = w.rate.rtt_ts = 10000;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 480000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 400000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 400000;
    w.qsig_rounds = 5; w.qsig_ts = (w.current + 200) | 1; w.qsig_first = w.qsig_ts - 600;
    jitter_step(&w, 80000);
    CHECK(w.rate.target == 240000 && w.rate.pre_cut == 480000, "stall: cut, back to %u", w.rate.pre_cut);
    /* 60 s of nothing: no bytes sent or delivered */
    w.qsig_rounds = 0; w.rx_srtt = 250;
    w.rate.pay_avg = w.rate.dlv_avg = 0;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 0;
    w.app_limited = 1;
    for (i = 0; i < 300; i++) {
        w.current += 200;
        rate_update(&w);
    }
    CHECK(w.rate.target <= 240000, "nothing delivered: no restore yet, target %u", w.rate.target);
    CHECK(w.rate.pre_cut == 480000, "a minute without delivery: the target to come back to kept (%u)", w.rate.pre_cut);
    /* back: srtt 20 ms, a still desktop */
    w.rx_srtt = 20; w.rate.rtt_min = w.rate.rtt_old = 6; w.min_rtt = 6; w.app_limited = 1;
    w.rate.pay_avg = w.rate.dlv_avg = 2000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 2000;
    for (i = 0; i < 4 && w.rate.target < 480000; i++) jitter_step(&w, 400);
    CHECK(w.rate.target == 480000 && w.rate.pre_cut == 0, "path back: target %u in %d steps", w.rate.target, i);
    /* a stall's target with steps that delivered: forgotten after RATE_RESTORE_MS */
    w.rate.pre_cut = 480000; w.rate.pre_cut_ts = w.current - RATE_RESTORE_MS;
    jitter_step(&w, 400);
    CHECK(w.rate.pre_cut == 0, "delivering: forgotten after RATE_RESTORE_MS (%u)", w.rate.pre_cut);
    return fails != before;
}

/* qsig_rounds (bbr_round_end): loaded rounds whose smallest RTT stood above
 * the model's, in a row. A light round between two such rounds clears the
 * count (a doze before and after); two loaded queued rounds 800 ms apart on
 * a 400 ms path with srtt 800 ms still count together, not after a pause */
static void queued_round(anl_t *w, uint32_t gap, uint32_t bytes, uint32_t rtt)
{
    w->current += gap;
    w->round_min_rtt = rtt;
    w->delivered += bytes;
    w->sent_wire += bytes;
    bbr_round_end(w, 0);
}

static int queue_rounds(void)
{
    static anl_t w;
    int before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = w.avg_seg = 1200; w.min_rtt = 400; w.rx_srtt = 800;
    w.bbr_state = ANL_BBR_PROBE_BW; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    w.pacing_gain = w.cwnd_gain = BBR_UNIT;
    w.btl_bw = 100000; w.net_sample_ts = 1;
    w.current = w.round_ts = 100000;
    queued_round(&w, 800, 40000, 800);
    CHECK(w.qsig_rounds == 1, "a queued round: %u", w.qsig_rounds);
    queued_round(&w, 800, 40000, 800);
    CHECK(w.qsig_rounds == 2 && rate_queue_lasting(&w, 2), "two, 800 ms apart: %u", w.qsig_rounds);
    queued_round(&w, 800, 1000, 800);
    CHECK(w.qsig_rounds == 0, "a light round: %u", w.qsig_rounds);
    queued_round(&w, 800, 40000, 800);
    CHECK(w.qsig_rounds == 1, "after the light one: %u", w.qsig_rounds);
    queued_round(&w, 800, 40000, 450);
    CHECK(w.qsig_rounds == 0, "a round near the minimum: %u", w.qsig_rounds);
    queued_round(&w, 800, 40000, 800);
    queued_round(&w, 5000, 40000, 800);
    CHECK(w.qsig_rounds == 1, "after a pause: %u", w.qsig_rounds);
    w.current += 5000;
    CHECK(!rate_queue_lasting(&w, 1), "expired");
    return fails != before;
}

/* A long path slowing down under a loaded sender (400 ms, srtt 800 ms): no
 * evidence at first; two loaded rounds whose smallest RTT stood high
 * (bbr_round_end) make it, and the next step takes the queue's share. When
 * the ACKs pause past the rounds' lifetime the evidence is gone: held again */
static int queue_evidence_cut(void)
{
    static anl_t w;
    int i, before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = w.avg_seg = 1200; w.min_rtt = 400; w.rx_srtt = 800;
    w.bbr_state = ANL_BBR_PROBE_BW; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    w.pacing_gain = w.cwnd_gain = BBR_UNIT;
    w.btl_bw = 300000; w.net_sample_ts = 1;
    w.current = w.round_ts = w.rate.ts = w.rate.rtt_ts = 100000;
    w.rate.rtt_min = w.rate.rtt_old = 400;
    w.rate.share = 256; w.rate.steps = 20; w.rate.target = 200000;
    ST_SET(w.rate.f, RATE_F_MEASURED);
    w.rate.pay_avg = w.rate.dlv_avg = 200000;
    for (i = 0; i < 8; i++) w.rate.pay_hist[i] = 200000;
    jitter_step(&w, 40000);
    CHECK(w.rate.target == 200000, "no evidence: target %u", w.rate.target);
    /* two loaded rounds 30 ms apart (a short path's frames, a doze): no evidence */
    queued_round(&w, 30, 40000, 800);
    queued_round(&w, 30, 40000, 800);
    w.rate.ts = w.current;
    w.rate.deliv0 = w.delivered;                /* the step's own delivery comes below */
    w.rate.wire0 = w.sent_wire;
    jitter_step(&w, 40000);
    CHECK(w.rate.target == 200000, "two queued rounds 30 ms apart: target %u", w.rate.target);
    /* ... and on over 500 ms: evidence */
    queued_round(&w, 300, 40000, 800);
    queued_round(&w, 300, 40000, 800);
    w.rate.ts = w.current;
    w.rate.deliv0 = w.delivered;
    w.rate.wire0 = w.sent_wire;
    CHECK(rate_queue_lasting(&w, 2), "two loaded queued rounds: %u", w.qsig_rounds);
    w.rate.target = 200000;
    jitter_step(&w, 40000);
    CHECK(w.rate.target >= 80000 && w.rate.target <= 100000, "queued rounds over 500 ms: target %u", w.rate.target);
    /* ACKs pause past the lifetime (2 x 800 ms): the evidence expires */
    w.rate.target = 200000;
    w.current += 2000;
    w.rate.ts = w.current;
    jitter_step(&w, 40000);
    CHECK(w.rate.target == 200000, "evidence expired: target %u", w.rate.target);
    return fails != before;
}

/* A still desktop's control messages, one small packet a round trip and not
   marked app-limited: they sent and delivered under BBR's smallest window,
   so they do not age the estimate's peak out, nor app-limited
   ones behind a dozing radio's "queue"; a busy sender's rounds, a policer's
   (whole frames delivered at its rate) and frames behind a standing queue
   still do */
static int sample_rounds(uint32_t bytes, int32_t rtt, int app)
{
    static anl_t w;
    bbr_sample rs;
    int k, i;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = w.avg_seg = 1200; w.min_rtt = 6; w.rx_srtt = rtt;
    w.bbr_state = ANL_BBR_PROBE_BW; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    w.pacing_gain = w.cwnd_gain = BBR_UNIT;
    w.btl_bw = 5000000;
    for (i = 0; i < BBR_BW_ROUNDS; i++) w.bw_round[i] = 5000000;
    w.current = 100000; w.net_sample_ts = 1;
    for (k = 0; k < 6 * BBR_BW_ROUNDS; k++) {    /* bytes sent at once, acknowledged a round trip later */
        memset(&rs, 0, sizeof rs);
        rs.valid = 1; rs.app_limited = app;
        rs.prior_delivered = w.delivered;
        rs.prior_ts = rs.send_ts = rs.first_sent = w.current;
        rs.sent = bytes;
        /* a round every other ACK: the second sees the round's RTT samples */
        w.next_round_delivered = k % 2 ? w.delivered + 1000000 : w.delivered;
        w.current += (uint32_t)rtt;
        w.delivered += bytes; w.delivered_ts = w.current;
        w.last_rtt = w.round_min_rtt = rtt;
        bbr_on_ack(&w, &rs);
    }
    return (int)(w.btl_bw / 1000);
}

static int small_samples(void)
{
    int before = fails, kept, aged;
    kept = sample_rounds(300, 40, 0);           /* a control message a round trip: 60 kbit/s */
    CHECK(kept == 5000, "small samples: estimate %d kB/s", kept);
    kept = sample_rounds(300, 300, 1);          /* app-limited behind a dozing radio's "queue" (6 ms path) */
    CHECK(kept == 5000, "small queued samples: estimate %d kB/s", kept);
    aged = sample_rounds(60000, 40, 0);         /* 60 kB a round trip: 12 Mbit/s */
    CHECK(aged > 1000 && aged < 2000, "busy sender: estimate %d kB/s", aged);
    aged = sample_rounds(60000, 300, 1);        /* app-limited behind a standing queue, a frame a round trip */
    CHECK(aged < 300, "queued frames: estimate %d kB/s", aged);
    aged = sample_rounds(6000, 40, 0);          /* a frame of 5 segments a round trip: 1.2 Mbit/s */
    CHECK(aged < 200, "frames at a policer's rate: estimate %d kB/s", aged);
    return fails != before;
}

/* path_rate: the model's rate while the target is under it for the
   application sending less - a still desktop after a path change, the target
   from a young model; the target itself while evidence holds it down (a
   ceiling here, then the cap that set it for RATE_CEIL_MS), and the model's
   again once that is over, the target still where the ceiling left it */
static int path_rate(void)
{
    anl_t w;
    anl_stats st;
    uint32_t model;
    int i, before = fails;
    path_before(&w, 55000);                                     /* the relay at 0.44 Mbit/s; then the direct path */
    anl_set_option(&w, ANL_OPT_PATH, 0);
    w.rx_srtt = 25; w.min_rtt = 25; w.btl_bw = 350000; w.net_sample_ts = 1; ST_SET(w.bbr_f, BBR_F_PATH_NET | BBR_F_FULL_BW);
    loss_step(&w, 5000, 0);                                     /* measured young (STARTUP ended early): 2.8 Mbit/s */
    w.btl_bw = 3000000;                                         /* a key frame's samples: 24 Mbit/s */
    w.app_limited = 1;
    for (i = 0; i < 10; i++) loss_step(&w, 5000, 0);            /* a still desktop: 200 kbit/s */
    anl_get_stats(&w, &st);
    model = (uint32_t)rate_margin(rate_pay(&w, bbr_bw(&w)));
    CHECK(w.rate.target < 400000 && WHYN(w, ANL_RATE_HOLD) > 0, "a still desktop: the target held, %u", w.rate.target);
    CHECK(st.path_rate == model && model > 1500000, "path_rate is the model's: %u (model %u)", st.path_rate, model);
    for (i = 0; i < 3; i++) loss_step(&w, 40000, 40000);        /* half of what is sent lost: a ceiling */
    anl_get_stats(&w, &st);
    CHECK(WHYN(w, ANL_RATE_CAP) > 0 && st.path_rate == w.rate.target && st.path_rate < model / 2,
          "a ceiling: path_rate is the target, %u (target %u, caps %u)", st.path_rate, w.rate.target, WHYN(w, ANL_RATE_CAP));
    w.rate.ceil_ts = 0;
    for (i = 0; i < 5; i++) loss_step(&w, 5000, 0);             /* the ceiling dropped a second on, the desktop still */
    anl_get_stats(&w, &st);
    CHECK(st.path_rate == w.rate.target, "the cap's evidence stands: %u (target %u)", st.path_rate, w.rate.target);
    for (i = 0; i < RATE_CEIL_MS / 200; i++) loss_step(&w, 5000, 0);
    anl_get_stats(&w, &st);
    CHECK(w.rate.target < model / 2 && st.path_rate == model, "the evidence over: path_rate is the model's, %u (target %u, model %u)",
          st.path_rate, w.rate.target, model);
    return fails != before;
}

/* The app-limited mark counts what is in flight by the average segment: with
   small segments in the average a frame of full ones passes it half
   delivered. It is renewed while the sender has had nothing waiting since
   (the next frame starts on an idle path), and ends once data waited. */
static int dry_mark(void)
{
    static anl_t w;
    bbr_sample rs;
    int before = fails;
    memset(&w, 0, sizeof w);
    QINIT(&w.slist);
    w.mss = 1200; w.avg_seg = 300; w.min_rtt = 20; w.rx_srtt = 25;
    w.bbr_state = ANL_BBR_PROBE_BW; ST_SET(w.bbr_f, BBR_F_FULL_BW);
    w.pacing_gain = w.cwnd_gain = BBR_UNIT;
    w.btl_bw = 5000000; w.current = 100000;
    memset(&rs, 0, sizeof rs);
    /* 20 full segments in flight, marked at 20 average ones; 10 delivered */
    w.delivered = 1000000; w.inflight_segs = 10;
    w.app_limited = (1000000 + 20 * 300) | 1;
    w.delivered += 10 * 1200;
    ST_SET(w.out_f, OUT_F_DRY);
    bbr_on_ack(&w, &rs);
    CHECK(w.app_limited > w.delivered, "nothing waiting: the mark at %llu, delivered %llu",
          (unsigned long long)w.app_limited, (unsigned long long)w.delivered);
    w.delivered = w.app_limited + 1200;
    ST_CLR(w.out_f, OUT_F_DRY);
    bbr_on_ack(&w, &rs);
    CHECK(w.app_limited == 0, "data waited: the mark %llu", (unsigned long long)w.app_limited);
    return fails != before;
}

int main(int argc, char **argv)
{
    int failures = 0;
    (void)argc;
    if (!argv[1] || strcmp(argv[1], "message") == 0) failures += send_failure(ANL_RELIABLE, 0);
    if (!argv[1] || strcmp(argv[1], "bytes") == 0) failures += send_failure(ANL_RELIABLE, 1);
    if (!argv[1] || strcmp(argv[1], "frame") == 0) failures += send_failure(ANL_SEMI, 0);
    if (!argv[1] || strcmp(argv[1], "length") == 0) failures += input_length();
    if (!argv[1] || strcmp(argv[1], "options") == 0) failures += option_limits();
    if (!argv[1] || strcmp(argv[1], "broken_frames") == 0) failures += broken_frames();
    if (!argv[1] || strcmp(argv[1], "receive_limits") == 0) failures += receive_limits();
    if (!argv[1] || strcmp(argv[1], "no_deadline") == 0) failures += no_deadline();
    if (!argv[1] || strcmp(argv[1], "send_wait") == 0) failures += send_wait();
    if (!argv[1] || strcmp(argv[1], "one_retransmission") == 0) failures += one_retransmission();
    if (!argv[1] || strcmp(argv[1], "small_frames_kept") == 0) failures += small_frames_kept();
    if (!argv[1] || strcmp(argv[1], "waiting_frames") == 0) failures += waiting_frames();
    if (!argv[1] || strcmp(argv[1], "oversized_frame") == 0) failures += oversized_frame();
    if (!argv[1] || strcmp(argv[1], "late_echo") == 0) failures += late_echo();
    if (!argv[1] || strcmp(argv[1], "old_path_echo") == 0) failures += old_path_echo();
    if (!argv[1] || strcmp(argv[1], "path_transit") == 0) failures += path_transit();
    if (!argv[1] || strcmp(argv[1], "burst_order") == 0) failures += burst_order();
    if (!argv[1] || strcmp(argv[1], "quiet_burst") == 0) failures += quiet_burst();
    if (!argv[1] || strcmp(argv[1], "standing_queue") == 0) failures += standing_queue();
    if (!argv[1] || strcmp(argv[1], "dozing_receiver") == 0) failures += dozing_receiver();
    if (!argv[1] || strcmp(argv[1], "wifi_jitter") == 0) failures += wifi_jitter();
    if (!argv[1] || strcmp(argv[1], "queue_rounds") == 0) failures += queue_rounds();
    if (!argv[1] || strcmp(argv[1], "loss_ceiling") == 0) failures += loss_ceiling();
    if (!argv[1] || strcmp(argv[1], "jitter_window") == 0) failures += jitter_window();
    if (!argv[1] || strcmp(argv[1], "path_gone") == 0) failures += path_gone();
    if (!argv[1] || strcmp(argv[1], "path_silent") == 0) failures += path_silent();
    if (!argv[1] || strcmp(argv[1], "path_change") == 0) failures += path_change();
    if (!argv[1] || strcmp(argv[1], "dry_mark") == 0) failures += dry_mark();
    if (!argv[1] || strcmp(argv[1], "path_rate") == 0) failures += path_rate();
    if (!argv[1] || strcmp(argv[1], "stall_restore") == 0) failures += stall_restore();
    if (!argv[1] || strcmp(argv[1], "path_stall") == 0) failures += path_stall();
    if (!argv[1] || strcmp(argv[1], "path_start") == 0) failures += path_start();
    if (!argv[1] || strcmp(argv[1], "outage_restore") == 0) failures += outage_restore();
    if (!argv[1] || strcmp(argv[1], "queue_evidence_cut") == 0) failures += queue_evidence_cut();
    if (!argv[1] || strcmp(argv[1], "small_samples") == 0) failures += small_samples();
    return failures != 0;
}
