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
/* drop_until_key (libnpf patch 0001): a frame that has started going out
 * stays, key frame or not, and so does a key frame waiting to go until a
 * newer one replaces it; KEEP_MAX_MS bounds both. Without drop_until_key
 * frames expire as before */
static int discard(char *buf, int len, anl_t *w, void *user)
{
    (void)buf, (void)len, (void)w, (void)user;
    return 0;
}
static int frames_kept(void)
{
    anl_config cfg;
    anl_stream_opt opt;
    anl_stream_stats ss;
    anl_t *w;
    anl_stream *s;
    anl_seg *h;
    char key[20000] = {0}, p[1000] = {0};
    int err;
    anl_config_default(&cfg, ANL_ROLE_CLIENT);
    w = anl_create(123, &cfg, NULL);
    REQUIRE(w);
    anl_setoutput(w, discard);
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.flush_on_send = 0;
    opt.fec = 0;
    opt.max_age_ms = 100;
    opt.drop_until_key = 1;
    s = anl_stream_open(w, &opt, &err);
    REQUIRE(s);
    anl_update(w, 1000);
    /* a key frame waiting: kept past max_age, replaced by a newer one with what waits */
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, key, sizeof key, NULL) == ANL_OK);
    REQUIRE(anl_stream_send_frame(s, 0, p, sizeof p, NULL) == ANL_OK);
    w->current = 1300;
    semi_drop_check(w, s);
    REQUIRE(anl_stream_get_stats(s, &ss) == ANL_OK && ss.frames_dropped == 0);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, key, sizeof key, NULL) == ANL_OK);
    REQUIRE(anl_stream_get_stats(s, &ss) == ANL_OK && ss.frames_dropped == 2);
    /* started: some of it out */
    anl_update(w, 1301);
    h = qfirst_seg(&s->snd_queue);
    REQUIRE(!QEMPTY(&s->snd_buf) && h && !(h->flags & F_HAS_FRAME) && h->fkey);
    REQUIRE(anl_stream_send_frame(s, 0, p, sizeof p, NULL) == ANL_OK);
    w->current = 1700;                      /* the started key frame and the frame behind it stay */
    semi_drop_check(w, s);
    REQUIRE(anl_stream_get_stats(s, &ss) == ANL_OK && ss.frames_dropped == 2);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, key, sizeof key, NULL) == ANL_OK);
    REQUIRE(anl_stream_get_stats(s, &ss) == ANL_OK && ss.frames_dropped == 3);   /* the waiting one, not the started */
    h = qfirst_seg(&s->snd_queue);
    REQUIRE(h && !(h->flags & F_HAS_FRAME));
    w->current = 1300 + KEEP_MAX_MS + 1;    /* a path that stopped: the started one goes */
    semi_drop_check(w, s);
    REQUIRE(anl_stream_get_stats(s, &ss) == ANL_OK && ss.frames_dropped == 4);
    h = qfirst_seg(&s->snd_queue);
    REQUIRE(h && (h->flags & F_HAS_FRAME) && h->fkey);     /* the newest key frame waits */
    opt.drop_until_key = 0;                 /* without: max_age, as before */
    s = anl_stream_open(w, &opt, &err);
    REQUIRE(s);
    REQUIRE(anl_stream_send_frame(s, ANL_FRAME_KEY, key, sizeof key, NULL) == ANL_OK);
    w->current += 101;
    semi_drop_check(w, s);
    REQUIRE(anl_stream_get_stats(s, &ss) == ANL_OK && ss.frames_dropped == 1);
    anl_release(w);
    return 0;
}
/* a media stream's receiver waits for the repair of a hole or the sender's
 * FWD (AnLiu patch 0001): no deadline of its own, whatever the tag says */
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
    if (!argv[1] || strcmp(argv[1], "frames_kept") == 0) failures += frames_kept();
    if (!argv[1] || strcmp(argv[1], "no_deadline") == 0) failures += no_deadline();
    return failures != 0;
}
