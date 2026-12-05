/* Media streams and channels of a session and their services (media.h;
 * data-channel.md 14). The application's ids: a counter << 1 | the side
 * (callee 1), local only, one counter for both kinds. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "media.h"
#include "npf/crypto.h"
#include "npf/log.h"
#include "npf/platform.h"

#define CHAN_READ 65536             /* bytes of a channel per on_chan_data at most */

typedef struct mst {
    uint32_t id;
    int      svc, tag, out;         /* its service's number, the application's tag; opened here */
    int      chan;                  /* a channel (reliable bytes), else a media stream (frames) */
    anl_stream_t *s;
    int      asked;                 /* the peer's: the application said yes */
    int      max_age_ms, drop_until_key;
    int      need_key;
    int      told;                  /* the run of dropped frames was reported (NPF_CALL_MEDIA_DROPPED) */
    uint32_t runs;                  /* runs reported */
    uint32_t key_runs;              /* ... that started at a key frame: it never went out */
    uint32_t dropped;               /* too old before AnLiu took them */
    int      paused;                /* a channel: not read */
    int      want_room;             /* a channel: a send was refused, on_chan_writable is owed */
    int64_t  linger_until;          /* a channel closed here: its data still going (0: open) */
} mst;

/* a service's state: asked for (requester: the answer awaited; answerer:
 * the application's), live, or over (until its streams are gone) */
enum { SVC_FREE, SVC_ASKED, SVC_LIVE, SVC_OVER };

typedef struct msvc {
    int           st;
    int           mine;             /* asked for here: the peer opens, this side only media in the slots */
    int           ready;            /* its main channel is the application's */
    int           nslots;
    npf_call_slot slots[NPF_SVC_TAGS - 1];
} msvc;

struct npf_media {
    anl_t       *anl;
    int          odd;
    npf_media_io io;
    void        *arg;
    /* each stream is ours (nout) or the peer's (nin), each side at most
     * NPF_MEDIA_OUT_MAX: nst = nout + nin always fits */
    mst         *st[2 * NPF_MEDIA_OUT_MAX];
    int          nst, nout, nin;
    uint32_t     next_id;
    unsigned     gen;               /* AnLiu streams closed here (npf_media_gen) */
    int          warned;            /* a peer's stream was refused (logged once) */
    msvc         svc[NPF_SVC_MAX];
    int          last_svc;          /* the number asked for last (the next one is tried first) */
    int64_t      rate_ts;           /* the last rate line in the log (rate_log) */
    anl_stats    rate_prev;         /* AnLiu's counters at that line */
};

/* ---- helpers ---- */

static int find(const npf_media *m, uint32_t id)
{
    int i;
    for (i = 0; i < m->nst; i++)
        if (m->st[i]->id == id)
            return i;
    return -1;
}

/* the application's: not a channel closed already (its data still going) */
static int find_app(const npf_media *m, uint32_t id)
{
    int i = find(m, id);
    return i >= 0 && !m->st[i]->linger_until ? i : -1;
}

static int find_s(const npf_media *m, const anl_stream_t *s)
{
    int i;
    for (i = 0; s && i < m->nst; i++)
        if (m->st[i]->s == s)
            return i;
    return -1;
}

/* forget stream i (its AnLiu stream is the caller's business) */
static void drop_stream(npf_media *m, int i)
{
    mst *s = m->st[i];
    if (s->out)
        m->nout--;
    else
        m->nin--;
    free(s);
    m->st[i] = m->st[--m->nst];
}

/* stream i closed here (AnLiu tells the peer) and forgotten */
static void close_at(npf_media *m, int i)
{
    anl_stream_close(m->st[i]->s);
    m->gen++;
    drop_stream(m, i);
}

static uint32_t new_id(npf_media *m)
{
    if (!++m->next_id)
        m->next_id = 1;
    return m->next_id << 1 | (uint32_t)m->odd;
}

/* -1 when a callback ended the session: stop delivering */
static int ended(const npf_media *m)
{
    return m->io.ended && m->io.ended(m->arg) ? -1 : 0;
}

static int is_main(const mst *x)
{
    return x->chan && x->tag == 0;
}

/* the application has it: its own (not closed), or the peer's it took */
static int app_has(const mst *x)
{
    return !x->linger_until && (x->out || x->asked);
}

static int svc_over(npf_media *m, int svc);

/* stream i is over from the other side (closed or refused there, or a
 * frame over the limit): closed here too, the application told (not of a
 * channel it closed already); a main channel's service with it */
static int gone(npf_media *m, int i)
{
    uint32_t id = m->st[i]->id;
    int told = app_has(m->st[i]), svc = is_main(m->st[i]) ? m->st[i]->svc : -1;
    close_at(m, i);
    if (told)
        m->io.on_closed(m->arg, id);
    if (ended(m) < 0)
        return -1;
    return svc >= 0 ? svc_over(m, svc) : 0;
}

/* a channel's bytes queued or in flight */
static uint32_t backlog(const mst *s)
{
    anl_stream_stats ss;
    return anl_stream_get_stats(s->s, &ss) == 0 ? ss.backlog_bytes : 0;
}

/* ---- life ---- */

npf_media *npf_media_new(anl_t *anl, int odd, const npf_media_io *io, void *arg)
{
    npf_media *m = calloc(1, sizeof *m);
    if (!m)
        return NULL;
    m->anl = anl;
    m->odd = odd ? 1 : 0;
    m->io = *io;
    m->arg = arg;
    return m;
}

void npf_media_free(npf_media *m)
{
    if (!m)
        return;
    while (m->nst)
        drop_stream(m, m->nst - 1);
    /* AnLiu streams go with the connection */
    free(m);
}

int npf_media_count(const npf_media *m)
{
    return m ? m->nst : 0;
}

unsigned npf_media_gen(const npf_media *m)
{
    return m ? m->gen : 0;
}

/* ---- AnLiu: a stream per media stream or channel ---- */

/* the media streams of tag the requester of svc has open */
static int slot_used(const npf_media *m, int svc, int tag)
{
    int i, k = 0;
    for (i = 0; i < m->nst; i++)
        k += m->st[i]->svc == svc && m->st[i]->tag == tag && !m->st[i]->chan && m->st[i]->out == m->svc[svc].mine;
    return k;
}

/* the media streams of tag the slots of svc allow (0: none) */
static int slot_n(const msvc *v, int tag)
{
    int i;
    for (i = 0; i < v->nslots; i++)
        if (v->slots[i].tag == tag)
            return v->slots[i].n;
    return 0;
}

/* may the requester of svc open one more media stream of tag? */
static int slot_free(const npf_media *m, int svc, int tag)
{
    return slot_used(m, svc, tag) < slot_n(&m->svc[svc], tag);
}

static int has_main(const npf_media *m, int svc)
{
    int i;
    for (i = 0; i < m->nst; i++)
        if (m->st[i]->svc == svc && is_main(m->st[i]))
            return 1;
    return 0;
}

/* a stream of the peer's in service svc (data-channel.md 14): at the
 * requester anything of the answerer's while the service is asked for or
 * live (one main channel); at the answerer the requester's media streams
 * within the slots of a live one */
static int peer_may(const npf_media *m, int svc, int tag, int chan)
{
    const msvc *v = &m->svc[svc];
    if (v->mine)
        return (v->st == SVC_ASKED || v->st == SVC_LIVE) && (tag || (chan && !has_main(m, svc)));
    return v->st == SVC_LIVE && !chan && tag && slot_free(m, svc, tag);
}

/* the accept callback: AnLiu allows no other call from here, so the
 * application is asked after the input (npf_media_poll) */
int npf_media_accept(npf_media *m, anl_stream_t *s, anl_stream_opt *opt)
{
    int raw = anl_stream_tag(s), chan, t;
    mst *x;
    if (opt->mode == ANL_SEMI)
        t = (raw & ~NPF_MEDIA_TAG_RDK) - NPF_TAG_MEDIA, chan = 0;
    else if (opt->mode == ANL_RELIABLE && opt->stream)
        t = raw - NPF_TAG_CHAN, chan = 1;
    else
        return -1;
    if (t < 0 || t >= NPF_SVC_MAX * NPF_SVC_TAGS || !peer_may(m, t / NPF_SVC_TAGS, t % NPF_SVC_TAGS, chan))
        return -1;                          /* of no live service, or not the peer's to open */
    /* what the peer may make this end hold: as many streams as one side
     * opens, each with the window both use (media.h) */
    if (opt->rcv_wnd > NPF_ANL_MEDIA_WND || m->nin >= NPF_MEDIA_OUT_MAX) {
        if (!m->warned) {
            m->warned = 1;
            npf_logw("media: the peer's stream refused (%s)", m->nin >= NPF_MEDIA_OUT_MAX ? "too many streams"
                                                                                          : "receive window too large");
        }
        return -1;
    }
    if (!(x = calloc(1, sizeof *x)))
        return -1;
    if (!chan) {
        opt->rcv_drop_until_key = (raw & NPF_MEDIA_TAG_RDK) != 0;
        /* no skip past a hole of its own: the sender repairs it or, giving
           the frame up, sends FWD until it is answered (drop_until_key
           keeps key frames up to 10 s, AnLiu DESIGN 7.3). Nothing on the
           wire: any sender's stream, older ones too */
        opt->rcv_deadline_ms = 0;
    }
    x->id = new_id(m);
    x->chan = chan;
    x->svc = t / NPF_SVC_TAGS;
    x->tag = t % NPF_SVC_TAGS;
    x->s = s;
    m->st[m->nst++] = x;
    m->nin++;
    return 0;
}

int npf_media_is_stream(const npf_media *m, anl_stream_t *s)
{
    return m && find_s(m, s) >= 0;
}

/* stream i's turn in npf_media_poll: 1 when a callback ran or the table
 * changed (the caller starts over), -1 when a callback ended the session */
static int poll_one(npf_media *m, int i, int64_t now)
{
    mst *x = m->st[i];
    uint32_t id = x->id;
    if (x->linger_until) {                  /* closed here: goes once its data is acknowledged */
        if (anl_stream_waitsnd(x->s) > 0 && now < x->linger_until)
            return 0;
        close_at(m, i);
        return 1;
    }
    if (!x->out && !x->asked) {             /* the peer's, new: the application takes it or not */
        int (*fn)(void *, uint32_t, int, int) = x->chan ? m->io.on_chan_open : m->io.on_open;
        int svc = x->svc, main = is_main(x);
        msvc *v = &m->svc[svc];
        if (v->st != SVC_LIVE || (!v->ready && !main))
            return 0;                       /* waits for the answer, then for the main channel */
        x->asked = 1;
        v->ready |= main;
        if (!fn || !fn(m->arg, id, svc, x->tag)) {
            if ((i = find(m, id)) >= 0)     /* a refused one is closed: the peer's end is over */
                close_at(m, i);
            if (main && svc_over(m, svc) < 0)
                return -1;
        }
        return ended(m) < 0 ? -1 : 1;
    }
    if (x->want_room && backlog(x) < NPF_CHANNEL_BUFFER / 2) {
        x->want_room = 0;
        if (m->io.on_chan_writable)
            m->io.on_chan_writable(m->arg, id);
        return ended(m) < 0 ? -1 : 1;
    }
    return 0;
}

/* the numbers over whose streams are gone, their closes confirmed: free */
static void svc_settle(npf_media *m)
{
    anl_stats st;
    int k, i, over = 0;
    for (k = 0; k < NPF_SVC_MAX; k++)
        over |= m->svc[k].st == SVC_OVER;
    if (!over || anl_get_stats(m->anl, &st) < 0 || st.streams_closing)
        return;
    for (k = 0; k < NPF_SVC_MAX; k++) {
        for (i = 0; i < m->nst && m->st[i]->svc != k; i++)
            ;
        if (m->svc[k].st == SVC_OVER && i == m->nst)
            memset(&m->svc[k], 0, sizeof m->svc[k]);
    }
}

/* Every 10 s while we send media: what set AnLiu's target rate (its steps by
 * cause, anl_stats rate_*), to tell a low target's cause from the log */
#define RATE_LOG_MS 10000
static void rate_log(npf_media *m, int64_t now)
{
    anl_stats st;
    const anl_stats *p = &m->rate_prev;
    if (m->nout == 0 || now - m->rate_ts < RATE_LOG_MS || anl_get_stats(m->anl, &st) < 0)
        return;
    if (m->rate_ts && st.rate_steps != p->rate_steps)
        npf_log("media: rate target %u kbit/s (sent %u, delivered %u), estimate %u%s, srtt %u min %u queue %u ms, "
                "cap_short %d; %u steps: queue %u (cut %u), capped at delivery %u, held %u, floor %u, short %u; "
                "queue held: doze %u, no evidence %u; under half the last target %u, back after a stall %u",
                st.target_rate / 125, st.rate_pay_avg / 125, st.rate_dlv_avg / 125, st.bw_estimate / 125,
                st.bw_app_limited ? " (app-limited)" : "", st.srtt, st.min_rtt, st.rate_queue_ms, st.capacity_short,
                st.rate_steps - p->rate_steps, st.rate_queue - p->rate_queue, st.rate_cut - p->rate_cut,
                st.rate_dlv - p->rate_dlv, st.rate_hold - p->rate_hold, st.rate_floor - p->rate_floor,
                st.rate_short - p->rate_short, st.rate_doze - p->rate_doze, st.rate_light - p->rate_light,
                st.rate_deep - p->rate_deep, st.rate_restore - p->rate_restore);
    /* ... and what the estimate is made of, what lowered it (AnLiu patch 0007) */
    if (m->rate_ts && st.rate_steps != p->rate_steps)
        npf_log("media: estimate filter %u kbit/s, loss bound %u, policer %d at %u, loss %u/256; "
                "lowered by: reset %u, trim %u, loss bound %u, policer %u, peak aged out %u; queued samples taken %u; "
                "small samples taken as app-limited %u, small queued samples not taken %u",
                st.est_btl / 125, st.est_lo / 125, st.est_lt_state, st.est_lt_rate / 125, st.est_loss,
                st.est_reset - p->est_reset, st.est_trim - p->est_trim, st.est_lo_cuts - p->est_lo_cuts,
                st.est_policed - p->est_policed, st.est_expire - p->est_expire, st.est_measured - p->est_measured,
                st.est_small - p->est_small, st.est_small_queued - p->est_small_queued);
    /* ... what told the queue branch the queue was ours, and the last "delivery
       short" (AnLiu patch 0010) */
    if (m->rate_ts && st.rate_steps != p->rate_steps)
        npf_log("media: queue evidence: backlog %u, queued rounds %u, delivery short %u",
                st.rate_ev_backlog - p->rate_ev_backlog, st.rate_ev_lasting - p->rate_ev_lasting,
                st.rate_ev_dlv - p->rate_ev_dlv);
    /* ... and each step that dropped the target by over a quarter, at most the
       last ANL_RATE_DROPS (AnLiu patch 0010) */
    if (m->rate_ts) {
        static const char *const wn[] = {"queue", "cut", "capped", "held", "floor", "short", "doze", "no-evidence", "deep",
                                          "restore"};
        static const char *const en[] = {"backlog", "queued-rounds", "short-2", "short-1", "capped"};
        uint32_t k = st.drop_n - p->drop_n > ANL_RATE_DROPS ? st.drop_n - ANL_RATE_DROPS : p->drop_n;
        for (; k != st.drop_n; k++) {
            const anl_rate_drop *d = &st.drops[k % ANL_RATE_DROPS];
            char why[96] = "", ev[64] = "";
            size_t i, n = 0, e = 0;
            for (i = 0; i < sizeof wn / sizeof wn[0]; i++)
                if (d->why & (1u << i)) n += (size_t)snprintf(why + n, sizeof why - n, "%s%s", n ? "," : "", wn[i]);
            for (i = 0; i < sizeof en / sizeof en[0]; i++)
                if (d->evidence & (1u << i)) e += (size_t)snprintf(ev + e, sizeof ev - e, "%s%s", e ? "," : "", en[i]);
            npf_log("media: target drop at %u: %u -> %u kbit/s (model %u, queue branch %u), srtt %u min %u; "
                    "by %s; evidence %s", d->ts, d->last / 125, d->target / 125, d->model / 125, d->branch / 125,
                    d->srtt, d->rmin, n ? why : "-", e ? ev : "none");
        }
    }
    if (m->rate_ts && st.dshort_n != p->dshort_n)
        npf_log("media: delivery short, the last: delivered %u kbit/s, sent %u a round trip before (%u now), "
                "srtt %u ms, %u B in flight, capacity short %d",
                st.dshort_dlv / 125, st.dshort_sent / 125, st.dshort_pay / 125, st.dshort_srtt,
                st.dshort_inflight, st.dshort_cs);
    /* ... and the last low network-limited sample, when there was a new one (AnLiu patch 0009) */
    if (m->rate_ts && st.low_n != p->low_n)
        npf_log("media: low samples %u, the last %u kbit/s: delivered %u B (sent %u) over send %d ms / ack %d ms, "
                "rtt %d ms, %u in flight",
                st.low_n - p->low_n, st.low_bw / 125, st.low_delivered, st.low_sent, st.low_send_el, st.low_ack_el,
                st.low_rtt, st.low_inflight);
    m->rate_prev = st;
    m->rate_ts = now;
}

int npf_media_poll(npf_media *m)
{
    int64_t now = npf_mono_ms();
    int i, r;
    if (m) {
        svc_settle(m);
        rate_log(m, now);
    }
    /* each turn that does something clears its own cause: starting over ends */
    for (i = 0; m && i < m->nst; i++) {
        if ((r = poll_one(m, i, now)) < 0)
            return -1;
        if (r)
            i = -1;
    }
    return 0;
}

/* a channel is readable: its bytes to the application (dropped once it is
 * closed here), or its end */
static int drain_chan(npf_media *m, anl_stream_t *s)
{
    for (;;) {
        uint8_t *buf;
        int i = find_s(m, s), sz, r;
        if (i < 0)
            return 0;
        sz = anl_stream_peeksize(s);
        if (sz == ANL_ECLOSED)
            return gone(m, i);
        if (sz <= 0 || m->st[i]->paused || (!m->st[i]->out && !m->st[i]->asked))
            return 0;                       /* paused, or not taken yet: it waits in AnLiu */
        if (sz > CHAN_READ)
            sz = CHAN_READ;
        if (!(buf = npf_scratch((size_t)sz)))
            return 0;
        r = anl_stream_recv(s, (char *)buf, sz);
        if (r > 0 && !m->st[i]->linger_until)
            m->io.on_chan_data(m->arg, m->st[i]->id, buf, (size_t)r);
        npf_scratch_done(buf);
        if (r <= 0)
            return 0;
        if (ended(m) < 0)
            return -1;
    }
}

/* a stream is readable: its frames to the application, or its end */
int npf_media_drain(npf_media *m, anl_stream_t *s)
{
    int i0 = find_s(m, s);
    if (i0 >= 0 && m->st[i0]->chan)
        return drain_chan(m, s);
    for (;;) {
        anl_frame_info fi;
        uint8_t *buf;
        int i = find_s(m, s), sz, r;
        if (i < 0)
            return 0;
        sz = anl_stream_peeksize(s);
        if (sz == ANL_ECLOSED)              /* closed (or refused) by the peer */
            return gone(m, i);
        if (sz < 0 || m->st[i]->out || !m->st[i]->asked)
            return 0;                       /* ours sends only; not taken yet: it waits in AnLiu */
        if ((unsigned)sz > NPF_MEDIA_FRAME_MAX)
            return gone(m, i);              /* a frame no application takes: the stream ends */
        if (!(buf = npf_scratch((size_t)sz + 1)))  /* reused, not a malloc per frame (nested use: its own) */
            return 0;
        r = anl_stream_recv_frame(s, (char *)buf, sz + 1, &fi);
        if (r >= 0)
            m->io.on_frame(m->arg, m->st[i]->id, buf, (size_t)r, fi.frame_no,
                           (fi.flags & ANL_FRAME_KEY) ? NPF_FRAME_KEY : 0, fi.lost_before);
        npf_scratch_done(buf);
        if (r < 0)
            return 0;
        if (ended(m) < 0)
            return -1;
    }
}

/* ---- the application's side ---- */

/* may this side open a stream of tag in svc (0: the main channel)? 0 or NPF_CALL_E* */
static int may_open(const npf_media *m, int svc, int tag, int chan)
{
    const msvc *v = svc >= 0 && svc < NPF_SVC_MAX ? &m->svc[svc] : NULL;
    if (!v || v->st != SVC_LIVE)
        return NPF_CALL_ENOENT;
    if (v->mine && (chan || !tag))
        return NPF_CALL_EFORBIDDEN;         /* the requester: media streams in its slots only */
    if (v->mine && !slot_free(m, svc, tag))
        return slot_n(v, tag) ? NPF_CALL_EBUSY : NPF_CALL_EFORBIDDEN;
    return 0;
}

/* a stream of ours in service svc with the application's tag, its AnLiu
 * stream opened with opt; NULL with *err */
static mst *open_out(npf_media *m, int svc, int tag, int chan, anl_stream_opt *opt, int *err)
{
    int e = 0;
    mst *s;
    if ((e = may_open(m, svc, tag, chan)) < 0) {
        *err = e;
        return NULL;
    }
    opt->tag += svc * NPF_SVC_TAGS + tag;
    if (m->nout >= NPF_MEDIA_OUT_MAX) {
        *err = NPF_CALL_EBUSY;
        return NULL;
    }
    if (!(s = calloc(1, sizeof *s))) {
        *err = NPF_CALL_ENOMEM;
        return NULL;
    }
    if (!(s->s = anl_stream_open(m->anl, opt, &e))) {
        free(s);
        *err = e == ANL_EBUSY ? NPF_CALL_EBUSY : NPF_CALL_ESTATE;
        return NULL;
    }
    s->id = new_id(m);
    s->out = 1;
    s->svc = svc;
    s->tag = tag;
    s->chan = chan;
    m->nout++;
    m->st[m->nst++] = s;
    return s;
}

uint32_t npf_media_open_stream(npf_media *m, const npf_call_media_opt *o, int *err)
{
    anl_stream_opt opt;
    mst *s;
    anl_stream_opt_default(&opt, ANL_SEMI);
    opt.rcv_wnd = NPF_ANL_MEDIA_WND;        /* what the peer takes (media.h) */
    opt.tag = NPF_TAG_MEDIA + (o->rcv_drop_until_key ? NPF_MEDIA_TAG_RDK : 0);
    opt.prio = o->prio;
    if (o->max_age_ms >= 0)
        opt.max_age_ms = o->max_age_ms;
    opt.drop_until_key = o->drop_until_key;
    if (o->fec >= 0)
        opt.fec = o->fec;
    if (o->fec_ratio > 0)
        opt.fec_ratio = o->fec_ratio;
    opt.latency_rtt = o->latency_rtt;
    if (!(s = open_out(m, o->svc, o->tag, 0, &opt, err)))
        return 0;
    s->max_age_ms = o->max_age_ms < 0 ? 500 : o->max_age_ms;
    s->drop_until_key = o->drop_until_key;
    return s->id;
}

/* the stream's sending state for a log line */
static void queue_note(npf_media *m, mst *s, char *buf, size_t size)
{
    anl_stats st;
    anl_stream_stats ss;
    memset(&st, 0, sizeof st);
    memset(&ss, 0, sizeof ss);
    anl_get_stats(m->anl, &st);
    anl_stream_get_stats(s->s, &ss);
    snprintf(buf, size, "queue %u segments, %u bytes unacknowledged, peer window %u; target %u kbit/s, estimate %u, srtt %u ms",
             ss.wait_snd, ss.backlog_bytes, ss.rmt_wnd, (unsigned)((uint64_t)st.target_rate * 8 / 1000),
             (unsigned)((uint64_t)st.bw_estimate * 8 / 1000), (unsigned)st.srtt);
}

/* a frame of a drop_until_key stream dropped: NPF_CALL_MEDIA_DROPPED at the
 * first of a run (the application sends a key frame), 0 after it; the run's
 * start logged with why */
static int dropped_run(npf_media *m, mst *s, uint32_t id, int key, size_t len, const char *why)
{
    char q[192];
    if (s->told)
        return 0;
    s->told = 1;
    s->runs++;
    if (key)
        s->key_runs++;
    queue_note(m, s, q, sizeof q);
    npf_log("media: stream %u: a %s frame of %lu bytes %s: dropped up to a key frame; %s",
            id, key ? "key" : "delta", (unsigned long)len, why, q);
    return NPF_CALL_MEDIA_DROPPED;
}

int npf_media_send_frame(npf_media *m, uint32_t id, int flags, const void *buf, size_t len, int64_t t_submit)
{
    int i = find_app(m, id), r, key = (flags & NPF_FRAME_KEY) != 0;
    int64_t now = npf_mono_ms();
    mst *s;
    if (i < 0 || !m->st[i]->out || m->st[i]->chan)
        return NPF_CALL_ENOENT;
    if (len > NPF_MEDIA_FRAME_MAX)
        return NPF_CALL_ETOOBIG;
    s = m->st[i];
    if (!t_submit || t_submit > now)
        t_submit = now;
    if (s->max_age_ms > 0 && now - t_submit > s->max_age_ms) {
        char why[64];
        s->dropped++;                       /* too old already (it waited for the library's thread) */
        if (!s->drop_until_key)
            return 0;
        s->need_key = 1;
        snprintf(why, sizeof why, "waited %lld ms for npf's thread", (long long)(now - t_submit));
        return dropped_run(m, s, id, key, len, why);
    }
    if (s->need_key) {                      /* the rest until a key frame goes too */
        if (!key) {
            s->dropped++;
            return dropped_run(m, s, id, key, len, "after a dropped one");
        }
        s->need_key = 0;
    }
    r = anl_stream_send_frame(s->s, key ? ANL_FRAME_KEY : 0, buf, (int)len, NULL);
    m->io.kick(m->arg);
    if (r == ANL_ETOOBIG && s->drop_until_key)  /* AnLiu patch 0011: dropped, the rest with it */
        return dropped_run(m, s, id, key, len, "is over the window");
    if (r == ANL_EDROPPED)                  /* AnLiu gave a frame up earlier: refused up to a key frame */
        return dropped_run(m, s, id, key, len, "refused (AnLiu gave an earlier one up)");
    if (r < 0)
        return r == ANL_ECLOSED ? NPF_CALL_ESTATE : NPF_CALL_ETOOBIG;
    s->told = 0;
    if (key && s->drop_until_key) {         /* when it went in, behind what (the key frame log) */
        char q[192];
        queue_note(m, s, q, sizeof q);
        npf_log("media: stream %u: key frame of %lu bytes taken %lld ms after it was given; %s", id,
                (unsigned long)len, (long long)(now - t_submit), q);
    }
    return 0;
}

int npf_media_stream_stats(npf_media *m, uint32_t id, npf_call_media_stats *out)
{
    int i = find_app(m, id);
    anl_stats st;
    anl_stream_stats ss;
    mst *s;
    if (i < 0 || m->st[i]->chan)
        return NPF_CALL_ENOENT;
    s = m->st[i];
    memset(out, 0, sizeof *out);
    out->frames_dropped = s->dropped;
    out->drop_runs = s->runs;
    out->key_drops = s->key_runs;
    if (anl_get_stats(m->anl, &st) == 0) {
        out->target_rate = st.target_rate;
        out->srtt_ms = st.srtt;
        out->min_rtt_ms = st.min_rtt;
        out->capacity_short = st.capacity_short;
        out->bw_estimate = st.bw_estimate;
        out->bw_app_limited = st.bw_app_limited;
    }
    if (anl_stream_get_stats(s->s, &ss) == 0) {
        out->frames_dropped += ss.frames_dropped;
        out->frames_skipped += ss.frames_skipped;
        out->fec_recovered = s->out ? ss.peer.fec_recovered : ss.fec_recovered;
        out->peer_frame_delay_avg_ms = ss.peer.frame_delay_avg_ms;
        out->peer_frame_delay_max_ms = ss.peer.frame_delay_max_ms;
        out->peer_jitter_ms = ss.peer.jitter_ms;
        out->frames_sent = ss.frames_out;
        out->send_wait_ms = ss.wait_out_ms;
    }
    return 0;
}

int npf_media_close_stream(npf_media *m, uint32_t id)
{
    int i = find_app(m, id), svc;
    mst *s;
    if (i < 0)
        return NPF_CALL_ENOENT;
    s = m->st[i];
    svc = is_main(s) ? s->svc : -1;
    if (s->chan && anl_stream_waitsnd(s->s) > 0) {
        /* AnLiu's close drops what is not acknowledged: the channel waits
         * for it (npf_media_poll), its bytes from the peer dropped */
        s->linger_until = npf_mono_ms() + NPF_CHAN_LINGER_MS;
        s->paused = 0;
        s->want_room = 0;
        m->io.kick(m->arg);
    } else {
        close_at(m, i);
    }
    if (svc >= 0)                           /* the main channel: the service with it */
        svc_over(m, svc);
    return 0;
}

/* ---- channels ---- */

uint32_t npf_media_open_chan(npf_media *m, const npf_call_chan_opt *o, int *err)
{
    anl_stream_opt opt;
    mst *s;
    anl_stream_opt_default(&opt, ANL_RELIABLE);
    opt.rcv_wnd = NPF_ANL_MEDIA_WND;        /* what the peer takes (media.h) */
    opt.tag = NPF_TAG_CHAN;
    opt.stream = 1;                         /* bytes, as TCP */
    opt.prio = o->prio;
    return (s = open_out(m, o->svc, o->tag, 1, &opt, err)) ? s->id : 0;
}

static int chan_at(const npf_media *m, uint32_t id)
{
    int i = find_app(m, id);
    return i >= 0 && m->st[i]->chan ? i : -1;
}

int npf_media_chan_send(npf_media *m, uint32_t id, const void *buf, size_t len)
{
    int i = chan_at(m, id), r;
    mst *s;
    if (i < 0)
        return NPF_CALL_ENOENT;
    if (len > NPF_CHANNEL_BUFFER)
        return NPF_CALL_ETOOBIG;
    s = m->st[i];
    if (backlog(s) >= NPF_CHANNEL_BUFFER) {
        s->want_room = 1;
        return NPF_CALL_EBUSY;
    }
    r = anl_stream_send(s->s, (const char *)buf, (int)len);
    m->io.kick(m->arg);
    if (r < 0)
        return r == ANL_ENOMEM ? NPF_CALL_ENOMEM : NPF_CALL_ESTATE;   /* ECLOSED: on_closed comes */
    return 0;
}

int npf_media_chan_pause(npf_media *m, uint32_t id, int paused)
{
    int i = chan_at(m, id);
    if (i < 0)
        return NPF_CALL_ENOENT;
    if (m->st[i]->paused && !paused)
        m->io.kick(m->arg);                 /* what waited is read at the next tick */
    m->st[i]->paused = paused != 0;
    return 0;
}

/* ---- services ---- */

/* svc is over: its streams closed (but channels closed here whose data
 * still goes), the application told of those it has, then on_svc_end */
static int svc_over(npf_media *m, int svc)
{
    int i;
    if (m->svc[svc].st == SVC_FREE || m->svc[svc].st == SVC_OVER)
        return 0;
    m->svc[svc].st = SVC_OVER;
    for (i = 0; i < m->nst; i++) {
        mst *x = m->st[i];
        uint32_t id = x->id;
        int told = app_has(x);
        if (x->svc != svc || x->linger_until)
            continue;
        close_at(m, i);
        if (told)
            m->io.on_closed(m->arg, id);
        if (ended(m) < 0)
            return -1;
        i = -1;                             /* the callback may have changed the table */
    }
    if (m->io.on_svc_end)
        m->io.on_svc_end(m->arg, svc);
    return ended(m);
}

int npf_media_svc_end(npf_media *m, int svc)
{
    return svc >= 0 && svc < NPF_SVC_MAX ? svc_over(m, svc) : 0;
}

int npf_media_svc_ask(npf_media *m)
{
    int k, svc;
    svc_settle(m);
    for (k = 1; k <= NPF_SVC_MAX; k++) {
        svc = (m->last_svc + k) % NPF_SVC_MAX;
        if (m->svc[svc].st == SVC_FREE) {
            m->svc[svc].st = SVC_ASKED;
            m->svc[svc].mine = 1;
            m->last_svc = svc;
            return svc;
        }
    }
    return NPF_CALL_EBUSY;
}

int npf_media_svc_take(npf_media *m, int svc)
{
    svc_settle(m);
    if (svc < 0 || svc >= NPF_SVC_MAX || m->svc[svc].st != SVC_FREE)
        return NPF_CALL_EBUSY;
    m->svc[svc].st = SVC_ASKED;
    return 0;
}

static int svc_slots(msvc *v, const npf_call_slot *slots, int nslots)
{
    if (nslots < 0 || nslots > (int)(sizeof v->slots / sizeof v->slots[0]))
        return NPF_CALL_ETOOBIG;
    memcpy(v->slots, slots, (size_t)nslots * sizeof *slots);
    v->nslots = nslots;
    v->st = SVC_LIVE;
    return 0;
}

uint32_t npf_media_svc_answer(npf_media *m, int svc, const npf_call_slot *slots, int nslots, int *err)
{
    npf_call_chan_opt o = {.svc = svc, .tag = 0, .prio = 2};
    msvc *v = svc >= 0 && svc < NPF_SVC_MAX ? &m->svc[svc] : NULL;
    uint32_t id;
    if (!v || v->st != SVC_ASKED || v->mine) {
        *err = NPF_CALL_ENOENT;
        return 0;
    }
    if ((*err = svc_slots(v, slots, nslots)) < 0)
        return 0;
    if (!(id = npf_media_open_chan(m, &o, err)))
        return 0;
    v->ready = 1;
    return id;
}

int npf_media_svc_live(npf_media *m, int svc, const npf_call_slot *slots, int nslots)
{
    msvc *v = svc >= 0 && svc < NPF_SVC_MAX ? &m->svc[svc] : NULL;
    if (!v || v->st != SVC_ASKED || !v->mine)
        return NPF_CALL_ENOENT;
    m->io.kick(m->arg);                     /* the streams that waited: to the application at the next poll */
    return svc_slots(v, slots, nslots);
}

/* the media streams' state into the log (npf_node_dump) */
void npf_media_dump(const npf_media *m)
{
    anl_stats st;
    int i;
    if (!m)
        return;
    if (anl_get_stats(m->anl, &st) == 0)
        fprintf(stderr, "  media: target=%u cap_short=%d app_limited=%d bw_age=%u pace=%u bw=%u cwnd=%u inflight=%u "
                "streams=%u\n", st.target_rate, st.capacity_short, st.bw_app_limited, st.bw_estimate_age_ms,
                st.pace_rate, st.bw_estimate, st.cwnd, st.inflight, st.streams);
    for (i = 0; i < m->nst; i++) {
        const mst *s = m->st[i];
        anl_stream_stats ss;
        memset(&ss, 0, sizeof ss);
        if (s->s)
            anl_stream_get_stats(s->s, &ss);
        fprintf(stderr, "  stream id=%u out=%d chan=%d tag=%d state=%d wait_snd=%u backlog=%u rmt_wnd=%u retrans=%u "
                "dropped=%u+%u need_key=%d skipped=%u discarded=%u fec=%u rx(frames=%u qd=%u/%u fd=%u/%u) "
                "peer(valid=%d age=%u frames=%u fd=%u/%u qd=%u/%u)\n",
                s->id, s->out, s->chan, s->tag, ss.state, ss.wait_snd, ss.backlog_bytes, ss.rmt_wnd, ss.retrans,
                s->dropped, ss.frames_dropped, s->need_key, ss.frames_skipped, ss.frames_discarded, ss.fec_ratio,
                ss.rx.frames, ss.rx.qdelay_avg_ms, ss.rx.qdelay_max_ms, ss.rx.frame_delay_avg_ms,
                ss.rx.frame_delay_max_ms, ss.peer.valid, ss.peer.age_ms, ss.peer.frames, ss.peer.frame_delay_avg_ms,
                ss.peer.frame_delay_max_ms, ss.peer.qdelay_avg_ms, ss.peer.qdelay_max_ms);
    }
}
