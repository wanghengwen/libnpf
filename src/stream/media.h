/* Media streams and channels of a session (libnpf npf_media_*,
 * npf_channel_*; data-channel.md 14): each is an AnLiu stream of its own, on
 * whichever carrier the connection runs (UDP or the WS relay), opened and
 * closed with it (AnLiu's close tells the peer). A media stream is a
 * semi-reliable stream of frames, sent as they are, the frame numbers and
 * loss counts AnLiu's; a channel is a reliable byte stream, both sides send
 * on it.
 *
 * Every stream belongs to a service, its number in the AnLiu tag. The
 * requester (the session's caller) asks for a number, the answerer takes it
 * and opens the service's main channel (tag 0); the answerer opens any
 * stream of a live service, the requester media streams within the slots
 * the answer gave. A stream of no live service, or outside the slots, is
 * refused; the peer's streams of a service still asked for wait until its
 * answer. Closing the main channel ends the service: its other streams
 * close. A number is free again once none of its streams is left and
 * AnLiu's closes are confirmed (none closing on the connection). */
#ifndef NPF_MEDIA_H
#define NPF_MEDIA_H

#include <stddef.h>
#include <stdint.h>

#include "anliu.h"
#include "npf.h"                    /* NPF_MEDIA_FRAME_MAX, NPF_FRAME_KEY */
#include "npf/node.h"

#define NPF_SVC_MAX        16       /* services of a session at once: numbers 0..15 */
#define NPF_SVC_TAGS       60       /* the application's tags in a service: 0 (the main channel) .. 59 */
#define NPF_TAG_MEDIA      16       /* AnLiu tag of a media stream: 16 + service x 60 + the application's tag */
#define NPF_MEDIA_TAG_RDK  0x8000   /* tag bit: the receiver drops non-key frames after a loss */
#define NPF_TAG_CHAN       2048     /* AnLiu tag of a channel: 2048 + service x 60 + the application's tag */
#define NPF_MEDIA_OUT_MAX  30       /* AnLiu streams one side opens, media and channels together: 2 x 30 +
                                       sid 0 + the data and the UDP stream = 63 of AnLiu's 64 (closing ones
                                       count until confirmed) */
#define NPF_CHAN_LINGER_MS 30000    /* a channel closed here waits this long at most for its data to be
                                       acknowledged (a peer that paused it), then goes */
/* AnLiu receive windows (segments). A stream's rcv_wnd is the opener's
 * choice, up to ANL_MAX_WND (32768), and the receiver may have to hold
 * that many out-of-order segments of it whether the application reads or
 * not (AnLiu SECURITY_AUDIT.md 4.1: ~3 GB a connection at 63 streams of
 * 32768). Both ends open with these and refuse a peer's stream above them:
 * a session holds at most 4096 + 4096 + 31 x 512 segments (~25 MB). */
#define NPF_ANL_CTRL_WND   4096     /* sid 0: control (our cfg.default_rcv_wnd) */
#define NPF_ANL_DATA_WND   4096     /* the data stream (5 MB: 10 MB/s up to 500 ms RTT) */
#define NPF_ANL_MEDIA_WND  512      /* each media stream, each channel, the UDP stream (udpfwd.h) */

typedef struct npf_media npf_media;

typedef struct npf_media_io {
    /* AnLiu: frames were queued, flush soon */
    void   (*kick)(void *arg);
    /* the peer opened a stream of service svc: 1 takes it */
    int    (*on_open)(void *arg, uint32_t id, int svc, int tag);
    void   (*on_frame)(void *arg, uint32_t id, const uint8_t *buf, size_t len, uint32_t frame_no, int flags,
                       uint32_t lost_before);
    /* the stream or channel ended from the other side (closed or refused there) */
    void   (*on_closed)(void *arg, uint32_t id);
    /* a callback ended the session: stop delivering */
    int    (*ended)(void *arg);
    /* channels: the peer opened one (1 takes it; tag 0: a service's main
     * channel at its requester); bytes of one; one refused a send
     * (NPF_CALL_EBUSY) and has room again */
    int    (*on_chan_open)(void *arg, uint32_t id, int svc, int tag);
    void   (*on_chan_data)(void *arg, uint32_t id, const uint8_t *buf, size_t len);
    void   (*on_chan_writable)(void *arg, uint32_t id);
    /* service svc is over (its main channel closed or refused), its streams
     * closed (on_closed for each the application had) */
    void   (*on_svc_end)(void *arg, int svc);
} npf_media_io;

/* odd: this side's ids are odd (the callee) */
npf_media *npf_media_new(anl_t *anl, int odd, const npf_media_io *io, void *arg);
/* the session ended: everything goes without callbacks */
void npf_media_free(npf_media *m);
/* diagnostics: the streams into stderr (the log) */
void npf_media_dump(const npf_media *m);

/* AnLiu: the accept callback for a media stream or channel of the peer
 * (its tag in NPF_TAG_MEDIA .., NPF_TAG_CHAN ..); 0 takes it for now, the
 * application is asked in npf_media_poll after the input */
int  npf_media_accept(npf_media *m, anl_stream_t *s, anl_stream_opt *opt);
/* before reading (each input, each tick): the peer's new streams to the
 * application, closed channels whose data is acknowledged released, room
 * told to channels that refused a send. -1 when a callback ended the session */
int  npf_media_poll(npf_media *m);
/* is s a media stream or channel (ours or the peer's)? */
int  npf_media_is_stream(const npf_media *m, anl_stream_t *s);
/* s is readable: its frames or bytes to the application, or its end. -1
 * when a callback ended the session (stop reading) */
int  npf_media_drain(npf_media *m, anl_stream_t *s);
int  npf_media_count(const npf_media *m);
/* changes whenever an AnLiu stream is closed here: a list of readable
 * streams taken before may hold released handles */
unsigned npf_media_gen(const npf_media *m);

/* services; errors NPF_CALL_E*. Requester: a free number (the next one
 * after the last asked for), now asked for, or NPF_CALL_EBUSY. Answerer:
 * the peer asks for svc (0, NPF_CALL_EBUSY when in use here). */
int  npf_media_svc_ask(npf_media *m);
int  npf_media_svc_take(npf_media *m, int svc);
/* answerer: svc accepted, the requester's slots kept; its main channel
 * opened (prio 2): its id, or 0 with *err */
uint32_t npf_media_svc_answer(npf_media *m, int svc, const npf_call_slot *slots, int nslots, int *err);
/* requester: svc accepted with these slots; the main channel comes to on_chan_open */
int  npf_media_svc_live(npf_media *m, int svc, const npf_call_slot *slots, int nslots);
/* svc is over: its streams closed (on_closed for each the application has),
 * then on_svc_end. -1 when a callback ended the session */
int  npf_media_svc_end(npf_media *m, int svc);

/* the application's side; errors NPF_CALL_E* (NPF_CALL_ENOENT: the service
 * is not live, NPF_CALL_EFORBIDDEN: not this side's to open, NPF_CALL_EBUSY:
 * its slots are taken) */
uint32_t npf_media_open_stream(npf_media *m, const npf_call_media_opt *o, int *err);
/* t_submit: when the application gave the frame (npf_mono_ms), 0: now;
 * NPF_CALL_MEDIA_DROPPED as npf_call_media_send (npf/node.h) */
int  npf_media_send_frame(npf_media *m, uint32_t id, int flags, const void *buf, size_t len, int64_t t_submit);
int  npf_media_stream_stats(npf_media *m, uint32_t id, npf_call_media_stats *out);
/* a media stream closed at once; a channel once what it sent is
 * acknowledged (at most NPF_CHAN_LINGER_MS): either way gone for the
 * application, no on_closed follows */
int  npf_media_close_stream(npf_media *m, uint32_t id);
/* channels; errors NPF_CALL_E* */
uint32_t npf_media_open_chan(npf_media *m, const npf_call_chan_opt *o, int *err);
/* all of buf queued, or nothing: NPF_CALL_EBUSY while NPF_CHANNEL_BUFFER
 * bytes wait (on_chan_writable follows below half) */
int  npf_media_chan_send(npf_media *m, uint32_t id, const void *buf, size_t len);
/* paused: its bytes wait in AnLiu (the peer's sends stop once the window is full) */
int  npf_media_chan_pause(npf_media *m, uint32_t id, int paused);

#endif
