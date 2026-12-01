/* libnpf's services (npf_service_*, data-channel.md 14) through npf.h only:
 * two instances on loopback, A listening for direct connections with app
 * resources, B connecting and asking for them. Checks:
 *   - the callee's checks: no such resource or not an app one: forbidden;
 *     its application not up: unsupported; a protocol version not in the
 *     resource's list (or none given for a list): version; the one asked
 *     for and the capabilities reach A's application;
 *   - accepted: the answer's body and slots, the main channel at both ends,
 *     bytes over it both ways;
 *   - slots: B opens media streams of a slot's tag up to its n (then
 *     NPF_EBUSY), none of another tag and no channel (NPF_EFORBIDDEN); A
 *     opens channels and media streams, B's callbacks get the service;
 *   - the main channel closed ends the service: every other stream of it
 *     ends at both sides (*_closed), opens with it are NPF_ENOENT;
 *   - the callee's npf_service_wait: B's service_wait with the seconds
 *     (cut to what is left of the request's time), NPF_EINVAL out of
 *     1..60, NPF_ENOENT once answered;
 *   - refused with a body; taken back before the answer (A's
 *     service_cancel, its late answer NPF_ENOENT, no callback at B); no
 *     answer in time (NPF_TEST_SVC_ANSWER_MS): timeout at both;
 *   - 16 services per session at once, the 17th NPF_EBUSY;
 *   - 20 services one after another, each with a channel of A's carrying
 *     its own bytes: the numbers come round again without cross-talk;
 *   - the callee does not ask (NPF_EUNAVAIL); bad arguments;
 *   - the session's end: a request waiting ends at both sides.
 *
 *   test_service [PORT]   exit 0 when everything passed */
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE                    /* mkdtemp on macOS */
#include <stdlib.h>

#include "api_test.h"

#define MAXID 4096

typedef struct side {
    pthread_mutex_t mu;
    npf_t          *n;
    uint32_t        session;
    int             up;
    /* A: the requests */
    int             requests, cancels, timeouts;
    int             waits, wait_left, wait_rc;  /* B: service_wait; A: npf_service_wait's result */
    uint32_t        wait_svc;
    uint32_t        req, req_main;
    char            res[64], proto[64], can[128], body[128];
    /* streams */
    int             ch_opened, ch_closed, m_opened, m_closed;
    uint32_t        last_ch, last_m, last_svc;
    uint32_t        ch_svc[MAXID];      /* channel -> its service (the peer's) */
    char            got[MAXID][16];     /* the first bytes of each channel */
    size_t          ngot[MAXID];
} side;

static side a, b;

static int get(side *s, const int *v)
{
    int r;
    pthread_mutex_lock(&s->mu);
    r = *v;
    pthread_mutex_unlock(&s->mu);
    return r;
}

static uint32_t getu(side *s, const uint32_t *v)
{
    uint32_t r;
    pthread_mutex_lock(&s->mu);
    r = *v;
    pthread_mutex_unlock(&s->mu);
    return r;
}

/* the bytes channel ch brought so far */
static size_t ngot(side *s, uint32_t ch)
{
    size_t r;
    pthread_mutex_lock(&s->mu);
    r = ch < MAXID ? s->ngot[ch] : 0;
    pthread_mutex_unlock(&s->mu);
    return r;
}

static void cb_session(void *user, uint32_t session, int up, const char *info)
{
    side *s = user;
    (void)info;
    pthread_mutex_lock(&s->mu);
    if (up) {
        s->session = session;
        s->up++;
    }
    pthread_mutex_unlock(&s->mu);
}

/* A: the body says what to do: "accept" (default), "refuse", "wait" */
static void cb_request(void *user, uint32_t session, uint32_t service, const char *res, const char *svc,
                       const char *proto, const char *can, const char *body)
{
    side *s = user;
    npf_slot sl = {5, 2};
    uint32_t ch = 0;
    (void)session, (void)svc;
    pthread_mutex_lock(&s->mu);
    s->requests++;
    s->req = service;
    snprintf(s->res, sizeof s->res, "%s", res);
    snprintf(s->proto, sizeof s->proto, "%s", proto ? proto : "-");
    snprintf(s->can, sizeof s->can, "%s", can);
    snprintf(s->body, sizeof s->body, "%s", body ? body : "-");
    pthread_mutex_unlock(&s->mu);
    if (body && strstr(body, "asking")) {   /* someone here is asked: the caller is told */
        int rc = npf_service_wait(s->n, service, 30);
        pthread_mutex_lock(&s->mu);
        s->wait_rc = rc;
        pthread_mutex_unlock(&s->mu);
        return;
    }
    if (body && strstr(body, "wait"))
        return;
    if (body && strstr(body, "refuse")) {
        npf_service_answer(s->n, service, 0, "{\"why\":\"no\"}", NULL, 0, NULL);
        return;
    }
    if (body && strstr(body, "nobody")) {   /* no application here after all */
        npf_service_answer(s->n, service, -1, "{\"why\":\"no\"}", NULL, 0, NULL);
        return;
    }
    npf_service_answer(s->n, service, 1, "{\"hi\":1}", &sl, 1, &ch);
    pthread_mutex_lock(&s->mu);
    s->req_main = ch;
    pthread_mutex_unlock(&s->mu);
}

static void cb_cancel(void *user, uint32_t session, uint32_t service, int timeout)
{
    side *s = user;
    (void)session;
    pthread_mutex_lock(&s->mu);
    if (service == s->req)
        timeout ? s->timeouts++ : s->cancels++;
    pthread_mutex_unlock(&s->mu);
}

static void cb_wait(void *user, uint32_t session, uint32_t service, int left_s)
{
    side *s = user;
    (void)session;
    pthread_mutex_lock(&s->mu);
    s->waits++;
    s->wait_svc = service;
    s->wait_left = left_s;
    pthread_mutex_unlock(&s->mu);
}

static int cb_ch_open(void *user, uint32_t session, uint32_t service, uint32_t ch, int tag)
{
    side *s = user;
    (void)session, (void)tag;
    pthread_mutex_lock(&s->mu);
    s->ch_opened++;
    s->last_ch = ch;
    if (ch < MAXID)
        s->ch_svc[ch] = service;
    pthread_mutex_unlock(&s->mu);
    return 1;
}

static void cb_ch_data(void *user, uint32_t ch, const void *buf, size_t len)
{
    side *s = user;
    pthread_mutex_lock(&s->mu);
    if (ch < MAXID && s->ngot[ch] + len < sizeof s->got[ch]) {
        memcpy(s->got[ch] + s->ngot[ch], buf, len);
        s->ngot[ch] += len;
    }
    pthread_mutex_unlock(&s->mu);
}

static void cb_ch_closed(void *user, uint32_t ch)
{
    side *s = user;
    (void)ch;
    pthread_mutex_lock(&s->mu);
    s->ch_closed++;
    pthread_mutex_unlock(&s->mu);
}

static int cb_m_open(void *user, uint32_t session, uint32_t service, uint32_t m, int tag)
{
    side *s = user;
    (void)session, (void)tag;
    pthread_mutex_lock(&s->mu);
    s->m_opened++;
    s->last_m = m;
    s->last_svc = service;
    pthread_mutex_unlock(&s->mu);
    return 1;
}

static void cb_m_frame(void *user, uint32_t m, const void *buf, size_t len, const npf_frame_info *fi)
{
    (void)user, (void)m, (void)buf, (void)len, (void)fi;
}

static void cb_m_closed(void *user, uint32_t m)
{
    side *s = user;
    (void)m;
    pthread_mutex_lock(&s->mu);
    s->m_closed++;
    pthread_mutex_unlock(&s->mu);
}

static npf_t *make(side *s, const char *dir, const char *overrides)
{
    npf_options o;
    npf_callbacks cb;
    char err[300];
    npf_options_init(&o);
    o.conf_dir = dir;
    o.data_dir = dir;
    o.overrides = overrides;
    o.role = NPF_ROLE_DIRECT;
    o.log_level = NPF_LEVEL_WARN;
    npf_callbacks_init(&cb);
    cb.user = s;
    cb.session = cb_session;
    cb.service_request = cb_request;
    cb.service_cancel = cb_cancel;
    cb.service_wait = cb_wait;
    cb.channel_open = cb_ch_open;
    cb.channel_data = cb_ch_data;
    cb.channel_closed = cb_ch_closed;
    cb.media_open = cb_m_open;
    cb.media_frame = cb_m_frame;
    cb.media_closed = cb_m_closed;
    o.cb = &cb;
    if (npf_create(&o, &s->n, err, sizeof err) != NPF_OK) {
        printf("npf_create: %s\n", err);
        return NULL;
    }
    return s->n;
}

/* A's resources: test (test/2, test/1; caps view, control), plain (no versions),
 * down (not up), web (tcp) */
static void publish(npf_t *n)
{
    static const char *const proto[] = {"test/2", "test/1"}, *const caps[] = {"view", "control"};
    npf_resource r;
    char err[200];
    npf_resource_init(&r);
    r.type = NPF_RES_APP;
    r.name = "test";
    r.svc = "test";
    r.proto = proto;
    r.nproto = 2;
    r.caps = caps;
    r.ncaps = 2;
    check(npf_resource_put(n, &r, err, sizeof err) == NPF_OK, "A publishes test");
    check(svc_publish(n, "plain", NPF_ACCESS_ADMIN, NULL, 0) == NPF_OK, "A publishes plain (admins only)");
    npf_resource_init(&r);
    r.type = NPF_RES_APP;
    r.name = "down";
    r.svc = "test";
    r.up = 0;
    check(npf_resource_put(n, &r, err, sizeof err) == NPF_OK, "A publishes down");
    npf_resource_init(&r);
    r.type = NPF_RES_TCP;
    r.name = "web";
    r.service.host = "127.0.0.1";
    r.service.port = 80;
    check(npf_resource_put(n, &r, err, sizeof err) == NPF_OK, "A publishes web");
}

static uint32_t chan(npf_t *n, uint32_t session, uint32_t svc, int tag, int *e)
{
    npf_channel_opt o;
    uint32_t ch = 0;
    npf_channel_opt_init(&o);
    o.service = svc;
    o.tag = tag;
    *e = npf_channel_open(n, session, &o, &ch);
    return ch;
}

static uint32_t media(npf_t *n, uint32_t session, uint32_t svc, int tag, int *e)
{
    npf_media_opt o;
    uint32_t m = 0;
    npf_media_opt_init(&o);
    o.service = svc;
    o.tag = tag;
    *e = npf_media_open(n, session, &o, &m);
    return m;
}

/* B asks with body and does not wait: the service's number */
static uint32_t ask(const char *res, const char *body, svc_result *r)
{
    uint32_t id = 0;
    memset(r, 0, sizeof *r);
    return npf_service_open(b.n, b.session, res, "test/1", body, svc_answered, r, &id) == NPF_OK ? id : 0;
}

static int done(svc_result *r)
{
    int d;
    pthread_mutex_lock(&svc_mu);
    d = r->done;
    pthread_mutex_unlock(&svc_mu);
    return d;
}

int main(int argc, char **argv)
{
    char da[] = "/tmp/npf-svc-a-XXXXXX", db[] = "/tmp/npf-svc-b-XXXXXX", ov[256];
    const char *key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";   /* 32 zero bytes */
    int port = argc > 1 ? atoi(argv[1]) : 27830 + (int)(getpid() % 30), e, i, bc0, bm0, ac0, am0;
    svc_result sr;
    uint32_t s1, bm, am, m1, m2, ach, ame;
    char err[300];
    if (!mkdtemp(da) || !mkdtemp(db))
        return 2;
    pthread_mutex_init(&a.mu, NULL);
    pthread_mutex_init(&b.mu, NULL);
    alarm(120);
    setenv("NPF_TEST_SVC_ANSWER_MS", "1500", 1);   /* read at npf_create */
    snprintf(ov, sizeof ov, "direct = 127.0.0.1:%d\ndirect_psk = %s\nudp_port = 0\n", port, key);
    if (!make(&a, da, ov) || !make(&b, db, "udp_port = 0\n"))
        return 1;
    publish(a.n);
    check(npf_start(a.n) == NPF_OK && npf_start(b.n) == NPF_OK, "start");
    {
        static const uint8_t zero[32];
        npf_peer_opt po;
        npf_peer_opt_init(&po);
        po.target = NPF_TARGET_DIRECT;
        po.host = "127.0.0.1";
        po.port = (uint16_t)port;
        po.psk = zero;
        check(npf_peer_create(b.n, &po, NULL, err, sizeof err) == NPF_OK, "peer create");
    }
    WAIT_UNTIL(get(&a, &a.up) && get(&b, &b.up), 10000);
    check(get(&a, &a.up) && get(&b, &b.up), "sessions up on both sides");

    /* arguments */
    {
        static char big[NPF_SERVICE_BODY_MAX + 2];
        uint32_t id = 1;
        memset(big, ' ', sizeof big - 1);
        big[0] = '{';
        big[sizeof big - 2] = '}';
        check(npf_service_open(b.n, b.session, "test", "test/1", "[1]", svc_answered, &sr, &id) == NPF_EINVAL && !id,
              "a body not an object: NPF_EINVAL");
        check(npf_service_open(b.n, b.session, "test", "test/1", big, svc_answered, &sr, &id) == NPF_EINVAL,
              "a body over NPF_SERVICE_BODY_MAX: NPF_EINVAL");
        check(npf_service_open(b.n, b.session, "test", "test/1", NULL, NULL, NULL, &id) == NPF_EINVAL, "no callback");
        check(npf_service_open(b.n, 99999, "test", "test/1", NULL, svc_answered, &sr, &id) == NPF_ENOENT,
              "no such session: NPF_ENOENT");
        check(npf_service_open(a.n, a.session, "test", NULL, NULL, svc_answered, &sr, &id) == NPF_EUNAVAIL,
              "the callee does not ask: NPF_EUNAVAIL");
        check(npf_service_answer(a.n, 12345, 1, NULL, NULL, 0, NULL) == NPF_ENOENT, "no such request: NPF_ENOENT");
        check(npf_service_cancel(b.n, 12345) == NPF_ENOENT, "nothing to take back: NPF_ENOENT");
    }

    /* the callee's checks */
    check(svc_open_wait(b.n, b.session, "nope", NULL, &sr, 5000) == NPF_EFORBIDDEN, "no such resource: forbidden");
    check(svc_open_wait(b.n, b.session, "web", NULL, &sr, 5000) == NPF_EFORBIDDEN, "not an app resource: forbidden");
    check(svc_open_wait(b.n, b.session, "down", NULL, &sr, 5000) == NPF_EUNAVAIL, "not up: unsupported");
    check(svc_open_wait(b.n, b.session, "test", "test/3", &sr, 5000) == NPF_EVERSION, "a version not listed: version");
    check(svc_open_wait(b.n, b.session, "test", NULL, &sr, 5000) == NPF_EVERSION, "no version for a list: version");
    check(svc_open_wait(b.n, b.session, "plain", "test/1", &sr, 5000) == NPF_EVERSION, "a version for none: version");
    check(get(&a, &a.requests) == 0, "none of them reached A's application");
    check(svc_open_wait(b.n, b.session, "plain", NULL, &sr, 5000) == NPF_OK,
          "an admins-only resource: a direct session may (no role)");
    npf_channel_close(b.n, sr.channel);

    /* accepted */
    check(svc_open_wait(b.n, b.session, "test", "test/1", &sr, 5000) == NPF_OK && sr.channel, "accepted");
    s1 = sr.service;
    bm = sr.channel;
    pthread_mutex_lock(&a.mu);
    am = a.req_main;
    check(!strcmp(a.res, "test") && !strcmp(a.proto, "test/1") && !strcmp(a.can, "[\"view\",\"control\"]")
              && !strcmp(a.body, "-"), "A got the resource, the version, the capabilities, no body");
    pthread_mutex_unlock(&a.mu);
    check(am && !strcmp(sr.body, "{\"hi\":1}") && sr.nslots == 1, "the answer's body and slots, A's main channel");
    check(npf_channel_send(b.n, bm, "ping", 4) == NPF_OK && npf_channel_send(a.n, am, "pong", 4) == NPF_OK,
          "both send on the main channel");
    WAIT_UNTIL(ngot(&a, am) == 4 && ngot(&b, bm) == 4, 5000);
    check(!memcmp(a.got[am], "ping", 4) && !memcmp(b.got[bm], "pong", 4), "the bytes arrived both ways");

    /* slots: B's media of tag 5, two at most; nothing else of B's */
    bc0 = get(&b, &b.ch_closed), bm0 = get(&b, &b.m_closed), ac0 = get(&a, &a.ch_closed), am0 = get(&a, &a.m_closed);
    m1 = media(b.n, b.session, s1, 5, &e);
    m2 = media(b.n, b.session, s1, 5, &e);
    check(m1 && m2, "B opens two media streams in its slot");
    check(!media(b.n, b.session, s1, 5, &e) && e == NPF_EBUSY, "a third: NPF_EBUSY");
    check(!media(b.n, b.session, s1, 6, &e) && e == NPF_EFORBIDDEN, "another tag: NPF_EFORBIDDEN");
    check(!chan(b.n, b.session, s1, 3, &e) && e == NPF_EFORBIDDEN, "a channel: NPF_EFORBIDDEN");
    WAIT_UNTIL(get(&a, &a.m_opened) >= 2, 5000);
    check(get(&a, &a.m_opened) == 2 && getu(&a, &a.last_svc) == getu(&a, &a.req), "A takes them, in its service");
    ach = chan(a.n, a.session, getu(&a, &a.req), 3, &e);
    ame = media(a.n, a.session, getu(&a, &a.req), 4, &e);
    check(ach && ame, "A opens a channel and a media stream");
    WAIT_UNTIL(get(&b, &b.ch_opened) >= 1 && get(&b, &b.m_opened) >= 1, 5000);
    pthread_mutex_lock(&b.mu);
    check(b.ch_svc[b.last_ch] == s1 && b.last_svc == s1, "B's callbacks get the service");
    pthread_mutex_unlock(&b.mu);

    /* the main channel closed: the service ends */
    check(npf_channel_close(a.n, am) == NPF_OK, "A closes the main channel");
    WAIT_UNTIL(get(&b, &b.ch_closed) >= bc0 + 2 && get(&b, &b.m_closed) >= bm0 + 3, 5000);
    check(get(&b, &b.ch_closed) == bc0 + 2 && get(&b, &b.m_closed) == bm0 + 3,
          "B: the main channel and A's channel closed, A's media stream and its own two");
    WAIT_UNTIL(get(&a, &a.ch_closed) >= ac0 + 1 && get(&a, &a.m_closed) >= am0 + 3, 5000);
    sleep_ms(100);
    check(get(&a, &a.ch_closed) == ac0 + 1 && get(&a, &a.m_closed) == am0 + 3,
          "A: its channel, its media stream, B's two");
    check(!media(b.n, b.session, s1, 5, &e) && e == NPF_ENOENT && !chan(a.n, a.session, getu(&a, &a.req), 3, &e)
              && e == NPF_ENOENT, "the service gone: NPF_ENOENT");
    check(npf_media_send(b.n, m1, 0, "x", 1) == NPF_ENOENT, "its streams' numbers stale");

    /* refused */
    {
        uint32_t id = 0;
        memset(&sr, 0, sizeof sr);
        check(npf_service_open(b.n, b.session, "test", "test/2", "{\"do\":\"refuse\"}", svc_answered, &sr, &id) == NPF_OK,
              "asked");
        WAIT_UNTIL(done(&sr), 5000);
        check(sr.rc == NPF_EREFUSED && !strcmp(sr.body, "{\"why\":\"no\"}") && !sr.channel, "refused, with a body");
        memset(&sr, 0, sizeof sr);
        check(npf_service_open(b.n, b.session, "test", "test/2", "{\"do\":\"nobody\"}", svc_answered, &sr, &id) == NPF_OK,
              "asked");
        WAIT_UNTIL(done(&sr), 5000);
        check(sr.rc == NPF_EUNAVAIL && !sr.body[0] && !sr.channel, "answered -1: unsupported, without the body");
    }

    /* taken back before the answer */
    {
        int c0 = get(&a, &a.cancels), r0 = get(&a, &a.requests);
        uint32_t id = ask("test", "{\"do\":\"wait\"}", &sr), req;
        (void)id;
        WAIT_UNTIL(get(&a, &a.requests) > r0, 5000);
        req = getu(&a, &a.req);
        check(id && npf_service_cancel(b.n, id) == NPF_OK, "B takes it back");
        WAIT_UNTIL(get(&a, &a.cancels) > c0, 5000);
        check(get(&a, &a.cancels) == c0 + 1 && npf_service_answer(a.n, req, 1, NULL, NULL, 0, NULL) == NPF_ENOENT,
              "A's service_cancel; its answer then NPF_ENOENT");
        sleep_ms(200);
        check(!done(&sr), "no callback at B");
    }

    /* the callee asks someone: B is told how long (cut to the 1.5 s left), then the timeout */
    {
        int t0 = get(&a, &a.timeouts), r0 = get(&a, &a.requests);
        uint32_t id = ask("test", "{\"do\":\"asking\"}", &sr), req;
        WAIT_UNTIL(get(&b, &b.waits) > 0, 5000);
        req = getu(&a, &a.req);
        check(get(&a, &a.requests) == r0 + 1 && get(&a, &a.wait_rc) == NPF_OK, "A's npf_service_wait: NPF_OK");
        pthread_mutex_lock(&b.mu);
        check(b.waits == 1 && b.wait_svc == id && b.wait_left >= 1 && b.wait_left <= 2,
              "B's service_wait: its service, the seconds cut to what is left");
        pthread_mutex_unlock(&b.mu);
        check(npf_service_wait(a.n, req, 0) == NPF_EINVAL && npf_service_wait(a.n, req, 61) == NPF_EINVAL,
              "npf_service_wait out of 1..60: NPF_EINVAL");
        WAIT_UNTIL(done(&sr), 5000);
        check(sr.rc == NPF_ETIMEOUT && get(&a, &a.timeouts) == t0 + 1, "then the timeout as before");
        check(npf_service_wait(a.n, req, 5) == NPF_ENOENT, "npf_service_wait once it is over: NPF_ENOENT");
        check(npf_service_wait(b.n, id, 5) == NPF_ENOENT, "the caller's own service: NPF_ENOENT");
    }

    /* no answer in time (1.5 s here) */
    {
        int t0 = get(&a, &a.timeouts);
        ask("test", "{\"do\":\"wait\"}", &sr);
        WAIT_UNTIL(done(&sr), 5000);
        check(sr.rc == NPF_ETIMEOUT && get(&a, &a.timeouts) == t0 + 1, "timeout: B's NPF_ETIMEOUT, A's service_cancel");
    }

    /* 16 at once */
    {
        static svc_result w[17];
        uint32_t ids[17];
        int ok = 1;
        for (i = 0; i < 16; i++)
            ok &= (ids[i] = ask("test", "{\"do\":\"wait\"}", &w[i])) != 0;
        check(ok && !ask("test", "{\"do\":\"wait\"}", &w[16]), "16 services waiting, the 17th NPF_EBUSY");
        for (i = 0; i < 16; i++)
            npf_service_cancel(b.n, ids[i]);
        sleep_ms(100);
    }

    /* numbers again and again: each service's channel its own */
    {
        int ok = 1, k;
        for (k = 0; k < 20 && ok; k++) {
            char tag[8];
            int opened = get(&b, &b.ch_opened);
            uint32_t ch;
            ok = svc_open_wait(b.n, b.session, "test", "test/1", &sr, 5000) == NPF_OK;
            snprintf(tag, sizeof tag, "c%02d", k);
            ok = ok && (ch = chan(a.n, a.session, getu(&a, &a.req), 7, &e)) && npf_channel_send(a.n, ch, tag, 3) == NPF_OK;
            WAIT_UNTIL(get(&b, &b.ch_opened) > opened, 5000);
            pthread_mutex_lock(&b.mu);
            ok = ok && b.ch_svc[b.last_ch] == sr.service;
            pthread_mutex_unlock(&b.mu);
            WAIT_UNTIL(ngot(&b, getu(&b, &b.last_ch)) >= 3, 5000);
            pthread_mutex_lock(&b.mu);
            ok = ok && b.ngot[b.last_ch] == 3 && !memcmp(b.got[b.last_ch], tag, 3);
            pthread_mutex_unlock(&b.mu);
            ok = ok && npf_channel_close(b.n, sr.channel) == NPF_OK;     /* B ends it */
            if (!ok)
                printf("     (cycle %d)\n", k);
        }
        check(ok, "20 services in turn, numbers reused, no stream in another's service");
    }

    /* the session's end with a request waiting */
    {
        int c0 = get(&a, &a.cancels), r0 = get(&a, &a.requests);
        ask("test", "{\"do\":\"wait\"}", &sr);
        WAIT_UNTIL(get(&a, &a.requests) > r0, 5000);
        npf_destroy(b.n);
        check(done(&sr) && sr.rc == NPF_ESTATE, "B's callback: NPF_ESTATE");
        WAIT_UNTIL(get(&a, &a.cancels) > c0, 5000);
        check(get(&a, &a.cancels) == c0 + 1, "A's service_cancel");
    }
    npf_destroy(a.n);
    rm_dir(da);
    rm_dir(db);
    printf("%s\n", fails ? "FAILED" : "all passed");
    return fails ? 1 : 0;
}
