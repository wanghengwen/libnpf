/* Services (npf_service_*; data-channel.md 14, security.md 8.6): the
 * caller's request for an app resource of the callee's (svc_open), the
 * callee's checks (npf_res_access: may this session use it, and with which
 * capabilities), its application's answer. The streams and the service
 * numbers are the call's (stream/media.h); here are the application's
 * numbers for them and what waits: the caller's callback (65 s) and the
 * callee's request (60 s, its application's). */
#include "npf/sys.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"
#include "npf/log.h"
#include "npf/resources.h"

#define ANSWER_MS 60000             /* the callee's application answers within this */
#define WAIT_MS   65000             /* the caller waits for the callee's timeout a little longer */
#define BODY_TOK  2048              /* tokens of a body at most (it goes in one control message) */
#define SLOT_N    30                /* a slot's streams at most: what one side opens in a session (stream/media.h) */

typedef struct npf_svcr {
    uint32_t       id, session;
    npf_call      *call;
    int            num;             /* the service's number in the session */
    int            mine;            /* asked for here (npf_service_open) */
    int            live;            /* accepted, the application has it */
    int            replied;         /* mine: the answer came (accepted: the main channel is still to come) */
    npf_t         *n;
    npf_timer      timer;           /* the answer's time */
    npf_service_cb cb;              /* mine: the application waits */
    void          *user;
    char          *body;            /* mine, accepted: the answer's body until the main channel comes */
    npf_slot       slots[NPF_SERVICE_TAG_MAX];
    int            nslots;
    char           req[24];         /* the callee's: the svc_open to answer */
} npf_svcr;

/* ---- the records ---- */

static npf_svcr *by_id(npf_t *n, uint32_t id)
{
    int i;
    for (i = 0; id && i < n->nsvc; i++)
        if (n->svc[i]->id == id)
            return n->svc[i];
    return NULL;
}

static npf_svcr *by_num(npf_t *n, npf_call *call, int num)
{
    int i;
    for (i = 0; i < n->nsvc; i++)
        if (n->svc[i]->call == call && n->svc[i]->num == num)
            return n->svc[i];
    return NULL;
}

static void timed_out(npf_loop *loop, void *arg);
static void answered(npf_call *c, const npf_env *e, int ok, void *arg);

static npf_svcr *rec_new(npf_t *n, npf_call *call, uint32_t session, int num, int mine)
{
    npf_svcr *r;
    int64_t t;
    if (npf_grow(&n->svc, &n->capsvc, (size_t)n->nsvc + 1, sizeof *n->svc, 8) < 0 || !(r = calloc(1, sizeof *r)))
        return NULL;
    if (!++n->next_svc)
        n->next_svc = 1;
    r->id = n->next_svc;
    r->session = session;
    r->call = call;
    r->num = num;
    r->mine = mine;
    r->n = n;
    npf_timer_init(&r->timer, timed_out, r);
    t = n->node.th.svc_answer_ms > 0 ? n->node.th.svc_answer_ms : ANSWER_MS;
    if (npf_timer_set(n->loop, &r->timer, mine ? t + WAIT_MS - ANSWER_MS : t) < 0) {
        free(r);
        return NULL;
    }
    n->svc[n->nsvc++] = r;
    return r;
}

/* r forgotten: its timer, its request waiting for an answer */
static void rec_drop(npf_svcr *r)
{
    npf_t *n = r->n;
    int i;
    npf_timer_cancel(n->loop, &r->timer);
    if (r->mine)
        npf_call_ctl_forget(r->call, answered, r);
    for (i = 0; i < n->nsvc; i++)
        if (n->svc[i] == r) {
            n->svc[i] = n->svc[--n->nsvc];
            break;
        }
    free(r->body);
    free(r);
}

/* r's service over before it was live: r forgotten, its streams closed, the
 * caller's application told rc, the callee's service_cancel (timeout 1:
 * its time ran out; -1: no callback, it answered) */
static void finish(npf_svcr *r, int rc, const char *body, int timeout)
{
    npf_t *n = r->n;
    npf_call *call = r->call;
    npf_service_cb cb = r->mine ? r->cb : NULL;
    void *user = r->user;
    uint32_t id = r->id, session = r->session;
    int num = r->num, mine = r->mine;
    rec_drop(r);
    npf_call_svc_end(call, num);
    if (cb)
        cb(user, rc, id, body, NULL, 0, 0);
    else if (!mine && timeout >= 0 && n->cb.service_cancel)
        n->cb.service_cancel(n->cb.user, session, id, timeout);
}

/* ---- what the application gives ---- */

/* body: NULL, or a JSON object of up to NPF_SERVICE_BODY_MAX bytes that
 * fits in a control message (nested two deeper, few enough tokens) */
static int body_ok(const char *body)
{
    npf_jtok *tok;
    npf_json j;
    char *w;
    size_t l;
    int ok;
    if (!body)
        return 1;
    if ((l = strlen(body)) > NPF_SERVICE_BODY_MAX || !(w = malloc(l + 16)))
        return 0;
    tok = malloc(BODY_TOK * sizeof *tok);
    l = (size_t)sprintf(w, "{\"d\":{\"b\":%s}}", body);
    ok = tok && npf_json_parse(&j, w, l, tok, BODY_TOK) == 0 && tok[4].type == NPF_JT_OBJECT;
    free(tok);
    free(w);
    return ok;
}

static int slots_ok(const npf_slot *s, size_t ns)
{
    size_t i, k;
    if (ns > NPF_SERVICE_TAG_MAX || (ns && !s))
        return 0;
    for (i = 0; i < ns; i++) {
        if (s[i].tag < 1 || s[i].tag > NPF_SERVICE_TAG_MAX || s[i].n < 1 || s[i].n > SLOT_N)
            return 0;
        for (k = 0; k < i; k++)
            if (s[k].tag == s[i].tag)
                return 0;
    }
    return 1;
}

static void slots_json(npf_out *o, const npf_slot *s, int ns)
{
    int i;
    npf_out_jkey(o, "slots");
    npf_out_jarr(o);
    for (i = 0; i < ns; i++) {
        npf_out_jobj(o);
        npf_out_kstr(o, "kind", "media");
        npf_out_kint(o, "tag", s[i].tag);
        npf_out_kint(o, "n", s[i].n);
        npf_out_jend(o);
    }
    npf_out_jend(o);
}

/* "body" of the data object d (NULL: none): its text, malloc'd */
static char *body_of(const npf_json *j, int d)
{
    int t = d >= 0 ? npf_json_get(j, d, "body") : -1;
    const npf_jtok *k = t >= 0 ? &j->tok[t] : NULL;
    char *b;
    if (!k || k->type != NPF_JT_OBJECT || k->end - k->start > NPF_SERVICE_BODY_MAX
        || !(b = malloc(k->end - k->start + 1)))
        return NULL;
    memcpy(b, j->s + k->start, k->end - k->start);
    b[k->end - k->start] = 0;
    return b;
}

/* ---- the caller ---- */

static int rc_of(const char *error)
{
    static const struct { const char *e; int rc; } t[] = {
        {"forbidden", NPF_EFORBIDDEN}, {"unsupported", NPF_EUNAVAIL}, {"unsupported_type", NPF_EUNAVAIL},
        {"version", NPF_EVERSION}, {"refused", NPF_EREFUSED}, {"timeout", NPF_ETIMEOUT}, {"limit", NPF_EBUSY}};
    size_t i;
    for (i = 0; i < sizeof t / sizeof t[0]; i++)
        if (strcmp(error, t[i].e) == 0)
            return t[i].rc;
    return NPF_EFAIL;
}

/* the answer's slots into r: 0, or -1 when they are not valid */
static int slots_of(npf_svcr *r, const npf_json *j, int d)
{
    int a = d >= 0 ? npf_json_get(j, d, "slots") : -1, i, t;
    if (a < 0)
        return 0;
    if (j->tok[a].type != NPF_JT_ARRAY || j->tok[a].size > NPF_SERVICE_TAG_MAX)
        return -1;
    for (i = 0; (t = npf_json_item(j, a, i)) >= 0; i++) {
        int64_t tag, k;
        if (!npf_json_eq(j, npf_json_get(j, t, "kind"), "media")
            || npf_json_get_int(j, t, "tag", 1, NPF_SERVICE_TAG_MAX, &tag) < 0
            || npf_json_get_int(j, t, "n", 1, SLOT_N, &k) < 0)
            return -1;
        r->slots[i] = (npf_slot){(int)tag, (int)k};
    }
    r->nslots = i;
    return slots_ok(r->slots, (size_t)i) ? 0 : -1;
}

/* svc_open's reply (e NULL: the session ended first); accepted, the main
 * channel comes to npf_services_main */
static void answered(npf_call *c, const npf_env *e, int ok, void *arg)
{
    npf_svcr *r = arg;
    npf_call_slot cs[NPF_SERVICE_TAG_MAX];
    char *body;
    int i;
    if (!e) {
        finish(r, NPF_ESTATE, NULL, 0);
        return;
    }
    r->replied = 1;
    body = body_of(e->j, e->data);
    if (!ok) {
        finish(r, rc_of(e->error), body, 0);
    } else if (slots_of(r, e->j, e->data) < 0) {
        npf_logw("service %s: the answer's slots are not valid", npf_call_id(c));
        finish(r, NPF_EFAIL, NULL, 0);
    } else {
        for (i = 0; i < r->nslots; i++)
            cs[i] = (npf_call_slot){r->slots[i].tag, r->slots[i].n};
        if (npf_call_svc_live(c, r->num, cs, r->nslots) == 0) {
            r->body = body;             /* until the main channel comes */
            return;
        }
        finish(r, NPF_EFAIL, NULL, 0);
    }
    free(body);
}

typedef struct so_arg {
    uint32_t       session;
    const char    *res, *proto, *body;
    npf_service_cb cb;
    void          *user;
    uint32_t      *out;
} so_arg;

static int open_run(npf_t *n, void *arg)
{
    so_arg *x = arg;
    npf_call *call = npf_session_call(n, x->session);
    npf_call_info ci;
    npf_out o = {0};
    npf_svcr *r;
    int num, rc = NPF_OK;
    if (!call)
        return NPF_ENOENT;
    npf_call_info_get(call, &ci);
    if (!ci.caller)
        return NPF_EUNAVAIL;                /* only the caller asks (data-channel.md 14) */
    if ((num = npf_call_svc_ask(call)) < 0)
        return num == NPF_CALL_EBUSY ? NPF_EBUSY : NPF_ESTATE;
    if (!(r = rec_new(n, call, x->session, num, 1))) {
        npf_call_svc_end(call, num);
        return NPF_ENOMEM;
    }
    r->cb = x->cb;
    r->user = x->user;
    npf_out_jobj(&o);
    npf_out_kstr(&o, "res", x->res);
    npf_out_kint(&o, "service", num);
    if (x->proto)
        npf_out_kstr(&o, "proto", x->proto);
    if (x->body) {
        npf_out_jkey(&o, "body");
        npf_out_jraw(&o, x->body);
    }
    npf_out_jend(&o);
    if (o.failed)
        rc = NPF_ENOMEM;
    else if (npf_call_ctl_request(call, "svc_open", o.p, answered, r) < 0)
        rc = NPF_ESTATE;
    npf_out_free(&o);
    if (rc != NPF_OK) {
        r->cb = NULL;
        rec_drop(r);
        npf_call_svc_end(call, num);
        return rc;
    }
    *x->out = r->id;
    return NPF_OK;
}

static int proto_ok(const char *p)
{
    size_t l = p ? strlen(p) : 1;
    return l > 0 && l <= NPF_RES_PROTO_LEN;
}

int npf_service_open(npf_t *n, uint32_t session, const char *res, const char *proto, const char *body_json,
                     npf_service_cb cb, void *user, uint32_t *service)
{
    so_arg x = {session, res, proto, body_json, cb, user, service};
    if (service)
        *service = 0;
    if (!service || !cb || !res || !res[0] || strlen(res) > NPF_RES_NAME_MAX || !proto_ok(proto) || !body_ok(body_json))
        return NPF_EINVAL;
    return npf_api_op(n, open_run, &x);
}

static int cancel_run(npf_t *n, void *arg)
{
    npf_svcr *r = by_id(n, *(uint32_t *)arg);
    npf_out o = {0};
    if (!r || !r->mine || !r->cb)
        return NPF_ENOENT;
    npf_out_printf(&o, "{\"service\":%d}", r->num);
    if (!o.failed)
        npf_call_ctl_event(r->call, "svc_cancel", o.p);
    npf_out_free(&o);
    r->cb = NULL;                           /* no callback: the application took it back */
    finish(r, 0, NULL, 0);
    return NPF_OK;
}

int npf_service_cancel(npf_t *n, uint32_t service)
{
    return npf_api_op(n, cancel_run, &service);
}

/* the requester's main channel came (stream/media.h: after the answer):
 * the application's callback with it. 1 when the channel is still there */
int npf_services_main(npf_t *n, npf_call *call, int num, uint32_t lid)
{
    npf_svcr *r = by_num(n, call, num);
    npf_service_cb cb;
    npf_slot slots[NPF_SERVICE_TAG_MAX];
    void *user;
    char *body;
    uint32_t id, ch;
    int ns;
    if (!r || !r->mine || !r->cb)
        return 0;                           /* nobody waits for it (taken back): the service ends */
    cb = r->cb;
    user = r->user;
    id = r->id;
    if (!(ch = npf_media_add(n, r->session, call, lid, 1))) {
        r->cb = NULL;
        rec_drop(r);
        cb(user, NPF_EBUSY, id, NULL, NULL, 0, 0);
        return 0;                           /* refused: the service ends */
    }
    body = r->body;
    ns = r->nslots;
    memcpy(slots, r->slots, sizeof slots);
    r->cb = NULL;
    r->body = NULL;
    r->live = 1;
    npf_timer_cancel(n->loop, &r->timer);
    cb(user, NPF_OK, id, body, slots, (size_t)ns, ch);     /* (it may close the channel: r goes with it) */
    free(body);
    return npf_chan_find(n, ch) != NULL;
}

/* ---- the callee ---- */

static int proto_in(const npf_res *r, const char *proto)
{
    int i;
    if (!r->nproto)
        return !proto[0];                   /* none to speak of: none asked for */
    for (i = 0; i < r->nproto; i++)
        if (strcmp(r->proto[i], proto) == 0)
            return 1;
    return 0;
}

const char *npf_services_check(npf_t *n, npf_call *c, const char *res, const char *proto, npf_res *out)
{
    if (npf_res_access(n, c, res, out) != NPF_OK || strcmp(out->type, "app") != 0)
        return "forbidden";                 /* none of that name, or not for this session: alike */
    if (!n->cb.service_request || !out->up)
        return "unsupported";
    return proto_in(out, proto) ? NULL : "version";
}

/* svc_open from the caller of c: NULL when its application has it, else the error */
static const char *svc_open(npf_t *n, npf_call *c, const npf_env *e)
{
    char res[NPF_RES_NAME_MAX + 1], proto[NPF_RES_PROTO_LEN + 1] = "", *body;
    const npf_json *j = e->j;
    int d = e->data, t, i;
    int64_t num;
    uint32_t sid = npf_session_of(n, c);
    npf_out can = {0};
    npf_res r;
    npf_svcr *s;
    const char *err;
    if (d < 0 || npf_json_get_str(j, d, "res", res, sizeof res) <= 0
        || npf_json_get_int(j, d, "service", 0, NPF_SERVICES_MAX - 1, &num) < 0
        || ((t = npf_json_get(j, d, "proto")) >= 0 && npf_json_str(j, t, proto, sizeof proto) <= 0)
        || ((t = npf_json_get(j, d, "body")) >= 0
            && (j->tok[t].type != NPF_JT_OBJECT || j->tok[t].end - j->tok[t].start > NPF_SERVICE_BODY_MAX)))
        return "bad_request";
    if ((err = npf_services_check(n, c, res, proto, &r)))
        return err;
    if (!sid || npf_call_svc_take(c, (int)num) < 0)
        return "limit";
    if (!(s = rec_new(n, c, sid, (int)num, 0))) {
        npf_call_svc_end(c, (int)num);
        return "internal_error";
    }
    snprintf(s->req, sizeof s->req, "%s", e->id);
    npf_out_jarr(&can);
    for (i = 0; i < r.ncaps; i++)
        npf_out_jstr(&can, r.caps[i]);
    npf_out_jend(&can);
    body = body_of(j, d);
    npf_logd("call %s: service %s (%s) asked for, number %d", npf_call_id(c), res, r.svc, (int)num);
    n->cb.service_request(n->cb.user, sid, s->id, res, r.svc, proto[0] ? proto : NULL, can.failed ? "[]" : can.p,
                          body);
    free(body);
    npf_out_free(&can);
    return NULL;
}

/* svc_wait from c's callee: a request of ours not answered yet waits for
 * someone there (else ignored) */
static void svc_wait_in(npf_t *n, npf_call *c, const npf_env *e)
{
    int64_t num, left;
    npf_svcr *r;
    if (e->data >= 0 && npf_json_get_int(e->j, e->data, "service", 0, NPF_SERVICES_MAX - 1, &num) == 0
        && npf_json_get_int(e->j, e->data, "left", 1, ANSWER_MS / 1000, &left) == 0
        && (r = by_num(n, c, (int)num)) && r->mine && r->cb && !r->replied && n->cb.service_wait)
        n->cb.service_wait(n->cb.user, r->session, r->id, (int)left);
}

/* the node's hooks.on_service: svc_open, svc_cancel from c's caller, svc_wait from its callee */
void npf_services_control(npf_node *node, npf_call *c, const npf_env *e, void *arg)
{
    npf_t *n = arg;
    const char *err;
    int64_t num;
    npf_svcr *r;
    npf_call_info ci;
    (void)node;
    npf_call_info_get(c, &ci);
    if (ci.caller) {
        if (strcmp(e->type, "svc_wait") == 0)
            svc_wait_in(n, c, e);
        else if (e->id[0])
            npf_call_ctl_reply(c, e->type, e->j, "error", "unsupported_type", NULL);
    } else if (strcmp(e->type, "svc_cancel") == 0) {
        if (e->data >= 0 && npf_json_get_int(e->j, e->data, "service", 0, NPF_SERVICES_MAX - 1, &num) == 0
            && (r = by_num(n, c, (int)num)) && !r->mine && !r->live)
            finish(r, 0, NULL, 0);          /* not answered yet: taken back (else ignored) */
    } else if (strcmp(e->type, "svc_open") != 0 || !e->id[0]) {
        if (e->id[0])
            npf_call_ctl_reply(c, e->type, e->j, "error", "unsupported_type", NULL);
    } else if ((err = svc_open(n, c, e))) {
        npf_call_ctl_reply(c, e->type, e->j, "error", err, NULL);
    }
}

typedef struct sa_arg {
    uint32_t        service;
    int             accept;
    const char     *body;
    const npf_slot *slots;
    size_t          nslots;
    uint32_t       *channel;
} sa_arg;

static void reply(npf_svcr *r, const char *error, const char *body, const npf_slot *slots, int ns)
{
    npf_out o = {0};
    npf_out_jobj(&o);
    if (body) {
        npf_out_jkey(&o, "body");
        npf_out_jraw(&o, body);
    }
    if (!error)
        slots_json(&o, slots, ns);
    npf_out_jend(&o);
    npf_call_ctl_reply_to(r->call, "svc_open", r->req, error ? "error" : "ok", error, o.failed ? NULL : o.p);
    npf_out_free(&o);
}

static int answer_run(npf_t *n, void *arg)
{
    sa_arg *x = arg;
    npf_svcr *r = by_id(n, x->service);
    npf_call_slot cs[NPF_SERVICE_TAG_MAX];
    uint32_t lid = 0, ch = 0;
    size_t i;
    int e = 0;
    if (!r || r->mine || r->live)
        return NPF_ENOENT;
    if (x->accept <= 0) {
        reply(r, x->accept < 0 ? "unsupported" : "refused", x->accept < 0 ? NULL : x->body, NULL, 0);
        finish(r, 0, NULL, -1);
        return NPF_OK;
    }
    for (i = 0; i < x->nslots; i++)
        cs[i] = (npf_call_slot){x->slots[i].tag, x->slots[i].n};
    if (!(lid = npf_call_svc_answer(r->call, r->num, cs, (int)x->nslots, &e))
        || !(ch = npf_media_add(n, r->session, r->call, lid, 1))) {
        reply(r, "limit", NULL, NULL, 0);
        finish(r, 0, NULL, -1);
        return e == NPF_CALL_ESTATE ? NPF_ESTATE : NPF_EBUSY;
    }
    r->live = 1;
    npf_timer_cancel(n->loop, &r->timer);
    reply(r, NULL, x->body, x->slots, (int)x->nslots);
    if (x->channel)
        *x->channel = ch;
    return NPF_OK;
}

int npf_service_answer(npf_t *n, uint32_t service, int accept, const char *body_json, const npf_slot *slots,
                       size_t nslots, uint32_t *channel)
{
    sa_arg x = {service, accept, body_json, slots, nslots, channel};
    if (channel)
        *channel = 0;
    if (!body_ok(body_json) || (accept && !slots_ok(slots, nslots)))
        return NPF_EINVAL;
    return npf_api_op(n, answer_run, &x);
}

typedef struct sw_arg {
    uint32_t service;
    int      left;
} sw_arg;

static int wait_run(npf_t *n, void *arg)
{
    sw_arg *x = arg;
    npf_svcr *r = by_id(n, x->service);
    npf_out o = {0};
    int64_t ms;
    int left = x->left, rc = NPF_OK;
    if (!r || r->mine || r->live)
        return NPF_ENOENT;
    ms = r->timer.due - npf_loop_now(n->loop);     /* what is left of the request's 60 s, rounded up */
    if ((int64_t)left * 1000 > ms)
        left = ms > 1000 ? (int)((ms + 999) / 1000) : 1;
    npf_out_printf(&o, "{\"service\":%d,\"left\":%d}", r->num, left);
    if (o.failed)
        rc = NPF_ENOMEM;
    else
        npf_call_ctl_event(r->call, "svc_wait", o.p);
    npf_out_free(&o);
    return rc;
}

int npf_service_wait(npf_t *n, uint32_t service, int left_s)
{
    sw_arg x = {service, left_s};
    if (left_s < 1 || left_s > ANSWER_MS / 1000)
        return NPF_EINVAL;
    return npf_api_op(n, wait_run, &x);
}

/* ---- both ---- */

/* the caller's no answer in 65 s; the callee's application's none in 60 s */
static void timed_out(npf_loop *loop, void *arg)
{
    npf_svcr *r = arg;
    (void)loop;
    if (r->mine) {
        npf_out o = {0};
        npf_out_printf(&o, "{\"service\":%d}", r->num);
        if (!o.failed)
            npf_call_ctl_event(r->call, "svc_cancel", o.p);
        npf_out_free(&o);
        finish(r, NPF_ETIMEOUT, NULL, 0);
    } else {
        reply(r, "timeout", NULL, NULL, 0);
        finish(r, 0, NULL, 1);
    }
}

uint32_t npf_services_id(npf_t *n, npf_call *call, int num)
{
    npf_svcr *r = by_num(n, call, num);
    return r && r->live ? r->id : 0;
}

npf_call *npf_services_call(npf_t *n, uint32_t id, uint32_t session, int *num)
{
    npf_svcr *r = by_id(n, id);
    if (!r || !r->live || r->session != session)
        return NULL;
    *num = r->num;
    return r->call;
}

/* the node's hooks.on_svc_end: the stream side ended it (its main channel) */
void npf_services_ended(npf_node *node, npf_call *call, int num, void *arg)
{
    npf_svcr *r = by_num(arg, call, num);
    (void)node;
    if (r && r->live)
        rec_drop(r);
    else if (r)
        finish(r, NPF_EFAIL, NULL, 0);      /* the peer closed the main channel before it was taken */
}

void npf_services_session_end(npf_t *n, npf_call *call)
{
    int i;
    for (i = 0; i < n->nsvc; i++) {
        npf_svcr *r = n->svc[i];
        if (r->call != call)
            continue;
        if (r->live)
            rec_drop(r);
        else
            finish(r, NPF_ESTATE, NULL, 0); /* callbacks: the application's waits end */
        i = -1;                             /* the table changed */
    }
}

void npf_services_free(npf_t *n)
{
    while (n->nsvc) {
        npf_svcr *r = n->svc[n->nsvc - 1];
        r->cb = NULL;
        rec_drop(r);
    }
    free(n->svc);
    n->svc = NULL;
    n->capsvc = 0;
}
