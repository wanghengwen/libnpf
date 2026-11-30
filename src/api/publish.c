/* Published resources (resources.h): this node's list (npf.conf "resource"
 * lines, fixed; local.json "resources", changed at run time), the
 * policy it makes, the "resources" event to each caller; the lists heard
 * from the nodes this one calls. */
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"
#include "npf/log.h"
#include "npf/resources.h"
#include "npf/text.h"

/* a member's session (security.md 8.6): its account's row (or, machine to
 * machine, its key's) is a member's, or it has a share code's grant of its
 * own; *row its row (NULL none). The owner, an admin, a direct session and
 * a hosted client's have no scope. An account's session that is nobody here
 * (waiting for its account key, its source gone: about to end) is a member
 * of no row: it reaches nothing (device-account.md 0.5). */
static int is_member(npf_t *n, npf_call *c, const npf_paired **row)
{
    int auth = npf_call_auth(c), as;
    if (row)
        *row = NULL;
    if (auth != NPF_AUTH_IK && auth != NPF_AUTH_PAKE && auth != NPF_AUTH_GRANT)
        return 0;
    if (!n->callee)
        return auth != NPF_AUTH_GRANT;
    as = npf_callee_as(n->callee, c, row);
    return as == NPF_AS_MEMBER || (as == NPF_AS_NONE && npf_call_account(c) && !npf_call_hosted(c));
}

/* adds the capabilities g gives (those of r: all of them without a can) to out's */
static void grant_caps(const npf_scope_ent *g, const npf_res *r, npf_res *out)
{
    int i, k;
    for (i = 0; i < r->ncaps; i++) {
        for (k = 0; g->ncan >= 0 && k < g->ncan && strcmp(g->can[k], r->caps[i]) != 0; k++)
            ;
        if (g->ncan >= 0 && k == g->ncan)
            continue;                       /* not given */
        for (k = 0; k < out->ncaps && strcmp(out->caps[k], r->caps[i]) != 0; k++)
            ;
        if (k == out->ncaps)
            strcpy(out->caps[out->ncaps++], r->caps[i]);
    }
}

int npf_res_access(npf_t *n, npf_call *c, const char *name, npf_res *out)
{
    const npf_res *r = npf_res_find(n->res, n->nres, name);
    const npf_paired *p;
    const npf_scope *ss = NULL;
    const npf_scope_ent *g[2];
    npf_res v;
    int i, own;
    if (!r)
        return NPF_ENOENT;
    if (r->off)
        return NPF_EUNAVAIL;                /* paused: for nobody */
    /* a hosted client (a public mapping, security.md 8.4) is given no
     * resource: its grant names the targets it opens (the tunnel's
     * target_ok, within the node's policy: npf_pub_session_policy), and that
     * is all of it. Not in the list it is sent, no application service, no
     * capability told to a target: its visitors are nobody here */
    if (npf_call_hosted(c))
        return NPF_EUNAVAIL;
    if (!is_member(n, c, &p)) {
        if (out)
            *out = *r;
        return NPF_OK;
    }
    if (r->admin)
        return NPF_EUNAVAIL;
    /* its scope: its row's and the session's own (a share code's), each NULL every resource */
    own = npf_call_grant(c, &ss);
    if (!n->callee || (p && !p->scope) || (own && !ss)) {
        v = *r;                             /* every resource, every capability */
    } else {
        g[0] = p ? npf_scope_find(p->scope, r) : NULL;
        g[1] = own ? npf_scope_find(ss, r) : NULL;
        if (!g[0] && !g[1])
            return NPF_EUNAVAIL;
        v = *r;
        v.ncaps = 0;
        for (i = 0; i < 2; i++)
            if (g[i])
                grant_caps(g[i], r, &v);
    }
    v.can = strcmp(v.type, "app") == 0 || r->ncaps;     /* told as what it was given */
    if (out)
        *out = v;
    return NPF_OK;
}

/* the node's hooks.target_preface: a tcp resource with capabilities is told
 * with each connection what its session was given (data-channel.md 7.3).
 * By the address reached, not by what the caller named: the same service
 * through a net resource or a name is told the same. More resources of one
 * target: what they give together. */
size_t npf_pub_target_preface(npf_node *node, npf_call *c, const struct sockaddr *to, uint8_t *buf, size_t cap,
                              void *arg)
{
    npf_t *n = arg;
    npf_preface p;
    const npf_paired *row = NULL;
    int i, k, as, any = 0;
    (void)node;
    memset(&p, 0, sizeof p);
    for (i = 0; i < n->nres; i++) {
        const npf_res *r = &n->res[i];
        npf_res v;
        if (!r->ncaps || !npf_res_target_is(r, to))
            continue;
        /* one switched off counts too (npf_res_access gives nothing of it):
         * its service reached through another resource (net, socks) is told
         * that nothing was given, never left to read a preface the caller wrote */
        if (!any++)
            snprintf(p.res, sizeof p.res, "%s", r->name);
        /* (a public mapping's visitors are given nothing there: the service without any capability) */
        if (npf_res_access(n, c, r->name, &v) != NPF_OK)
            continue;
        snprintf(p.res, sizeof p.res, "%s", r->name);
        for (k = 0; k < v.ncaps; k++)
            if (!npf_preface_can(&p, v.caps[k]) && strlen(p.can) + strlen(v.caps[k]) + 2 <= sizeof p.can)
                snprintf(p.can + strlen(p.can), sizeof p.can - strlen(p.can), "%s%s", p.can[0] ? " " : "", v.caps[k]);
    }
    if (!any)
        return 0;
    as = n->callee ? npf_callee_as(n->callee, c, &row) : NPF_AS_NONE;
    if (npf_call_hosted(c))
        snprintf(p.from, sizeof p.from, "public");
    else if (as == NPF_AS_OWNER)
        snprintf(p.from, sizeof p.from, "owner");
    else if (as != NPF_AS_NONE && row)      /* its row, by the label given it here, else its masked login name */
        snprintf(p.from, sizeof p.from, "%s %u%s%.60s", as == NPF_AS_ADMIN ? "admin" : "member", (unsigned)row->id,
                 row->label[0] || row->login[0] ? " " : "", row->label[0] ? row->label : row->login);
    else if (as != NPF_AS_NONE)
        snprintf(p.from, sizeof p.from, "%s", as == NPF_AS_ADMIN ? "admin" : "member");
    return npf_preface_write(buf, cap, &p);
}

static char *usable(npf_t *n, npf_call *c);

static npf_sess *sess_of(npf_t *n, const npf_call *c)
{
    int i;
    for (i = 0; i < n->nsess; i++)
        if (n->sess[i].call == c)
            return &n->sess[i];
    return NULL;
}

/* c's rules in p: its resources', then the targets the application let it
 * to (npf_session_target). 0: the node's policy does (every resource, no
 * target of its own); 1: p; -1: the resources have no room in p (or no
 * memory), p as it was; -2: p, but a target of its own had no room */
static int session_rules(npf_t *n, npf_call *c, npf_policy *p)
{
    const npf_sess *s = sess_of(n, c);          /* NULL: asked before it has its number */
    npf_res *r = malloc((size_t)(n->nres ? n->nres : 1) * sizeof *r);
    char spec[32];
    int i, m = 0, own = 0, rc = 1;
    for (i = 0; s && i < NPF_SESS_TARGETS; i++)
        own |= s->target[i] != 0;
    for (i = 0; r && i < n->nres; i++)
        if (npf_res_access(n, c, n->res[i].name, &r[m]) == NPF_OK)
            m++;
    if (r && m == n->nres && !own)
        rc = 0;
    else if (!r || npf_res_rules(p, r, m) < 0)
        rc = -1;
    for (i = 0; s && rc == 1 && i < NPF_SESS_TARGETS; i++) {
        snprintf(spec, sizeof spec, "127.0.0.1:%u", (unsigned)s->target[i]);
        if (s->target[i] && npf_policy_add(p, spec) < 0)
            rc = -2;
    }
    free(r);
    return rc;
}

int npf_pub_session_policy(npf_node *node, npf_call *c, npf_policy *p, void *arg)
{
    npf_t *n = arg;
    int rc;
    (void)node;
    if (npf_call_hosted(c))
        return 0;                           /* the node's policy, of it its grant's targets only (npf_res_access) */
    if (!npf_call_seen(c) && is_member(n, c, NULL))
        npf_call_seen_set(c, usable(n, c)); /* what it starts with: less later ends it (pub_recheck) */
    if (!(rc = session_rules(n, c, p)))
        return 0;                           /* all of them: the node's policy */
    if (rc == -1)
        npf_policy_clear(p);                /* nothing rather than too much */
    return 1;                               /* (-2: its resources, without a target that fitted when it was given) */
}

typedef struct target_arg {
    uint32_t    session;
    const char *spec;
    int         on;
} target_arg;

/* "127.0.0.1:PORT": the port, 0 anything else */
static int target_port(const char *spec)
{
    static const char lo[] = "127.0.0.1:";
    const char *v = spec ? spec + sizeof lo - 1 : NULL;
    int port;
    if (!spec || strncmp(spec, lo, sizeof lo - 1) != 0 || npf_text_int(&v, &port) < 0 || *v || port < 1 || port > 65535)
        return 0;
    return port;
}

static int target_run(npf_t *n, void *arg)
{
    const target_arg *x = arg;
    npf_call *c = npf_session_call(n, x->session);
    npf_sess *s = c ? sess_of(n, c) : NULL;
    npf_call_info ci;
    npf_policy *t;
    int port = target_port(x->spec), i, at = -1, room = -1, rc;
    if (!s)
        return NPF_ENOENT;
    npf_call_info_get(c, &ci);
    if (ci.caller || npf_call_hosted(c))
        return NPF_EUNAVAIL;                /* one called from here; a public mapping's visitors */
    for (i = 0; i < NPF_SESS_TARGETS; i++) {
        if (s->target[i] == port)
            at = i;
        else if (!s->target[i] && room < 0)
            room = i;
    }
    if (at >= 0 ? x->on : !x->on)
        return NPF_OK;                      /* as it is already */
    if (!x->on) {
        s->target[at] = 0;
        return npf_call_policy_update(c) < 0 ? NPF_ENOMEM : NPF_OK;
    }
    if (room < 0 || !(t = calloc(1, sizeof *t)))
        return room < 0 ? NPF_EBUSY : NPF_ENOMEM;
    s->target[room] = (uint16_t)port;
    rc = session_rules(n, c, t);            /* tried apart: a rule that has no room would leave the session with nothing */
    free(t);
    if (rc < 0 || npf_call_policy_update(c) < 0) {
        s->target[room] = 0;
        return rc < 0 ? NPF_EBUSY : NPF_ENOMEM;
    }
    return NPF_OK;
}

int npf_session_target(npf_t *n, uint32_t session, const char *spec, int on)
{
    target_arg x = {session, spec, on};
    if (!target_port(spec))
        return NPF_EINVAL;
    return npf_api_op(n, target_run, &x);
}

/* the list's length as JSON (SIZE_MAX: no memory) */
static size_t list_len(const npf_res *r, int m)
{
    npf_out o = {0};
    size_t l;
    npf_res_json(&o, r, m);
    l = o.failed ? SIZE_MAX : o.len;
    npf_out_free(&o);
    return l;
}

/* what a member's session c may use now, a line "NAME =TARGET CAP..." a
 * resource (npf_scope_covers; the target by the resource itself,
 * npf_res_target_word: never by the session's policy, which may hold more
 * than resources): malloc'd, NULL for no memory */
static char *usable(npf_t *n, npf_call *c)
{
    npf_out o = {0};
    npf_res r;
    int i, k;
    npf_out_printf(&o, "%s", "");
    for (i = 0; i < n->nres; i++)
        if (npf_res_access(n, c, n->res[i].name, &r) == NPF_OK) {
            npf_out_printf(&o, "%s ", r.name);
            npf_res_target_word(&o, &r);
            for (k = 0; k < r.ncaps; k++)
                npf_out_printf(&o, " %s", r.caps[k]);
            npf_out_printf(&o, "\n");
        }
    if (o.failed)
        npf_out_free(&o);
    return o.p;
}

/* a member's session that may use less than it last could ends
 * (security.md 8.6 "范围变小": a resource gone or for admins, a capability
 * taken back, a smaller scope, a resource of its name now of another type
 * or target: its open sublinks and UDP flows go to the old one, and a wider
 * target is not told from a narrower): it comes back to what is left.
 * Sublinks are not traced to the resource they went by. 1 when it ended. */
static int shrunk(npf_t *n, npf_call *c)
{
    npf_call_info i;
    char *now;
    npf_call_info_get(c, &i);
    if (i.caller || !is_member(n, c, NULL))
        return 0;
    if (!(now = usable(n, c))) {
        npf_call_end(c, "error");           /* no memory: not a session keeping more than it may */
        return 1;
    }
    if (npf_call_seen(c) && !npf_scope_covers(now, npf_call_seen(c))) {
        free(now);
        npf_log("call %s: the member may use less now: session ended", i.id);
        npf_call_end(c, "revoked");
        return 1;
    }
    npf_call_seen_set(c, now);
    return 0;
}

/* each session accepted here: its usable set (a member's), its policy */
static void pub_recheck(npf_t *n)
{
    npf_call *c;
    npf_touch(n);                           /* the resources published, who may use what */
    for (c = npf_node_calls(&n->node); c; c = npf_call_next(c))
        if (!shrunk(n, c) && npf_call_policy_update(c) < 0)
            npf_call_end(c, "error");       /* no memory: not a session reaching more than it may */
    npf_node_reverse_recheck(&n->node);    /* a reverse resource taken back closes its listeners */
}

void npf_pub_changed(void *arg)
{
    npf_t *n = arg;
    pub_recheck(n);
    npf_pub_push(n);                        /* a scope, an expiry: what each is told */
}

/* the sessions accepted here: a node's (the callee, once it has a number:
 * possibly since a moment, cfg.callable still from the start) and a direct
 * listener's; each session's own policy */
int npf_pub_apply(npf_t *n)
{
    if (npf_res_rules(&n->policy, n->res, n->nres) < 0
        || (n->callee && npf_res_rules(&n->callee->policy, n->res, n->nres) < 0)) {
        npf_loge("resources: a target does not fit the policy table");
        return -1;
    }
    pub_recheck(n);
    return 0;
}

int npf_pub_load(npf_t *n, char *err, size_t errcap)
{
    npf_res *r = NULL, *saved = NULL;
    const char *line;
    char e[200];
    int i, m = 0, nsaved = 0, rc = -1;
    if (npf_conf_get(&n->conf, "allow", NULL) || npf_conf_get(&n->conf, "allow_all", NULL))
        npf_logw("config: allow / allow_all are gone: what callers may reach is what this node publishes "
                 "(resource lines, the resource command)");
    if (!(r = malloc(NPF_RES_MAX * sizeof *r))) {
        snprintf(err, errcap, "no memory");
        return -1;
    }
    for (i = 0; (line = npf_conf_get_n(&n->conf, "resource", i)); i++) {
        if (m >= NPF_RES_MAX) {
            snprintf(err, errcap, "config: at most %d resources", NPF_RES_MAX);
            goto out;
        }
        if (npf_res_from_line(&r[m], line, e, sizeof e) < 0) {
            snprintf(err, errcap, "config: resource: %s", e);
            goto out;
        }
        if (npf_res_find(r, m, r[m].name)) {
            snprintf(err, errcap, "config: two resources named %s", r[m].name);
            goto out;
        }
        if (list_len(r, ++m) > NPF_RES_LIST_MAX) {
            snprintf(err, errcap, "config: the resources take over %d bytes as JSON", NPF_RES_LIST_MAX);
            goto out;
        }
    }
    /* those added at run time (checked when read): none left out without a
     * word, a resource missing here is a service its callers no longer reach */
    if (n->lc.resources && !(n->opt_flags & NPF_OPT_NO_SAVED_OBJECTS)
        && (nsaved = npf_res_text(n->lc.resources, &saved, e, sizeof e)) < 0) {
        snprintf(err, errcap, "resources of local.json: %s", e);
        npf_loge("%s", err);
        goto out;
    }
    for (i = 0; i < nsaved; i++) {
        const char *why = npf_res_find(r, m, saved[i].name) ? "npf.conf has one of that name"
                        : m >= NPF_RES_MAX ? "too many" : NULL;
        if (!why) {
            r[m] = saved[i];
            r[m].fixed = 0;                 /* npf.conf's only */
            r[m].persist = 1;
            if (list_len(r, m + 1) <= NPF_RES_LIST_MAX)
                m++;
            else
                why = "the list too long";
        }
        if (why)
            npf_logw("resources: %s of local.json left out (%s)", saved[i].name, why);
    }
    if (m) {                                /* the list's own size (most nodes publish none) */
        npf_res *fit = realloc(r, (size_t)m * sizeof *r);
        n->res = fit ? fit : r;
        r = NULL;
    }
    n->nres = m;
    if (npf_pub_apply(n) < 0)
        snprintf(err, errcap, "resources: too many targets");
    else
        rc = 0;
out:
    free(r);
    free(saved);
    return rc;
}

void npf_pub_free(npf_t *n)
{
    free(n->res);
    n->res = NULL;
    n->nres = 0;
}

/* the event's data: {"resources": [...], "name": "...", "role": "admin"}:
 * the resources the caller may use (npf_res_access), this node's own name
 * (npf name: never the host name, which it was not given to show), and what
 * the caller is here: "owner", "admin", "member" (its account's, or its
 * key's; a direct session or a hosted client has none); a member's expiry,
 * or temp for a session of its own (no row) */
static void pub_event(npf_t *n, npf_call *c, npf_out *o)
{
    const npf_paired *p = NULL;
    int as = n->callee ? npf_callee_as(n->callee, c, &p) : NPF_AS_NONE, i;
    npf_res r;
    npf_out_jobj(o);
    npf_out_jkey(o, "resources");
    npf_out_jarr(o);
    for (i = 0; i < n->nres; i++)
        if (npf_res_access(n, c, n->res[i].name, &r) == NPF_OK)
            npf_res_json1(o, &r);
    npf_out_jend(o);
    npf_out_kstr(o, "name", n->pub_name);
    if (as != NPF_AS_NONE) {
        int member = as == NPF_AS_MEMBER;
        npf_out_kstr(o, "role", member ? "member" : as == NPF_AS_OWNER ? "owner" : "admin");
        if (member && p && p->until)
            npf_out_kint(o, "until", p->until);
        if (member && npf_call_temp(c))
            npf_out_kbool(o, "temp", 1);
    }
    npf_out_jend(o);
}

void npf_pub_send(npf_t *n, npf_call *c)
{
    npf_out o = {0};
    pub_event(n, c, &o);
    if (!o.failed && npf_call_ctl_event(c, "resources", o.p) < 0)
        npf_logd("resources: not sent (the session is going)");
    npf_out_free(&o);
}

/* to every session this node accepted */
void npf_pub_push(npf_t *n)
{
    npf_call *c;
    for (c = npf_node_calls(&n->node); c; c = npf_call_next(c)) {
        npf_call_info i;
        npf_call_info_get(c, &i);
        if (!i.caller && i.state == NPF_CALL_ESTABLISHED)
            npf_pub_send(n, c);
    }
}

void npf_pub_name(npf_t *n, const char *name)
{
    if (strcmp(n->pub_name, name) == 0)
        return;
    snprintf(n->pub_name, sizeof n->pub_name, "%s", name);
    npf_pub_push(n);
}

/* the ones of local.json (not npf.conf's) saved */
static int pub_save(npf_t *n)
{
    npf_res *r;
    npf_out o = {0};
    int i, m = 0;
    if (n->opt_flags & NPF_OPT_NO_SAVED_OBJECTS)
        return 0;                           /* local.json's list stays as it was */
    if (!(r = malloc((size_t)(n->nres ? n->nres : 1) * sizeof *r)))
        return -1;
    for (i = 0; i < n->nres; i++)
        if (!n->res[i].fixed && n->res[i].persist)
            r[m++] = n->res[i];
    if (m)
        npf_res_json(&o, r, m);
    free(r);
    if (o.failed) {
        npf_out_free(&o);
        return -1;
    }
    free(n->lc.resources);
    n->lc.resources = o.p;                  /* NULL: none */
    return npf_local_save(&n->lc);
}

/* The list becomes r (m of them, malloc'd: taken), if it fits the event and
 * the policy table (else the list stays as it was): the policy, the callers,
 * local.json. NPF_OK, NPF_ESAVE (in effect and told to the callers,
 * local.json not written yet), or an error */
static int pub_set(npf_t *n, npf_res *r, int m, char *err, size_t errcap)
{
    npf_res *old = n->res;
    int nold = n->nres;
    if (list_len(r, m) > NPF_RES_LIST_MAX) {
        free(r);
        snprintf(err, errcap, "the list would take over %d bytes as JSON (descriptions take room)",
                 NPF_RES_LIST_MAX);
        return NPF_ETOOBIG;
    }
    n->res = r;
    n->nres = m;
    if (npf_pub_apply(n) < 0) {             /* the policies unchanged: the list stays as it was */
        n->res = old;
        n->nres = nold;
        free(r);
        snprintf(err, errcap, "too many targets for the policy table");
        return NPF_EFAIL;
    }
    free(old);
    npf_pub_push(n);
    if (pub_save(n) < 0) {
        snprintf(err, errcap, "in effect now, but cannot write %s yet", n->lc.path);
        return NPF_ESAVE;
    }
    return NPF_OK;
}

/* the list now with room for one more */
static npf_res *pub_copy(const npf_t *n)
{
    npf_res *r = malloc((size_t)(n->nres + 1) * sizeof *r);
    if (r && n->nres)
        memcpy(r, n->res, (size_t)n->nres * sizeof *r);
    return r;
}

int npf_pub_put(npf_t *n, const npf_res *r, char *err, size_t errcap)
{
    npf_res *nw;
    int k, rc;
    for (k = 0; k < n->nres && strcmp(n->res[k].name, r->name) != 0; k++)
        ;
    if (k < n->nres && n->res[k].fixed) {
        snprintf(err, errcap, "%s: fixed (npf.conf): not changed here", r->name);
        return NPF_EREADONLY;
    }
    if (r->can) {
        snprintf(err, errcap, "%s: its capabilities are caps (can is a member's view)", r->name);
        return NPF_EINVAL;
    }
    if (k == n->nres && n->nres >= NPF_RES_MAX) {
        snprintf(err, errcap, "at most %d resources", NPF_RES_MAX);
        return NPF_EBUSY;
    }
    if (r->persist && (n->opt_flags & NPF_OPT_NO_SAVED_OBJECTS)) {
        snprintf(err, errcap, "resources are not saved here (NPF_OPT_NO_SAVED_OBJECTS)");
        return NPF_EUNAVAIL;
    }
    if (!(nw = pub_copy(n))) {
        snprintf(err, errcap, "no memory");
        return NPF_ENOMEM;
    }
    nw[k] = *r;
    nw[k].fixed = 0;
    rc = pub_set(n, nw, k < n->nres ? n->nres : n->nres + 1, err, errcap);
    if (rc == NPF_OK || rc == NPF_ESAVE)
        npf_log("resource %s: %s%s%s %s%s", r->name, r->type, r->svc[0] ? "/" : "", r->svc, r->target, r->path);
    return rc;
}

int npf_pub_remove(npf_t *n, const char *name, char *err, size_t errcap)
{
    npf_res *nw;
    int i, m = 0, rc;
    for (i = 0; name && i < n->nres; i++)
        if (strcmp(n->res[i].name, name) == 0 && n->res[i].fixed) {
            snprintf(err, errcap, "%s: fixed (npf.conf): not changed here", name);
            return NPF_EREADONLY;
        }
    if (!(nw = pub_copy(n))) {
        snprintf(err, errcap, "no memory");
        return NPF_ENOMEM;
    }
    for (i = 0; i < n->nres; i++)           /* all but those going (name NULL: all but npf.conf's) */
        if (n->res[i].fixed || (name && strcmp(n->res[i].name, name) != 0))
            nw[m++] = n->res[i];
    if (m == n->nres) {
        free(nw);
        snprintf(err, errcap, "%s: %s", name ? name : "all", name ? "no such resource added here" : "nothing to delete");
        return NPF_ENOENT;
    }
    rc = pub_set(n, nw, m, err, errcap);
    if (rc == NPF_OK || rc == NPF_ESAVE)
        npf_log("resource %s deleted", name ? name : "all");
    return rc;
}

/* its name and role (the list may be the same) */
static int heard_name(npf_peer *p, const npf_json *j, int d)
{
    char name[4 * NPF_PEER_NAME_MAX + 1], role[8] = "";
    int ch;
    if (npf_json_get_str(j, d, "name", name, sizeof name) < 0)
        name[0] = 0;                        /* none, or too long: none */
    npf_json_get_str(j, d, "role", role, sizeof role);
    npf_peer_role_set(p, role);
    ch = npf_peer_remote_name_set(p, name) == 1;
    if (ch)
        npf_log("%s: its name is \"%s\"", npf_peer_name(p), npf_peer_remote_name(p));
    return ch;
}

void npf_pub_heard(npf_t *n, npf_call *c, const npf_json *j, int d)
{
    npf_res *r = malloc(NPF_RES_MAX * sizeof *r);
    npf_out o = {0};
    npf_peer *p;
    char e[200];
    int64_t until = 0;
    int m, named = 0, temp = 0;
    npf_json_get_int(j, d, "until", 1, INT64_MAX, &until);     /* a member's expiry there (only shown) */
    npf_json_bool(j, npf_json_get(j, d, "temp"), &temp);
    if (temp && npf_call_auth(c) == NPF_AUTH_PAKE) {
        npf_call_info ci;
        npf_call_info_get(c, &ci);
        npf_peers_on_temp(n->peers, ci.number);                 /* that pairing kept nothing there */
    }
    if ((p = npf_peer_of_call(n, c))) {
        named = heard_name(p, j, d);
        npf_peer_grant_set(p, temp, until);
    }
    if (!r)
        return;
    m = npf_res_parse(j, npf_json_get(j, d, "resources"), r, NPF_RES_MAX, e, sizeof e);
    if (m < 0) {
        npf_logw("resources from the peer refused: %s", e);
        free(r);
        return;
    }
    npf_res_json(&o, r, m);
    free(r);
    if (o.failed || o.len > NPF_RES_LIST_MAX) {
        if (!o.failed)
            npf_logw("resources from the peer refused: over %d bytes", NPF_RES_LIST_MAX);
        npf_out_free(&o);
        return;
    }
    if (p && !named && !until && !temp && npf_peer_resources_same(p, o.p)) {
        npf_out_free(&o);                   /* the same list and name again: no log, no event */
        return;
    }
    if (p && !npf_peer_resources_same(p, o.p)) {
        npf_peer_resources_set(p, o.p);
        npf_log("%s: %d resource%s published", npf_peer_name(p), m, m == 1 ? "" : "s");
    }
    if (n->cb.event) {
        npf_out ev = {0};
        npf_out_jobj(&ev);
        npf_out_kint(&ev, "session", (long long)npf_session_of(n, c));
        npf_out_jkey(&ev, "resources");
        npf_out_jraw(&ev, o.p);
        npf_out_kstr(&ev, "name", p ? npf_peer_remote_name(p) : "");
        if (until)
            npf_out_kint(&ev, "until", until);
        if (temp)
            npf_out_kbool(&ev, "temp", 1);
        npf_out_jend(&ev);
        if (!ev.failed)
            n->cb.event(n->cb.user, "resources", ev.p);
        npf_out_free(&ev);
    }
    npf_out_free(&o);
}
