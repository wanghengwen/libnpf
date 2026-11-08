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

/* a member's session: a key's (IK, PAKE) not an admin's (security.md 8.6);
 * an account's grant, a direct or a hosted client's has no role */
static int is_member(npf_t *n, npf_call *c)
{
    int auth = npf_call_auth(c);
    return (auth == NPF_AUTH_IK || auth == NPF_AUTH_PAKE)
        && !(n->callee && npf_callee_is_admin(n->callee, npf_call_peer_pub(c)));
}

int npf_res_access(npf_t *n, npf_call *c, const char *name, npf_res *out)
{
    const npf_res *r = npf_res_find(n->res, n->nres, name);
    if (!r)
        return NPF_ENOENT;
    if (r->admin && is_member(n, c))
        return NPF_EUNAVAIL;
    if (out)
        *out = *r;
    return NPF_OK;
}

int npf_pub_session_policy(npf_node *node, npf_call *c, npf_policy *p, void *arg)
{
    npf_t *n = arg;
    npf_res *r = malloc((size_t)(n->nres ? n->nres : 1) * sizeof *r);
    int i, m = 0;
    (void)node;
    for (i = 0; r && i < n->nres; i++)
        if (npf_res_access(n, c, n->res[i].name, &r[m]) == NPF_OK)
            m++;
    if (r && m == n->nres) {                /* all of them: the node's policy */
        free(r);
        return 0;
    }
    if (!r || npf_res_rules(p, r, m) < 0)
        npf_policy_clear(p);                /* nothing rather than too much */
    free(r);
    return 1;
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

/* the sessions accepted here: a node's (the callee, once it has a number:
 * possibly since a moment, cfg.callable still from the start) and a direct
 * listener's; each session's own policy */
int npf_pub_apply(npf_t *n)
{
    npf_call *c;
    if (npf_res_rules(&n->policy, n->res, n->nres) < 0
        || (n->callee && npf_res_rules(&n->callee->policy, n->res, n->nres) < 0)) {
        npf_loge("resources: a target does not fit the policy table");
        return -1;
    }
    for (c = npf_node_calls(&n->node); c; c = npf_call_next(c))
        if (npf_call_policy_update(c) < 0)
            npf_call_end(c, "error");       /* no memory: not a session reaching more than it may */
    npf_node_reverse_recheck(&n->node);    /* a reverse resource taken back closes its listeners */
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
 * the caller is here when it paired (a key's session: an account's grant, a
 * direct session or a hosted client has none) */
static void pub_event(npf_t *n, npf_call *c, npf_out *o)
{
    int auth = npf_call_auth(c), i;
    npf_res r;
    npf_out_jobj(o);
    npf_out_jkey(o, "resources");
    npf_out_jarr(o);
    for (i = 0; i < n->nres; i++)
        if (npf_res_access(n, c, n->res[i].name, &r) == NPF_OK)
            npf_res_json1(o, &r);
    npf_out_jend(o);
    npf_out_kstr(o, "name", n->pub_name);
    if (n->callee && (auth == NPF_AUTH_IK || auth == NPF_AUTH_PAKE))
        npf_out_kstr(o, "role", npf_callee_is_admin(n->callee, npf_call_peer_pub(c)) ? "admin" : "member");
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
static void pub_push(npf_t *n)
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
    pub_push(n);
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
    pub_push(n);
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
    int m, named = 0;
    if ((p = npf_peer_of_call(n, c)))
        named = heard_name(p, j, d);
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
    if (p && !named && npf_peer_resources_same(p, o.p)) {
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
        npf_out_jend(&ev);
        if (!ev.failed)
            n->cb.event(n->cb.user, "resources", ev.p);
        npf_out_free(&ev);
    }
    npf_out_free(&o);
}
