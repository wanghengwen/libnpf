/* libnpf: a device's pairing (npf_pairing_*, npf_owner_reset and
 * npf_share_*): its password, the keys paired and their roles, the owner
 * reset, the share codes. Without a number (no callee state yet) or in safe
 * mode: NPF_ESTATE. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "api_internal.h"

/* the callee state, once there is a number (npf_become_node makes the
 * state first), out of safe mode (callee.h: its file and the copy damaged,
 * nothing known or changed; a repaired file is read first) */
static npf_callee *callee_of(npf_t *n)
{
    npf_callee *c = n->has_number ? n->callee : NULL;
    if (c)
        npf_callee_refresh(c);
    return c && !c->damaged ? c : NULL;
}

static int callee_rc(int r)
{
    return r == 0 ? NPF_OK : r == -2 ? NPF_ESAVE : NPF_EINVAL;
}

static int pw_get_run(npf_t *n, void *arg)
{
    op_arg *x = arg;
    npf_callee *c = callee_of(n);
    if (!c)
        return NPF_ESTATE;
    if (strlen(c->password) >= x->size)
        return NPF_ETOOBIG;
    snprintf(x->out, x->size, "%s", c->password);
    return NPF_OK;
}

int npf_pairing_password_get(npf_t *n, char *out, size_t cap)
{
    op_arg x = {.out = out, .size = cap};
    if (!out || !cap)
        return NPF_EINVAL;
    out[0] = 0;
    return npf_api_op(n, pw_get_run, &x);
}

static int pw_set_run(npf_t *n, void *arg)
{
    op_arg *x = arg;
    npf_callee *c = callee_of(n);
    int r;
    if (!c)
        return n->has_number ? op_fail(x, NPF_ESTATE, "not changed: the device's state file is damaged (safe mode)")
                             : NPF_ESTATE;
    if ((r = npf_callee_password_set(c, x->in)) == -1)
        return op_fail(x, NPF_EINVAL, "the password needs 8 to 127 bytes and must not look like a share code");
    if (r == -2)
        return op_fail(x, NPF_ESAVE, "in effect, but the device's state could not be written");
    return callee_rc(r);
}

int npf_pairing_password_set(npf_t *n, const char *password, char *err, size_t errcap)
{
    op_arg x = {.in = password, .err = err, .errcap = errcap};
    err_clear(err, errcap);
    if (!password)
        return NPF_EINVAL;
    return npf_api_op(n, pw_set_run, &x);
}

static int pairing_list_run(npf_t *n, void *arg)
{
    npf_callee *c = callee_of(n);
    npf_pairing pr;
    int k;
    if (!c)
        return NPF_ESTATE;
    npf_callee_names(c);                    /* the accounts' names not known yet: for the next listing */
    for (k = 0; k < c->npaired; k++) {
        const npf_paired *p = &c->paired[k];
        memset(&pr, 0, sizeof pr);
        pr.row = p->id;
        pr.account = p->account;
        snprintf(pr.login, sizeof pr.login, "%s", p->login);
        if (!p->account)
            memcpy(pr.key, p->pub, 32);
        pr.since = p->added;
        pr.admin = npf_callee_row_admin(p);
        pr.scoped = !pr.admin && p->scope;
        snprintf(pr.label, sizeof pr.label, "%s", p->label);
        pr.until = pr.admin ? 0 : p->until;
        list_put(arg, &pr, sizeof pr);
    }
    return NPF_OK;
}

#if NPF_LABEL_MAX != NPF_LABEL_LEN || NPF_MEMBER_TTL_MAX != NPF_MEMBER_TTL || NPF_SCOPE_ITEMS_MAX != NPF_SCOPE_MAX
#error "npf.h's label and scope limits differ from the library's"
#endif

/* a record changed (npf_callee_member_set's rc), its message in x */
static int member_rc(op_arg *x, int r)
{
    return r == 0 ? NPF_OK : r == -1 ? NPF_ENOENT
         : r == -2 ? op_fail(x, NPF_ESAVE, "in effect, but the device's state could not be written")
         : r == -5 ? op_fail(x, NPF_EKEEP, "not changed: the device's state could not be written")
         : op_fail(x, NPF_EINVAL, r == -3 ? "an admin has no scope or expiry" : "the state file would be too big");
}

static int label_run(npf_t *n, void *arg)
{
    op_arg *x = arg;
    npf_callee *c = callee_of(n);
    return c ? member_rc(x, npf_callee_member_set(c, x->id, NULL, 0, -1, x->in)) : NPF_ESTATE;
}

int npf_pairing_label_set(npf_t *n, uint32_t row, const char *label)
{
    op_arg x = {.id = row, .in = label ? label : ""};
    if (!row || (label && strlen(label) > NPF_LABEL_MAX))
        return NPF_EINVAL;
    return npf_api_op(n, label_run, &x);
}

typedef struct scope_job {
    const npf_scope_item *items;
    int                   nitems, set_scope;
    int64_t               until;
} scope_job;

static int member_run(npf_t *n, void *arg)
{
    op_arg *x = arg;
    const scope_job *j = x->in;
    npf_callee *c = callee_of(n);
    npf_scope *s = NULL;
    if (!c)
        return NPF_ESTATE;
    if (j->set_scope && (npf_scope_items(j->items, j->nitems, &s, x->err, x->errcap) < 0
                         || npf_scope_check(s, n->res, n->nres, x->err, x->errcap) < 0)) {
        free(s);
        return NPF_EINVAL;
    }
    return member_rc(x, npf_callee_member_set(c, x->id, s, j->set_scope, j->until, NULL));
}

int npf_pairing_scope_set(npf_t *n, uint32_t row, const npf_scope_item *items, int nitems, char *err, size_t errcap)
{
    scope_job j = {items, nitems, 1, -1};
    op_arg x = {.id = row, .in = &j, .err = err, .errcap = errcap};
    err_clear(err, errcap);
    return row ? npf_api_op(n, member_run, &x) : NPF_EINVAL;
}

static int narrow_run(npf_t *n, void *arg)
{
    const npf_scope *s = arg;
    int k = n->callee ? npf_callee_narrow(n->callee, &s->g[0]) : 0;    /* (no callee: nobody was given anything) */
    if (k > 0)
        npf_log("resource %s: %d given it by its name alone have the capabilities named now", s->g[0].res, k);
    return k < 0 ? NPF_EKEEP : NPF_OK;
}

int npf_resource_grants_narrow(npf_t *n, const char *name, const char *const *caps, int ncaps)
{
    npf_scope_item it = {name, caps, ncaps};
    npf_scope *s = NULL;
    char err[200];
    int rc;
    if (!name || !caps || ncaps < 0 || npf_scope_items(&it, 1, &s, err, sizeof err) < 0 || !s)
        return NPF_EINVAL;
    rc = npf_api_op(n, narrow_run, s);
    free(s);
    return rc;
}

static int drop_run(npf_t *n, void *arg)
{
    const npf_scope *s = arg;
    int k = n->callee ? npf_callee_drop(n->callee, s->g[0].res) : 0;   /* (no callee: nobody was given anything) */
    if (k > 0)
        npf_log("resource %s: forgotten, %d given it by name have it no more", s->g[0].res, k);
    return k < 0 ? NPF_EKEEP : NPF_OK;
}

int npf_resource_grants_drop(npf_t *n, const char *name)
{
    npf_scope_item it = {name, NULL, 0};
    npf_scope *s = NULL;
    char err[200];
    int rc;
    if (!name || npf_scope_items(&it, 1, &s, err, sizeof err) < 0 || !s)   /* (the name checked as a scope's) */
        return NPF_EINVAL;
    rc = npf_api_op(n, drop_run, s);
    free(s);
    return rc;
}

int npf_pairing_until_set(npf_t *n, uint32_t row, int64_t until)
{
    scope_job j = {NULL, 0, 0, until};
    op_arg x = {.id = row, .in = &j};
    int64_t now = (int64_t)time(NULL);
    if (!row || until < 0 || (until && (until <= now || until > now + NPF_MEMBER_TTL_MAX)))
        return NPF_EINVAL;
    return npf_api_op(n, member_run, &x);
}

int npf_pairing_list_size(npf_t *n, npf_pairing *out, size_t size, size_t cap, size_t *count)
{
    return op_list(n, pairing_list_run, 0, out, size, cap, count);
}

static int unpair_run(npf_t *n, void *arg)
{
    npf_callee *c = callee_of(n);
    int r;
    if (!c)
        return NPF_ESTATE;
    r = npf_callee_unpair(c, ((op_arg *)arg)->id);
    return r == -1 ? NPF_ENOENT : callee_rc(r);
}

int npf_pairing_remove(npf_t *n, uint32_t row)
{
    op_arg x = {.id = row};
    return npf_api_op(n, unpair_run, &x);
}

static int owner_reset_run(npf_t *n, void *arg)
{
    npf_callee *c = callee_of(n);
    (void)arg;
    return c ? callee_rc(npf_callee_owner_reset(c)) : NPF_ESTATE;
}

int npf_owner_reset(npf_t *n)
{
    return npf_api_op(n, owner_reset_run, NULL);
}

/* ---- share codes ---- */

#if NPF_SHARES_MAX != NPF_MAX_SHARES || NPF_SHARE_CODE_LEN != NPF_SHARE_LEN
#error "npf.h's share limits differ from the library's"
#endif

typedef struct share_job {
    npf_share_cb cb;
    void        *user;
} share_job;

static void share_info(npf_share_info *i, const npf_share *s)
{
    int k;
    memset(i, 0, sizeof *i);
    snprintf(i->locator, sizeof i->locator, "%s", s->id);
    i->uses = s->uses;
    i->expires = s->expires;
    i->temp = s->temp;
    snprintf(i->label, sizeof i->label, "%s", s->label);
    i->member_ttl_s = s->member_ttl;
    for (k = 0; s->scope && k < s->scope->n; k++)
        snprintf(i->resources[i->nresources++], sizeof i->resources[0], "%s", s->scope->g[k].res);
}

static void share_made(void *arg, int rc, const char *code, const npf_share *s)
{
    share_job *j = arg;
    npf_share_info i;
    if (rc == 0)
        share_info(&i, s);
    j->cb(j->user,
          rc == 0 ? NPF_OK : rc == -1 ? NPF_EBUSY : rc == -3 ? NPF_ESTATE : rc == -4 ? NPF_EUNAVAIL
          : rc == -7 ? NPF_EKEEP : NPF_EFAIL,
          rc == 0 ? code : NULL, rc == 0 ? &i : NULL);
    if (rc == 0)
        npf_wipe(&i, sizeof i);
    free(j);
}

static int share_new_run(npf_t *n, void *arg)
{
    op_arg *x = arg;
    const npf_share_opt *o = x->in;
    npf_callee *c = callee_of(n);
    npf_share v;
    int r;
    if (!c)
        return NPF_ESTATE;
    memset(&v, 0, sizeof v);
    if (o->uses < 1 || o->uses > NPF_SHARE_USES_MAX || o->ttl_s < 1 || o->ttl_s > NPF_SHARE_TTL_MAX
        || o->member_ttl_s < 0 || o->member_ttl_s > NPF_MEMBER_TTL_MAX || (o->temp && o->member_ttl_s)
        || (o->label && strlen(o->label) > NPF_LABEL_MAX))
        return op_fail(x, NPF_EINVAL, "uses 1 to 100, ttl_s up to 30 days, member_ttl_s up to a year (not with "
                                      "temp), a label of up to %d bytes", NPF_LABEL_MAX);
    if (npf_scope_items(o->resources, o->nresources, &v.scope, x->err, x->errcap) < 0
        || npf_scope_check(v.scope, n->res, n->nres, x->err, x->errcap) < 0) {
        free(v.scope);
        return NPF_EINVAL;
    }
    v.uses = o->uses;
    v.temp = o->temp != 0;
    v.member_ttl = o->member_ttl_s;
    snprintf(v.label, sizeof v.label, "%s", o->label ? o->label : "");
    r = npf_callee_share_new(c, &v, o->ttl_s, share_made, x->out);
    return r == 0 ? NPF_OK : r == -1 ? NPF_EBUSY : r == -5 ? NPF_ENOMEM : NPF_ESTATE;
}

int npf_share_new(npf_t *n, const npf_share_opt *opt, npf_share_cb cb, void *user, char *err, size_t errcap)
{
    npf_share_opt o;
    share_job *j;
    op_arg x = {.err = err, .errcap = errcap};
    int rc;
    err_clear(err, errcap);
    npf_share_opt_init(&o);
    if (!cb || (opt && take_in(&x, &o, sizeof o, opt, SIZE_TO(npf_share_opt, ttl_s), "npf_share_opt_init")))
        return NPF_EINVAL;
    if (!(j = calloc(1, sizeof *j)))
        return NPF_ENOMEM;
    *j = (share_job){.cb = cb, .user = user};
    x.in = &o;
    x.out = j;
    if ((rc = npf_api_op(n, share_new_run, &x)) != NPF_OK)
        free(j);
    return rc;
}

static int share_list_run(npf_t *n, void *arg)
{
    npf_callee *c = callee_of(n);
    npf_share_info i;
    int64_t now;
    int k;
    if (!c)
        return NPF_ESTATE;
    now = npf_callee_now(c);
    for (k = 0; k < c->nshares; k++)
        if (c->shares[k].expires > now && c->shares[k].uses > 0 && c->shares[k].fails < 5) {
            share_info(&i, &c->shares[k]);
            list_put(arg, &i, sizeof i);
        }
    return NPF_OK;
}

int npf_share_list_size(npf_t *n, npf_share_info *out, size_t size, size_t cap, size_t *count)
{
    return op_list(n, share_list_run, 0, out, size, cap, count);
}

static int share_del_run(npf_t *n, void *arg)
{
    npf_callee *c = callee_of(n);
    int r;
    if (!c)
        return NPF_ESTATE;
    r = npf_callee_share_del(c, arg);
    return r == -1 ? NPF_ENOENT : callee_rc(r);
}

int npf_share_del(npf_t *n, const char *locator)
{
    if (!locator || strlen(locator) != NPF_SHARE_ID)
        return locator ? NPF_ENOENT : NPF_EINVAL;
    return npf_api_op(n, share_del_run, (void *)locator);
}
