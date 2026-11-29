/* Scopes (resources.h): the resources a member may use, by name, with the
 * capabilities given (security.md 8.6 "资源范围", "功能"). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "npf.h"
#include "npf/resources.h"

static npf_scope *scope_new(int n)
{
    npf_scope *s = calloc(1, sizeof *s + (size_t)n * sizeof s->g[0]);
    if (s)
        s->n = n;
    return s;
}

static int item_bad(char *err, size_t errcap)
{
    snprintf(err, errcap, "a scope is 1 to %d resources, each a name or {\"res\": NAME, \"can\": [up to %d "
             "capabilities]}", NPF_SCOPE_MAX, NPF_RES_CAPS_MAX);
    return -1;
}

static int item_read(const npf_json *j, int e, int stored, npf_scope_ent *g)
{
    int a, i;
    g->ncan = -1;
    if (j->tok[e].type == NPF_JT_STRING)
        return npf_json_str(j, e, g->res, sizeof g->res) > 0 && npf_res_word(g->res, NPF_RES_NAME_MAX, "-_.") ? 0 : -1;
    if (npf_json_get_str(j, e, "res", g->res, sizeof g->res) <= 0 || !npf_res_word(g->res, NPF_RES_NAME_MAX, "-_.")
        || (stored && npf_json_get(j, e, "svc") >= 0 && npf_json_get_str(j, e, "svc", g->svc, sizeof g->svc) <= 0))
        return -1;
    if ((a = npf_json_get(j, e, "can")) < 0)
        return 0;
    if (j->tok[a].type != NPF_JT_ARRAY || j->tok[a].size > NPF_RES_CAPS_MAX)
        return -1;
    for (i = 0; i < j->tok[a].size; i++)
        if (npf_json_str(j, npf_json_item(j, a, i), g->can[i], sizeof g->can[i]) <= 0
            || !npf_res_word(g->can[i], NPF_RES_CAP_LEN, "-"))
            return -1;
    g->ncan = i;
    return 0;
}

int npf_scope_read(const npf_json *j, int arr, int stored, npf_scope **out, char *err, size_t errcap)
{
    npf_scope *s;
    int i;
    *out = NULL;
    if (arr < 0 || j->tok[arr].type != NPF_JT_ARRAY || !j->tok[arr].size || j->tok[arr].size > NPF_SCOPE_MAX)
        return item_bad(err, errcap);
    if (!(s = scope_new(j->tok[arr].size))) {
        snprintf(err, errcap, "no memory");
        return -1;
    }
    for (i = 0; i < s->n; i++)
        if (item_read(j, npf_json_item(j, arr, i), stored, &s->g[i]) < 0) {
            free(s);
            return item_bad(err, errcap);
        }
    *out = s;
    return 0;
}

int npf_scope_items(const npf_scope_item *it, int n, npf_scope **out, char *err, size_t errcap)
{
    npf_scope *s;
    int i, k;
    *out = NULL;
    if (n < 0 || n > NPF_SCOPE_MAX || (n && !it))
        return item_bad(err, errcap);
    if (!n)
        return 0;
    if (!(s = scope_new(n))) {
        snprintf(err, errcap, "no memory");
        return -1;
    }
    for (i = 0; i < n; i++) {
        npf_scope_ent *g = &s->g[i];
        g->ncan = it[i].can ? it[i].ncan : -1;
        if (!it[i].res || strlen(it[i].res) >= sizeof g->res || !npf_res_word(it[i].res, NPF_RES_NAME_MAX, "-_.")
            || g->ncan > NPF_RES_CAPS_MAX || (it[i].can && it[i].ncan < 0))
            break;
        strcpy(g->res, it[i].res);
        for (k = 0; k < g->ncan && it[i].can[k] && npf_res_word(it[i].can[k], NPF_RES_CAP_LEN, "-"); k++)
            strcpy(g->can[k], it[i].can[k]);
        if (k < g->ncan)
            break;
    }
    if (i < n) {
        free(s);
        return item_bad(err, errcap);
    }
    *out = s;
    return 0;
}

int npf_scope_whole(const npf_scope *s, const char *res)
{
    int i;
    for (i = 0; s && i < s->n; i++)
        if (s->g[i].ncan < 0 && strcmp(s->g[i].res, res) == 0)
            return 1;
    return 0;
}

int npf_scope_narrow(npf_scope *s, const npf_scope_ent *to)
{
    int i, n = 0;
    for (i = 0; s && i < s->n; i++) {
        npf_scope_ent *g = &s->g[i];
        if (g->ncan >= 0 || strcmp(g->res, to->res) != 0)
            continue;
        memcpy(g->can, to->can, sizeof g->can);
        g->ncan = to->ncan;
        n++;
    }
    return n;
}

int npf_scope_names(const npf_scope *s, const char *res)
{
    int i;
    for (i = 0; s && i < s->n; i++)
        if (strcmp(s->g[i].res, res) == 0)
            return 1;
    return 0;
}

int npf_scope_drop(npf_scope *s, const char *res)
{
    int i, k = 0;
    for (i = 0; s && i < s->n; i++)
        if (strcmp(s->g[i].res, res) != 0)
            s->g[k++] = s->g[i];
    if (!s)
        return 0;
    i = s->n - k;
    s->n = k;                               /* (0: nothing, never NULL's every resource) */
    return i;
}

static int has_cap(const char (*caps)[NPF_RES_CAP_LEN + 1], int n, const char *c)
{
    int i;
    for (i = 0; i < n; i++)
        if (strcmp(caps[i], c) == 0)
            return 1;
    return 0;
}

int npf_scope_check(npf_scope *s, const npf_res *r, int n, char *err, size_t errcap)
{
    int i, k;
    for (i = 0; s && i < s->n; i++) {
        npf_scope_ent *g = &s->g[i];
        const npf_res *x = npf_res_find(r, n, g->res);
        if (!x || x->admin) {
            snprintf(err, errcap, "%s: %s", g->res, x ? "for admins only" : "no such resource");
            return -1;
        }
        for (k = 0; k < i; k++)
            if (strcmp(s->g[k].res, g->res) == 0) {
                snprintf(err, errcap, "%s: twice in the scope", g->res);
                return -1;
            }
        if (g->ncan >= 0 && strcmp(x->type, "app") != 0 && !x->ncaps) {
            snprintf(err, errcap, "%s: capabilities are an app's, or of a tcp service that has them", g->res);
            return -1;
        }
        for (k = 0; k < g->ncan; k++)
            if (!has_cap(x->caps, x->ncaps, g->can[k])) {
                snprintf(err, errcap, "%s: no capability %s", g->res, g->can[k]);
                return -1;
            }
        snprintf(g->svc, sizeof g->svc, "%s", strcmp(x->type, "app") == 0 ? x->svc : "");
    }
    return 0;
}

void npf_scope_json(npf_out *o, const npf_scope *s, int stored)
{
    int i, k;
    if (!s)
        return;
    npf_out_jarr(o);
    for (i = 0; i < s->n; i++) {
        const npf_scope_ent *g = &s->g[i];
        if (g->ncan < 0 && !(stored && g->svc[0])) {
            npf_out_jstr(o, g->res);
            continue;
        }
        npf_out_jobj(o);
        npf_out_kstr(o, "res", g->res);
        if (stored && g->svc[0])
            npf_out_kstr(o, "svc", g->svc);
        if (g->ncan >= 0) {
            npf_out_jkey(o, "can");
            npf_out_jarr(o);
            for (k = 0; k < g->ncan; k++)
                npf_out_jstr(o, g->can[k]);
            npf_out_jend(o);
        }
        npf_out_jend(o);
    }
    npf_out_jend(o);
}

int npf_scope_copy(npf_scope **out, const npf_scope *s)
{
    *out = NULL;
    if (!s)
        return 0;
    if (!(*out = scope_new(s->n)))
        return -1;
    memcpy((*out)->g, s->g, (size_t)s->n * sizeof s->g[0]);
    return 0;
}

static npf_scope_ent *item_of(const npf_scope *s, const npf_scope_ent *g)
{
    int i;
    for (i = 0; i < s->n; i++)
        if (strcmp(s->g[i].res, g->res) == 0 && strcmp(s->g[i].svc, g->svc) == 0)
            return (npf_scope_ent *)&s->g[i];
    return NULL;
}

int npf_scope_merge(npf_scope **into, const npf_scope *add)
{
    npf_scope *s;
    int i, k, m;
    if (!*into)
        return 0;                           /* every resource already */
    if (!add) {
        free(*into);
        *into = NULL;
        return 0;
    }
    if (!(s = scope_new((*into)->n + add->n)))
        return -2;
    memcpy(s->g, (*into)->g, (size_t)(*into)->n * sizeof s->g[0]);
    for (i = 0, m = (*into)->n; i < add->n; i++) {
        const npf_scope_ent *a = &add->g[i];
        npf_scope_ent *g = item_of(s, a);
        if (!g) {
            s->g[m++] = *a;
            continue;
        }
        if (a->ncan < 0 || g->ncan < 0)
            g->ncan = -1;
        for (k = 0; k < a->ncan && g->ncan >= 0; k++)
            if (!has_cap(g->can, g->ncan, a->can[k]) && g->ncan < NPF_RES_CAPS_MAX)
                strcpy(g->can[g->ncan++], a->can[k]);
    }
    if (m > NPF_SCOPE_MAX) {
        free(s);
        return -1;
    }
    s->n = m;
    free(*into);
    *into = s;
    return 0;
}

int npf_scope_within(const npf_scope *s, const npf_scope *of)
{
    int i, k;
    if (!of || !s)
        return !of;
    for (i = 0; i < s->n; i++) {
        const npf_scope_ent *a = &s->g[i], *g = item_of(of, a);
        if (!g || (a->ncan < 0 && g->ncan >= 0))
            return 0;
        for (k = 0; g->ncan >= 0 && k < a->ncan; k++)
            if (!has_cap(g->can, g->ncan, a->can[k]))
                return 0;
    }
    return 1;
}

const npf_scope_ent *npf_scope_find(const npf_scope *s, const npf_res *r)
{
    const char *svc = strcmp(r->type, "app") == 0 ? r->svc : "";
    int i;
    for (i = 0; s && i < s->n; i++)
        if (strcmp(s->g[i].res, r->name) == 0 && strcmp(s->g[i].svc, svc) == 0)
            return &s->g[i];
    return NULL;
}

/* the line of resource name (l bytes) in set, or NULL */
static const char *line_of(const char *set, const char *name, size_t l)
{
    const char *p;
    for (p = set; p && *p; p = strchr(p, '\n') ? strchr(p, '\n') + 1 : NULL)
        if (strncmp(p, name, l) == 0 && (p[l] == ' ' || p[l] == '\n'))
            return p;
    return NULL;
}

/* the word w (l bytes) among the words after the name on line p */
static int word_on(const char *p, const char *w, size_t l)
{
    const char *e = strchr(p, '\n');
    for (p = strchr(p, ' '); p && p < e; p = strchr(p + 1, ' '))
        if (strncmp(p + 1, w, l) == 0 && (p[1 + l] == ' ' || p[1 + l] == '\n'))
            return 1;
    return 0;
}

int npf_scope_covers(const char *now, const char *old)
{
    const char *p, *e, *w, *line;
    for (p = old; p && *p; p = e + 1) {
        if (!(e = strchr(p, '\n')))
            return 0;
        w = p + strcspn(p, " \n");
        if (!(line = line_of(now, p, (size_t)(w - p))))
            return 0;
        while (*w == ' ') {
            const char *x = w + 1;
            w = x + strcspn(x, " \n");
            if (!word_on(line, x, (size_t)(w - x)))
                return 0;
        }
    }
    return 1;
}
