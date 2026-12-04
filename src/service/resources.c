/* Published resources (resources.h). */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "npf.h"
#include "npf/resources.h"
#include "npf/text.h"

/* HOST:PORT with HOST an IPv4 address, [IPv6] or localhost: the address
 * part (brackets off) in host, the port in *port; 0 or -1 */
static int split_target(const char *t, char *host, size_t cap, int *port)
{
    uint8_t a[16];
    uint16_t p;
    if (npf_hostport(t, host, cap, &p) < 0 || !p)
        return -1;
    *port = p;
    if (t[0] == '[')
        return inet_pton(AF_INET6, host, a) == 1 ? 0 : -1;
    return strcmp(host, "localhost") == 0 || inet_pton(AF_INET, host, a) == 1 ? 0 : -1;
}

/* one service: tcp, or a udp resource of one HOST:PORT (a udp resource may
 * also be "*" or networks with ports, like net: data-channel.md 15) */
int npf_res_is_service(const npf_res *r)
{
    char host[64];
    int port;
    if (strcmp(r->type, "tcp") == 0)
        return 1;
    return strcmp(r->type, "udp") == 0 && split_target(r->target, host, sizeof host, &port) == 0;
}

/* Both sides read as the policy reads a destination (npf_policy_addr: a
 * v4-mapped address is IPv4, 0.0.0.0 the host itself): every spelling the
 * policy lets through to the service is the service here too, or its
 * connection would go without the preface and the caller could write one.
 * A target on a loopback address is its port on every loopback address,
 * of either family: a service that listens on more of them than its target
 * names (localhost: 127.0.0.1 and ::1) is reached there through another
 * resource (a net of "lan" covers them all), and must be told the same */
int npf_res_target_is(const npf_res *r, const struct sockaddr *to)
{
    struct sockaddr_storage ts;
    char host[64];
    uint8_t a[16], b[16];
    int port, fa, fb;
    uint16_t pa, pb;
    if (strcmp(r->type, "tcp") != 0 || split_target(r->target, host, sizeof host, &port) < 0
        || npf_policy_addr(to, 1, a, &fa, &pa) < 0 || pa != port)
        return 0;
    if (strcmp(host, "localhost") == 0)
        return npf_policy_loopback(fa, a);
    if (npf_addr_ip(host, (uint16_t)port, &ts) != 0 || npf_policy_addr((const struct sockaddr *)&ts, 1, b, &fb, &pb) != 0)
        return 0;
    if (npf_policy_loopback(fb, b))
        return npf_policy_loopback(fa, a);
    return fa == fb && memcmp(a, b, fa == AF_INET ? 4 : 16) == 0;
}

int npf_res_is_web(const npf_res *r)
{
    return strcmp(r->type, "tcp") == 0 && (strcmp(r->svc, "http") == 0 || strcmp(r->svc, "https") == 0);
}

/* the types: the policy rules their targets become (npf_res_rules, none for
 * app), the targets' forms (a service's, tcp or udp HOST:PORT: split_target's) */
static const struct {
    const char *type, *form;
    int (*add)(npf_policy *p, const char *spec);
} k_types[] = {
    {"tcp", NULL, npf_policy_add},
    {"udp", "HOST:PORT, lan, *, or ADDR[/PREFIX][:PORT[-PORT]]", npf_policy_add_udp},
    {"net", "lan, *, or ADDR[/PREFIX][:PORT[-PORT]]", npf_policy_add},
    {"socks", "lan, *, or ADDR[/PREFIX][:PORT[-PORT]]", npf_policy_add},
    {"reverse", "[lan:]* or [lan:]PORT[-PORT] (1024 to 65535)", npf_policy_add_reverse},
    {"app", NULL, NULL},
};
#define NTYPES ((int)(sizeof k_types / sizeof k_types[0]))

static int type_of(const npf_res *r)
{
    int k;
    for (k = 0; k < NTYPES && strcmp(r->type, k_types[k].type) != 0; k++)
        ;
    return k < NTYPES ? k : -1;
}

static int is_app(const npf_res *r)
{
    return strcmp(r->type, "app") == 0;
}

int npf_res_word(const char *s, size_t max, const char *more)
{
    const char *p;
    for (p = s; *p; p++)
        if (!((*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9') || strchr(more, *p)))
            return 0;
    return p > s && (size_t)(p - s) <= max;
}

/* a short service name (1 to 15 of a-z 0-9 -), or for an app a namespaced
 * one: a reverse domain and a name, 3 segments or more of 1 to 63 of a-z
 * 0-9 - _, 63 bytes at most (data-channel.md 7.2) */
static int svc_ok(const char *s, int app)
{
    char seg[NPF_RES_SVC_MAX + 1];
    const char *p = s, *dot;
    int n = 0;
    if (!strchr(s, '.'))
        return npf_res_word(s, 15, "-");
    if (!app || strlen(s) > NPF_RES_SVC_MAX)
        return 0;
    for (; p; p = dot ? dot + 1 : NULL, n++) {
        dot = strchr(p, '.');
        snprintf(seg, sizeof seg, "%.*s", dot ? (int)(dot - p) : (int)strlen(p), p);
        if (!npf_res_word(seg, 63, "-_"))
            return 0;
    }
    return n >= 3;
}

/* "SVC/N": the resource's service and a version number */
static int proto_ok(const char *s, const char *svc)
{
    size_t l = strlen(svc);
    long v;
    return strncmp(s, svc, l) == 0 && s[l] == '/' && npf_text_dec(s + l + 1, 0, 999999999, &v) == 0;
}

/* text others are shown, as npf_text_display leaves it */
static void clean(char *s, size_t max)
{
    if (npf_text_display(s, max) < 0)
        s[0] = 0;                           /* not UTF-8: none */
}

int npf_res_check(npf_res *r, char *err, size_t errcap)
{
    char host[64];
    int i, port, k = type_of(r), app = is_app(r);
    npf_policy t;
    npf_out o = {.max = NPF_RES_JSON1_MAX + 1};
    clean(r->title, NPF_RES_TITLE_MAX);
    clean(r->desc, NPF_RES_DESC_MAX);
    if (!npf_res_word(r->name, NPF_RES_NAME_MAX, "-_.")) {
        snprintf(err, errcap, "%s: a name is 1 to %d of a-z, 0-9, -, _ and . (the title is what people see)",
                 r->name, NPF_RES_NAME_MAX);
        return -1;
    }
    if (k < 0) {
        snprintf(err, errcap, "%s: the type is tcp, udp, net, socks, reverse or app (a web page: tcp/http)", r->name);
        return -1;
    }
    memset(&t, 0, sizeof t);
    if (app) {
        if (r->target[0] || !r->svc[0]) {
            snprintf(err, errcap, "%s: an app has a service (app/SERVICE) and no target", r->name);
            return -1;
        }
    } else if (npf_res_is_service(r)) {
        if (split_target(r->target, host, sizeof host, &port) < 0) {
            snprintf(err, errcap, "%s: a %s target is HOST:PORT, HOST an IP address ([v6]) or localhost", r->name,
                     r->type);
            return -1;
        }
    } else if (k_types[k].add(&t, r->target) < 0) {
        snprintf(err, errcap, "%s: a %s target is %s", r->name, r->type, k_types[k].form);
        return -1;
    }
    if (r->path[0] && (r->path[0] != '/' || strpbrk(r->path, " \"<>\\") || !npf_text_plain(r->path))) {
        snprintf(err, errcap, "%s: the path starts with / (no spaces)", r->name);
        return -1;
    }
    if (r->svc[0] && !svc_ok(r->svc, app)) {
        snprintf(err, errcap, "%s: a service is 1 to 15 of a-z, 0-9 and - (an app's may be namespaced: com.acme.printer)",
                 r->name);
        return -1;
    }
    if (r->svc[0] && !app && !npf_res_is_service(r)) {
        snprintf(err, errcap, "%s: a service (TYPE/SERVICE) is for tcp, udp of one HOST:PORT and app", r->name);
        return -1;
    }
    if (r->path[0] && !npf_res_is_web(r)) {
        snprintf(err, errcap, "%s: a path is for web pages (tcp/http, tcp/https)", r->name);
        return -1;
    }
    if (!app && r->nproto) {
        snprintf(err, errcap, "%s: versions are an app's", r->name);
        return -1;
    }
    /* a tcp service's: it is told them with each connection (npf_preface) */
    if (!app && strcmp(r->type, "tcp") != 0 && (r->ncaps || r->can)) {
        snprintf(err, errcap, "%s: capabilities are an app's or a tcp service's", r->name);
        return -1;
    }
    for (i = 0; i < r->nproto; i++)
        if (!proto_ok(r->proto[i], r->svc)) {
            snprintf(err, errcap, "%s: a version is %s/NUMBER", r->name, r->svc);
            return -1;
        }
    for (i = 0; i < r->ncaps; i++)
        if (!npf_res_word(r->caps[i], NPF_RES_CAP_LEN, "-")) {
            snprintf(err, errcap, "%s: a capability is 1 to %d of a-z, 0-9 and -", r->name, NPF_RES_CAP_LEN);
            return -1;
        }
    npf_res_json1(&o, r);
    i = o.failed;
    npf_out_free(&o);
    if (i) {
        snprintf(err, errcap, "%s: over %d bytes as JSON", r->name, NPF_RES_JSON1_MAX);
        return -1;
    }
    return 0;
}

/* text of a line, cleaned, into dst: 0, or -1 when longer than cap - 1 */
static int line_text(char *dst, size_t cap, char *src)
{
    clean(src, strlen(src));
    if (strlen(src) >= cap)
        return -1;
    strcpy(dst, src);
    return 0;
}

int npf_res_from_line(npf_res *r, const char *line, char *err, size_t errcap)
{
    static const char form[] = "resource = [admin:]TYPE[/SERVICE] TARGET NAME [TITLE] [| DESCRIPTION]";
    char buf[600], *p, *bar, *tok, *save, *slash;
    memset(r, 0, sizeof *r);
    r->up = 1;
    if (strlen(line) >= sizeof buf) {
        snprintf(err, errcap, "resource: too long");
        return -1;
    }
    strcpy(buf, line);
    if ((bar = strchr(buf, '|')) && (*bar = 0, line_text(r->desc, sizeof r->desc, bar + 1) < 0)) {
        snprintf(err, errcap, "resource: a description of up to %d bytes", NPF_RES_DESC_MAX);
        return -1;
    }
    if ((tok = strtok_r(buf, " \t", &save)) && strncmp(tok, "admin:", 6) == 0) {
        r->admin = 1;
        tok += 6;
    }
    if (tok && (slash = strchr(tok, '/'))) {     /* tcp/rdp */
        *slash = 0;
        if (!slash[1] || strlen(slash + 1) >= sizeof r->svc) {
            snprintf(err, errcap, "resource: TYPE/SERVICE, the service 1 to %d characters", NPF_RES_SVC_MAX);
            return -1;
        }
        strcpy(r->svc, slash + 1);
    }
    if (!tok || strlen(tok) >= sizeof r->type) {
        snprintf(err, errcap, "%s", form);
        return -1;
    }
    strcpy(r->type, tok);
    if (!is_app(r)) {                       /* an app has no target */
        if (!(tok = strtok_r(NULL, " \t", &save))) {
            snprintf(err, errcap, "%s", form);
            return -1;
        }
        if (npf_res_is_web(r) && (slash = strchr(tok, '/'))) {
            snprintf(r->path, sizeof r->path, "%s", slash);
            *slash = 0;
        }
        snprintf(r->target, sizeof r->target, "%s", tok);
    }
    if (!(tok = strtok_r(NULL, " \t", &save)) || strlen(tok) >= sizeof r->name) {
        snprintf(err, errcap, "%s: the name", form);
        return -1;
    }
    strcpy(r->name, tok);
    if ((p = strtok_r(NULL, "", &save)) && line_text(r->title, sizeof r->title, p) < 0) {   /* the rest */
        snprintf(err, errcap, "resource: a title of up to %d bytes", NPF_RES_TITLE_MAX);
        return -1;
    }
    r->fixed = 1;
    return npf_res_check(r, err, errcap);
}

/* the array of strings at key into out (max of cap bytes each): their
 * number (0 for none), or -1 */
static int str_list(const npf_json *j, int e, const char *key, char *out, int max, size_t cap)
{
    int a = npf_json_get(j, e, key), i;
    if (a < 0)
        return 0;
    if (j->tok[a].type != NPF_JT_ARRAY || j->tok[a].size > max)
        return -1;
    for (i = 0; i < j->tok[a].size; i++)
        if (npf_json_str(j, npf_json_item(j, a, i), out + (size_t)i * cap, cap) <= 0)
            return -1;
    return i;
}

int npf_res_obj(const npf_json *j, int e, npf_res *r, char *err, size_t errcap)
{
    char access[8] = "all";
    memset(r, 0, sizeof *r);
    r->up = 1;
    if (e < 0 || j->tok[e].type != NPF_JT_OBJECT || npf_json_get_str(j, e, "name", r->name, sizeof r->name) <= 0) {
        snprintf(err, errcap, "a resource needs a name");
        return -1;
    }
    if (npf_json_get(j, e, "type") < 0)
        strcpy(r->type, "tcp");
    else if (npf_json_get_str(j, e, "type", r->type, sizeof r->type) <= 0) {
        snprintf(err, errcap, "%s: the type is tcp, udp, net, socks, reverse or app (a web page: tcp/http)", r->name);
        return -1;
    }
    if ((npf_json_get(j, e, "target") >= 0 && npf_json_get_str(j, e, "target", r->target, sizeof r->target) < 0)
        || (npf_json_get(j, e, "title") >= 0 && npf_json_get_str(j, e, "title", r->title, sizeof r->title) < 0)
        || (npf_json_get(j, e, "desc") >= 0 && npf_json_get_str(j, e, "desc", r->desc, sizeof r->desc) < 0)
        || (npf_json_get(j, e, "path") >= 0 && npf_json_get_str(j, e, "path", r->path, sizeof r->path) < 0)
        || (npf_json_get(j, e, "svc") >= 0 && npf_json_get_str(j, e, "svc", r->svc, sizeof r->svc) <= 0)) {
        snprintf(err, errcap, "%s: a target of up to 63 bytes, a title of up to %d, a description of up to %d, "
                 "a path of up to %d, a service of up to %d", r->name, NPF_RES_TITLE_MAX, NPF_RES_DESC_MAX,
                 NPF_RES_PATH_MAX, NPF_RES_SVC_MAX);
        return -1;
    }
    if (!is_app(r) && !r->target[0]) {
        snprintf(err, errcap, "%s: a %s resource needs a target", r->name, r->type);
        return -1;
    }
    if ((npf_json_get(j, e, "access") >= 0 && npf_json_get_str(j, e, "access", access, sizeof access) < 0)
        || (strcmp(access, "all") != 0 && strcmp(access, "admin") != 0)
        || (npf_json_get(j, e, "up") >= 0 && npf_json_bool(j, npf_json_get(j, e, "up"), &r->up) < 0)
        || (npf_json_get(j, e, "off") >= 0 && npf_json_bool(j, npf_json_get(j, e, "off"), &r->off) < 0)
        || (r->nproto = str_list(j, e, "proto", r->proto[0], NPF_RES_PROTO_MAX, sizeof r->proto[0])) < 0
        || (r->ncaps = str_list(j, e, (r->can = npf_json_get(j, e, "can") >= 0) ? "can" : "caps", r->caps[0],
                                NPF_RES_CAPS_MAX, sizeof r->caps[0])) < 0) {
        snprintf(err, errcap, "%s: access all or admin, up and off true or false, up to %d versions and %d capabilities",
                 r->name, NPF_RES_PROTO_MAX, NPF_RES_CAPS_MAX);
        return -1;
    }
    r->admin = strcmp(access, "admin") == 0;
    return npf_res_check(r, err, errcap);
}

int npf_res_parse(const npf_json *j, int arr, npf_res *out, int max, char *err, size_t errcap)
{
    int i, k;
    if (arr < 0 || j->tok[arr].type != NPF_JT_ARRAY) {
        snprintf(err, errcap, "not a list of resources");
        return -1;
    }
    if (j->tok[arr].size > max) {
        snprintf(err, errcap, "at most %d resources", max);
        return -1;
    }
    for (i = 0; i < j->tok[arr].size; i++) {
        int e = npf_json_item(j, arr, i);
        if (npf_res_obj(j, e, &out[i], err, errcap) < 0)
            return -1;
        npf_json_bool(j, npf_json_get(j, e, "fixed"), &out[i].fixed);   /* a peer's npf.conf's: shown so */
        for (k = 0; k < i; k++)
            if (strcmp(out[k].name, out[i].name) == 0) {
                snprintf(err, errcap, "%s: two resources of that name", out[i].name);
                return -1;
            }
    }
    return i;
}

int npf_res_text(const char *json, npf_res **out, char *err, size_t errcap)
{
    npf_jtok *tok = malloc(NPF_RES_JSON_TOK * sizeof *tok);
    npf_res *r = malloc(NPF_RES_MAX * sizeof *r);
    npf_json j;
    int m = NPF_ENOMEM;
    err[0] = 0;
    if (tok && r && (npf_json_parse(&j, json, strlen(json), tok, NPF_RES_JSON_TOK) < 0
                     || (m = npf_res_parse(&j, 0, r, NPF_RES_MAX, err, errcap)) < 0))
        m = NPF_EFAIL;
    free(tok);
    if (m < 0) {
        free(r);
        r = NULL;
        if (!err[0])
            snprintf(err, errcap, "%s", m == NPF_ENOMEM ? "no memory" : "not valid JSON");
    }
    *out = r;
    return m;
}

const npf_res *npf_res_find(const npf_res *r, int n, const char *name)
{
    int i;
    for (i = 0; i < n; i++)
        if (strcmp(r[i].name, name) == 0)
            return &r[i];
    return NULL;
}

static void kv(npf_out *o, const char *k, const char *v)
{
    if (v[0])
        npf_out_kstr(o, k, v);
}

/* the n strings of v as the array k (none: nothing), or as items (k NULL) */
static void klist(npf_out *o, const char *k, const char *v, int n, size_t cap)
{
    int i;
    if (!n)
        return;
    if (k) {
        npf_out_jkey(o, k);
        npf_out_jarr(o);
    }
    for (i = 0; i < n; i++)
        npf_out_jstr(o, v + (size_t)i * cap);
    if (k)
        npf_out_jend(o);
}

void npf_res_json1(npf_out *o, const npf_res *r)
{
    npf_out_jobj(o);
    npf_out_kstr(o, "name", r->name);
    kv(o, "title", r->title);
    kv(o, "target", r->target);
    npf_out_kstr(o, "type", r->type);
    kv(o, "svc", r->svc);
    kv(o, "desc", r->desc);
    kv(o, "path", r->path);
    if (r->admin)
        npf_out_kstr(o, "access", "admin");
    klist(o, "proto", r->proto[0], r->nproto, sizeof r->proto[0]);
    if (is_app(r))
        npf_out_kbool(o, "up", r->up);
    if (r->can) {                           /* a member's: what it was given, [] too */
        npf_out_jkey(o, "can");
        npf_out_jarr(o);
        klist(o, NULL, r->caps[0], r->ncaps, sizeof r->caps[0]);
        npf_out_jend(o);
    } else {
        klist(o, "caps", r->caps[0], r->ncaps, sizeof r->caps[0]);
    }
    if (r->fixed)
        npf_out_kbool(o, "fixed", 1);
    if (r->off)
        npf_out_kbool(o, "off", 1);
    npf_out_jend(o);
}

void npf_res_json(npf_out *o, const npf_res *r, int n)
{
    int i;
    npf_out_jarr(o);
    for (i = 0; i < n; i++)
        npf_res_json1(o, &r[i]);
    npf_out_jend(o);
}

int npf_res_rules(npf_policy *p, const npf_res *r, int n)
{
    npf_policy q = *p;                      /* made apart (what "lan" stands for kept): p whole or untouched */
    char host[64], spec[96];
    int i, k, port = 0;
    npf_policy_clear(&q);
    for (i = 0; i < n; i++) {
        const char *t = r[i].target;
        if ((k = type_of(&r[i])) < 0)
            return -1;
        if (!k_types[k].add || r[i].off)
            continue;                       /* app: no target; paused: none now */
        /* a service's target (IPv4:PORT, [IPv6]:PORT) is a rule as it is
         * (checked again: never "*", "lan" or a network); localhost stands
         * for both loopback addresses */
        if (npf_res_is_service(&r[i]) && split_target(t, host, sizeof host, &port) < 0)
            return -1;
        if (npf_res_is_service(&r[i]) && strcmp(host, "localhost") == 0) {
            snprintf(spec, sizeof spec, "127.0.0.1:%d", port);
            if (k_types[k].add(&q, spec) < 0)
                return -1;
            snprintf(spec, sizeof spec, "[::1]:%d", port);
            t = spec;
        }
        if (k_types[k].add(&q, t) < 0)
            return -1;
    }
    *p = q;
    return 0;
}

/* one rule as a part of npf_res_target_word's word */
static void rule_word(npf_out *o, char tag, const npf_policy_rule *r)
{
    int i;
    npf_out_printf(o, ",%c", tag);
    for (i = 0; i < (r->family == AF_INET ? 4 : 16); i++)
        npf_out_printf(o, "%02x", r->addr[i]);
    npf_out_printf(o, "/%d:%u-%u", r->prefix, r->port_lo, r->port_hi);
}

void npf_res_target_word(npf_out *o, const npf_res *r)
{
    npf_policy q;
    int i;
    memset(&q, 0, sizeof q);
    npf_out_printf(o, "=%s", r->type);
    if (npf_res_rules(&q, r, 1) < 0) {      /* (never: the list made the node's policy) */
        npf_out_printf(o, ",?%s", r->target);
        return;
    }
    npf_out_printf(o, "%s%s%s%s", q.any ? ",*" : "", q.lan ? ",lan" : "", q.udp_any ? ",u*" : "", q.udp_lan ? ",ulan" : "");
    for (i = 0; i < q.nrules; i++)
        rule_word(o, 't', &q.rules[i]);
    for (i = 0; i < q.nudp; i++)
        rule_word(o, 'u', &q.udp[i]);
    for (i = 0; i < q.nrev; i++)
        npf_out_printf(o, ",r%s%u-%u", q.rev[i].lan ? "lan:" : "", q.rev[i].lo, q.rev[i].hi);
}

char *npf_res_normalize(const char *json, size_t len)
{
    npf_jtok *tok = malloc(NPF_RES_JSON_TOK * sizeof *tok);
    npf_res *r = malloc(NPF_RES_MAX * sizeof *r);
    npf_json j;
    npf_out o = {0};
    char err[160], *out = NULL;
    int n, e = ENOMEM;
    if (tok && r) {
        e = EINVAL;
        if (npf_json_parse(&j, json, len, tok, NPF_RES_JSON_TOK) == 0
            && (n = npf_res_parse(&j, 0, r, NPF_RES_MAX, err, sizeof err)) >= 0) {
            npf_res_json(&o, r, n);
            e = ENOMEM;
            if (!o.failed)
                out = o.p;                  /* the buffer, NUL-terminated, is the caller's now */
        }
    }
    if (!out) {
        npf_out_free(&o);
        errno = e;
    }
    free(tok);
    free(r);
    return out;
}
