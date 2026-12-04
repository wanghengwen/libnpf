/* Published resources: what a node lets the peers that connect to it reach on
 * its side (data-channel.md 7, security.md D22). A target no resource covers
 * is refused. Types:
 *   tcp       one service, HOST:PORT (an IP address, [v6] or localhost)
 *   udp       HOST:PORT, "lan" (as net's), "*" or ADDR[/PREFIX][:PORT[-PORT]]:
 *             the only type that lets UDP through
 *   net       "lan" (this host's addresses and its attached private
 *             networks), "*" or ADDR[/PREFIX][:PORT[-PORT]]; TCP only
 *   socks     the same, meant for a SOCKS5 proxy (-D); "*" is an exit node
 *   reverse   ports a caller may have this node listen on for -R: "*"
 *             (1024-65535), PORT or PORT-PORT, on loopback only; "lan:"
 *             before it: on every address
 *   app       a service an application here provides (svc: its service
 *             type, required), no target: only a permission (data-channel.md 14)
 * The name is an id (a-z 0-9 - _ ., the key permissions use); the title,
 * shown instead, is free text. A tcp resource, or a udp one of one
 * HOST:PORT, may name its service (svc: http, https, rdp, ssh, ...) for the
 * program that opens it; a web page (tcp/http, tcp/https) may give the page
 * to open (path). access admin: admins' sessions only (security.md 8.6). The
 * node enforces only the target. A node's list comes from npf.conf's
 * "resource" lines (fixed) and local.json; callers get it in each session
 * (event "resources"). Internal to libnpf; in include/npf because npf's
 * modules (cli_basic.c, apps.c) and app (files_main.c) read and check
 * resource lists. */
#ifndef NPF_RESOURCES_H
#define NPF_RESOURCES_H

#include <stddef.h>

#include "npf/json.h"
#include "npf/tunnel.h"

#define NPF_RES_MAX       32
#define NPF_RES_NAME_MAX  64        /* an id: a-z 0-9 - _ . */
#define NPF_RES_TITLE_MAX 64        /* bytes of UTF-8 */
#define NPF_RES_DESC_MAX  256
#define NPF_RES_PATH_MAX  128
#define NPF_RES_SVC_MAX   63        /* a short name 15; an app's namespaced one (com.acme.printer) 63 */
#define NPF_RES_PROTO_MAX 4         /* an app's protocol versions, "SVC/N" */
#define NPF_RES_PROTO_LEN 80
#define NPF_RES_CAPS_MAX  16        /* an app's capabilities, a-z 0-9 - */
#define NPF_RES_CAP_LEN   15
#define NPF_RES_JSON1_MAX 4096      /* one resource as JSON (NPF_EINVAL) */
#define NPF_RES_LIST_MAX  32768     /* the whole list as JSON, one control message (NPF_ETOOBIG) */
/* npf_jtok entries enough to parse a list of NPF_RES_MAX resources */
#define NPF_RES_JSON_TOK (4 + NPF_RES_MAX * 64)

typedef struct npf_res {
    char name[NPF_RES_NAME_MAX + 1];
    char title[NPF_RES_TITLE_MAX + 1]; /* shown instead of the name, "" none (npf_text_display's) */
    char target[64];                /* as the type takes it (above); "" for app */
    char type[8];                   /* "tcp", "udp", "net", "socks", "reverse" or "app" */
    char svc[NPF_RES_SVC_MAX + 1];  /* the service ("http", "rdp", an app's "rustdesk"), "" none */
    char desc[NPF_RES_DESC_MAX + 1];
    char path[NPF_RES_PATH_MAX + 1]; /* a web page (tcp/http, tcp/https): the page to open, "" for "/" */
    char proto[NPF_RES_PROTO_MAX][NPF_RES_PROTO_LEN + 1];  /* app: versions, preferred first */
    char caps[NPF_RES_CAPS_MAX][NPF_RES_CAP_LEN + 1];      /* app, tcp: capabilities */
    int  nproto, ncaps;
    int  up;                        /* app: its application runs (the JSON's "up", default 1) */
    int  admin;                     /* access "admin": admins' sessions only (security.md 8.6) */
    int  can;                       /* caps are what a member was granted, the JSON's "can" (data-channel.md 7.2) */
    int  fixed;                     /* from a "resource" line of the configuration: not changed at run time */
    int  off;                       /* paused (the JSON's "off"): nobody reaches it, admins neither, no
                                       caller sees it; kept as it is */
    int  persist;                   /* kept in local.json (NPF_PERSIST); never in the JSON */
} npf_res;

struct npf;
struct npf_call;

/* 1 when s is 1 to max bytes of a-z, 0-9 and the bytes of more: the form
 * of a resource's name, service and capabilities, a scope's too. */
int  npf_res_word(const char *s, size_t max, const char *more);
/* 1 for one service: tcp, or udp of one HOST:PORT. */
int  npf_res_is_service(const npf_res *r);
/* 1 for a web page: tcp/http or tcp/https. */
int  npf_res_is_web(const npf_res *r);
/* Parses and checks a "resource" line, [admin:]TYPE[/SVC] TARGET NAME
 * [TITLE] [| DESCRIPTION], no TARGET for app (a web page's target may carry
 * the page: tcp/http 127.0.0.1:80/admin); the result is fixed. 0, or -1
 * with err. */
int  npf_res_from_line(npf_res *r, const char *line, char *err, size_t errcap);

/* Cleans the title and description (npf_text_display: text others wrote),
 * then 0 when every field of r is valid and its JSON fits
 * NPF_RES_JSON1_MAX, else -1 with the reason in err. */
int  npf_res_check(npf_res *r, char *err, size_t errcap);
/* Reads the JSON object at token e into r, checked, type "tcp" when
 * missing; "fixed" is not read. 0, or -1 with err. */
int  npf_res_obj(const npf_json *j, int e, npf_res *r, char *err, size_t errcap);
/* Reads the JSON array at token arr into out (each as npf_res_obj, names
 * unique; "fixed" kept: a peer's list says which are its npf.conf's). The
 * count, or -1 with err (also for more than max). */
int  npf_res_parse(const npf_json *j, int arr, npf_res *out, int max, char *err, size_t errcap);
/* The list in JSON text json, as npf_res_parse, into *out (malloc'd,
 * NPF_RES_MAX of them: free; NULL on failure). The count, or NPF_ENOMEM /
 * NPF_EFAIL with err. */
int  npf_res_text(const char *json, npf_res **out, char *err, size_t errcap);
/* The one of that name among r[0..n), or NULL. */
const npf_res *npf_res_find(const npf_res *r, int n, const char *name);
/* Writes one resource as a JSON object, n as an array (fixed ones with "fixed": true). */
void npf_res_json1(npf_out *o, const npf_res *r);
void npf_res_json(npf_out *o, const npf_res *r, int n);
/* Makes p allow what the resources cover, and nothing else; localhost
 * stands for 127.0.0.1 and ::1. 0, or -1 when one does not fit (p unchanged). */
int  npf_res_rules(npf_policy *p, const npf_res *r, int n);
/* r's type and target as one word (no space) into o: the target as the
 * policy reads it (the rules npf_res_rules makes of r alone), so two
 * spellings of one target are one word and any other target another. Never
 * a capability's spelling (it starts with '='). For the usable set of a
 * session (npf_scope_covers): a resource that now leads elsewhere is not
 * the one the session was given. */
void npf_res_target_word(npf_out *o, const npf_res *r);
/* A list checked and written again in the form local.json and the
 * "resources" event keep: malloc'd JSON text (free), or NULL with errno
 * EINVAL (not a valid list) or ENOMEM. */
char *npf_res_normalize(const char *json, size_t len);

/* ---- scopes: what a member may use (security.md 8.6 "资源范围") ---- */

#define NPF_SCOPE_MAX 32            /* items of a scope */

/* one item: a resource by name, an app's also by the svc it had when given
 * (another application taking the name inherits nothing); the
 * capabilities given */
typedef struct npf_scope_ent {
    char res[NPF_RES_NAME_MAX + 1];
    char svc[NPF_RES_SVC_MAX + 1];  /* an app's; "" for the other types */
    char can[NPF_RES_CAPS_MAX][NPF_RES_CAP_LEN + 1];
    int  ncan;                      /* -1: every capability (no "can"); 0: the base ones only */
} npf_scope_ent;

/* n items, malloc'd with them (free); a NULL scope is every resource, one
 * of no item (n 0) nothing: what npf_scope_drop leaves of a scope that named
 * one resource, written "res": [] in state.json and read back as nothing */
typedef struct npf_scope {
    int       n;
    npf_scope_ent g[];
} npf_scope;

/* The scope at token arr: 1 to NPF_SCOPE_MAX items, each a resource's name
 * or {"res", "can"} (stored: also "svc", as written to state.json). 0
 * with *out (malloc'd), or -1 with err. */
int  npf_scope_read(const npf_json *j, int arr, int stored, npf_scope **out, char *err, size_t errcap);
/* npf.h's items (struct npf_scope_item, n of them, 0: every resource) the
 * same way: 0 with *out (NULL for none), or -1 with err. */
struct npf_scope_item;
int  npf_scope_items(const struct npf_scope_item *it, int n, npf_scope **out, char *err, size_t errcap);
/* Checks s against the resources r[0..n) when given: each item names one
 * of them, not access admin, a "can" only an app's or of one with caps and among them, no
 * name twice; records each app's svc. 0, or -1 with err. */
int  npf_scope_check(npf_scope *s, const npf_res *r, int n, char *err, size_t errcap);
/* s as a JSON array (stored: with each app item's svc); NULL writes nothing */
void npf_scope_json(npf_out *o, const npf_scope *s, int stored);
/* *out = a copy of s: 0, or -1 (no memory) */
int  npf_scope_copy(npf_scope **out, const npf_scope *s);
/* *into becomes *into and add together (NULL: every resource), items of
 * the same resource joined, their capabilities too: 0; -1 more than
 * NPF_SCOPE_MAX items, -2 no memory (*into unchanged) */
int  npf_scope_merge(npf_scope **into, const npf_scope *add);
/* 1 when s gives nothing that of does not: each item of s one of of's (the
 * resource and its svc), with no capability more */
int  npf_scope_within(const npf_scope *s, const npf_scope *of);
/* The items of s that give the resource of to's name with every capability
 * (no "can") give to's capabilities of it instead; how many did (0: s NULL,
 * none). Nothing else of s changes. */
int  npf_scope_narrow(npf_scope *s, const npf_scope_ent *to);
/* 1 when npf_scope_narrow would change s */
int  npf_scope_whole(const npf_scope *s, const char *res);
/* The items of s that name resource res (by its name alone or with
 * capabilities, an app's whatever its svc) go; how many did (0: s NULL,
 * none). s stays a scope, of no item when they were all it had. */
int  npf_scope_drop(npf_scope *s, const char *res);
/* 1 when npf_scope_drop would change s */
int  npf_scope_names(const npf_scope *s, const char *res);
/* the item of s for resource r (its name and, for an app, its svc), or NULL */
const npf_scope_ent *npf_scope_find(const npf_scope *s, const npf_res *r);
/* The usable set of a session (publish.c keeps one per session): one line
 * "NAME WORD WORD..." per resource, the words its capabilities and what it
 * leads to (npf_res_target_word). 1 when every resource of old is in now
 * with at least its words (nothing taken away, no target changed). */
int  npf_scope_covers(const char *now, const char *old);

/* May session c (one this node accepted) use this node's resource name, and
 * with which capabilities (security.md 8.6): 0 with *out (if not NULL) a
 * copy of the resource as c gets it, its caps those c was granted (a
 * member's: can set); NPF_ENOENT: no such resource; NPF_EUNAVAIL: not for
 * c. Admins' sessions and those of no role (an account's grant, a direct
 * client's) get every resource with all its caps; a hosted client's (a
 * public mapping, security.md 8.4) none at all: it opens its grant's
 * targets and is nobody else here (no list, no service, no capability
 * told to a target); a member's
 * session those of its scope (its record's, joined with the share code's
 * of the session itself: npf_call_grant), never one of access admin, with
 * the item's can among the resource's caps (no can: all of them). The one
 * place that decides it: the "resources" event to c, its sublinks' and UDP
 * targets and -R ports (its policy, publish.c), service requests all ask
 * here. Implemented in src/api/publish.c. */
int  npf_res_access(struct npf *n, struct npf_call *c, const char *name, npf_res *out);

/* ---- what a tcp service with capabilities is told of each connection
 * (data-channel.md 7.3): a PROXY protocol v2 header before the caller's
 * bytes, the session's capabilities in it ---- */

#define NPF_PREFACE_MAX  512        /* a header's bytes at most, ours and one read */
#define NPF_PP2_CAN      0xE0       /* TLV: the capabilities given, a space between ("read write"; "": none) */
#define NPF_PP2_RES      0xE1       /* TLV: the resource's name */
#define NPF_PP2_FROM     0xE2       /* TLV: who (for a log): "owner", "admin ROW NAME", "member ROW NAME"
                                     * (the row's label, else its masked login), "public" */

typedef struct npf_preface {
    char can[NPF_RES_CAPS_MAX * (NPF_RES_CAP_LEN + 1)];
    char res[NPF_RES_NAME_MAX + 1];
    char from[96];
} npf_preface;

/* p as a header into buf: its length, 0 when cap is too small */
size_t npf_preface_write(uint8_t *buf, size_t cap, const npf_preface *p);
/* The first n bytes of a connection: 1 a header, *len bytes long, *out
 * filled (a TLV not there: ""; text cleaned of control bytes); 0 more
 * bytes are needed to tell; -1 not a header (the connection starts with
 * something else); -2 a header that is broken or too long. */
int  npf_preface_read(const uint8_t *b, size_t n, npf_preface *out, size_t *len);
/* 1 when cap is among p's capabilities */
int  npf_preface_can(const npf_preface *p, const char *cap);
/* 1 when r is a tcp service whose target is the address to, both read as
 * the target policy reads a destination (npf_policy_addr); a target on a
 * loopback address (localhost too): its port on any loopback address of
 * either family (npf_policy_loopback) */
struct sockaddr;
int  npf_res_target_is(const npf_res *r, const struct sockaddr *to);

#endif
