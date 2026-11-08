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
    char caps[NPF_RES_CAPS_MAX][NPF_RES_CAP_LEN + 1];      /* app: capabilities */
    int  nproto, ncaps;
    int  up;                        /* app: its application runs (the JSON's "up", default 1) */
    int  admin;                     /* access "admin": admins' sessions only (security.md 8.6) */
    int  fixed;                     /* from a "resource" line of the configuration: not changed at run time */
    int  persist;                   /* kept in local.json (NPF_PERSIST); never in the JSON */
} npf_res;

struct npf;
struct npf_call;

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
/* A list checked and written again in the form local.json and the
 * "resources" event keep: malloc'd JSON text (free), or NULL with errno
 * EINVAL (not a valid list) or ENOMEM. */
char *npf_res_normalize(const char *json, size_t len);

/* May session c (one this node accepted) use this node's resource name, and
 * with which capabilities (security.md 8.6): 0 with *out (if not NULL) a
 * copy of the resource as c gets it, its caps those c was granted;
 * NPF_ENOENT: no such resource; NPF_EUNAVAIL: not for c. Admins' sessions
 * and those of no role (an account's grant, a direct or hosted client's)
 * get every resource with all its caps; members' (security.md 8.6) all but
 * those of access admin. The one place that decides it: the "resources"
 * event to c, its sublinks' and UDP targets and -R ports (its policy,
 * publish.c) all ask here. Implemented in src/api/publish.c. */
int  npf_res_access(struct npf *n, struct npf_call *c, const char *name, npf_res *out);

#endif
