/* The node: identity, signed server list, signaling connection, main UDP
 * sockets, NAT profile and calls (sessions) of one npf_t. Internal to libnpf;
 * in include/npf because npf's modules use calls, signaling requests and
 * struct npf_node's members, and the app uses npf_number_parse and
 * npf_direct_genpsk. Every function and hook runs on the node's loop thread. */
#ifndef NPF_NODE_H
#define NPF_NODE_H

#include "npf/log.h"
#include <stdint.h>
#include "npf/sys.h"

#include "npf/cert.h"
#include "npf/crypto.h"
#include "npf/json.h"
#include "npf/loop.h"
#include "npf/natprobe.h"
#include "npf/portmap.h"
#include "npf/sig.h"
#include "npf/testhooks.h"
#include "npf/tunnel.h"

#define NPF_MAX_SERVERS   32
#define NPF_MAX_ROOTS     2
#define NPF_MAX_CANDS     16

/* a server list's expiry, kind and external channels (security.md 7.5) */
#define NPF_SOURCES_MAX 4
typedef struct npf_list_meta {
    int64_t expires;                            /* Unix s, 0 none */
    int     full;                               /* 0: a seed list (from DNS) */
    char    doh[NPF_SOURCES_MAX][256];          /* names with the seed in TXT records */
    int     ndoh;
    char    https[NPF_SOURCES_MAX][256];        /* static files with the full list */
    int     nhttps;
} npf_list_meta;

typedef struct npf_server_entry {
    int      id;
    int      prio, weight;
    char     ws[2][256];
    int      nws;
    struct sockaddr_in udp[2];  /* signaling over UDP (signaling-udp.md 3.6), nudp of them */
    int      nudp;
    uint8_t  dh_pub[32];
    int      fails;
    int64_t  degraded_until;    /* monotonic ms; 3 failures deprioritise it for an hour */
} npf_server_entry;

/* a parsed signaling or tunnel control message: data is the token of its
 * data object in j; j is lent for the callback only */
typedef struct npf_env {
    int64_t         v;
    char            type[32], id[24], reply_to[24], status[16], error[32], message[64];
    int             data;
    const npf_json *j;
} npf_env;

/* an account session's state (device-account.md 0.12, account-slim.md 2):
 * welcome, "account", account_get and the six commits' answers carry it
 * while there is a session */
typedef struct npf_acct_sess {
    int      has;                   /* the fields came */
    uint8_t  lid[16];               /* this login's number */
    uint32_t gen, kgen;             /* the account's generation (kgen 0: no account key yet) */
    int      approved;              /* the platform holds a tcert of this terminal for it */
    uint8_t  tcert[NPF_ACCT_CRED_LEN];
    int      tcert_len;             /* 0: none */
    int      has_areq;              /* approved_req: the record (req) of the approval that gave that tcert */
    uint8_t  approved_req[16];
    int      primary, has_primary;
    uint64_t pseq;                  /* the primary's sequence number: never goes back (absent: 1) */
    uint64_t tv;                    /* the version of the set of approved terminals: never goes back (absent: 0) */
    int      has_seed_key;          /* seed_key: the key of the seed a transfer wrapped for this terminal */
    uint8_t  seed_key[32];
    int      establish;             /* this terminal may set the account key up (primary_init) */
    int64_t  escrow_ver;            /* 0: no escrow */
    uint8_t  eid[16];
} npf_acct_sess;

/* the session fields of an object of welcome's, "account"'s or
 * account_get's data (token d) into s: 0, or -1 (none, or malformed) */
int npf_acct_sess_parse(const npf_json *j, int d, npf_acct_sess *s);
/* got is an older word than have on the same login: read before a change
 * that have already tells of. The answers and events of one connection do
 * not arrive in the order their states were read (an account_get read
 * before a commit, written after that commit's event), so a word is taken
 * only if none of what never goes back went back: the generation, then the
 * primary's sequence number, the approved terminals' version and the
 * escrow's. A welcome is taken as it is: it begins a connection (and after
 * the platform's data was put back to an earlier time, its word is that
 * earlier one). 1: older */
int npf_acct_sess_older(const npf_acct_sess *got, const npf_acct_sess *have);

typedef struct npf_node npf_node;
/* a request's reply: ok is status "ok"; e NULL when none will come (the
 * connection, the node or the session ended) */
typedef void (*npf_reply_fn)(npf_node *n, const npf_env *e, int ok, void *arg);

#define NPF_PENDING_MAX 16             /* signaling requests awaiting replies at once */

typedef struct npf_pending {
    int          id;
    npf_reply_fn fn;
    void        *arg;
} npf_pending;

typedef struct npf_daykey {
    int64_t day;
    uint8_t key[32];
} npf_daykey;

typedef struct npf_cand {
    char t[8];                      /* host6 / mapped / host4 / srflx / pred */
    struct sockaddr_storage a;
} npf_cand;

typedef struct npf_call npf_call;
struct npf_policy;

/* call states (on_call_state, npf_call_state) */
enum { NPF_CALL_CALLING = 1, NPF_CALL_CONNECTING, NPF_CALL_ESTABLISHED, NPF_CALL_CLOSED };

typedef void (*npf_ctl_fn)(npf_call *c, const npf_env *e, int ok, void *arg);     /* as npf_reply_fn */

/* the platform's revoke (signaling.md): the account's credentials issued
 * before are void; owner: it is the owner no more; has_key: only those of
 * the terminal whose key has this fingerprint; remove: its row of this
 * number goes (0 none). The last three never together. */
typedef struct npf_revoke {
    uint64_t account;
    int64_t  before;
    int      owner, has_key;
    uint64_t key;
    uint32_t remove;
} npf_revoke;

/* The callee side's operations (npf/callee.h installs them). */
typedef struct npf_callee_ops {
    /* a session on the caller's key alone (IK, machine to machine): NULL
     * admitted, else the error ("need_account", "unauthorized") */
    const char *(*authorized)(npf_node *n, const uint8_t caller_pub[32], void *arg);
    /* nonzero when a pairing without an account's credential (a key's own,
     * machine to machine) may be tried at all; NULL: yes */
    int  (*machine)(npf_node *n, void *arg);
    /* the pairing secret: the password (share NULL) or that of the share
     * code with this locator (NULL none); NULL: pairing disabled */
    const char *(*password)(npf_node *n, const char *share, void *arg);
    /* nonzero while password pairing is locked */
    int  (*locked)(npf_node *n, void *arg);
    /* a pairing of session c succeeded: by the password (code NULL) or by
     * the share code whose secret password() gave (code: that secret, which
     * names the code itself, not a newer one with its locator); ident: the
     * platform's credential the call came with (an account's identity;
     * ident_len 0 none: machine to machine). NULL (the session admitted, or
     * held for the account's key: npf_call_hold), or the reason that ends
     * it (auth_failed: the code gone meanwhile, or no room for one more
     * row; forbidden; need_account) */
    const char *(*paired)(npf_node *n, npf_call *c, const uint8_t caller_pub[32], const char *code,
                          const uint8_t *ident, size_t ident_len, void *arg);
    /* a wrong password (code NULL), or a wrong secret for that code */
    void (*pair_failed)(npf_node *n, const char *code, void *arg);
    /* a grant of session c (the account's, with c's tcert: npf_call_tcert;
     * or a hosted client's): 0 when it is valid (not revoked) for
     * caller_pub and its account is let in, with its account and contents
     * (out's targets point into grant), c's source set
     * (npf_call_source_set); -1 refused */
    int  (*grant_check)(npf_node *n, npf_call *c, const uint8_t *grant, size_t len, const uint8_t caller_pub[32],
                        uint64_t *account, npf_grant *out, void *arg);
    /* the platform's revoke: what it voids, the sessions it ends. 0 when
     * that is on disk (the platform is told ok: it drops the notice), -1
     * not (unwritten, or safe mode: not acknowledged, the platform sends it
     * again and the write is tried again then) */
    int  (*revoke)(npf_node *n, const npf_revoke *r, void *arg);
    void (*bind_committed)(npf_node *n, uint64_t account, const uint8_t op[16], void *arg);
    /* a caller's tunnel control request the library does not handle (bind_approve) */
    void (*control)(npf_node *n, npf_call *c, const npf_json *j, void *arg);
    struct npf_policy *policy;
} npf_callee_ops;

/* the node's callbacks (all optional); strings and JSON are lent for the call */
typedef struct npf_node_hooks {
    /* logged in; with a UDP socket, after the first NAT profile */
    void (*on_login)(npf_node *n, void *arg);
    /* why: the reason of NPF_CALL_CLOSED */
    void (*on_call_state)(npf_node *n, npf_call *c, int state, const char *why, void *arg);
    /* caller: the first pairing with number succeeded; pin callee_pub */
    void (*on_paired)(npf_node *n, uint64_t number, const uint8_t callee_pub[32], void *arg);
    /* a platform event the node does not handle (mappings_changed ...); d: its data */
    void (*on_event)(npf_node *n, const char *type, const npf_json *j, int d, void *arg);
    /* a model credential's enrolment gave this identity number (cfg.number
     * and n->cert are set); the node logs in next */
    void (*on_enrolled)(npf_node *n, uint64_t number, void *arg);
    /* application data from the session's peer (npf_call_app_send there) */
    void (*on_app_data)(npf_node *n, npf_call *c, const uint8_t *buf, size_t len, void *arg);
    /* the peer opened media stream number media of service svc with tag: 1 takes it, 0 refuses */
    int  (*on_media_open)(npf_node *n, npf_call *c, uint32_t media, int svc, int tag, void *arg);
    void (*on_media_frame)(npf_node *n, npf_call *c, uint32_t media, const uint8_t *buf, size_t len,
                           uint32_t frame_no, int flags, uint32_t lost_before, void *arg);
    /* the peer closed or refused a media stream or a channel */
    void (*on_media_closed)(npf_node *n, npf_call *c, uint32_t media, void *arg);
    /* cfg.sig_idle_ms: nonzero while the program needs the connection */
    int  (*busy)(npf_node *n, void *arg);
    /* caller: the callee's published resources (control event "resources"); d: its data */
    void (*on_resources)(npf_node *n, npf_call *c, const npf_json *j, int d, void *arg);
    /* the process was suspended or the addresses changed: what waits to
     * reconnect may try at once; reclaimed: the system may have taken the
     * process's sockets back (suspended, a main socket failed): listeners
     * are made again (npf_loop_relisten) */
    void (*on_net_change)(npf_node *n, const char *why, int reclaimed, void *arg);
    /* the platform refused the enrolment (reason: signaling.md "enroll", may be
     * ""); the node tries again in about retry_s seconds */
    void (*on_enroll_failed)(npf_node *n, const char *error, const char *reason, int retry_s, void *arg);
    /* the signaling connection was lost after a login; the node logs in again by itself */
    void (*on_offline)(npf_node *n, const char *why, void *arg);
    /* the peer opened channel number chan of service svc with tag: 1 takes
     * it, 0 refuses (tag 0: the main channel of a service asked for here);
     * bytes of a channel; a channel that refused a send has room again */
    int  (*on_chan_open)(npf_node *n, npf_call *c, uint32_t chan, int svc, int tag, void *arg);
    void (*on_chan_data)(npf_node *n, npf_call *c, uint32_t chan, const uint8_t *buf, size_t len, void *arg);
    void (*on_chan_writable)(npf_node *n, npf_call *c, uint32_t chan, void *arg);
    /* callee: fills p (zeroed, or what it filled last time) with the targets
     * session c may reach and returns 1, or returns 0 when c may reach all
     * that the node publishes (the node's policy) */
    int  (*session_policy)(npf_node *n, npf_call *c, struct npf_policy *p, void *arg);
    /* services (data-channel.md 14): the caller's svc_open, svc_cancel; the callee's svc_wait */
    void (*on_service)(npf_node *n, npf_call *c, const npf_env *e, void *arg);
    /* service svc of c is over: its main channel closed, its streams with it */
    void (*on_svc_end)(npf_node *n, npf_call *c, int svc, void *arg);
    /* callee: a connection of session c reached the target to: what the
     * target gets before the caller's bytes (up to cap bytes into buf), 0
     * nothing; optional */
    size_t (*target_preface)(npf_node *n, npf_call *c, const struct sockaddr *to, uint8_t *buf, size_t cap, void *arg);
} npf_node_hooks;

/* npf_node.enroll_state */
enum { NPF_ENROLL_NONE, NPF_ENROLL_SENT, NPF_ENROLL_DONE, NPF_ENROLL_REFUSED };

/* a model credential's enrolment, sent before the first login of an
 * identity without a number (security.md 4.1, 5.2); secret: model_sk */
typedef struct npf_enroll_req {
    uint8_t model_chain[1024];      /* the credential's vendor and model certificates */
    size_t  model_chain_len;
    uint8_t model_sk[64];           /* the model's signing key */
    char    serial[65];             /* the device's serial number (or one from its hardware) */
    int     nhw;                    /* hardware fingerprint items, sorted by kind */
    char    hw_kind[8][16];
    uint8_t hw_hash[8][16];         /* BLAKE2b(key = model_seed, "npf hwfp v2" | kind | 0 | value)[0..15] */
    uint8_t hw_fp[32];              /* their digest, signed by the enrolment */
} npf_enroll_req;

typedef struct npf_node_cfg {
    int         callable;           /* logs in as role "node" (else "client") */
    uint64_t    number;             /* callable: its number */
    const char *model, *fw;         /* fw: the library's version */
    const char *app_name, *app_ver; /* the program, sent at login */
    uint8_t     roots[NPF_MAX_ROOTS][32];
    int         nroots;
    const char *serverlist_builtin; /* file of the signed list shipped with the program */
    const char *serverlist_saved;   /* file for the lists the platform sends; NULL none */
    const char *doh_servers;        /* tests: "IP:PORT=HOST,..." instead of the public DoH services */
    const char *server_url;         /* tests: this one server instead of the list ... */
    uint8_t     server_pub[32];     /* ... with this key ... */
    struct sockaddr_in server_udp;  /* ... and this UDP signaling address (AF_INET when given) */
    int         udp_port;           /* 0 any */
    int         offline;            /* no platform: no server list, no signaling (direct mode) */
    int         max_calls;          /* callee: platform sessions at once, 0: 32 */
    int         punch_lead_ms;      /* punching starts this long before start_at; -1 automatic (300 with
                                       the macOS application firewall on, else 0) */
    int         no_host_report;     /* report_host = 0: no host details at login */
    int         punch_sockets;      /* hard-side sockets of all punches together, 0 automatic */
    const npf_enroll_req *enroll;   /* number 0: enrol first, then log in as the node */
    int         no_portmap;         /* no PCP / NAT-PMP mapping on the router */
    int         test_one_host;      /* TESTS ONLY: a peer's loopback addresses are probed (security.md 11.1) */
    int         secure;             /* connect_mode secure: relays only, no address to peers, a VPN kept */
    /* npf-hosted (security.md 8.4): hosted_service logs in as the hosted
     * service (role "hosted"); hosted_exec = ID makes this the hosted client
     * of service ID, which carries an account's public mappings */
    int         hosted_service;
    uint64_t    hosted_exec;
    /* signaling on demand (hosted clients): the connection closes after
     * sig_idle_ms with no session, no request and hooks.busy 0 (0: always
     * connected); npf_node_wake opens it again, and so does a timer every
     * sig_wake_ms +-20 % (0: none) */
    int         sig_idle_ms;
    int         sig_wake_ms;
    /* UDP on demand (with sig_idle_ms): no UDP socket until a session needs
     * one (npf_node_udp_ready); it closes with the signaling connection when
     * no session is left. A reopened socket waits for a probe of its mapping;
     * with udp_public (the operator says the address is not translated) it
     * takes the last probe's address with its new port when that probe found
     * the port kept */
    int         udp_on_demand;
    int         udp_public;
    /* home_bind = off: no spare allocation on the server's relay (home-binding.md 17.1) */
    int         home_off;
    /* sig_udp = off: signaling over WebSocket only (signaling-udp.md 5.3) */
    int         sig_udp_off;
    /* remote_access = off: every incoming session refused (remote_access_off),
     * direct ones too; this node's own calls go on (security.md 8.7) */
    int         remote_off;
} npf_node_cfg;

/* a call_end report not answered yet (npf_node_call_end) */
#define NPF_ENDS_MAX 32
typedef struct npf_end_report {
    char    call_id[32];
    char    reason[24];
    int64_t at_ms;                      /* monotonic: when the session ended */
    int     state;                      /* 0 free, 1 to send, 2 sent */
    int     peer;                       /* the peer ended it */
} npf_end_report;

/* The signaling connections (signaling-udp.md 5.3), a state machine in
 * src/node/sigconn.c, by role: MAIN the one in use (logging in or logged
 * in), RACE the access point tried beside it, MOVE a UDP session logging in
 * to take over from a MAIN on the WebSocket, OLD the WebSocket it replaced
 * until that closes */
enum { SR_MAIN, SR_RACE, SR_MOVE, SR_OLD, SR_N };
enum {
    SS_IDLE,        /* none: the next attempt waits (backoff) */
    SS_CONNECT,     /* MAIN connects and logs in; RACE beside it, or due (UDP first) */
    SS_ONLINE,      /* MAIN logged in (OLD, the WebSocket a move replaced, until it closes) */
    SS_MOVE,        /* on the WebSocket, MOVE logs in over UDP */
    SS_TAKEN,       /* ... and the server took its login ("replaced" on MAIN) */
    SS_WELCOME,     /* the replaced WebSocket closed first: MAIN is the UDP session, its welcome due */
};
typedef struct npf_sigconn {
    npf_sig *s;                     /* NULL: none (server, url: the last one's) */
    int      server;                /* index into the node's servers */
    int      url;                   /* its WebSocket URL; -1 its UDP */
} npf_sigconn;
typedef struct npf_sigc {
    npf_sigconn c[SR_N];
    int      state;                 /* SS_* */
    int      udp_silent;            /* this attempt's UDP: -1 none, 0 tried, 1 never answered */
    int      udp_bad;               /* WebSocket only, until the network changes or UDP logs in */
    int64_t  race_at, login_at, move_at, old_at;    /* monotonic ms: due; 0 not */
    void   (*close)(npf_sig *s);    /* a connection the machine drops (NULL: npf_sig_close; tests) */
} npf_sigc;

struct npf_node {
    npf_loop     *loop;
    npf_node_cfg  cfg;
    struct npf_budget *budget;      /* a hosted client's quota: every tunnel spends it (npf/tunnel.h) */
    npf_node_hooks hooks;
    void         *hook_arg;
    /* optional (a module's): nonzero skips a peer's candidate (one this host
     * would send into a virtual interface of its own); shown, call_id: for the log */
    int         (*skip_cand)(void *arg, const struct sockaddr_storage *to, const char *shown, const char *call_id);
    void         *skip_cand_arg;
    npf_identity  id;

    /* certificates (raw "inter | leaf" chains) */
    uint8_t       cert[1024];
    size_t        cert_len;
    uint8_t       account_cert[1024];
    size_t        account_cert_len;
    void        (*on_cert)(npf_node *n, void *arg);   /* a node certificate was (re)issued */
    void         *on_cert_arg;
    void        (*on_account_cert)(npf_node *n, void *arg);   /* a renewed account certificate */
    void         *on_account_cert_arg;

    /* server list */
    npf_server_entry *servers;      /* where to connect (at most NPF_MAX_SERVERS) */
    int           nservers;
    npf_server_entry *list;         /* the whole verified list (relay keys by server_id): nlist */
    int           nlist;
    int64_t       sl_serial;
    int64_t       sl_full_serial;   /* of the full list kept on disk */
    npf_list_meta sl_meta;          /* of the list in use */
    int64_t       unreachable_since;/* monotonic ms: no server reached since; 0 online */
    char          sig_error[160];   /* why the last attempt did not log in ("" none since the last login) */
    int           sig_refused;      /* ... the platform refused the login (not the network) */
    /* the platform's upgrade offer for this program (signaling.md "升级") */
    struct {
        int  required;                  /* below the lowest version: no login until upgraded */
        char min[40], latest[40];
        char url[320], notes[320];
        char manifests[320];            /* where the release's signed manifests are (https; "" none) */
    } upgrade;
    int64_t       src_next;         /* monotonic ms: no round before */
    int           src_backoff;      /* ms */
    void         *src_req[2 * NPF_SOURCES_MAX * 2];    /* external-channel requests in flight */
    int           nsrc_req;
    int           cur_server;       /* index into servers, -1 none */

    /* signaling */
    npf_sigc      sc;               /* the connections (node_sig: the one in use) */
    npf_timer    *t_sc;             /* at sc's next due */
    npf_sig      *msg_sig;          /* the connection the message being handled came on */
    int64_t       sig_open_ms;      /* monotonic: the attempt began */
    npf_sig_cookie sig_cookie;      /* the server's, for the next attempts */
    int           online;           /* logged in (welcome received) */
    int           host_full;        /* this connection's login sends the host's JSON (host_required) */
    /* counters for status */
    int64_t       started_unix_ms;  /* npf_node_init's wall clock */
    int64_t       started_mono_ms;
    int64_t       cands_first_ms;   /* tests (cands_late_ms): the first offer's candidates */
    int64_t       last_login_unix_ms;   /* the last welcome, 0 none */
    int           logins;           /* welcomes since the start */
    int           calls_out, calls_in;  /* sessions started / incoming calls (platform and direct) */
    int           backoff_ms;
    int64_t       replaced_ms;          /* monotonic: the platform said this identity logged in elsewhere; 0 not */
    int           replaced_backoff_ms;  /* the wait after that: 10 s doubling to 5 min */
    /* the last enrolment (status "enroll") */
    int           enroll_state;     /* NPF_ENROLL_* */
    char          enroll_error[32], enroll_reason[24];
    int64_t       enroll_at_unix_ms;
    npf_timer    *t_reconnect, *t_ping;
    npf_timer    *t_expect;         /* something from the server is due */
    int64_t       expect_since;     /* ... since then (monotonic ms) */
    int           expect_probed;    /* ... and a ping asked for it already */
    int           sig_via_vpn;      /* signaling goes through a VPN: around it did not log in */
    int           dormant;          /* cfg.sig_idle_ms: closed for want of use, until npf_node_wake */
    int64_t       busy_at;          /* monotonic: the last time something needed the connection */
    npf_timer    *t_idle, *t_wake;
    int           req_seq;
    npf_pending   pending[NPF_PENDING_MAX];
    npf_end_report ends[NPF_ENDS_MAX];  /* call_end reports not answered yet */
    uint64_t      account_id;       /* the account session of this connection, 0 none */
    int           approved;         /* ... and this terminal holds a tcert of it (src/api/session.c, by the
                                       account module's credential): 1; 0 not (the platform gives no
                                       credential to call a device) */
    uint64_t      owner;            /* this node's owner account as the platform last said (welcome,
                                       "account"), 0 none */
    uint8_t       owner_op[16];     /* ... the operation that made it (owner_op: a bind's, a login's lid), */
    int           owner_op_len;     /* 16, or 0 none said */
    int           login_asked;      /* login requests of this program's own unanswered (platform.c): an
                                       account session the platform names is taken only from one of
                                       those, or as the one of the certificate held (device-account.md 0.5) */
    int           acct_ver;         /* welcome's acct: the platform's account protocol (3: account-slim.md) */
    npf_acct_sess sess;             /* the session's state as the platform last said (welcome, "account") */
    uint64_t      login_cert_account;   /* the account of the certificate the last login showed, 0 none */
    /* this terminal's account key credentials for its calls (src/api/session.c):
     * tcert goes with an account grant's call and with account_key after a
     * pairing for the account; 0: none usable */
    uint8_t       acct_apk[32];
    uint8_t       acct_tcert[NPF_ACCT_CRED_LEN];
    int           acct_keyed;
    /* a logout to settle (device-account.md 0.7): sent in every login while set */
    uint64_t      logout_account;
    uint8_t       logout_lid[16];
    int           logout_sent;      /* ... and the last login carried it */
    /* the account session began (account_id) or ended: the platform's
     * "account", or a login without the session the certificate was for */
    void        (*on_account)(npf_node *n, void *arg);
    /* a login's welcome is in (online, account_id and sess as it said): at
     * once, before hooks.on_login, which waits for the first NAT profile */
    void        (*on_welcome)(npf_node *n, void *arg);
    /* the platform's grant (kind 1 or 3) for a call names the account's
     * generation: above the session's last word (an "account" event lost),
     * the API layer reads it again (account_get) */
    void        (*on_grant_gen)(npf_node *n, uint32_t gen, uint32_t kgen, void *arg);
    int           server_id;
    uint64_t      client_id;
    /* the server's time at the last welcome, on npf_mono_ms: a wall clock
     * set or stepped later (by hand, NTP, a board without a clock that
     * learns the date after login) moves nothing; clock_known: a welcome
     * gave it. Held since within what the relays' answers say
     * (node_clock_seen): the welcome's time (monotonic), what they moved */
    int64_t       clock_base_ms;    /* server time - npf_mono_ms() */
    int           clock_known;
    int64_t       clock_at, clock_moved;
    int64_t       login_sent_ms;    /* monotonic */
    uint8_t       ticket[28];
    npf_daykey    probe_keys[2];
    struct sockaddr_in probe_ep[3]; /* the address probes: E1, E2 [, E3] (nat-traversal.md 4.1) */
    int           nprobe_ep;
    int           ping_s;
    int           punch_lead_ms;    /* cfg.punch_lead_ms resolved */
    int           punch_budget;     /* default hard-side socket budget: 1024, at most half the descriptor limit */
    npf_tunnel_shared tun_shared;   /* limits of all sessions' tunnels: sublinks, receive windows */
    struct npf_key_share **kshares; /* per caller key: a share of tun_shared */
    int           nkshares;
    int64_t       hard_punch_end;   /* monotonic ms: a hard-side punch last gave its sockets back; 0 none */
    int64_t       port_pressure;    /* monotonic ms: the last sign the NAT ran short of ports around a
                                       hard-side punch; 0 none */

    /* UDP */
    int           udp_fd;
    uint16_t      udp_port;
    npf_test_hooks th;              /* tests only (npf/testhooks.h) */
    int            sig_off;         /* tests: NPF_TEST_SIG_OFF's file is there: no signaling (node_sig_connect) */
    struct npf_call *relay_hit;     /* the call the last relayed datagram was for: tried first */
    int           udp6_fd;          /* IPv6 main socket, -1 none */
    uint16_t      pred_port;        /* sequential allocation: the next mapping's port ("pred" candidate) */
    /* the router's port mapping */
    struct npf_portmap pm;
    int           pm_ok, pm_tried, pm_bypass; /* pm_bypass: the mapping's, for its removal */
    int           pm_gw, pm_m;      /* what the gateway did (PM_GW_*), the method that answered */
    void         *pm_job;
    uint64_t      pm_net;           /* npf_portmap_net at the last start */
    npf_timer    *t_pm;
    uint16_t      udp6_port;
    npf_nat_profile nat;
    int           nat_valid;
    int           nat_udp;          /* probe servers answered */
    struct npf_natprobe *probe;     /* the NAT probe running, NULL none */
    int           login_waits_nat;  /* hooks.on_login after the first profile */
    int           nat_kept_port;    /* the last probe: the mapping kept the port, and it is endpoint-
                                       independent or the address is local (no NAT) */
    int           nat_quick;        /* the next probe measures only the socket's mapping (a reopened socket) */
    int           udp_waiters;      /* cfg.udp_on_demand: sessions wait for the profile (on_udp_ready) */
    npf_timer    *t_udp_reopen;     /* a main socket failed: reopened on the loop */
    int           udp_lost;         /* it failed (not a reset): the reopen's check says reclaimed */
    char          udp_route[80];    /* npf_net_route when the main sockets were opened ("": not taken around) */
    unsigned      watch_n;          /* the watch's ticks */
    npf_timer    *t_nat_retry;      /* a NAT probe went unanswered: again soon */
    int           nat_retries;
    int           nat_again;        /* measuring once more: no answer, or the allocation in doubt */
    int64_t       nat_ok_ms;        /* monotonic: the last answered probe */
    int64_t       nat_ms, net_ms;   /* ... the last profile settled; the last network check (0: none) */
    int64_t       udp_back_ms;      /* monotonic: an answered probe after an unanswered one */
    /* the network watch: after a suspended process or changed addresses the
     * connections are checked at once */
    npf_timer    *t_watch, *t_netcheck;
    int64_t       watch_ms;         /* npf_mono_ms of the last tick */
    uint32_t      watch_addrs;      /* digest of the interfaces' addresses, 0 not yet */
    uint32_t      watch_src;        /* npf_net_src: the default route's source address, 0 none yet */
    int64_t       netcheck_ms;      /* monotonic: a check's signaling ping went out */
    int           netcheck_path;    /* the check is a call's: its UDP path went silent (node_sig_udp_check) */
    /* a network check: the calls report again once the NAT is measured;
     * NAT_MEASURED: it was, with the signaling down (told at the login) */
    int           repunch_on_nat;
    int           nat_told;         /* the calls reported since the last check began: 1 network, 2 moved */
    /* the node moved (its addresses changed, or the NAT measured after a
     * check maps it elsewhere): its calls' direct paths go too, the
     * platform punches again (punch_update "moved"); srflx_was is the
     * mapping before the check */
    int           net_moved;
    struct sockaddr_in srflx_was;
    void        (*on_udp_ready)(npf_node *n, void *arg);
    /* what a status shows of the node changed without a hook above saying
     * so: the signaling connection (its carrier, why there is none), the
     * NAT measured, an upgrade offered, the enrolment asked */
    void        (*on_touch)(npf_node *n, void *arg);
    struct sockaddr_in srflx;
    struct in_addr pub_ip;
    int           has_pub_proof;    /* the probe's address proof of pub_ip (nat "pub_proof", npf/bind.h) */
    uint8_t       pub_proof[NPF_ADDR_PROOF_SIZE];
    npf_cand      cands[NPF_MAX_CANDS];
    int           ncands;

    struct npf_home *home;          /* the spare allocation on the relay, NULL none */
    struct npf_rs *rs;              /* the relays' table and round trips (rprobe.c), NULL none */

    npf_call     *calls;
    npf_call     *conv_tab[256];    /* calls with an AnLiu connection, by conv (datagram demux) */
    const npf_callee_ops *callee;   /* callable nodes */
    void         *callee_arg;
};

/* ---- calls ---- */

/* Caller: calls number. With password: a pairing (CPace + XXpsk3), by a
 * share code when password is one (npf_share_parse), showing ident when
 * ident_len (the platform's credential for this key: the account's
 * identity, or a terminal's verification; copied); else IK to pinned, the
 * key pinned at a pairing machine to machine. States come through
 * hooks.on_call_state. NULL: not logged in, or the call cannot start. */
npf_call *npf_call_start(npf_node *n, uint64_t number, const char *password, const uint8_t pinned[32],
                         const uint8_t *ident, size_t ident_len);
/* A share code (security.md D25): XXXX-XXXX-XXXX of NPF_SHARE_ABC (no 0 O
 * 1 I L; any case, "-" and spaces skipped, those five refused). 0 with its
 * locator (the first group) and the secret both sides run CPace with (a
 * hash of the code), -1 not a code. */
#define NPF_SHARE_ABC    "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
#define NPF_SHARE_LEN    15
#define NPF_SHARE_ID     4
#define NPF_SHARE_SECRET 44
int npf_share_parse(const char *code, char id[NPF_SHARE_ID + 1], char secret[NPF_SHARE_SECRET]);
/* Caller with hosted trust: IK to the key of chain's leaf, which must verify
 * against the roots and be number's node certificate; grant goes with the
 * call (both copied). NULL when they do not verify or the call cannot start. */
npf_call *npf_call_start_grant(npf_node *n, uint64_t number, const uint8_t *chain, size_t chain_len,
                               const uint8_t *grant, size_t grant_len);
/* The key of chain's leaf into dh_pub when the chain verifies against the
 * roots now (the node's time) and the leaf is number's node certificate:
 * 0, else -1. */
int npf_call_cert_key(const npf_node *n, uint64_t number, const uint8_t *chain, size_t chain_len, uint8_t dh_pub[32]);
/* Caller with an account session: IK to dh_pub (a certificate's key
 * checked here before), no grant: the platform signs the account's grant
 * to the call itself (call-grant.md); callee_dh tells it the key the
 * handshake went to. NULL when it cannot start. */
npf_call *npf_call_start_account(npf_node *n, uint64_t number, const uint8_t dh_pub[32]);
/* A control request in the tunnel (data_json: the data object, NULL {}).
 * fn gets the reply once, or e NULL when the session or tunnel ends first.
 * 0, or -1: the tunnel is not ready, no request slot, or it does not fit. */
int  npf_call_ctl_request(npf_call *c, const char *type, const char *data_json, npf_ctl_fn fn, void *arg);
/* A control event (no reply): 0, or -1 (tunnel not ready, over NPF_CTRL_JSON_MAX). */
int  npf_call_ctl_event(npf_call *c, const char *type, const char *data_json);

/* ---- application data and media streams of an established session ---- */

/* Application data on the control channel (<= NPF_CTRL_MAX bytes, copied): 0, -1 not ready. */
int  npf_call_app_send(npf_call *c, const void *buf, size_t len);

/* a service's slot: the requester may have n media streams of tag open */
typedef struct npf_call_slot {
    int tag, n;
} npf_call_slot;

typedef struct npf_call_media_opt {
    int svc, tag;                   /* the service's number 0..15, the application's tag 1..59 */
    int prio, max_age_ms, drop_until_key, fec, fec_ratio, latency_rtt, rcv_deadline_ms, rcv_drop_until_key;
} npf_call_media_opt;

typedef struct npf_call_media_stats {
    uint32_t target_rate, srtt_ms, min_rtt_ms, frames_dropped, frames_skipped, fec_recovered;
    uint32_t peer_frame_delay_avg_ms, peer_frame_delay_max_ms, peer_jitter_ms;
    int      capacity_short;
    uint32_t bw_estimate;
    int      bw_app_limited;
    uint32_t frames_sent, send_wait_ms;
    uint32_t drop_runs;             /* NPF_CALL_MEDIA_DROPPED results */
    uint32_t key_drops;             /* ... at a key frame */
    uint32_t path_rate;
} npf_call_media_stats;

/* the same values as npf.h's NPF_E* */
enum { NPF_CALL_ENOENT = -2, NPF_CALL_ESTATE = -3, NPF_CALL_EUNAVAIL = -4, NPF_CALL_ETOOBIG = -5, NPF_CALL_ENOMEM = -6,
       NPF_CALL_EBUSY = -8, NPF_CALL_EFORBIDDEN = -12 };

/* Opens a media stream to the peer (on any path): its number in the
 * session, or 0 with *err (NPF_CALL_ESTATE: the session is not up,
 * NPF_CALL_EBUSY: too many streams). The other media calls return 0 or an
 * NPF_CALL_E* (NPF_CALL_ESTATE once the call is closed). */
uint32_t npf_call_media_open(npf_call *c, const npf_call_media_opt *o, int *err);
/* buf is copied; max_age_ms counts from t_submit (npf_mono_ms).
 * NPF_CALL_MEDIA_DROPPED: a drop_until_key stream dropped this frame or one
 * before it (too old, over the window, given up) and refuses frames up to a
 * key frame - once a run, 0 for the rest of it */
#define NPF_CALL_MEDIA_DROPPED 1
int      npf_call_media_send(npf_call *c, uint32_t media, int flags, const void *buf, size_t len, int64_t t_submit);
int      npf_call_media_get_stats(npf_call *c, uint32_t media, npf_call_media_stats *out);
int      npf_call_media_close(npf_call *c, uint32_t media);

typedef struct npf_call_chan_opt {
    int svc, tag;                   /* as npf_call_media_opt's */
    int prio;
} npf_call_chan_opt;

/* Channels (reliable byte streams, both sides send), numbered with the
 * media streams: open as npf_call_media_open; send queues all of buf or
 * nothing (NPF_CALL_EBUSY while NPF_CHANNEL_BUFFER bytes wait, then
 * on_chan_writable); a paused channel is not read; a closed one is gone at
 * once for the caller, its data still sent (media.h). */
uint32_t npf_call_chan_open(npf_call *c, const npf_call_chan_opt *o, int *err);
int      npf_call_chan_send(npf_call *c, uint32_t chan, const void *buf, size_t len);
int      npf_call_chan_pause(npf_call *c, uint32_t chan, int paused);
int      npf_call_chan_close(npf_call *c, uint32_t chan);
/* Services (stream/media.h): the caller asks for a number (or
 * NPF_CALL_E*), the callee takes the one asked for (0 or NPF_CALL_EBUSY)
 * and answers with the slots (its main channel's number, or 0 with *err);
 * the caller's service is accepted with the slots; either side ends one.
 * NPF_CALL_ESTATE: the session is not up. */
int      npf_call_svc_ask(npf_call *c);
int      npf_call_svc_take(npf_call *c, int svc);
uint32_t npf_call_svc_answer(npf_call *c, int svc, const npf_call_slot *slots, int nslots, int *err);
int      npf_call_svc_live(npf_call *c, int svc, const npf_call_slot *slots, int nslots);
void     npf_call_svc_end(npf_call *c, int svc);
/* forgets the control request with fn and arg: no reply goes to it */
void     npf_call_ctl_forget(npf_call *c, npf_ctl_fn fn, void *arg);
/* Replies to the control request req with status ("ok" / "error"), error
 * and data_json: 0, or -1 when req has no id or it cannot be sent. */
int  npf_call_ctl_reply(npf_call *c, const char *type, const npf_json *req, const char *status, const char *error,
                        const char *data_json);
/* the same to the request with this id (a reply that comes later) */
int  npf_call_ctl_reply_to(npf_call *c, const char *type, const char *id, const char *status, const char *error,
                           const char *data_json);
enum { NPF_AUTH_IK = 1, NPF_AUTH_PAKE, NPF_AUTH_GRANT, NPF_AUTH_DIRECT };

/* ---- direct connections (no platform): Noise_NNpsk0 over UDP with a
 * 32-byte pre-shared key, then the same tunnel as a call ---- */
typedef struct npf_direct npf_direct;
/* Listens on "ADDR:PORT" or "[IPv6]:PORT" (an address; PORT alone: every
 * IPv4 address); psk is copied and wiped at close. policy: the target
 * policy of its sessions (kept, not owned). NULL on failure. */
npf_direct *npf_direct_listen(npf_node *n, const char *spec, const uint8_t psk[32], struct npf_policy *policy);
/* Ends its sessions and closes it; NULL is ignored. */
void        npf_direct_close(npf_direct *d);
/* Connects to a listener from the node's main socket of to's family; the
 * call reports its states like any other. NULL on failure (no such socket). */
npf_call   *npf_direct_connect(npf_node *n, const struct sockaddr_storage *to, const uint8_t psk[32]);
/* The pre-shared key from key (Base64url of 32 bytes) or, key NULL, from file;
 * on POSIX a file open to group or others is refused. 0, or -1 (logged). */
int         npf_direct_psk(const char *key, const char *file, uint8_t psk[32]);
/* A new random key as Base64url: 43 characters and a NUL. */
void        npf_direct_genpsk(char out[44]);
/* Caller: a reverse mapping (data-channel.md 7.1, 15): the callee listens on
 * bind_addr:port (0: it picks, if its resources allow) and its connections
 * (udp: datagrams) come back to host:hostport here. fn gets the port and
 * listen_id, or port -1 with err, once. 0, or -1 when the request is not sent. */
typedef void (*npf_rev_fn)(npf_call *c, int port, uint32_t listen_id, const char *err, void *arg);
int  npf_call_reverse(npf_call *c, const char *bind_addr, int port, const char *host, uint16_t hostport, int udp,
                      npf_rev_fn fn, void *arg);
/* Caller: ends a reverse mapping; the callee closes its listener. */
void npf_call_reverse_close(npf_call *c, uint32_t listen_id);
/* how the session was admitted: NPF_AUTH_*; the peer's static key its handshake verified (zero before) */
int  npf_call_auth(const npf_call *c);
/* Caller: the platform refused the call request itself (its error reply),
 * not a call_rejected after it (the platform answers a call before any
 * call_rejected of it) */
int  npf_call_refused(const npf_call *c);
const uint8_t *npf_call_peer_pub(const npf_call *c);
/* Callee: the account the caller's credential named (a grant's, a pairing's
 * identity), 0 none (a key alone, a direct session); set by the pairing
 * that checked the identity (issued: the credential's). hosted: admitted by
 * a hosted client's grant. */
uint64_t npf_call_account(const npf_call *c);
uint32_t npf_call_issued(const npf_call *c);
void npf_call_account_set(npf_call *c, uint64_t account, uint32_t issued);
int  npf_call_hosted(const npf_call *c);
/* Caller: a pairing that showed the account's identity (a password or a
 * share code with the platform's kind-3 credential): the device takes it
 * only after account_key (device-account.md 0.5) */
int  npf_call_ident_shown(const npf_call *c);
/* Callee: the authorization fixed at the session's admission
 * (device-account.md 0.5 "会话授权"; with npf_call_account and the peer's
 * key): where its account's role comes from, the owner, a row of the list
 * (row its number) or the assist code of the session alone; NONE: no
 * account's (a key alone, a hosted client, a direct session, or not yet). */
enum { NPF_SRC_NONE = 0, NPF_SRC_OWNER, NPF_SRC_ROW, NPF_SRC_CODE };
void npf_call_source_set(npf_call *c, int src, uint32_t row);
int  npf_call_source(const npf_call *c, uint32_t *row);
/* Callee: the session waits for the account's key (device-account.md 0.5
 * "待交公钥"): it carries nothing (no policy, stream, channel, application
 * data; of the control requests only account_key reaches callee.control,
 * the others are refused), its program is told of it only once released
 * (hooks.on_call_state: NPF_CALL_ESTABLISHED then), and it ends with
 * "forbidden" 10 s after it is up. pend, the callee's (freed by
 * pend_free with the session or at the release), is what npf_call_pending
 * gives back; NULL when not waiting. */
void  npf_call_hold(npf_call *c, void *pend, void (*pend_free)(void *));
void *npf_call_pending(const npf_call *c);
void  npf_call_release(npf_call *c);
/* Callee: what the incoming call brought for an account's credential
 * (device-account.md 0.12): a grant's tcert (NULL none) */
const uint8_t *npf_call_tcert(const npf_call *c, size_t *len);
/* Callee: the session's own grant (security.md 8.6): a pairing by a share
 * code of its scope (taken; NULL every resource) and label; temp: it left
 * no record (the session alone is admitted) */
struct npf_scope;
void npf_call_grant_set(npf_call *c, int temp, struct npf_scope *scope, const char *label);
/* 1 with *scope (NULL every resource) when the session has a grant of its own, else 0 */
int  npf_call_grant(const npf_call *c, const struct npf_scope **scope);
int  npf_call_temp(const npf_call *c);
const char *npf_call_label(const npf_call *c);      /* the grant's label, "" none */
/* what the callee's resources saw the session may use (publish.c: malloc'd
 * text, taken; NULL none yet) */
const char *npf_call_seen(const npf_call *c);
void npf_call_seen_set(npf_call *c, char *seen);
/* Callee: asks hooks.session_policy again (done when its tunnel starts):
 * what c's sublinks, UDP flows and -R ports may reach from now on. 0, or
 * -1 (no memory: the caller ends c). */
int  npf_call_policy_update(npf_call *c);
/* the session's id; npf_node_call finds it again (NULL: ended) */
const char *npf_call_id(const npf_call *c);
npf_call  *npf_node_call(npf_node *n, const char *id);
/* Ends the call: close to the peer, call_end to the platform, the state
 * NPF_CALL_CLOSED at once; c is freed on a later loop turn. */
void npf_call_end(npf_call *c, const char *reason);
/* Ends every call (shutdown); run the loop a moment after so the ends go out. */
void npf_node_end_calls(npf_node *n, const char *reason);
/* Main UDP socket fd failed: the calls on it end and nothing sends on it
 * any more; a session on the WS relay has nothing on it and stays. */
void npf_node_calls_lost_fd(npf_node *n, int fd, const char *reason);
/* The network may have changed: direct paths in use are checked, the relay meanwhile. */
void npf_node_check_paths(npf_node *n, const char *why);
/* The NAT was measured again: each accepted platform call without a direct
 * or WS path sends punch_update with this side's profile and candidates;
 * the platform decides whether a round follows. */
void node_calls_punch_report(npf_node *n, const char *why);
/* Callee: closes the reverse mappings the published resources no longer allow. */
void npf_node_reverse_recheck(npf_node *n);
/* The node's UDP works again (or tests: gone or back): every session chooses its path again. */
void npf_node_calls_decide(npf_node *n);
/* The network the UDP sockets use changed (a VPN came or went): both are
 * opened again as when they fail (their calls end and reconnect). 0: they
 * reopen and the network check after it calls hooks.on_net_change; -1:
 * nothing reopens here (no socket, or cfg.udp_on_demand: no check follows). */
int  npf_node_udp_reset(npf_node *n, const char *why);
/* The system said the network may have changed (an app's callback: another
 * default network): the watch looks now, not at its next tick (2 s). Nothing
 * happens when nothing changed. */
void npf_node_net_look(npf_node *n);
/* Caller: a local TCP connection becomes a sublink, in rate group group (0
 * none), as npf_tunnel_open_rated: its id (> 0), or -1 (the caller keeps fd). */
int  npf_call_open(npf_call *c, int fd, int passthrough, const char *host, uint16_t port, uint32_t group,
                   uint32_t rate);
/* fn is called when a sublink of c ends, with the bytes read from / written
 * to it (st NULL: none); also while c is freed, so clear it before arg goes. */
struct npf_sublink_stats;
typedef void (*npf_sublink_fn)(npf_call *c, uint32_t id, const struct npf_sublink_stats *st, void *arg);
void npf_call_on_sublink_done(npf_call *c, npf_sublink_fn fn, void *arg);
/* the sublinks open in a rate group; 0 without a tunnel */
int  npf_call_group_count(const npf_call *c, uint32_t group);
/* Resets a rate group's sublinks (a public mapping turned off): how many. */
int  npf_call_group_reset(npf_call *c, uint32_t group, const char *why);
/* npf_tunnel_sub_bytes, npf_tunnel_sub_reset; -1 without a tunnel */
int  npf_call_sub_bytes(npf_call *c, uint32_t sid, uint64_t *in, uint64_t *out);
int  npf_call_sub_reset(npf_call *c, uint32_t sid, const char *why);
/* Caller: the bytes its forwarded connections moved since the last call,
 * read from them (tx, to the peer) and written to them (rx); a hosted
 * client's usage report, the same bytes its quota counts. */
void npf_call_usage_take(npf_call *c, uint64_t *tx, uint64_t *rx);
/* NPF_CALL_*, 0 before calling */
int  npf_call_state(const npf_call *c);
/* debugging: the calls, AnLiu and tunnel state to stderr */
void npf_node_dump(npf_node *n);
/* The path the session sends on, for JSON and logs: "p2p", "relay",
 * "relay (binding)", "ws relay", "direct", "none". Static string. */
const char *npf_call_path(const npf_call *c);
/* The path for people: "P2P", "Relayed" (UDP or WS relay, also while it is
 * set up), "Direct", "none". Static string. */
const char *npf_call_path_label(const npf_call *c);
/* A relayed session tries a direct path again now (the user asked: the
 * platform starts its punching rounds over). 1: asked, 0: nothing to ask
 * (direct already, over the WS relay, not established). */
int npf_call_punch_again(npf_call *c);

/* a call's state for status (npf_call_info_get); its strings live as long as the call */
typedef struct npf_call_info {
    char     id[32];
    int      caller, direct, state;
    uint64_t number;                /* the other side's number; 0 for clients and direct sessions */
    uint8_t  peer_pub[32];          /* zero until the handshake */
    const char *path;               /* npf_call_path */
    int      path_code;             /* npf.h's NPF_PATH_*, 0 none */
    int      secure;                /* connect_mode secure on either side: relays only, never a direct path */
    struct sockaddr_storage p2p_addr;
    int      has_p2p_addr;
    int64_t  up_s;                  /* seconds since established, -1 not yet */
    uint64_t tx_bytes, rx_bytes;    /* through the tunnel */
    int      srtt_ms;               /* AnLiu's smoothed RTT, -1 none */
    uint32_t retrans;
    int      sublinks;              /* open forwarded connections */
    int      udp_flows;             /* UDP forwards' flows (data-channel.md 15) */
    int      streams;               /* services' open streams and channels (data-channel.md 14) */
    uint64_t udp_out, udp_in;       /* datagrams sent to / received from the peer */
    uint64_t udp_dropped, udp_split;/* not sent (backlog, no flow); sent in more than one AnLiu segment */
    uint64_t udp_ends[4];           /* flows refused (not a resource / mapping), over a limit, failed (a socket),
                                     * the target unreachable (no name, no route): CLOSEs sent or received */
    const char *app;                /* callee: the caller's program ("name ver"), "" unknown */
    int      hosted;                /* callee: the caller is a hosted client (a public mapping) */
} npf_call_info;
void npf_call_info_get(const npf_call *c, npf_call_info *i);
/* Caller, a UDP forward: a datagram from src on the forward's socket lfd for
 * host:port on the peer's side; replies go to src on lfd. 0, or -1 when
 * dropped (no session up: the caller queues it). */
int  npf_call_udp_send(npf_call *c, int lfd, const struct sockaddr_storage *src, socklen_t srclen, const char *host,
                       uint16_t port, const uint8_t *buf, size_t len);
/* The sessions' own grants (npf_call_grant_set) narrowed as npf_scope_narrow
 * does: how many were. */
struct npf_scope_ent;
int  npf_node_grants_narrow(npf_node *n, const struct npf_scope_ent *to);
/* ... resource res dropped from them as npf_scope_drop does (a grant of
 * that resource alone is one of nothing): how many were. */
int  npf_node_grants_drop(npf_node *n, const char *res);
/* The flows of the forward's socket lfd now (each goes when it is quiet for
 * long: data-channel.md 15). */
int  npf_call_udp_flows(const npf_call *c, int lfd);
/* The forward's socket lfd closes: its flows end. */
void npf_call_udp_forget(npf_call *c, int lfd);
/* Caller, a module's kind of forward (npf_fwd_kind): a connection with a
 * virtual local end (npf_tunnel_open_v; *tun gets the tunnel), a datagram
 * of a virtual UDP flow identified by key (npf_udpf_send_v); -1 when the
 * call is not up. npf_node_udp_forget_v ends key's flows in every call. */
struct npf_vend_io;
struct npf_tunnel;
int  npf_call_open_v(npf_call *c, const struct npf_vend_io *v, void *varg, const char *host, uint16_t port,
                     struct npf_tunnel **tun);
int  npf_call_udp_send_v(npf_call *c, void *key, void (*deliver)(void *key, const uint8_t *buf, size_t len),
                         const char *host, uint16_t port, const uint8_t *buf, size_t len);
void npf_node_udp_forget_v(npf_node *n, const void *key);
/* 1 when connections and datagrams may go in (established, tunnel ready); c may be NULL */
int  npf_call_ready(const npf_call *c);
/* the node's calls, newest first (npf_call_next walks on); closed ones stay
 * listed until freed on a later loop turn */
npf_call *npf_node_calls(npf_node *n);
/* the hard-side sockets all punches may hold together (cfg.punch_sockets or the default) */
int npf_node_punch_budget(const npf_node *n);
npf_call *npf_call_next(const npf_call *c);

/* a callee's session, as npf_node_end_callers shows it */
typedef struct npf_caller {
    const uint8_t *pub;             /* the caller's key */
    int            auth;            /* NPF_AUTH_* */
    uint64_t       account;         /* the account its credential named (a grant, a pairing's
                                       identity) and when that was issued; 0: a key alone */
    uint32_t       issued;
    int            hosted;          /* a hosted client's grant */
    int            temp;            /* admitted by a share code for this session only (no row) */
    int            src;             /* its authorization (npf_call_source): NPF_SRC_*, row */
    uint32_t       row;
    int            pending;         /* waiting for the account's key (npf_call_hold) */
} npf_caller;
/* Callee: ends each platform session, past its handshake, for which drop
 * returns why it is admitted no more (for the log; NULL: it stays; direct
 * sessions are not asked). */
void npf_node_end_callers(npf_node *n, const char *(*drop)(const npf_caller *who, void *arg), void *arg);
/* Callee: ends every incoming session, platform and direct, in any state, with why */
void npf_node_end_incoming(npf_node *n, const char *why);
/* Sets up n (cfg, id, hooks copied): loads the server list and, unless
 * cfg.udp_on_demand, opens the main UDP sockets. 0, or -1 (logged): no server
 * list or no socket. Nothing is connected until npf_node_start. */
int  npf_node_init(npf_node *n, npf_loop *loop, const npf_node_cfg *cfg, const npf_identity *id,
                   const npf_node_hooks *hooks, void *arg);
/* Starts the network watch and, with a platform, port mapping and signaling. */
void npf_node_start(npf_node *n);
/* cfg.sig_idle_ms: connects again now if the connection was closed for want
 * of use (why: for the log). 1 when it connects, 0 when it was not closed. */
int  npf_node_wake(npf_node *n, const char *why);
/* UDP signaling for the status (signaling-udp.md 10.1): "ok", "no_answer"
 * (it did not answer, the WebSocket is used), "off" (not for this program,
 * build or server) */
const char *npf_node_udp_sig(const npf_node *n);
/* cfg.udp_on_demand: opens the main sockets now. 0, or -1 (logged). */
int  npf_node_udp_open(npf_node *n);
/* May a session start now? 1 yes (also when it has to go without UDP); 0:
 * the main socket's NAT profile is being measured and n->on_udp_ready(n,
 * hook_arg) follows. */
int  npf_node_udp_ready(npf_node *n);
/* the signaling connection in use (logging in or logged in), NULL none */
static inline npf_sig *node_sig(const npf_node *n) { return n->sc.c[SR_MAIN].s; }
/* Frees the calls and closes everything npf_node_start and npf_node_init
 * opened; pending requests get their callbacks with e NULL. */
void npf_node_stop(npf_node *n);

/* Sends a signaling message; the envelope (v, type, id) is added and
 * data_json is the data object (NULL {}). The text is wiped after sending.
 * request: 0 an event, 1 a request, NPF_REQ_APP an application's request
 * (envelope "app": the platform takes only its platform requests so).
 * Returns the request id (> 0) for a request, 0 for an event, -1 when not
 * connected or it does not fit. */
enum { NPF_REQ_APP = 2 };
int  npf_node_send(npf_node *n, const char *type, int request, const char *data_json);
int  npf_node_reply(npf_node *n, const char *type, const char *reply_to, const char *status,
                    const char *error, const char *data_json);
/* A request with a reply callback: fn gets the reply once, or e NULL when
 * the connection is lost or the node stops first. 0, or -1 (not sent: not
 * connected, or NPF_PENDING_MAX requests waiting). */
int  npf_node_request(npf_node *n, const char *type, const char *data_json, npf_reply_fn fn, void *arg);
/* npf_node_request as NPF_REQ_APP (npf_request) */
int  npf_node_app_request(npf_node *n, const char *type, const char *data_json, npf_reply_fn fn, void *arg);
/* Forgets the waiting requests with callback argument arg: their callbacks never come. */
void npf_node_cancel_requests(npf_node *n, void *arg);

/* Reports a call's end to the platform (call_end): kept until the platform
 * answers, and while signaling is down sent after the next login with how
 * long ago it ended. peer: the peer ended the session. At most NPF_ENDS_MAX
 * wait: when full, the oldest unsent one is replaced, or with every one
 * already sent this one is dropped. */
void npf_node_call_end(npf_node *n, const char *call_id, const char *reason, int peer);

/* the platform's time in Unix ms: since a welcome, its time carried on by
 * npf_mono_ms (the wall clock does not count); before any, the wall clock */
int64_t npf_node_time(const npf_node *n);
/* npf_node_time - the wall clock now, for what adds an offset to
 * npf_unix_ms (the punch's and the NAT probe's wire times) */
int64_t npf_node_clock_offset(const npf_node *n);
/* The next wait of a doubling backoff in ms: *cur becomes first the first
 * time, then doubles up to max; the result has +-25 % jitter. */
int     npf_backoff(int *cur, int first, int max);

/* Parses a server list's payload into out (NPF_MAX_SERVERS entries), its
 * serial and meta: the number of servers, or -1 (logged). */
int npf_serverlist_parse(const char *json, size_t len, npf_server_entry *out, int64_t *serial, npf_list_meta *meta);

/* Write the "nat" object and the "cand" array into an open JSON object;
 * connect_mode secure: no addresses. */
void npf_node_write_nat(npf_node *n, npf_out *w);
void npf_node_write_cands(npf_node *n, npf_out *w);
/* A callable node online: sends nat_report with the NAT profile. */
void npf_node_report_nat(npf_node *n);
/* Writes the spare allocation's status as a JSON object: 1, or 0 (nothing
 * written) when there is none. */
int npf_node_home_status(npf_node *n, npf_out *o);
/* Writes the relays measured as a JSON array of {id, addr, rtt} (rtt -1: no
 * answer): how many (an empty array without a table). */
int npf_node_rs_status(npf_node *n, npf_out *o);
/* The account of the client certificate held (account_cert: the login kept,
 * what the next login shows), 0 none. Parsed, not verified: the platform
 * judges it at the login */
uint64_t npf_node_cert_account(const npf_node *n);
/* connect_mode: 0 p2p (direct paths first, around a VPN), 1 secure (relays
 * only, no address to the peer, the VPN kept). On a change the UDP sockets
 * reopen (npf_node_udp_reset) and the platform is told: at once for secure,
 * for p2p once the NAT is measured again (unless nothing reopens). */
void npf_node_set_secure(npf_node *n, int on);


/* ---- setup helpers ---- */
struct npf_conf;
/* Fills cfg (zeroed first) from conf's platform and network keys; the
 * program sets callable, number, model, fw, app, enroll and offline.
 * Strings point into conf, which must outlive cfg.
 * 0, or -1 (logged): no or bad root, or server without server_pub. */
int npf_node_cfg_from_conf(npf_node_cfg *cfg, const struct npf_conf *conf);
/* Applies conf's log_level to the log; always 0 (the key table checked it). */
int npf_conf_apply_log_level(const struct npf_conf *conf);
/* Reads a seed (Base64url of 32 bytes) from path. Only when path does not
 * exist and create is set, writes a new random one (mode 0600); a file that
 * exists but cannot be read is never replaced. 0, -1. */
int npf_seed_file(const char *path, uint8_t seed[32], int create);
/* A node number from "123 456 789" (spaces and '-' ignored): 9 digits, no
 * leading 0, a valid Damm check digit; 0 otherwise. */
uint64_t npf_number_parse(const char *s);
/* A platform error reply j (NULL: none came) for people: "CODE: meaning",
 * or "CODE (REASON): meaning" with the reply's reason; the code and reason
 * stay first so a console can translate them (signaling.md "错误"). */
void npf_platform_err(const npf_json *j, char *buf, size_t cap);

#endif
