/* libnpf's public API: the one header of the installed library, for
 * applications and device firmware (docs/design/libnpf.md).
 *
 * An npf_t is one identity on the NPF platform: a node others call (a
 * device with its vendor credential, or an enrolled console node), a client
 * that calls nodes, or both. It keeps the signaling connection, makes direct
 * paths to peers (relays when it cannot), and carries in each session port
 * forwards, application data, and services: an application's request for
 * another's resource, with the data channels and media streams it uses.
 *
 * Directories (npf_options): the library only reads conf_dir (npf.conf and
 * the files it names). It writes data_dir: the identity, the number, the
 * pairing state, pinned peer keys, the account certificate, the saved
 * server list, and local.json (settings, peers, forwards and resources saved
 * at run time; its settings override npf.conf's). Every path given to the
 * library is UTF-8, on Windows too (not the ANSI code page).
 *
 * Lifecycle: npf_create, then npf_start or npf_run (once, never after
 * npf_stop), npf_stop, and npf_destroy. The run ends with the event
 * "stopped"; npf_run returns then.
 *
 * Threads:
 *   - Any function may be called from any thread until npf_destroy. While
 *     the instance runs, a call executes on its thread and the caller waits
 *     (npf_media_send only queues). Before the run, a call executes on the
 *     caller's thread, one at a time per instance. After the run, calls
 *     return NPF_ESTATE (functions returning text: NULL).
 *   - npf_destroy may be called from any thread except the instance's own:
 *     from its callbacks it is refused (NPF_ESTATE: an error is logged,
 *     nothing freed, the instance goes on; whoever must free it then calls
 *     npf_destroy again from another thread). It stops the run, waits for it
 *     and for calls in progress, and frees (NPF_OK). No call on the instance
 *     may start after it.
 *   - Instances are independent (thread, log, state); a process may have
 *     several.
 *   - A shared runtime (npf_runtime_new, npf_options.runtime) runs many
 *     instances on a few threads; each instance stays on one thread. Its
 *     callbacks must not block: on its threads a call for an instance on
 *     another thread gives NPF_ESTATE (NULL) and npf_destroy of any
 *     instance is refused (NPF_ESTATE, an error logged), instead of waiting
 *     (two such waits, each for the other's thread, would never end).
 *     npf_run is not available (NPF_ESTATE).
 *
 * Peers, forwards, sessions, services, media streams and channels are
 * numbers (0 = none), never reused while the npf_t lives: a stale number
 * gives NPF_ENOENT.
 *
 * Memory: text returned by a function is the caller's, freed with npf_free;
 * NULL means the run has ended or no memory. What a callback gets is lent
 * for the call only. */
#ifndef NPF_H
#define NPF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) && defined(NPF_SHARED)
#  ifdef NPF_BUILDING
#    define NPF_API __declspec(dllexport)
#  else
#    define NPF_API __declspec(dllimport)
#  endif
#elif defined(__GNUC__)
#  define NPF_API __attribute__((visibility("default")))
#else
#  define NPF_API
#endif

/* The ABI's number, the shared library's soname with it (libnpf.so.2; CMake
 * refuses to build one that differs): raised by a change an application
 * built before would not survive (a function's parameters, a structure's
 * fields moved); 2 since 2026-11-28 (npf_pairing and npf_pairing_* by row). */
#define NPF_API_VERSION 2

typedef struct npf npf_t;
typedef struct npf_runtime npf_runtime;

/* return codes */
enum {
    NPF_OK = 0,
    NPF_EINVAL = -1,        /* bad argument */
    NPF_ENOENT = -2,        /* no such peer, forward, resource, session or stream */
    NPF_ESTATE = -3,        /* not now: not started, not online, no number, the session not up, the run ended,
                               a device's state.json damaged (safe mode); or from a shared runtime's callback
                               for an instance on another thread */
    NPF_EUNAVAIL = -4,      /* not available here: this build, role or npf_options.flags */
    NPF_ETOOBIG = -5,       /* the output buffer or the input is too large */
    NPF_ENOMEM = -6,
    NPF_EFAIL = -7,         /* other failure: the message in err */
    NPF_EBUSY = -8,         /* a limit is reached (media streams, channels, forwards, resources, a queue) */
    NPF_ESAVE = -9,         /* done and in effect, but its file in data_dir (local.json, state.json,
                               terminal.json) not written yet: npf_save writes it (state.json and
                               terminal.json also by themselves within 5 s), else a restart loses it */
    NPF_EEXIST = -10,       /* already there: a peer with this target, or the name is taken */
    NPF_EREADONLY = -11,    /* set by npf.conf or the platform: not changed at run time */
    /* a service request's answers (npf_service_open), and a stream outside a service's slots */
    NPF_EFORBIDDEN = -12,   /* not for this session: no such app resource there, not allowed, not its to open */
    NPF_EREFUSED = -13,     /* the peer's application said no */
    NPF_ETIMEOUT = -14,     /* no answer in time */
    NPF_EVERSION = -15,     /* the peer's application does not speak that protocol version */
    NPF_EACCOUNT = -16,     /* nobody is logged in to an account here: a program whose user logs in on it
                               adds peers only for an account (the message in err starts with need_account);
                               or this terminal is not verified for the account yet (terminal_unverified) */
    NPF_EKEEP = -17         /* refused, nothing changed: what it gives (an account operation: what it
                               starts) is written first, and data_dir could not be written or the state
                               would be too big; npf_save has nothing of it: the call is made again. So
                               too npf_resource_grants_narrow, _drop, which take: the application acts on
                               their being kept */
};

/* limits (NPF_EBUSY when reached) */
#define NPF_PEER_FORWARDS_MAX 64          /* forwards of one peer */
#define NPF_RESOURCES_MAX     32          /* published resources */
#define NPF_PEERS_SAVED_MAX   256         /* peer records in local.json */
#define NPF_PAIRINGS_MAX      256         /* a device's paired callers */
#define NPF_PASSWORD_MAX      127         /* bytes of a pairing password (at least 8) */
#define NPF_NAME_MAX          32          /* bytes of a peer's name */
#define NPF_NICK_MAX          128         /* bytes of UTF-8 of a peer's nick */
#define NPF_FWD_TITLE_MAX     64          /* bytes of UTF-8 of a forward's title */
#define NPF_ROOTS_MAX         2           /* the platform's root keys (one in use, one coming) */

enum { NPF_ROLE_NODE = 0, NPF_ROLE_CLIENT = 1, NPF_ROLE_DIRECT = 2 };
enum { NPF_LEVEL_TRACE = 0, NPF_LEVEL_DEBUG, NPF_LEVEL_INFO, NPF_LEVEL_WARN, NPF_LEVEL_ERROR };
enum { NPF_FRAME_KEY = 1 };
#define NPF_MEDIA_FRAME_MAX (4u << 20)     /* bytes per frame */
#define NPF_MEDIA_SEND_QUEUE (16u << 20)   /* bytes of frames queued from other threads, per instance */

#define NPF_MEDIA_STREAMS_MAX 64          /* sending + receiving, across all sessions of one instance */
#define NPF_CHANNELS_MAX      64          /* channels, opened here or by peers, across all sessions of one instance */
#define NPF_CHANNEL_BUFFER   (2u << 20)   /* bytes a channel holds unacknowledged before npf_channel_send
                                             refuses (NPF_EBUSY); also the most one call sends */

/* why a peer's last session ended (npf_peer_info.end_reason) */
enum { NPF_END_LOCAL = 1,              /* ended here (removed, stopped) */
       NPF_END_PEER,                   /* the other side ended it */
       NPF_END_LOST,                   /* the path was lost */
       NPF_END_REFUSED,                /* not let in: pairing, grant, the device's policy */
       NPF_END_UNREACHABLE,            /* no path could be made */
       NPF_END_PLATFORM,               /* the platform ended or refused it (plan, quota) */
       NPF_END_OTHER };

typedef struct npf_frame_info {
    uint32_t frame_no;          /* from 0, per stream */
    int      flags;             /* NPF_FRAME_KEY */
    uint32_t lost_before;       /* frames lost since the last one delivered */
} npf_frame_info;

/* Callbacks run on the instance's thread, one at a time. Their arguments
 * are lent for the call only: copy what is kept. A callback may call any
 * function of its instance except npf_destroy, and must return soon. Every
 * callback is optional. */
typedef struct npf_callbacks {
    size_t size;                /* set by npf_callbacks_init */
    void *user;
    /* A log line ("date time level message"), level NPF_LEVEL_*. Without
     * this callback lines go to stderr. */
    void (*log)(void *user, int level, const char *line);
    /* An event, details in a JSON object, its members strings unless said
     * (64-bit numbers as decimal strings):
     *   "online" {server: its id (a number), account_id: the account
     *     session's, or null}; "offline" {why};
     *   "enrolled" {number}; "enroll_failed" {error, reason, retry_in: seconds
     *     (a number)}: the platform refused a model credential's enrolment
     *     (reason: signaling.md, enroll); tried again in about retry_in s;
     *   "account" {account_id, or null}: an account session began or ended;
     *   "user_data" {}: the peers a user added were removed (a logout,
     *     another account's login, the device removed from its account);
     *   "peer_done" {peer, why}: a peer gave up (npf_peer_info.state
     *     NPF_PEER_ENDED); "forward" {peer, spec: "-L ...", "-D ...", "-R ..."
     *     or a module's, up: true or false, why}; peer is the peer's target
     *     text ("318204776", "host:9000");
     *   "network" {why, reclaimed}: the process was suspended or the
     *     addresses changed; the library checks and mends its connections
     *     itself; reclaimed true: the system may have taken the process's
     *     sockets back (suspended, a main socket failed: iOS reclaims a
     *     suspended app's, listeners often without an event): the library
     *     made its listeners again, the application makes its own again;
     *   "platform" {type, data: as the platform sent it, null for none;
     *     "upgrade": the offer as kept, {required, min, latest, url, notes,
     *     manifests}, url and manifests https only};
     *   "resources" {session: a number, resources: [{name, type, and target,
     *     title, svc, desc, path, access ("admin"), an app's proto (an array)
     *     and caps (an array) when set, an app's up (a boolean), fixed: true
     *     when from npf.conf}], name: the peer's own name}: the peer's
     *     published list (those this node may use), at the session's start
     *     and when it changes;
     *   "changed" {}: what npf_status_json gives is another (not its
     *     clocks and counters: uptime_s, a session's rtt_ms and bytes): once
     *     for the changes of a turn of the instance's loop, after them, so a
     *     status read at the event has them all. For who shows the status
     *     and would poll it otherwise; it says nothing of what changed;
     *   "stopped" {}: the run has ended; the last event;
     *   and the events of the program's modules (npf/module.h).
     * Any of them may remove the peer (npf_peer_remove), "peer_done" and
     * "forward" of that peer too: nothing more comes of it. */
    void (*event)(void *user, const char *name, const char *json);
    /* A session came up (up 1) or ended (up 0, info {"why"}). Up, info is
     * {"session": a number, "peer": the other side (its number, "key:" and
     * its key's fingerprint, or "-"), "path": "p2p", "relay", "relay
     * (binding)", "ws relay", "direct" or "none", "direction": "out" or
     * "in", "call_id"}, for a caller here also "app" (its program, "name
     * ver", when known) and "hosted": true (a hosted client). Its media
     * streams and channels end first, each with media_closed or
     * channel_closed. */
    void (*session)(void *user, uint32_t session, int up, const char *info);
    /* application data from the session's peer (npf_session_send there) */
    void (*data)(void *user, uint32_t session, const void *buf, size_t len);
    /* The peer opened stream media of a service with its tag
     * (npf_media_opt.tag). Return 1 to take it (frames come to media_frame),
     * 0 to refuse. Without this callback every stream is refused. */
    int  (*media_open)(void *user, uint32_t session, uint32_t service, uint32_t media, int tag);
    void (*media_frame)(void *user, uint32_t media, const void *buf, size_t len, const npf_frame_info *fi);
    /* a stream ended: the peer closed it or its session ended (not after npf_media_close) */
    void (*media_closed)(void *user, uint32_t media);
    /* A sending stream with drop_until_key dropped a frame (too old, over
     * what the stream carries, given up) and refuses frames up to a key
     * frame: send one. Once a run of dropped frames, on npf's thread, as
     * soon as npf_media_send's frame meets it (npf_media_stats counts them
     * too, later) */
    void (*media_dropped)(void *user, uint32_t media);
    /* The peer opened channel of a service with its tag
     * (npf_channel_opt.tag). Return 1 to take it (its bytes come to
     * channel_data, and it sends), 0 to refuse. Without this callback every
     * channel is refused. A service's main channel does not come here. */
    int  (*channel_open)(void *user, uint32_t session, uint32_t service, uint32_t channel, int tag);
    /* bytes of a channel, in order: a byte stream, not the sender's writes */
    void (*channel_data)(void *user, uint32_t channel, const void *buf, size_t len);
    /* npf_channel_send was refused (NPF_EBUSY): the channel takes more now */
    void (*channel_writable)(void *user, uint32_t channel);
    /* a channel ended: the peer closed or refused it, or its session ended
     * (not after npf_channel_close) */
    void (*channel_closed)(void *user, uint32_t channel);
    /* The caller of session asks for a service of this node's app resource
     * res (its service type svc), in protocol version proto (NULL: none),
     * may use the capabilities can_json (a JSON array: what the application
     * lets it do), and says body_json (its application's JSON object, NULL:
     * none). Answer with npf_service_answer within 60 s, here or later.
     * Without this callback requests are refused (unsupported). */
    void (*service_request)(void *user, uint32_t session, uint32_t service, const char *res, const char *svc,
                            const char *proto, const char *can_json, const char *body_json);
    /* A request not answered yet is gone: timeout 1 its 60 s passed, 0 the
     * caller took it back or the session ended. npf_service_answer gives
     * NPF_ENOENT from now on. */
    void (*service_cancel)(void *user, uint32_t session, uint32_t service, int timeout);
    /* The callee says a request of npf_service_open (not answered yet) waits
     * for someone there for up to left_s (1..60) more seconds
     * (npf_service_wait): only a hint, the request's own times stay. */
    void (*service_wait)(void *user, uint32_t session, uint32_t service, int left_s);
} npf_callbacks;

/* The configuration as fields, instead of npf.conf (npf_options.setup).
 * Each field is the npf.conf key of the same meaning (docs/design/libnpf.md);
 * other keys go in npf_options.overrides. NULL / 0 is the default. Keys are
 * raw bytes. Everything is copied by npf_create. */
typedef struct npf_setup {
    size_t         size;               /* set by npf_setup_init */
    /* the platform (every role but NPF_ROLE_DIRECT) */
    const uint8_t (*roots)[32];        /* its root public keys, 1..NPF_ROOTS_MAX */
    int            nroots;
    const void    *serverlist;         /* the signed server list shipped with the program, as bytes, */
    size_t         serverlist_len;
    const char    *serverlist_file;    /* or as a file: one of the two */
    const char    *serverlist_saved;   /* where lists the platform sends are kept; NULL:
                                          data_dir/serverlist-saved.bin; "": not kept */
    const char    *server_url;         /* tests: this one server instead of the list, */
    const uint8_t *server_pub;         /* with its 32-byte key */
    const char    *doh_servers;        /* tests: "IP:PORT=HOST,..." instead of the public DoH services */
    /* a device's identity (NPF_ROLE_NODE); neither: a console node or a client */
    const char    *cred;               /* "NPFD1...": the credential of one device, */
    const char    *password;           /* with its default pairing password */
    const char    *model_cred;         /* "NPFV2...": a model's credential; the device enrols at its first start */
    const char    *serial;             /* model_cred: the device's serial; NULL: its smallest MAC address */
    const char    *hw_info;            /* model_cred: "v1|v2|v3"; NULL: read from the system */
    const char    *model;              /* the product, for the platform's statistics; NULL: "NAS" / "console" */
    /* direct connections (NPF_ROLE_DIRECT, or a node that also listens) */
    const char    *direct_host;        /* listen here for direct peers; NULL: every address */
    uint16_t       direct_port;        /* 0: no direct listener */
    const uint8_t *direct_psk;         /* 32 bytes, with direct_port */
    /* the network */
    int            udp_port;           /* the main UDP port; 0: any */
    int            no_portmap;         /* 1: no PCP / NAT-PMP mapping on the router */
    int            relays_only;        /* 1: connect_mode secure */
    int            max_calls;          /* sessions accepted at once; 0: 32 */
    int            punch_lead_ms;      /* -1: automatic (the default) */
    int            punch_sockets;      /* 0: automatic */
    int            no_host_report;     /* 1: report_host = 0 */
    int            no_hosted_trust;    /* 1: hosted_trust = 0 */
    int            peer_idle_s;        /* idle time of NPF_CONNECT_ON_DEMAND peers without their own; 0: 300 */
    int            machine_peers;      /* 1: machine_peers = on: callers known by their key alone (a
                                          configured peer, machine to machine) may pair and call; 0: people
                                          only, each terminal with the platform's credential for its account */
} npf_setup;

enum { NPF_OPT_NO_SAVED_SETTINGS = 1,  /* local.json's settings are neither applied nor saved */
       NPF_OPT_NO_SAVED_OBJECTS = 2,   /* its peers, forwards and resources are neither brought back nor saved */
       NPF_OPT_NO_LOG_RING = 4 };      /* no recent lines for npf_log_json (saves 16 KB per instance) */

/* ABI: structures only grow at the end. A structure the application passes
 * starts with its size, set by its _init macro with the defaults. A
 * structure the library fills is sized by the macro that passes the
 * caller's sizeof (npf_peer_get, npf_resource_list, ...). The library uses
 * what both builds know: the defaults or zeros for the rest. */
typedef struct npf_options {
    size_t      size;           /* set by npf_options_init */
    const char *conf_dir;       /* read only */
    const char *data_dir;       /* written; NULL: conf_dir */
    const char *conf_file;      /* NULL: "npf.conf" in conf_dir (an absolute path also works) */
    /* settings on top of the configuration, "key = value" lines (tests,
     * command-line options); local.json's settings still override them */
    const char *overrides;
    int         role;           /* NPF_ROLE_NODE: long running (callable with a number, saved peers,
                                   router port mapping); NPF_ROLE_CLIENT: one-off tasks (account,
                                   devices, a session in the foreground); NPF_ROLE_DIRECT: no platform */
    int         log_level;      /* NPF_LEVEL_*; -1: the configuration's log_level */
    const npf_callbacks *cb;    /* NULL: none; copied by npf_create (cb->user is kept as given) */
    /* The program, told to the platform at login and to the other side of a
     * session: a name of 1..32 of a-z 0-9 . _ - and a version of 1..32
     * printable ASCII characters. NULL: "libnpf" and the library's version. */
    const char *app_name;
    const char *app_ver;
    /* a shared runtime to run on; NULL: a thread of the instance's own. It
     * must outlive the instance. */
    npf_runtime *runtime;
    /* NULL: read conf_dir / conf_file. Given: no configuration file is
     * read; conf_dir and conf_file must be NULL and data_dir set. */
    const npf_setup *setup;
    int          flags;         /* NPF_OPT_* */
} npf_options;

NPF_API const char *npf_version(void);
NPF_API int         npf_api_version(void);
/* The defaults, written for size bytes (the application's sizeof: use the
 * macros), so a newer library never writes past an older structure. */
NPF_API void        npf_options_init_size(npf_options *o, size_t size);
NPF_API void        npf_callbacks_init_size(npf_callbacks *cb, size_t size);
NPF_API void        npf_setup_init_size(npf_setup *s, size_t size);
#define npf_options_init(o)    npf_options_init_size((o), sizeof *(o))
#define npf_callbacks_init(cb) npf_callbacks_init_size((cb), sizeof *(cb))
#define npf_setup_init(s)      npf_setup_init_size((s), sizeof *(s))

/* Makes an instance: reads the configuration and the identity (making
 * data_dir and an identity when there are none), opens the UDP socket and
 * brings back the peers local.json saved. NPF_ROLE_CLIENT never does,
 * by design: a client is a one-off task (one session, an account
 * request) whose peers are the ones it makes; the saved ones are the long
 * running node's, which keeps them connected. NPF_OK with *out set; else
 * *out is NULL and the message is in err. */
NPF_API int  npf_create(const npf_options *o, npf_t **out, char *err, size_t errcap);
/* Runs the instance on a thread of its own (or its runtime's) and returns.
 * NPF_ESTATE: started or stopped before. */
NPF_API int  npf_start(npf_t *n);
/* Runs the instance on the calling thread until the run ends. NPF_ESTATE:
 * started or stopped before, or on a shared runtime. */
NPF_API int  npf_run(npf_t *n);
/* Ends the run: the sessions end, then "stopped". Returns at once. */
NPF_API void npf_stop(npf_t *n);
/* NPF_OK: stopped and freed (NULL: nothing to do). NPF_ESTATE: refused on
 * this thread (Threads above), n is as it was. */
NPF_API int  npf_destroy(npf_t *n);
NPF_API void npf_free(void *p);

/* A shared runtime of threads threads (<= 0: one per CPU); NULL: no memory
 * or no thread. npf_runtime_free stops its threads and frees it; NPF_ESTATE
 * while an instance created on it is not destroyed yet. */
NPF_API npf_runtime *npf_runtime_new(int threads);
NPF_API int          npf_runtime_free(npf_runtime *rt);

/* ---- state ---- */

/* identity, server, NAT, peers with their forwards, sessions, the modules' members */
NPF_API char *npf_status_json(npf_t *n);
/* the same for a reader who is not npf's own user (another account of the machine at a service's
 * control interface, a report passed on): without what would make that reader the account's primary
 * or one of its terminals: the recovery codes, the digits a new terminal shows, a trust reset's preview */
NPF_API char *npf_status_json_redacted(npf_t *n);
/* the settings that can change at run time, with their values in effect */
NPF_API char *npf_config_json(npf_t *n);
/* {"lines": the last lines of the log}, up to max bytes (<= 0 or more than
 * 16384: 16384); empty with NPF_OPT_NO_LOG_RING */
NPF_API char *npf_log_json(npf_t *n, int max);
/* A setting in effect, "" when unset; secrets read "(hidden)". NPF_ENOENT:
 * not a configuration key; NPF_ETOOBIG: out is too small. */
NPF_API int   npf_config_get(npf_t *n, const char *key, char *out, size_t cap);
/* Sets a setting; save also writes it to local.json. NPF_OK or NPF_ESAVE:
 * taken, and *restart (NULL: not wanted) says when it applies: 0 now, 1 at
 * the next start (a start-up setting: lost then unless saved). NPF_EINVAL
 * (unknown key, bad value, or only allowed in npf.conf), NPF_EUNAVAIL (save
 * with NPF_OPT_NO_SAVED_SETTINGS); the message in err. */
NPF_API int   npf_config_set(npf_t *n, const char *key, const char *value, int save, int *restart, char *err,
                             size_t errcap);

/* Writes what a failed write left waiting (NPF_ESAVE, npf_node_info.unsaved):
 * local.json, state.json (a device's pairing and owner) and terminal.json
 * (the account's state here); the last two are also tried again every 5 s
 * by themselves. NPF_OK, or NPF_ESAVE again with nothing lost. */
NPF_API int   npf_save(npf_t *n);

/* The application's own data in local.json (its "app" object), by key: 1 to
 * 47 of a-z 0-9 _ - ., at most 8 keys. npf_app_data_get: the value's JSON
 * text (npf_free), NULL when there is none. npf_app_data_set: json (valid
 * JSON, up to 65536 bytes; NULL removes the key), written at once. NPF_OK,
 * NPF_ESAVE (kept, local.json not written yet), NPF_EINVAL (a bad key or
 * value), NPF_EBUSY (8 keys already). */
NPF_API char *npf_app_data_get(npf_t *n, const char *key);
NPF_API int   npf_app_data_set(npf_t *n, const char *key, const char *json);

/* ---- objects: peers, forwards, resources ----
 * Lists: *count is always the number there is; with too small an array the
 * first cap are filled and NPF_ETOOBIG returned. Creating: NPF_OK and
 * NPF_ESAVE give the new number in *out; any other result gives 0 and makes
 * nothing, except NPF_EEXIST for a peer with the same target, which gives
 * that peer's number (the options given are ignored). With
 * NPF_OPT_NO_SAVED_OBJECTS, NPF_PERSIST is NPF_EUNAVAIL. */

enum { NPF_TARGET_NUMBER = 1,          /* a node on the platform, by its number */
       NPF_TARGET_DIRECT = 2 };        /* HOST:PORT with a pre-shared key, no platform */
enum { NPF_CONNECT_KEEP = 0,           /* connected, again after a drop (with backoff) */
       NPF_CONNECT_ONCE = 1,           /* one session: NPF_PEER_ENDED when it ends */
       NPF_CONNECT_ON_DEMAND = 2 };    /* a session when a forward is used, ended when idle */
enum { NPF_PERSIST = 1,                /* saved in local.json, back at the next start */
       NPF_FIXED = 2,                  /* info only: a resource from npf.conf */
       NPF_PLATFORM = 4,               /* info only: a peer the library opened for port mappings saved
                                          on the platform (a hosted client's), or one of its forwards */
       NPF_CONFIGURED = 8,             /* a peer of the program's own configuration (its command line,
                                          its file), not one its user added: needs no account logged
                                          in (NPF_EACCOUNT) and stays when the account's peers go;
                                          not with NPF_PERSIST */
       NPF_AUTO = 16 };                /* a forward the program made by itself on the way to something
                                          else (a resource opened), not one its user asked for: only
                                          kept and told (npf_forward_info, the status's "auto"), for the
                                          program to know which it may take away again; not with
                                          NPF_PERSIST, and no longer one once its peer is saved with it */

typedef struct npf_peer_opt {
    size_t         size;               /* set by npf_peer_opt_init */
    int            target;             /* NPF_TARGET_* */
    uint64_t       number;             /* NPF_TARGET_NUMBER */
    const char    *host;               /* NPF_TARGET_DIRECT: an address or name, IPv6 without brackets */
    uint16_t       port;
    const uint8_t *psk;                /* NPF_TARGET_DIRECT: 32 bytes */
    const char    *password;           /* the device's pairing password, the first time; NULL: a pinned
                                          key or the account's grant lets it in */
    int            connect;            /* NPF_CONNECT_*; ON_DEMAND needs NPF_PERSIST, ONCE excludes it */
    int            idle_ms;            /* NPF_CONNECT_ON_DEMAND: the session ends this long after the
                                          last connection; 0: the instance's peer_idle */
    int            flags;              /* NPF_PERSIST, NPF_CONFIGURED */
    const char    *name;               /* a name for it, unique among the peers; NULL: none */
    const char    *nick;               /* what people see; NULL: none */
    void          *ctx;                /* the application's, given back by npf_peer_get */
} npf_peer_opt;

enum { NPF_PEER_IDLE = 0,              /* on demand, no session now */
       NPF_PEER_WAITING,               /* waiting for the platform (not logged in yet) */
       NPF_PEER_CONNECTING,
       NPF_PEER_CONNECTED,
       NPF_PEER_RETRY,                 /* tried again in retry_in_ms */
       NPF_PEER_ENDED };               /* given up: NPF_CONNECT_ONCE ended, or a need below (tried
                                          again by itself once it is met); it stays until removed */
enum { NPF_NEED_PASSWORD = 1,          /* not paired: the user gives the device's password */
       NPF_NEED_PASSWORD_WRONG = 2,    /* the device refused the last one */
       NPF_NEED_PAIRING_LOST = 4,      /* the device forgot the pairing (reset): a password again */
       NPF_NEED_ACCOUNT = 8,           /* let in through the account: log in again (or, need_account from
                                          the device: it lets in accounts only) */
       NPF_NEED_APPROVAL = 16 };       /* logged in, this terminal not approved by the account's primary yet
                                          (npf_terminal_code there, npf_terminal_approve on the primary) */
/* the share code given last as the peer's password (NPF_PEER_OPT_PASSWORD, npf_peer_opt.password) */
enum { NPF_CODE_NONE = 0,              /* none given */
       NPF_CODE_GIVEN,                 /* its pairing under way (or waiting for the device) */
       NPF_CODE_USED,                  /* it paired: the session it started is (or was) up */
       NPF_CODE_REFUSED };             /* the device took it not (code_why: wrong_share_code, forbidden,
                                          not_paired): the peer goes on as it may without it */

typedef struct npf_peer_info {
    int      target;
    uint64_t number;
    char     host[256];
    uint16_t port;
    char     name[NPF_NAME_MAX + 1], nick[NPF_NICK_MAX + 1];
    int      connect;
    int      flags;                    /* NPF_PERSIST, NPF_PLATFORM, NPF_CONFIGURED */
    int      saved;                    /* NPF_PERSIST and its record in local.json is up to date */
    int      state;                    /* NPF_PEER_* */
    int      needs;                    /* NPF_NEED_* */
    int      retry_in_ms;
    int      end_reason;               /* the last session's NPF_END_*; 0: none yet */
    char     why[64];                  /* the same, or why it waits, for people */
    uint32_t session;                  /* the session up now; 0: none */
    int      nforwards;
    void    *ctx;
    int      code;                     /* NPF_CODE_*: the share code given last */
    char     code_why[32];             /* NPF_CODE_REFUSED: why */
    uint32_t code_gen;                 /* which code that is: each share code given gets the next number
                                          (the same code again while its pairing or session goes on: the
                                          same); a caller of NPF_PEER_OPT_PASSWORD reads it right after,
                                          and takes code, code_why and code_session only while it is its */
    uint32_t code_session;             /* the session that code paired while it is up; 0 none */
    uint32_t ends;                     /* attempts ended so far (a session's end, or one that never came up:
                                          a refusal, a credential not given, the peer offline; not one the
                                          peer follows at once with the next, as for a share code given
                                          while connected); one who
                                          wants this peer's next outcome reads it first: once it moved,
                                          state and why are the outcome of the attempt it waited on (the
                                          one under way then, or the next) */
} npf_peer_info;

NPF_API void npf_peer_opt_init_size(npf_peer_opt *o, size_t size);
#define npf_peer_opt_init(o) npf_peer_opt_init_size((o), sizeof *(o))

/* Adds a peer and starts connecting when running. NPF_EINVAL (bad options,
 * with the message in err), NPF_EEXIST (the target or the name is taken),
 * NPF_EUNAVAIL (no platform with NPF_ROLE_DIRECT, or no peers in this
 * build), NPF_EBUSY (NPF_PEERS_SAVED_MAX), NPF_EACCOUNT. */
NPF_API int npf_peer_create(npf_t *n, const npf_peer_opt *o, uint32_t *peer, char *err, size_t errcap);
/* Ends its session and removes its forwards; a persisted one leaves
 * local.json. NPF_EREADONLY: an NPF_PLATFORM peer. From any callback too. */
NPF_API int npf_peer_remove(npf_t *n, uint32_t peer);
/* by target ("318204776", "host:9000") or name */
NPF_API int npf_peer_find(npf_t *n, const char *target_or_name, uint32_t *peer);
NPF_API int npf_peer_list(npf_t *n, uint32_t *peers, size_t cap, size_t *count);
NPF_API int npf_peer_get_size(npf_t *n, uint32_t peer, npf_peer_info *out, size_t size);
#define npf_peer_get(n, peer, out) npf_peer_get_size((n), (peer), (out), sizeof *(out))
/* Tries now: starts an idle on-demand peer's session, retries a peer
 * waiting for its retry, tries an ended one again; while this node is not
 * online, the next login within 30 s starts it. NPF_ESTATE: not running;
 * NPF_EREADONLY: an NPF_PLATFORM peer. */
NPF_API int npf_peer_connect_now(npf_t *n, uint32_t peer);

/* Changes one setting of a peer. Int options: val points to an int, len
 * sizeof(int). Strings: NUL-terminated, len 0; "" removes. CTX: the pointer
 * itself as val, len 0. A wrong len or value, a string too long or an
 * unknown option: NPF_EINVAL, the peer unchanged. A persisted peer is saved
 * after the change (NPF_ESAVE: in effect, not written yet). On an
 * NPF_PLATFORM peer CONNECT, IDLE_MS and PERSIST are NPF_EREADONLY,
 * PASSWORD NPF_EINVAL. */
enum { NPF_PEER_OPT_CONNECT = 1,       /* NPF_CONNECT_*. KEEP connects now if there is no session.
                                          ON_DEMAND needs NPF_PERSIST and no remote forward; the
                                          session goes on and the idle time runs from now. ONCE ends
                                          the peer with its session (at once without one); not for
                                          a persisted peer. */
       NPF_PEER_OPT_IDLE_MS,           /* on demand: ms without a connection before the session
                                          ends, 0..86400000; 0: the instance's peer_idle. Kept for
                                          later when the peer is not on demand. */
       NPF_PEER_OPT_PERSIST,           /* 1: saved now with its forwards (not ONCE). 0: not brought
                                          back at the next start, its forwards leave local.json, its
                                          pinned key and names stay (not ON_DEMAND). */
       NPF_PEER_OPT_NAME,              /* NPF_NAME_MAX; NPF_EEXIST: another peer's */
       NPF_PEER_OPT_NICK,              /* NPF_NICK_MAX */
       NPF_PEER_OPT_CTX,
       NPF_PEER_OPT_PASSWORD };        /* a platform peer not paired yet, or whose password was
                                          refused: tried at once, not kept (NPF_PASSWORD_MAX). A
                                          share code goes to the device even when the peer is
                                          paired: a session it did not pair ends, the next pairs
                                          with the code (npf_peer_info.code says how it went);
                                          NPF_EEXIST: the session up is that code's already */
NPF_API int npf_peer_setopt(npf_t *n, uint32_t peer, int opt, const void *val, size_t len);

enum { NPF_FWD_LOCAL = 1,              /* -L: a port here to a target on the peer's side */
       NPF_FWD_SOCKS = 2,              /* -D: a SOCKS5 proxy here, through the peer */
       NPF_FWD_REMOTE = 3 };           /* -R: a port on the peer to a target here */
enum { NPF_PROTO_TCP = 0, NPF_PROTO_UDP = 1 };

typedef struct npf_endpoint {
    const char *host;                  /* IPv6 without brackets; listen: NULL is 127.0.0.1 */
    uint16_t    port;                  /* listen: 0 is picked (here by the system, for -R by the peer) */
} npf_endpoint;

typedef struct npf_forward_opt {
    size_t       size;                 /* set by npf_forward_opt_init */
    int          kind;                 /* NPF_FWD_* */
    int          proto;                /* NPF_PROTO_*; UDP: LOCAL and REMOTE only */
    npf_endpoint listen;               /* an IP address (-R: of the peer), "localhost" or "*", not a name; NULL: 127.0.0.1 */
    npf_endpoint target;               /* NPF_FWD_SOCKS: none */
    int          flags;                /* NPF_PERSIST: saved with its peer, which must be NPF_PERSIST;
                                          NPF_AUTO */
    const char  *title;                /* the name people gave it, up to NPF_FWD_TITLE_MAX bytes of plain
                                          UTF-8; NULL or "": none (saved with it) */
    void        *ctx;
} npf_forward_opt;

enum { NPF_FWD_WAITING = 0,            /* for the session (-R: for the peer to listen) */
       NPF_FWD_UP,                     /* listening (here, or on the peer for -R) */
       NPF_FWD_FAILED };               /* why_code says why; tried again with backoff
                                          (NPF_FWD_WHY_FORBIDDEN: with the next session only) */
enum { NPF_FWD_WHY_NONE = 0,
       NPF_FWD_WHY_PORT_IN_USE,        /* the port here is taken */
       NPF_FWD_WHY_BIND,               /* the listen address cannot be bound here */
       NPF_FWD_WHY_FORBIDDEN,          /* -R: the peer's reverse resource does not allow it */
       NPF_FWD_WHY_TOO_MANY,           /* -R: 16 reverse mappings in the session already */
       NPF_FWD_WHY_REQUEST,            /* -R: the request failed or timed out */
       NPF_FWD_WHY_OTHER };            /* why has the text */

typedef struct npf_forward_info {
    uint32_t peer;
    int      kind, proto;
    int      flags, saved;             /* as for peers */
    char     listen_host[64];
    uint16_t listen_port;              /* the port in use (also when 0 was asked); 0: not yet */
    char     target_host[256];
    uint16_t target_port;
    int      state;                    /* NPF_FWD_* */
    int      why_code;                 /* NPF_FWD_FAILED: NPF_FWD_WHY_* */
    char     why[64];
    int      conns;                    /* connections open now; a local UDP forward: its flows (each
                                          goes when quiet for long) */
    uint32_t refused;                  /* connections the peer refused so far (its resources) */
    char     refused_why[64];          /* the last refused one's target */
    char     title[NPF_FWD_TITLE_MAX + 1];   /* "" none */
    void    *ctx;
} npf_forward_info;

NPF_API void npf_forward_opt_init_size(npf_forward_opt *o, size_t size);
#define npf_forward_opt_init(o) npf_forward_opt_init_size((o), sizeof *(o))

/* Adds a forward to a peer. NPF_EFAIL: the port here is taken or the
 * address cannot be bound (nothing is kept); NPF_EBUSY:
 * NPF_PEER_FORWARDS_MAX; NPF_EREADONLY: an NPF_PLATFORM peer; NPF_EINVAL:
 * bad options (also -R on an on-demand peer). The message is in err. */
NPF_API int npf_forward_create(npf_t *n, uint32_t peer, const npf_forward_opt *o, uint32_t *fwd, char *err,
                               size_t errcap);
/* NPF_EREADONLY: a forward of an NPF_PLATFORM peer or of a module */
NPF_API int npf_forward_remove(npf_t *n, uint32_t fwd);
/* peer 0: every peer's */
NPF_API int npf_forward_list(npf_t *n, uint32_t peer, uint32_t *fwds, size_t cap, size_t *count);
NPF_API int npf_forward_get_size(npf_t *n, uint32_t fwd, npf_forward_info *out, size_t size);
#define npf_forward_get(n, fwd, out) npf_forward_get_size((n), (fwd), (out), sizeof *(out))
/* as npf_peer_setopt; NPF_FWD_OPT_CTX: the pointer as val, len 0;
 * NPF_FWD_OPT_TITLE: a string, len 0, "" removes it (saved with a saved
 * forward; NPF_EREADONLY: as for npf_forward_remove) */
enum { NPF_FWD_OPT_CTX = 1, NPF_FWD_OPT_TITLE };
NPF_API int npf_forward_setopt(npf_t *n, uint32_t fwd, int opt, const void *val, size_t len);

enum { NPF_RES_TCP = 1, NPF_RES_UDP, NPF_RES_NET, NPF_RES_SOCKS, NPF_RES_REVERSE, NPF_RES_APP };
/* npf_resource.access: every caller, or admins only (security.md 8.6) */
enum { NPF_ACCESS_ALL = 0, NPF_ACCESS_ADMIN = 1 };

/* a resource this node publishes: what its callers may reach through it, or
 * (app) a service an application here provides (data-channel.md 7.2) */
typedef struct npf_resource {
    size_t       size;                 /* set by npf_resource_init */
    int          type;                 /* NPF_RES_* */
    const char  *name;                 /* unique: an id, 1 to 64 of a-z 0-9 - _ . */
    const char  *svc;                  /* tcp / udp: "http", "https", "rdp", "ssh" ...; NULL: none;
                                          app (required): its service type, "rustdesk", "camera" or
                                          namespaced, "com.acme.printer" (up to 63 bytes) */
    npf_endpoint service;              /* tcp / udp: an IP address (no brackets) or localhost, and port */
    const char  *rule;                 /* net / socks: "lan", "*", ADDR[/PREFIX][:PORT[-PORT]];
                                          udp without a service host: "lan", "*" or ADDR[/PREFIX][:PORT[-PORT]];
                                          reverse: [lan:]"*", PORT or PORT-PORT; up to 63 bytes */
    const char  *path;                 /* a web page: the page to open; NULL: "/" */
    const char  *desc;                 /* up to 256 bytes; NULL: none */
    int          flags;                /* NPF_PERSIST */
    const char  *title;                /* the name people see, up to 64 bytes of UTF-8; NULL: none */
    int          access;               /* NPF_ACCESS_ALL (default) or NPF_ACCESS_ADMIN */
    int          off;                  /* 1: paused, kept as it is: nobody reaches it (admins neither), no
                                          caller sees it, until it is put again with 0 */
    /* app only: its protocol versions ("SVC/N", preferred first, up to 4),
     * its application runs (default 1), its capabilities (a-z 0-9 -, up
     * to 15 bytes each, up to 16) */
    const char *const *proto;
    size_t       nproto;
    int          up;
    const char *const *caps;
    size_t       ncaps;
} npf_resource;

typedef struct npf_resource_info {
    int      type, flags, saved;       /* flags: NPF_PERSIST, NPF_FIXED */
    char     name[65], svc[64];
    char     host[64];                 /* tcp, udp of one service */
    uint16_t port;
    char     rule[64];                 /* net / socks / reverse, udp of "*" or networks */
    char     path[129], desc[257];
    char     title[65];
    int      access;                   /* NPF_ACCESS_* */
    int      off;                      /* paused */
    int      up, nproto, ncaps;        /* app */
    char     proto[4][81], caps[16][16];
} npf_resource_info;

NPF_API void npf_resource_init_size(npf_resource *r, size_t size);
#define npf_resource_init(r) npf_resource_init_size((r), sizeof *(r))
/* Adds a resource, or replaces the one of that name as given (a persisted
 * one replaced by one without NPF_PERSIST leaves local.json). NPF_EINVAL
 * (the message in err), NPF_EBUSY (NPF_RESOURCES_MAX), NPF_EREADONLY (one
 * from npf.conf). */
NPF_API int npf_resource_put(npf_t *n, const npf_resource *r, char *err, size_t errcap);
/* NPF_ENOENT: none of that name; NPF_EREADONLY: one from npf.conf */
NPF_API int npf_resource_remove(npf_t *n, const char *name);
/* peer 0: this node's; else what that peer published, as last heard */
NPF_API int npf_resource_list_size(npf_t *n, uint32_t peer, npf_resource_info *out, size_t size, size_t cap,
                                   size_t *count);
#define npf_resource_list(n, peer, out, cap, count) \
    npf_resource_list_size((n), (peer), (out), sizeof *(out), (cap), (count))

/* ---- a device's pairing and owner (state.json in data_dir) ----
 * Only for a node with a number, out of safe mode (state.json and its copy
 * damaged: nothing read or changed; npf_status_json's state_damaged): else
 * NPF_ESTATE. state.json not written: what takes access away is in effect
 * (NPF_ESAVE), what gives it did not happen (NPF_EKEEP). */

NPF_API int npf_pairing_password_get(npf_t *n, char *out, size_t cap);
/* 8 .. NPF_PASSWORD_MAX bytes, else NPF_EINVAL */
NPF_API int npf_pairing_password_set(npf_t *n, const char *password, char *err, size_t errcap);
#define NPF_LABEL_MAX 64                  /* bytes of UTF-8 of a pairing's or share code's label */
#define NPF_SCOPE_ITEMS_MAX 32            /* resources in a scope */
/* an item of a scope (security.md 8.6): a resource of this node, by name,
 * and the capabilities of it given (an app's): can NULL every one, else
 * ncan of them (0: the base ones only) */
typedef struct npf_scope_item {
    const char        *res;
    const char *const *can;
    int                ncan;
} npf_scope_item;
/* A row of the list of who may call this device. People connect to
 * devices: a row is an account (whichever of its terminals shows the
 * platform's credential for it), made when one of them paired with the
 * password (an admin) or a share code (a member). Machine to machine (a
 * peer the device's admin configured; only while npf.conf's machine_peers
 * is on) a row is that peer's key. The owner account is not a row
 * (npf_status_json's owner). */
typedef struct npf_pairing {
    uint32_t row;                      /* its number here, never used twice: what the functions below take */
    uint64_t account;                  /* the account; 0: a key's row (machine to machine) */
    char    login[64];                 /* the account's login name, masked, as the platform said; "" not
                                          known (offline, or not asked yet) */
    uint8_t key[32];                   /* a key's row: the caller's public key; zeros for an account's */
    int64_t since;                     /* Unix time it paired */
    int     admin;                     /* 1: an admin (paired with the password: it may configure this
                                          node in a session, security.md D25), 0 a member (a share code) */
    int     scoped;                    /* a member that may not use every resource */
    char    label[NPF_LABEL_MAX + 1];  /* the admin's name for it, only shown; "" none */
    int64_t until;                     /* a member's expiry (Unix time; then removed), 0 never */
} npf_pairing;
NPF_API int npf_pairing_list_size(npf_t *n, npf_pairing *out, size_t size, size_t cap, size_t *count);
#define npf_pairing_list(n, out, cap, count) npf_pairing_list_size((n), (out), sizeof *(out), (cap), (count))
/* row 0: all of them; NPF_ENOENT: no such row. An account's every terminal
 * (a key's row: that peer) is let in no more, its sessions end. */
NPF_API int npf_pairing_remove(npf_t *n, uint32_t row);
/* A row's label (up to NPF_LABEL_MAX bytes of UTF-8, cleaned as a
 * resource's title; "" removes it): only shown. NPF_ENOENT: no such row;
 * NPF_EINVAL: too long, or the state too big; NPF_EKEEP: not changed. */
NPF_API int npf_pairing_label_set(npf_t *n, uint32_t row, const char *label);
/* A member's scope: nitems items (each a resource here, not of access
 * admin, can among its caps), 0 every resource. Its sessions end when it
 * may use less than before. NPF_EINVAL (the message in err): bad items,
 * or an admin, or the state too big; NPF_ENOENT: no such row; NPF_ESAVE: a
 * scope with nothing the member had not, in effect; NPF_EKEEP: any other,
 * not changed. */
NPF_API int npf_pairing_scope_set(npf_t *n, uint32_t row, const npf_scope_item *items, int nitems,
                                  char *err, size_t errcap);
/* Those given the resource name by its name alone (every capability of it:
 * members, the share codes not yet used, the sessions on a share code of
 * their own) are given the ncaps capabilities caps of it instead (0: its
 * base ones only); who was given capabilities of it by name, the admins and
 * the members of every resource stay as they are. For a resource about to
 * gain a capability that those given it before were not meant to have (a
 * file share turned writable): call it first, turn the capability on only
 * when it says NPF_OK. Nothing is checked against the resources published
 * now (name need not be published, a scope may name others that are gone);
 * the sessions that may use less end. NPF_EINVAL: a bad name or
 * capability; NPF_EKEEP: not saved (or safe mode, the state file too big),
 * and then nobody's grant changed. */
NPF_API int npf_resource_grants_narrow(npf_t *n, const char *name, const char *const *caps, int ncaps);
/* The resource name forgotten for good (its publisher will not publish it
 * again as the same thing: a later resource of that name is another one and
 * inherits nobody): its item goes from every member's scope and from every
 * share code not yet used, however it was given (by name alone or with
 * capabilities), and from the grants of the sessions on a share code of
 * their own. A member whose scope named nothing else keeps an EMPTY scope:
 * its row stays (npf_pairing_list: scoped), it is still paired and may use
 * nothing until an admin gives it something; never "no scope", which is
 * every resource. A share code left with nothing is removed. The admins and
 * the members of every resource stay as they are. Nothing is checked against
 * the resources published now and the resource itself is not removed
 * (npf_resource_remove); the sessions that may use less end. NPF_EINVAL: a
 * bad name; NPF_EKEEP: not saved (or safe mode, the state file too big),
 * and then nobody's grant changed. */
NPF_API int npf_resource_grants_drop(npf_t *n, const char *name);
/* A member's expiry: Unix time within a year from now, 0 never. NPF_EINVAL:
 * past, too far, an admin, or the state too big; NPF_ENOENT: no such row;
 * NPF_ESAVE: a sooner one, in effect; NPF_EKEEP: a later one (or none), not
 * changed. */
NPF_API int npf_pairing_until_set(npf_t *n, uint32_t row, int64_t until);
/* Forgets the owner account here, and so the share codes; its
 * sessions end and the platform is asked to forget it until it answers.
 * The rows and their roles stay. */
NPF_API int npf_owner_reset(npf_t *n);

/* ---- a device's share codes (security.md D25) ----
 * A caller pairs with a share code (XXXX-XXXX-XXXX, given as its peer's
 * password after share_resolve: npf_request) as a member. The platform
 * names the code's node by its first group, the locator, so making one
 * needs the platform; a device needs an owner account, but for one enrolled
 * with a model credential (the platform says). Only the locator and a hash
 * are kept: the whole code is told once, to npf_share_new's callback.
 * The codes go when the owner changes. */
typedef struct npf_share_info {
    char    locator[8];                /* the code's first group */
    int64_t uses;                      /* pairings left */
    int64_t expires;                   /* Unix time */
    int     temp;                      /* for its session only: a pairing leaves no record */
    char    label[NPF_LABEL_MAX + 1];  /* whom it is for; "" none */
    int64_t member_ttl_s;              /* the members' life from their pairing, 0 for ever */
    int     nresources;                /* the scope's resources; 0: every one */
    char    resources[NPF_SCOPE_ITEMS_MAX][65];
} npf_share_info;
/* rc NPF_OK with code and s, else code and s NULL: NPF_EBUSY (NPF_SHARES_MAX
 * live, or the platform's limit), NPF_ESTATE (the platform's connection was
 * lost), NPF_EUNAVAIL (no owner account), NPF_EKEEP (state.json could not be
 * written: no code was made), NPF_EFAIL (refused) */
typedef void (*npf_share_cb)(void *user, int rc, const char *code, const npf_share_info *s);
#define NPF_SHARES_MAX 16
#define NPF_SHARE_CODE_LEN 15              /* XXXX-XXXX-XXXX and its NUL */
#define NPF_MEMBER_TTL_MAX (365 * 86400)
typedef struct npf_share_opt {
    size_t                size;        /* set by npf_share_opt_init */
    int                   uses;        /* 1..100 (default 1) */
    int64_t               ttl_s;       /* the code's life: up to 30 days (default 24 h) */
    const npf_scope_item *resources;   /* its scope (security.md 8.6): nresources items, 0 every resource */
    int                   nresources;
    int                   temp;        /* 1: for the session only, no member record (not with member_ttl_s) */
    const char           *label;       /* whom it is for (NPF_LABEL_MAX), its members keep it; NULL none */
    int64_t               member_ttl_s;/* its members' life, 0 for ever, up to NPF_MEMBER_TTL_MAX */
} npf_share_opt;
NPF_API void npf_share_opt_init_size(npf_share_opt *o, size_t size);
#define npf_share_opt_init(o) npf_share_opt_init_size((o), sizeof *(o))
/* A share code as o says (NULL: the defaults). NPF_OK: cb comes once, on
 * the instance's thread, when the platform has answered. NPF_EINVAL: bad
 * options (the message in err: a resource unknown or of access admin, a
 * capability it has not); NPF_ESTATE: not online (or no number, safe
 * mode), NPF_EBUSY: NPF_SHARES_MAX live or asked for. */
NPF_API int npf_share_new(npf_t *n, const npf_share_opt *o, npf_share_cb cb, void *user, char *err, size_t errcap);
/* the live codes (not expired, not used up), oldest first */
NPF_API int npf_share_list_size(npf_t *n, npf_share_info *out, size_t size, size_t cap, size_t *count);
#define npf_share_list(n, out, cap, count) npf_share_list_size((n), (out), sizeof *(out), (cap), (count))
/* Revokes the code with this locator (here and on the platform). NPF_ENOENT: none. */
NPF_API int npf_share_del(npf_t *n, const char *locator);

/* ---- this node, sessions, the network ---- */

enum { NPF_NAT_UNKNOWN = 0, NPF_NAT_EIM, NPF_NAT_ADM, NPF_NAT_APDM };
enum { NPF_PATH_DIRECT = 1, NPF_PATH_UDP_RELAY, NPF_PATH_WS_RELAY };

typedef struct npf_node_info {
    uint64_t number;                   /* 0: none yet */
    int      role;
    int      online;                   /* logged in to the platform */
    int      server;                   /* its id; 0: none */
    uint64_t account_id;               /* the account session; 0: none */
    int      enrolling;                /* a model credential without a number yet */
    int      nat, nat_filtering;       /* NPF_NAT_*: the mapping, the filtering */
    char     public_addr[64];          /* as the probe saw it; "": not known */
    uint16_t udp_port;
    int64_t  started;                  /* Unix time; 0: not running */
    int      peers, sessions;
    int      unsaved;                  /* changes waiting for local.json, state.json or terminal.json (npf_save) */
} npf_node_info;

typedef struct npf_session_info {
    uint32_t peer;                     /* its peer; 0: someone calling here */
    uint64_t number;                   /* the other side's number; 0: none */
    int      outgoing;
    int      path;                     /* NPF_PATH_* */
    char     call_id[40];
    int      temp;                     /* incoming by a share code for this session only (no record) */
    char     label[NPF_LABEL_MAX + 1]; /* temp: its code's label */
    int      role;                     /* incoming: who the caller is on this device's list:
                                          NPF_SESSION_OWNER, NPF_SESSION_ADMIN (both may administer it in
                                          the session) or NPF_SESSION_MEMBER (also temp);
                                          0 none (outgoing, a direct or hosted session) */
    uint8_t  key[32];                  /* the other side's public key (the terminal's; npf_pairing.key for a
                                          configured peer); zeros before the handshake and for a direct
                                          connection (no keys) */
    uint64_t account;                  /* incoming: the account the caller's credential named; 0: a key
                                          alone (machine to machine), a direct session */
    uint32_t row;                      /* incoming: its row (npf_pairing.row); 0: the owner's, or none */
} npf_session_info;
enum { NPF_SESSION_ADMIN = 1, NPF_SESSION_MEMBER = 2, NPF_SESSION_OWNER = 3 };

NPF_API int npf_node_get_size(npf_t *n, npf_node_info *out, size_t size);
#define npf_node_get(n, out) npf_node_get_size((n), (out), sizeof *(out))
/* This node's identity public key (X25519, the key the platform and peers
 * know it by) in base64url: NPF_KEY_TEXT_LEN characters and a NUL.
 * NPF_ETOOBIG: cap is too small. Works before the run. */
#define NPF_KEY_TEXT_LEN 43
NPF_API int npf_node_key(npf_t *n, char *out, size_t cap);
NPF_API int npf_session_get_size(npf_t *n, uint32_t session, npf_session_info *out, size_t size);
#define npf_session_get(n, session, out) npf_session_get_size((n), (session), (out), sizeof *(out))
NPF_API int npf_session_list(npf_t *n, uint32_t *sessions, size_t cap, size_t *count);
/* The network changed (a VPN up or down, another Wi-Fi): the sockets are
 * opened again and the peers try again. NPF_ESTATE: not running. */
NPF_API int npf_network_changed(npf_t *n);

/* ---- commands and platform requests ---- */

/* Runs a command: libnpf's own ("set KEY VALUE [--no-save]" as
 * npf_config_set, "netcheck" as npf_network_changed) or one of the
 * program's modules (npf/module.h). cb gets the exit code and the output
 * text on the instance's thread, before npf_command returns or later when
 * the platform has answered; an unknown command gives code 2. The
 * arguments are copied. NPF_OK when it runs. */
typedef void (*npf_text_cb)(void *user, int code, const char *text);
NPF_API int npf_command(npf_t *n, int argc, const char *const *argv, npf_text_cb cb, void *user);

/* Sends a request to the platform (signaling.md): any type, marked as an
 * application's; the platform takes only its platform requests so (account_*,
 * device_*, share_*, mapping_*, hosted_* ...: the library's own messages get
 * unsupported_type). data_json is a JSON object or NULL, else NPF_EINVAL.
 * key_proof adds this connection's key proof (account_register,
 * account_login, password_reset_finish, auth_finish, hosted_login). The
 * library keeps the account session the platform reports (event "account").
 * cb gets, on the instance's thread, the whole reply in JSON, or NULL when
 * the connection was lost. NPF_ESTATE: not online.
 * In a program whose user logs in on it (the owner of its device is the
 * account logged in: npf's console), the peers a user added, with their
 * names and forwards, are the account's on this machine. account_logout
 * ends their sessions, removes them here, then logs out; offline too
 * (answered ok with "later", the platform told at the next login; a login
 * before that: NPF_EBUSY). Its state is written first: NPF_EKEEP when
 * data_dir cannot be written, and nothing changed (not logged out). The devices are told nothing: they list the
 * account, not this terminal. A session the platform ended otherwise keeps
 * them, out of use, until the same account logs in again; while that lasts
 * the requests that log in carry takeover (another account takes the
 * device, and the peers of the one before go).
 * The account's requests (signaling.md "终端": terminal_list,
 * terminal_revoke, account_logout_others, device_unbind, node_retire) go
 * this way too; those that write get their operation number here
 * (device-account.md 0.8; one at a time: NPF_EBUSY while one waits);
 * recovery_set and trust_reset keep their new code or key first: NPF_EKEEP
 * when they cannot, nothing sent. The
 * library follows what the platform makes of this terminal
 * (npf_status_json's approved, primary, has_primary; the event "account").
 * A platform of another version (its welcome without acct 2) is not logged
 * in to: NPF_EUNAVAIL, platform_mismatch. */
typedef void (*npf_reply_cb)(void *user, int ok, const char *reply);
NPF_API int npf_request(npf_t *n, const char *type, const char *data_json, int key_proof, npf_reply_cb cb,
                        void *user);
/* A login proves the account's password. To connect to the account's
 * devices this terminal needs the account primary's approval too
 * (device-account.md 0.4): until then its peers end with
 * NPF_NEED_APPROVAL. The account's first terminal, the one that registered
 * it, is its primary (npf_request account_register: its reply's data has
 * "recovery", the recovery code shown once, and "recovery_id", and the
 * status keeps them as "recovery_code" and "recovery_id" until
 * npf_recovery_ack). So is one the session says may
 * set the account key up (establish: a trust reset's, a migrated one) of an
 * account without a key: the library does it by itself, the status shows
 * its recovery code the same way.
 *
 * npf_terminal_code (on the new terminal): six digits for the user to type
 * on the primary. cb gets, on the instance's thread, first the reply
 * {"data":{"digits","id","expires"}} (id: this terminal, expires: Unix s,
 * 5 minutes), then, once more, how it ended: ok when the platform holds the
 * primary's approval of this terminal by this very run (its tcert, and its
 * approved_req this run's record: an approved terminal showing digits, or a
 * tcert held from before, ends nothing), else "error" with expired, timeout
 * (the primary did not finish within 30 s), replaced (new digits shown),
 * logged_out, bad_credential, not_saved (this terminal's state could not
 * be written: not confirmed to the primary), offline; ok with {"transfer": true} when the
 * primary handed its role over instead (below). The event "approval"
 * {role, state[, error]} follows it as well, and npf_status_json's
 * "approval" {role, state, digits, id, expires} shows the digits; once a
 * run of this terminal failed (not replaced), {role "new", state "failed",
 * error} until the next run or the approval.
 *
 * npf_terminal_approve (on the primary): terminal (its id: terminal_list /
 * the digits' id) and the digits it shows. cb gets one reply: ok, or
 * "error" with wrong_digits (nothing was signed: the terminal shows new
 * digits for another try), timeout, used, not_waiting, not_found,
 * not_primary, terminal_limit, pending (the platform's answer did not come:
 * the request is sent again as it is), offline.
 *
 * npf_terminal_transfer (on the primary): as npf_terminal_approve, but the
 * terminal becomes the primary (device-account.md 0.6): auth_json, the
 * account's {"password"} (or {"transaction_id", "code"} of a confirmation
 * without a password), lets the platform take it (primary_offer; for 10
 * minutes a second try with new digits needs none: NULL; one given asks
 * again; the status' "transfer_offer" {to, expires} says while it holds:
 * made by this primary, under the account key in effect and the escrow's
 * version: a new recovery code voids it). Without auth_json the right is
 * checked with the platform first (primary_offer without auth): voided
 * there (a new code, another terminal's recovery_get, a login of either
 * side since), it goes here and cb is need_password (ask for the password
 * or the confirmation again). cb: ok with
 * {"id", "transfer": true} once the terminal holds the succession, or the
 * errors above and need_password, auth_failed. The terminal takes over by
 * itself; this one stays the primary until the platform's new generation
 * comes, then is an approved terminal.
 *
 * All three: NPF_OK started (cb comes); NPF_EACCOUNT nobody logged in;
 * NPF_ESTATE not online; NPF_EBUSY an approval is on its way, or wrong
 * digits before (the wait doubles from a minute, to a day; the status'
 * "approval_wait" says the seconds left: the primary's side on the primary,
 * else this terminal's);
 * NPF_EFORBIDDEN not the primary (npf_terminal_code: the primary, which
 * none approves); NPF_EINVAL bad arguments; NPF_EKEEP the terminal's state
 * could not be written: nothing was sent, nothing changed. */
NPF_API int npf_terminal_code(npf_t *n, npf_reply_cb cb, void *user);
NPF_API int npf_terminal_approve(npf_t *n, const char *terminal, const char *digits, npf_reply_cb cb, void *user);
NPF_API int npf_terminal_transfer(npf_t *n, const char *terminal, const char *digits, const char *auth_json,
                                  npf_reply_cb cb, void *user);
/* The primary lost (device-account.md 0.6): this terminal takes over with
 * the account's recovery code, which never leaves it (it opens the account
 * key's escrow here). Errors are the platform's: "error" its code and
 * "message" its reason where it has one (conflict and terminals of
 * conflict:terminals), else the library's words.
 * npf_primary_recover: cb once, ok with {"kind", "state": "confirm",
 * "terminals": [{id, name, number, primary, keep, new, unchecked,
 * mappings}]} (the account's other approved terminals: keep is the default,
 * the primary of before never), or "error" with auth_failed (not the
 * account's code), rate_limited / recovery (5 wrong ones: 24 hours),
 * not_found (no escrow), bad_escrow, offline. npf_primary_commit: the user
 * confirmed: keep and drop the ids kept and not kept (comma-separated); one
 * neither names as the list showed it ("keep"; one marked "new" is not
 * kept: only keep brings it back), but with keep given (the whole choice) a
 * "new" one neither names (it came after the list the user saw) is asked
 * about: the answer is conflict / terminals with the list again. One that
 * cannot be kept (the primary of before in a recovery, "unchecked") never
 * is. A new recovery
 * code is made and shown (status "takeover" {state, recovery_code}, not in
 * effect yet) before primary_set goes. cb once: ok with {"recovery",
 * "voided": {"id": public mappings voided}}, or "error" with conflict /
 * terminals (the list changed: confirm again, the new ones not kept; data
 * as npf_primary_recover's), conflict / gen, expired / right,
 * rate_limited / daily (the new code is void; data "old_code": "valid",
 * "void" or "unknown": whether the code of before still works, read from
 * the platform again (account_get) before the answer; unknown: that read
 * failed), logged_out (the account logged out here: the run is over),
 * cancelled (npf_primary_cancel, or another commit, list or succession made
 * while this one still waited for the list), pending (no
 * answer yet: sent again as it is, in the account's login). npf_primary_list
 * lists the terminals again (after a restart, a page reloaded), read only:
 * it never submits (ones new since stay marked "new", not kept, until a
 * commit decides);
 * npf_primary_cancel drops a succession not submitted. A transfer
 * (npf_terminal_transfer on the primary, digits shown here) is confirmed
 * the same way: its list (every terminal kept by default, the primary of
 * before too) is in the status and the event once the succession came, and
 * npf_primary_commit / npf_primary_cancel end it. The status' "takeover"
 * {kind, state (listing, confirm, submitting, failed), terminals,
 * recovery_code, error, message, old_code} follows it, the event
 * "takeover" {state, kind} too.
 * npf_request's recovery_set ({"password"}: the primary's new code),
 * trust_reset_preview ({"password"}: {gen, devices, mappings, terminals,
 * token, expires}) and trust_reset ({"token"}: the account key made here;
 * its reply has "primary" and "recovery") are made complete by the library
 * (the escrow, the key, the operation number); recovery_set's reply has
 * "recovery", or "old_code" when refused (read again, as above); an answer that says nothing of
 * it (internal_error, the connection lost) leaves the new code pending
 * (status "recovery_new" {code, state "pending", id}), sent again until the
 * platform's escrow tells; refused then, with the caller told pending
 * already (or judged void after a restart: error not_taken), the status'
 * "recovery_new" is {"state": "failed", "error", "message", "old_code", id}
 * (old_code once read again; 10 minutes, or until another recovery_set).
 * id names the change (the recovery_id its code has once in effect): two
 * changes refused alike are told apart.
 * trust_reset with a preview's token that is no longer this terminal's
 * preview (its 10 minutes over, another preview since): cb "error" expired
 * / preview, nothing sent (preview again).
 * trust_reset_preview whose answer did not come or says nothing of it
 * (internal_error): "error" pending, sent again as it is (the same
 * operation number); the platform's answer to it then (the same token) is
 * the status' "reset_preview" (the preview's data, until it expires or
 * trust_reset goes): the confirmation goes on with it, the account not
 * proved again; a refusal then is "reset_preview" {"state": "failed",
 * "error", "message"} (10 minutes, or until another preview). */
NPF_API int npf_primary_recover(npf_t *n, const char *code, npf_reply_cb cb, void *user);
NPF_API int npf_primary_list(npf_t *n, npf_reply_cb cb, void *user);
NPF_API int npf_primary_commit(npf_t *n, const char *keep, const char *drop, npf_reply_cb cb, void *user);
NPF_API int npf_primary_cancel(npf_t *n);
/* The user has written the recovery code down: the status shows it no more.
 * id names the code written down: the status' "recovery_id" shown with its
 * "recovery_code" (so does a reply's "recovery_id" with its "recovery"),
 * so that a dialog of an older code (another window, a change finished
 * meanwhile) never clears a newer one. NPF_OK; NPF_ESTATE another code is
 * shown now (it stays); NPF_ENOENT none shown; NPF_EINVAL no id. */
NPF_API int npf_recovery_ack(npf_t *n, const char *id);

/* ---- sessions: application data ---- */

/* the sessions up now, a JSON array of the session callback's info objects */
NPF_API char *npf_sessions_json(npf_t *n);
/* A hosted client's public mappings (npf-hosted): {"open": connections
 * open, "closing", "mappings": [{"mapping_id", "port", "listening",
 * "conns"}]}. close != 0: the public ports close now and stay closed; the
 * open connections go on. */
NPF_API char *npf_public_json(npf_t *n, int close);
/* Lets a session called here connect to one more TCP address of this host,
 * spec "127.0.0.1:PORT", besides what its resources give (on 1), or takes
 * that back (on 0): for an application that decides itself who reaches a
 * service of its own and says so in the service (a ticket), where a
 * resource would give the port to everyone allowed the resource. Connections
 * already open stay (the service ends them). Up to 4 per session, gone
 * with it; not part of what a member "may use" (taking it back ends no
 * session). NPF_EINVAL: not 127.0.0.1 and a port; NPF_ENOENT: no such
 * session; NPF_EUNAVAIL: a session called from here, or a public mapping's;
 * NPF_EBUSY: 4 already, or the session's rules have no room for it (they
 * stay as they were). */
NPF_API int   npf_session_target(npf_t *n, uint32_t session, const char *spec, int on);
/* Sends application data to the peer (its data callback): reliable,
 * ordered, ahead of the forwards' data. Up to 16384 bytes per call, else
 * NPF_ETOOBIG. NPF_ESTATE: the session cannot send now. */
NPF_API int   npf_session_send(npf_t *n, uint32_t session, const void *buf, size_t len);

/* ---- sessions: services (docs/protocol/data-channel.md 14) ----
 * A service is one use of the peer's app resource: the session's caller asks
 * (npf_service_open), the callee checks that the caller may use the
 * resource, then its application answers (service_request,
 * npf_service_answer). Accepted, the library opens the service's main
 * channel; the service lasts as long as it does: closing it (either side)
 * closes the service's other channels and media streams. The callee opens
 * those as it likes; the caller only media streams in the slots of the
 * answer. At most NPF_SERVICES_MAX services per session at once. */

#define NPF_SERVICES_MAX     16
#define NPF_SERVICE_BODY_MAX 8192   /* bytes of a request's or an answer's body (a JSON object) */
#define NPF_SERVICE_TAG_MAX  59     /* the application's channel and media tags: 1..59 */

/* a slot: the caller may have n (1..30) media streams of tag open */
typedef struct npf_slot {
    int tag, n;
} npf_slot;

/* The answer to npf_service_open, once, on the instance's thread: rc NPF_OK
 * with the main channel's number, the answer's body (NULL: none) and the
 * caller's slots (nslots of them, up to NPF_SERVICE_TAG_MAX); else
 * NPF_EFORBIDDEN (no such app resource, or not for this session),
 * NPF_EUNAVAIL (no application takes it there), NPF_EVERSION, NPF_EREFUSED
 * (the application's body may say why), NPF_ETIMEOUT, NPF_EBUSY (the peer's
 * services or streams at their limit), NPF_ESTATE (the session ended) or
 * NPF_EFAIL. */
typedef void (*npf_service_cb)(void *user, int rc, uint32_t service, const char *body_json, const npf_slot *slots,
                               size_t nslots, uint32_t channel);
/* Asks the peer of session (one called from here) for a service of its app
 * resource res, in protocol version proto (one of the resource's proto
 * list; NULL when it has none), with body_json (a JSON object of up to
 * NPF_SERVICE_BODY_MAX bytes, NULL: none). The service's number in
 * *service at once; cb follows. NPF_EINVAL (arguments), NPF_ENOENT (no
 * such session), NPF_EUNAVAIL (a session called here), NPF_ESTATE (not up),
 * NPF_EBUSY (NPF_SERVICES_MAX). */
NPF_API int npf_service_open(npf_t *n, uint32_t session, const char *res, const char *proto, const char *body_json,
                             npf_service_cb cb, void *user, uint32_t *service);
/* Answers a request (service_request): accept (1) with the caller's slots
 * (nslots of them, NULL / 0: none) and body_json (NULL: none), the main
 * channel's number in *channel (may be NULL); or refuse (0), body_json
 * saying why; or -1: no application takes it here after all (the caller
 * gets NPF_EUNAVAIL, unsupported). NPF_ENOENT: no such request waiting
 * (answered, cancelled, timed out); NPF_EBUSY: no room for the main
 * channel (the caller is told). */
NPF_API int npf_service_answer(npf_t *n, uint32_t service, int accept, const char *body_json, const npf_slot *slots,
                               size_t nslots, uint32_t *channel);
/* Tells the caller of a request not answered yet (service_request) that it
 * waits for someone here for up to left_s more seconds (1..60, cut to what
 * is left of the request's 60 s): its service_wait callback. NPF_EINVAL
 * (left_s), NPF_ENOENT (no such request waiting). */
NPF_API int npf_service_wait(npf_t *n, uint32_t service, int left_s);
/* Takes back a request of npf_service_open not answered yet: its callback
 * does not come. NPF_ENOENT: none waiting (an accepted one ends with its
 * main channel). */
NPF_API int npf_service_cancel(npf_t *n, uint32_t service);

/* ---- sessions: data channels (AnLiu reliable byte streams) ---- */

typedef struct npf_channel_opt {
    size_t size;                /* set by npf_channel_opt_init */
    uint32_t service;           /* the service it belongs to (required) */
    int tag;                    /* the application's channel kind, 1..59 (the peer's channel_open gets it) */
    int prio;                   /* 0 (first) .. 3; default 2: with the forwards' data */
} npf_channel_opt;

NPF_API void npf_channel_opt_init_size(npf_channel_opt *o, size_t size);
#define npf_channel_opt_init(o) npf_channel_opt_init_size((o), sizeof *(o))
/* Opens a channel of a service to the session's peer, on any path:
 * reliable and ordered, a byte stream both sides send on (as TCP), next to
 * npf_session_send's messages. Media streams and channels share a
 * session's AnLiu streams: 30 opened by each side together. NPF_ENOENT: no
 * such session, or the service is not live in it; NPF_EFORBIDDEN: the
 * service's caller (it opens no channels); NPF_ESTATE: the session is not
 * up; NPF_EBUSY: NPF_CHANNELS_MAX per instance, or 30 outgoing streams per
 * session. */
NPF_API int npf_channel_open(npf_t *n, uint32_t session, const npf_channel_opt *o, uint32_t *channel);
/* Queues len bytes (1..NPF_CHANNEL_BUFFER), all or none: NPF_OK, or
 * NPF_EBUSY while NPF_CHANNEL_BUFFER bytes wait to be acknowledged, then
 * channel_writable comes once below half. Waits for the instance's thread,
 * not for the network; buf may be reused on return. NPF_ESTATE: the peer
 * closed the channel (channel_closed comes). */
NPF_API int npf_channel_send(npf_t *n, uint32_t channel, const void *buf, size_t len);
/* paused != 0: channel_data stops and the peer's bytes wait, until the
 * window is full and its sends are refused too; 0 goes on */
NPF_API int npf_channel_pause(npf_t *n, uint32_t channel, int paused);
/* Closes a channel: nothing more comes of it here, and no channel_closed.
 * What was sent still goes (for up to 30 s, while the session lasts); the
 * peer gets its bytes, then channel_closed. The peer's bytes still on the
 * way are dropped. */
NPF_API int npf_channel_close(npf_t *n, uint32_t channel);

/* ---- sessions: audio / video (AnLiu semi-reliable frame streams) ---- */

typedef struct npf_media_opt {
    size_t size;                /* set by npf_media_opt_init */
    uint32_t service;           /* the service it belongs to (required) */
    int tag;                    /* the application's stream kind, 1..59 (the peer's media_open gets it) */
    int prio;                   /* 0 (first) .. 3; default 1: ahead of the forwards' data (2) */
    int max_age_ms;             /* a frame not sent this long after npf_media_send is dropped; default 500 */
    int drop_until_key;         /* after a dropped frame, drop the others until a key frame */
    int fec;                    /* -1 automatic (default), 0 off, 1 on */
    int fec_ratio;              /* fixed parity per 100 packets; 0: adaptive (default) */
    int latency_rtt;            /* the receiver may wait this many round trips for a frame; 0: off */
    int rcv_drop_until_key;     /* the peer, receiving: after a lost frame skip to the next key frame */
} npf_media_opt;

typedef struct npf_media_stats {
    uint32_t target_rate;       /* bytes/s the encoder may send over all streams of the session */
    uint32_t srtt_ms, min_rtt_ms;
    uint32_t frames_dropped;    /* sender: too old */
    uint32_t frames_skipped;    /* receiver: skipped over */
    uint32_t fec_recovered;
    uint32_t peer_frame_delay_avg_ms, peer_frame_delay_max_ms;  /* the peer's last report on our frames */
    uint32_t peer_jitter_ms;
    int      capacity_short;    /* the path is slower than the media */
    uint32_t bw_estimate;       /* bytes/s, the congestion control's bottleneck bandwidth (0: no sample yet) */
    int      bw_app_limited;    /* 1: less was sent than bw_estimate, the path may carry more */
    uint32_t frames_sent;       /* sender: frames that started going out (cumulative, wraps) */
    uint32_t send_wait_ms;      /* sender: their waits in the send queue before that (cumulative ms, wraps);
                                   frames that expired unsent are in frames_dropped */
    uint32_t drop_runs;         /* sender: runs of dropped frames, each ended by a key frame
                                   (media_dropped calls; cumulative, wraps): a key frame is owed
                                   when it grows - frames_dropped grows on while one is on its way */
    uint32_t key_drops;         /* sender: the runs that started at a key frame (too old before npf
                                   took it, too large): it never went out, another one is owed now */
    uint32_t path_rate;         /* bytes/s the path is taken to carry, target_rate or more: target_rate
                                   stays near what the encoder sends while that is less (a still
                                   desktop), this does not, unless a queue, loss or short delivery
                                   holds the target down. For the size of a burst - a key frame - not
                                   for the encoder's steady rate */
} npf_media_stats;

NPF_API void npf_media_opt_init_size(npf_media_opt *o, size_t size);
#define npf_media_opt_init(o) npf_media_opt_init_size((o), sizeof *(o))
/* Opens a stream of frames of a service to the session's peer, on any
 * path. NPF_ENOENT: no such session, or the service is not live in it;
 * NPF_EFORBIDDEN: the service's caller without a slot of that tag;
 * NPF_EBUSY: its slot is full, NPF_MEDIA_STREAMS_MAX per instance, or 30
 * outgoing streams per session; NPF_ESTATE: the session is not up.
 * Opening and closing often is cheap. */
NPF_API int npf_media_open(npf_t *n, uint32_t session, const npf_media_opt *o, uint32_t *media);
/* Sends one frame of up to NPF_MEDIA_FRAME_MAX bytes. From another thread
 * the frame is copied and queued and the call does not wait: NPF_OK when
 * queued, NPF_EBUSY when NPF_MEDIA_SEND_QUEUE bytes or 4096 frames wait;
 * later failures only drop the frame (the first of a run: media_dropped).
 * From a callback it is sent at once and errors are returned. */
NPF_API int npf_media_send(npf_t *n, uint32_t media, int flags, const void *frame, size_t len);
NPF_API int npf_media_stats_get_size(npf_t *n, uint32_t media, npf_media_stats *out, size_t size);
#define npf_media_stats_get(n, media, out) npf_media_stats_get_size((n), (media), (out), sizeof *(out))
/* closes a stream, sending or receiving; no media_closed follows */
NPF_API int npf_media_close(npf_t *n, uint32_t media);

#ifdef __cplusplus
}
#endif

#endif
