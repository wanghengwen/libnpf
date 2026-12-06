/* Shared by src/api's files only (what modules use is in npf/module.h): how a
 * call reaches the instance's thread (api_thread.c), the engine's parts
 * (engine*.c), and the operations of npf.h's objects (ops*.c, api.c). */
#ifndef NPF_API_INTERNAL_H
#define NPF_API_INTERNAL_H

#include "npf/sys.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include "npf/lock.h"

#include "npf/callee.h"
#include "npf/crypto.h"
#include "npf/module.h"
#include "npf/platform.h"
#include "npf/tunnel.h"
#include "npf/version.h"


/* sessions, media streams and channels by number (npf_t's sess, med) */
#define NPF_MAX_SESS  256
#define NPF_MAX_MEDIA NPF_MEDIA_STREAMS_MAX
#define NPF_MAX_CHAN  NPF_CHANNELS_MAX

#define NPF_SESS_TARGETS 4          /* loopback ports a session may be let to besides its resources */

typedef struct npf_sess {
    uint32_t  id;
    npf_call *call;
    uint32_t  peer;                 /* its peer's number (npf_peer_id), 0: someone calling here */
    uint16_t  target[NPF_SESS_TARGETS];     /* npf_session_target's: 127.0.0.1:PORT each, 0 none */
} npf_sess;

typedef struct npf_med {
    uint32_t  id, session;
    npf_call *call;
    uint32_t  lid;                  /* its number in the session (stream/media.h) */
    int       chan;                 /* a channel, else a media stream */
} npf_med;

/* the status object (npf_status_json) */
void npf_status_out(npf_t *n, npf_out *o);

/* cmd.c: a command (argv[0] = its name); the exit code with the text in o
 * (0 done, 1 failed, 2 a bad command, NPF_CMD_UNSAVED), or -1 when it answers
 * later through cb. libnpf's own commands come before the modules' */
int  npf_cmd_run(npf_t *n, int argc, char **argv, npf_out *o, npf_text_cb cb, void *user);
int  npf_cmd_builtin(const char *name);     /* one of libnpf's own commands? */
void npf_cmd_config_json(npf_t *n, npf_out *o);
/* a hosted client's limits on its public mappings (hosted_max_conns ...: npf-hosted sets them from the platform) */
void npf_hosted_limits(npf_t *n);
int  npf_cmd_set(npf_t *n, const char *k, const char *v, int save, npf_out *o);
const char *npf_cmd_get(npf_t *n, const char *k, char *buf, size_t cap);

/* ---- the instance's thread (api_thread.c) ---- */

struct npf_api_sync {
    npf_mutex mu;
    npf_cond  cv;
    int      calls;                 /* public calls in progress (atomic): npf_destroy waits for them */
    int destroying;
};

/* the instance's lock and condition (n in scope) */
#define LOCK()   npf_mutex_lock(&n->sync->mu)
#define UNLOCK() npf_mutex_unlock(&n->sync->mu)
#define WAIT()   npf_cond_wait(&n->sync->cv, &n->sync->mu)
#define WAKE()   npf_cond_broadcast(&n->sync->cv)
#ifdef _WIN32
static inline unsigned long self_tid(void) { return (unsigned long)GetCurrentThreadId(); }
#else
static inline unsigned long self_tid(void) { return (unsigned long)pthread_self(); }
#endif

/* a public call holds a reference from its start to its end: 0 when the
 * instance is being destroyed (no call may start then) */
int  api_enter(npf_t *n);
void api_leave(npf_t *n);
/* fn for the instance and its answer, or NPF_ESTATE / NPF_ENOMEM when it did
 * not run. Running: on the loop's thread (posted, the caller waits, unless
 * it is that thread); not running (before the start, after the end): on the
 * caller's, one call at a time per instance, a call from inside one (a
 * callback) at once */
int  sync_call(npf_t *n, int (*fn)(npf_t *n, void *arg), void *arg);

/* ---- the engine's parts (engine.c the lifecycle) ---- */

/* engine_config.c: npf.conf (or npf_setup), the overrides and local.json's
 * settings into n->conf, and the paths; NPF_OK, NPF_EINVAL or NPF_EFAIL with
 * err (what was made stays in n: npf_engine_config_free) */
int  npf_engine_config_load(npf_t *n, const npf_options *o, char *err, size_t errcap);
void npf_engine_config_free(npf_t *n);
/* engine_identity.c: the identity and the callee state, after the configuration; 0, or -1 with err */
int  npf_engine_identity_load(npf_t *n, char *err, size_t errcap);
void npf_engine_callee_attach(npf_t *n);
void npf_engine_account_load(npf_t *n);
/* engine_events.c: the node and the peers with the engine's callbacks */
int  npf_engine_node_init(npf_t *n, const npf_node_cfg *cfg);
npf_peers *npf_engine_peers_new(npf_t *n);
/* setup.c: npf_setup's fields as configuration keys (c), their values
 * checked (npf_conf_check); 0, or -1 with err */
int  npf_setup_conf(const npf_setup *s, int role, const char *data_dir, npf_conf *c, char *err, size_t errcap);
/* the run on the library thread: the node until npf_loop_stop, then its end */
int  npf_engine_run(npf_t *n);
void npf_engine_begin(npf_t *n);
int  npf_engine_end_step(npf_t *n);
void npf_engine_free(npf_t *n);
/* a shared runtime: the loop of an instance on one of its threads (api_thread.c) */
npf_loop *npf_runtime_child(npf_runtime *rt, int *slot);
void npf_runtime_leave(npf_runtime *rt, int slot);
int  npf_api_init(npf_t *n);
void npf_api_fini(npf_t *n);
/* the network changed (npf_network_changed, the command netcheck): the UDP
 * sockets again, then the peers (ops.c) */
void npf_net_changed(npf_t *n);
/* engine_identity.c: the account certificate kept, forgotten; the
 * account's login name asked for (status "account_login") */
void npf_save_account_cert(npf_t *n);
void npf_forget_account(npf_t *n);
void npf_account_info(npf_t *n);
/* userdata.c (by_login): what the platform said of the account session and
 * the owner taken in, after a login and an "account" event: the account's
 * peers brought back, put out of use, or removed */
void npf_user_sync(npf_t *n);
/* The account's peers (their sessions end) and their records removed now;
 * the configuration's stay. */
void npf_user_wipe(npf_t *n);
/* by_login: the account key of the credential here (npf_user_term_key)
 * to this computer's own device side, whose owner is that account */
void npf_user_key(npf_t *n);
/* session.c: the account logged in here (account-slim.md 5) */
typedef struct npf_login_st {
    char      *path;                /* data_dir/login.json */
    uint64_t   account;             /* logged in here (npf_account_local) */
    int        has_lid;
    uint8_t    lid[16];             /* that login's id */
    uint64_t   logout_account;      /* the logout to settle (0 none): the node's logins carry it */
    uint8_t    logout_lid[16];
    int        logout_asking;       /* account_logout on its way */
    int        unsaved;             /* login.json not written: again by t_save and npf_save */
    npf_timer *t_save;
    int        has_cred;            /* the module's word (npf_account_cred_set): in memory only */
    npf_account_cred cred;
    int        fail_save;           /* tests: this many writes fail */
} npf_login_st;
void npf_login_load(npf_t *n);              /* npf_create: login.json (terminal.json of before) */
void npf_login_free(npf_t *n);
int  npf_login_save(npf_t *n);
int  npf_login_unsaved(npf_t *n);
/* the session's state changed (node.sess: a welcome, "account",
 * account_get, a login's answer) or ended: kept, the modules told, the
 * node's approved judged */
void npf_login_word(npf_t *n);
void npf_login_online(npf_t *n);            /* a welcome: the logout to settle */
void npf_login_finish(npf_t *n);            /* the start: a logout the program ended in the middle of */
void npf_login_grant_gen(npf_t *n, uint32_t gen, uint32_t kgen);
void npf_login_status(npf_t *n, npf_out *o);
/* npf_account_login, npf_account_logout on the instance's thread */
int  npf_login_request(npf_t *n, const char *type, const char *data, npf_reply_cb cb, void *user, npf_out *err);
int  npf_login_logout(npf_t *n, npf_reply_cb cb, void *user, npf_out *err);
/* engine_events.c: a caller's pairing for the account waits for the
 * device's answer to account_key before it is anyone's session */
void npf_acctkey_free(npf_t *n);
/* the account key the terminal here recognises for its account
 * (device-account.md 0.3: gen, kgen, apk; the credential of session.c): 0, -1 none */
int  npf_user_term_key(npf_t *n, uint32_t *gen, uint32_t *kgen, uint8_t apk[32]);
/* 1: an account session, or the certificate of one (offline) */
int  npf_user_session(npf_t *n);
/* engine_events.c: event "account" (the account session began or ended);
 * sessions, media streams and channels by number (npf_media_add with chan
 * 1 adds a channel; npf_media_find finds media streams only, npf_chan_find
 * channels; npf_media_forget either) */
void npf_ev_account(npf_t *n);
void npf_touch_cb(void *arg);
void npf_touch_end(npf_t *n);               /* npf_touch(arg), for the hooks of what the engine owns (peers, callee, local.json) */
uint32_t  npf_session_of(npf_t *n, npf_call *call);
npf_call *npf_session_call(npf_t *n, uint32_t id);
npf_peer *npf_peer_of_call(npf_t *n, npf_call *call);   /* an outgoing call's peer, or NULL */
uint32_t  npf_media_add(npf_t *n, uint32_t session, npf_call *call, uint32_t lid, int chan);
npf_med  *npf_media_find(npf_t *n, uint32_t id);
npf_med  *npf_chan_find(npf_t *n, uint32_t id);
void      npf_media_forget(npf_t *n, uint32_t id);
/* status.c: the other side of a call for people ("318204776", "key:<fingerprint>");
 * a session as the session callback has it; the sessions up */
const char *npf_who(const npf_call_info *i, char *buf, size_t cap);
void npf_session_out(npf_t *n, npf_call *call, npf_out *o);
void npf_sessions_out(npf_t *n, npf_out *o);
/* publish.c: this node's resources (npf.conf + local.json) and the policy
 * they make; the list to a caller whose session came up, into the status;
 * a callee's list heard */
int  npf_pub_load(npf_t *n, char *err, size_t errcap);
int  npf_pub_apply(npf_t *n);
void npf_pub_free(npf_t *n);
void npf_pub_send(npf_t *n, npf_call *c);
void npf_pub_heard(npf_t *n, npf_call *c, const npf_json *j, int d);
/* the callee's change of who may use what (npf_callee.on_change, arg n):
 * the sessions rechecked (a member's that may use less ends) and told */
void npf_pub_changed(void *arg);
void npf_pub_push(npf_t *n);
/* the node's hooks.session_policy (arg n): a session that may not use every
 * resource (npf_res_access) gets a policy of those it may */
int  npf_pub_session_policy(npf_node *node, npf_call *c, struct npf_policy *p, void *arg);
/* the node's hooks.target_preface (arg n): what a tcp resource with
 * capabilities is told of a connection of session c (resources.h) */
size_t npf_pub_target_preface(npf_node *node, npf_call *c, const struct sockaddr *to, uint8_t *buf, size_t cap,
                              void *arg);
/* service.c (data-channel.md 14): hooks.on_service (arg n, both sides);
 * the requester's main channel lid of service num came (1: taken, the
 * application told); the application's number of a live service; the call
 * and number of the application's live service id in session (NULL: none);
 * the stream side ended one (hooks.on_svc_end); a session's end (what
 * waits is told); the instance's end */
void      npf_services_control(npf_node *node, npf_call *c, const npf_env *e, void *arg);
/* may session c have a service of app resource res in proto ("" none)?
 * NULL with the resource as c gets it in out, else svc_open's error */
struct npf_res;
const char *npf_services_check(npf_t *n, npf_call *c, const char *res, const char *proto, struct npf_res *out);
int       npf_services_main(npf_t *n, npf_call *call, int num, uint32_t lid);
uint32_t  npf_services_id(npf_t *n, npf_call *call, int num);
npf_call *npf_services_call(npf_t *n, uint32_t id, uint32_t session, int *num);
void      npf_services_ended(npf_node *node, npf_call *call, int num, void *arg);
void      npf_services_session_end(npf_t *n, npf_call *call);
void      npf_services_free(npf_t *n);
/* admin.c (security.md D25): the admin request in e from the session c
 * (who it is on the list: npf_callee_as): NULL done, "" answered later
 * (admin_share_new, to c), else the error code; its data's members go into
 * o, an object left open (the caller ends it). npf_admin_control is the
 * callee's ops.control: admin_* here, the rest to npf_callee_control */
const char *npf_admin_do(npf_t *n, npf_call *c, const npf_env *e, npf_out *o);
/* the session call_id if it is still the owner's or an admin's session with
 * the key pub (the one that asked): admin_share_new's code goes to nobody else */
npf_call *npf_admin_session_again(npf_t *n, const char *call_id, const uint8_t pub[32]);
void npf_admin_control(npf_node *node, npf_call *c, const npf_json *j, void *arg);
/* platform.c: npf_request on the instance's thread */
/* data (a JSON object; NULL: {}) with the key proof of this connection
 * added: malloc'd, or NULL (bad data, no connection) */
char *npf_plat_key_proof(npf_node *n, const char *data);
/* a reply to an application's callback: the whole envelope's text, NULL when the connection was lost (e NULL) */
void npf_plat_relay(npf_reply_cb cb, void *user, const npf_env *e, int ok);
int  npf_plat_request(npf_t *n, const char *type, const char *data, int proof, npf_reply_cb cb, void *user,
                      npf_out *err);
/* api.c: fn on the instance's thread (sync_call) for a public call: its
 * answer, or NPF_EINVAL (no instance) / NPF_ESTATE / NPF_ENOMEM when it did
 * not run */
int  npf_api_op(npf_t *n, int (*fn)(npf_t *n, void *arg), void *arg);
/* the instance's lock: the state shared with other threads (started,
 * running, ...), the media registry (npf_media_send reads it on any thread) */
void npf_api_lock(npf_t *n);
void npf_api_unlock(npf_t *n);

/* ---- the operations of npf.h's objects ---- */

/* the bytes of T up to and with field f: the least an application's
 * structure has (fields only come at the end) */
#define SIZE_TO(T, f) (offsetof(T, f) + sizeof(((T *)0)->f))

/* ours (src, ssize bytes) into the application's out of size bytes (its
 * sizeof): what both builds know, zeros past ours */
static inline void put_out(void *out, size_t size, const void *src, size_t ssize)
{
    memcpy(out, src, size < ssize ? size : ssize);
    if (size > ssize)
        memset((char *)out + ssize, 0, size - ssize);
}

/* an operation's arguments: the object, what goes in, where the answer
 * goes (out of size bytes; a list: cap of them, all counted in count), the
 * error text */
typedef struct op_arg {
    uint32_t    id;
    const void *in;
    void       *out;
    size_t      size, cap, *count;
    char       *err;
    size_t      errcap;
} op_arg;

/* rc, with the reason in x->err (x NULL: none) */
int  op_fail(op_arg *x, int rc, const char *fmt, ...)
#ifdef __MINGW32__
    __attribute__((format(gnu_printf, 3, 4)))      /* npf_vsnprintf: the C99 formats */
#elif defined(__GNUC__)
    __attribute__((format(printf, 3, 4)))
#endif
    ;
/* the application's structure (src, its size first) into ours (dst, with
 * the defaults): what both builds know. NPF_EINVAL, "not initialised
 * (init)" in x->err: src NULL, or smaller than min */
int  take_in(op_arg *x, void *dst, size_t dsize, const void *src, size_t min, const char *init);
/* a call with the application's structure: err cleared, src into in
 * (take_in; x->in), then fn. x->out, when not NULL: 0, or the number fn gave */
int  op_take(npf_t *n, int (*fn)(npf_t *n, void *arg), op_arg *x, void *in, size_t size, const void *src, size_t min,
             const char *init);
/* fn for the object id: its info into out (put_out, size bytes) */
int  op_get(npf_t *n, int (*fn)(npf_t *n, void *arg), uint32_t id, void *out, size_t size);
/* fn lists those of id (0: all) with list_put; NPF_ETOOBIG when cap was too small */
int  op_list(npf_t *n, int (*fn)(npf_t *n, void *arg), uint32_t id, void *out, size_t size, size_t cap,
             size_t *count);
static inline void list_put(op_arg *x, const void *e, size_t esize)
{
    if (*x->count < x->cap)
        put_out((char *)x->out + *x->count * x->size, x->size, e, esize);
    (*x->count)++;
}

/* ops.c: the peers saved in local.json brought back with their forwards,
 * after the modules (their forward kinds); "HOST:PORT", "[V6]:PORT" split */
void npf_ops_restore(npf_t *n);

static inline void err_clear(char *err, size_t errcap)
{
    if (err && errcap)
        err[0] = 0;
}

static inline int no_saved_objects(const npf_t *n)
{
    return (n->opt_flags & NPF_OPT_NO_SAVED_OBJECTS) != 0;
}

static inline int saved_rc(npf_t *n)
{
    return npf_local_save(&n->lc) < 0 ? NPF_ESAVE : NPF_OK;
}

static inline npf_peer *peer_of(npf_t *n, uint32_t id)
{
    return n->peers ? npf_peers_by_id(n->peers, id) : NULL;
}

/* ---- the modules' hooks (module.c) ---- */
void npf_mods_take(npf_t *n);              /* the modules registered by now */
int  npf_mods_create(npf_t *n, char *err, size_t errcap);
void npf_mods_begin(npf_t *n);
int  npf_mods_end(npf_t *n, int step);      /* the longest wait asked for */
void npf_mods_destroy(npf_t *n);
void npf_mods_login(npf_t *n);
void npf_mods_event(npf_t *n, const char *type, const npf_json *j, int d);
int  npf_mods_sig_busy(npf_t *n);
void npf_mods_account(npf_t *n, int on);
void npf_mods_session(npf_t *n);
int  npf_mods_save(npf_t *n, int now);       /* -1: a module's file is not written (now 1: after trying) */
void npf_mods_call_state(npf_t *n, npf_call *call, int st, const char *why);
void npf_mods_peer_up(npf_t *n, npf_peer *p, npf_call *call);
void npf_mods_peer_done(npf_t *n, npf_peer *p, const char *why);
void npf_mods_peer_fwd(npf_t *n, npf_peer *p, int i, int up, const char *why);
void npf_mods_peer_opened(npf_t *n, npf_peer *p, uint64_t mapping, int port, const struct sockaddr_storage *from);
void npf_mods_peer_conn(npf_t *n, npf_peer *p, npf_call *call, uint64_t mapping, int port,
                        const struct sockaddr_storage *from, int64_t start, int64_t end,
                        const struct npf_sublink_stats *st);
void npf_mods_peer_refused(npf_t *n, npf_peer *p, uint64_t mapping, int port, const struct sockaddr_storage *from,
                           const char *why, int opened);
void npf_mods_fwds_saved(npf_t *n, npf_ldev *d);
/* a module's command: 1 found (*rc its result), 0 none of that name */
int  npf_mods_cmd(npf_t *n, int argc, char **argv, npf_text_cb cb, void *user, npf_out *o, int *rc);
void npf_mods_status_json(npf_t *n, npf_out *o);
void npf_mods_conf_set(npf_t *n, const char *k, const char *v);

#endif
