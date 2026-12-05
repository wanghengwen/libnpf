/* libnpf: this terminal's standing in its account (docs/design/device-account.md 0):
 * what it keeps apart from the account's data here (userdata.c), how the
 * platform's word on the session changes it, the write requests with their
 * operation numbers, the logout to settle. acct.c; the approval channel's
 * runs are terminal.c's. Shared by src/api's files only. */
#ifndef NPF_API_ACCT_H
#define NPF_API_ACCT_H

#include <stdint.h>

#include "npf/approve.h"
#include "npf/cert.h"
#include "npf/escrow.h"
#include "npf/node.h"

#define ACCT_USED_MAX 8                 /* P: the reqs it ran (one run per record) */
enum { ACCT_T = 0, ACCT_P = 1 };        /* the two sides' failure counts */
enum { NPF_TAKE_TRANSFER = 1, NPF_TAKE_RECOVER = 2 };

/* An operation-numbered write request (device-account.md 0.8): fn gets the
 * answer (e NULL: the outcome is not known, the request kept to be sent
 * again as it is; ok the platform's status) */
typedef void (*npf_acct_op_fn)(npf_t *n, const npf_env *e, int ok, void *arg);

/* npf_acct_op's keep: ONCE the caller hears whatever comes; KEEP kept in
 * terminal.json (no secret in it) and settled: sent again as it is until an
 * answer that says what became of it; MEM settled the same way, in memory
 * only (a password in it: a restart judges it from the session instead) */
enum { ACCT_OP_ONCE = 0, ACCT_OP_KEEP = 1, ACCT_OP_MEM = 2 };

/* e is the platform's error code (its "error") with reason (its "message":
 * the part after ':' of the code:reason of device-account.md 0.12); reason
 * NULL any, "" none */
int npf_acct_err(const npf_env *e, const char *code, const char *reason);

typedef struct npf_acct {
    char     *path;                     /* data_dir/terminal.json */
    /* ---- kept in terminal.json ---- */
    uint64_t  account;                  /* whose all this is; 0 nobody's */
    uint32_t  gen, kgen;                /* the generation this terminal knows (kgen 0: no key known) */
    uint8_t   apk[32];                  /* ... its account key */
    int       has_tcert;                /* its tcert, enabled: of (gen, kgen) */
    uint8_t   tcert[NPF_ACCT_CRED_LEN];
    int       has_key;                  /* the primary: the account key's seed, of key_gen/key_kgen */
    uint8_t   seed[32];
    uint32_t  key_gen, key_kgen;
    /* message 3 of an approval, not enabled until the platform shows the same tcert */
    int       has_wait;
    npf_approve_grant wait;
    uint8_t   wait_req[16];
    int64_t   wait_until;               /* Unix s */
    /* the operation numbers of the login lid */
    int       has_lid;
    uint8_t   lid[16];
    uint64_t  opn;                      /* the last n used */
    char      op_type[32];              /* the one request without its answer ("" none) */
    char     *op_data;                  /* ... as sent (with its op) */
    int       op_keep;                  /* ... kept in the file (no secret in it) */
    /* a logout to settle (0.7) */
    uint64_t  logout_account;
    uint8_t   logout_lid[16];
    /* primary_init on its way (0.6): the key, its tcert and escrow */
    int       has_init;
    uint8_t   init_seed[32];
    uint32_t  init_gen;
    char      init_code[NPF_RECOVERY_SHOWN];
    uint8_t   init_hash[32], init_blob[NPF_ESCROW_BLOB];
    int       init_reset;               /* ... trust_reset's (init's gen the preview's), not primary_init's */
    /* recovery_set on its way (0.6): the new code and its escrow of the key,
     * the platform's escrow (version, eid) when it began */
    int       has_rset;
    char      rset_code[NPF_RECOVERY_SHOWN];
    uint8_t   rset_hash[32], rset_blob[NPF_ESCROW_BLOB], rset_eid0[16];
    int64_t   rset_ver;
    /* ... refused with nobody waiting (its first answer lost: the caller
     * told pending; a restart), in memory: the status shows it until
     * rset_until or another recovery_set (recovery_new {state failed, error,
     * message, old_code}: rset_old, NULL while read again; finding 5 of
     * the seventh review). rset_run: the refusal the read is for */
    int       rset_fail;
    char      rset_err[32], rset_msg[64];
    const char *rset_old;
    int64_t   rset_until;
    unsigned  rset_run;
    /* a succession to this terminal (0.6: a transfer, a takeover by the
     * recovery code): the new key, the succ to it, the key it follows
     * (take_gen, take_kgen, take_apk), the platform's escrow when it began
     * (eid0); its code and escrow once made (one code, one blob per key) */
    int       has_take, take_kind;      /* NPF_TAKE_* */
    uint8_t   take_seed[32], take_succ[NPF_ACCT_CRED_LEN], take_apk[32];
    uint32_t  take_gen, take_kgen;
    int       take_has_eid0, take_has_code;
    uint8_t   take_eid0[16];
    char      take_code[NPF_RECOVERY_SHOWN];
    uint8_t   take_hash[32], take_blob[NPF_ESCROW_BLOB];
    /* the terminals the user saw (and chose to keep): a terminal not among
     * them is new, never kept by itself (after a restart too); listed: a
     * list was shown (none in it, too). take_keep: 0, 1 kept, 2 new and
     * not decided by the user yet (shown marked, not kept). ask: the list
     * waits for the user's commit (finding 1 of the fourth review: a list
     * read again never submits; only a commit, or a list read again for
     * one, does); kept as "decided" when not, so that a list kept without
     * it is asked about (finding 2 of the fifth review) */
    int       take_listed, take_nseen, take_ask;
    uint64_t  take_seen[48];
    uint8_t   take_keep[48];
    /* the recovery code in effect, shown until acknowledged; the eid of its
     * escrow (shown only while the platform's is that one) */
    char      recovery[NPF_RECOVERY_SHOWN];
    uint8_t   recovery_eid[16];
    /* the approval channel's failures per side: the count and the last one's time (Unix s) */
    int       fails[2];
    int64_t   fail_at[2];
    uint8_t   used[ACCT_USED_MAX][16];
    int       nused;
    /* ---- the run's ---- */
    npf_acct_op_fn op_fn;
    void     *op_arg;
    int       op_sent;                  /* on this connection, waiting */
    int       op_tries;                 /* times it went */
    int       op_settle;                /* ACCT_OP_KEEP or MEM: sent again until its outcome is known */
    int       op_unauth;                /* answered unauthenticated in the login op_unauth_lid: sent again in another */
    uint8_t   op_unauth_lid[16];
    int       succ_asking;              /* succ_get on its way (its arg: this npf_acct), asked for */
    uint64_t  succ_account;             /* ... this account, generation and key: an answer when they */
    uint32_t  succ_gen, succ_kgen;      /* are others (a logout and login between) is not taken */
    int       logout_asking;            /* account_logout on its way */
    npf_timer *t_op;                    /* a request kept, sent again */
    int       unsaved;                  /* terminal.json's last write failed: tried again every 5 s (t_save), */
    npf_timer *t_save;                  /* by npf_save too, until one succeeds */
    int       init_off;                 /* primary_init refused in this login and gen: not asked again by itself */
    uint8_t   init_off_lid[16];
    uint32_t  init_off_gen;
    struct npf_take *tk;                /* primary.c: a succession's run (its terminals, the caller) */
    char      preview[160];             /* trust_reset_preview's token, its gen, until (Unix s) */
    uint32_t  preview_gen;
    int64_t   preview_until;
    char     *preview_late;             /* ... its data, when the answer came to a request sent again (the
                                         * caller told pending before): the status shows it (reset_preview);
                                         * preview_fail: a refusal's {state failed, error, message} (until) */
    int       preview_fail;
    int       took;                     /* an approval's message 3 enabled here: its record (took_req) */
    uint8_t   took_req[16];
    char      offer_to[24];             /* P: primary_offer made to this terminal, until (Unix s), */
    int64_t   offer_until;
    uint32_t  offer_gen, offer_kgen;    /* ... under this account key (another since: void), */
    int64_t   offer_ever;               /* ... the escrow's version (a new recovery code since: void) */
    /* P: terminal_list's waiting terminals as its answer last seen said
     * (npf_term_list_seen), good while tl_gen has not moved since its
     * request went (terminal.c) */
    struct { uint64_t id; uint8_t dh[32], req[16]; int64_t expires; } tl[48];
    int       ntl, tl_has;
    uint64_t  tl_gen;
    /* tests: requests go here instead of the platform (0, or -1 not sent);
     * the next fail_save writes of terminal.json fail (a full or read-only disk) */
    int     (*request)(npf_t *n, const char *type, const char *data, npf_reply_fn fn, void *arg);
    int       fail_save;
} npf_acct;

/* the state in data_dir (n->acct: NULL for roles without an account) */
void npf_acct_load(npf_t *n);
void npf_acct_free(npf_t *n);
/* a trust_reset_preview's late answer (preview_late) forgotten */
void npf_acct_preview_drop(npf_acct *a);
/* terminal.json written: 0, or -1 (unsaved set, tried again within 5 s) */
int  npf_acct_save(npf_t *n);
/* a request to the platform (npf_node_request, or the tests' send) */
int  npf_acct_send(npf_t *n, const char *type, const char *data, npf_reply_fn fn, void *arg);
/* the platform's word on the session came (welcome, "account", account_get:
 * node.sess): the rules of 0.3; a session that says establish without an
 * account key (kgen 0) begins primary_init, as after a registration */
void npf_acct_session(npf_t *n);
/* logged in to the platform: a kept request sent again, a logout settled */
void npf_acct_login(npf_t *n);
/* a grant named the account's generation (gen, kgen) */
void npf_acct_grant_gen(npf_t *n, uint32_t gen, uint32_t kgen);
/* An operation-numbered write request: data (an object, NULL {}) gets
 * "op". keep: ACCT_OP_*. A settled one goes only under the account's
 * session, and an answer that says nothing of it (none, a temporary error,
 * unauthenticated: an anonymous login, a session over) keeps it to be sent
 * again in the account's next login (fn told with e NULL).
 * NPF_OK (fn comes once, or more for a settled one), NPF_EBUSY (one waits),
 * NPF_EACCOUNT (no session), NPF_ESTATE (offline), with the reason in err. */
int  npf_acct_op(npf_t *n, const char *type, const char *data, int keep, npf_acct_op_fn fn, void *arg, npf_out *err);
/* one of the types that carry op (npf_request's go through npf_acct_op) */
int  npf_acct_op_type(const char *type);
/* this terminal holds the account key of the generation it knows */
int  npf_acct_primary(npf_t *n);
/* the account key's signing key (64 bytes) of the primary into sk: 0, -1 none */
int  npf_acct_sk(npf_t *n, uint8_t sk[64], uint8_t pub[32]);
/* the logout (0.7): "key cleared, logout pending" kept in one write, then
 * the account's data wiped, then account_logout; 1 taken (*rc NPF_OK: cb
 * comes; NPF_EFAIL: terminal.json could not be written, nothing changed,
 * the reason in err), 0 nothing of an account here */
int  npf_acct_logout(npf_t *n, npf_reply_cb cb, void *user, int *rc, npf_out *err);
/* at the start: a logout kept whose wipe of the account's data here did
 * not happen (the program ended in between) is finished */
void npf_acct_logout_finish(npf_t *n);
/* account_register answered ok: the account key made (primary_init: the
 * one the session's establish began already, or one begun now); cb gets
 * reply with "recovery" in its data when it took */
void npf_acct_registered(npf_t *n, const char *reply, npf_reply_cb cb, void *user);
/* the user wrote the recovery code down: id names the one shown
 * (NPF_ESTATE another is shown now: it stays) */
int  npf_acct_recovery_ack(npf_t *n, const char *id);
/* a recovery code's id (the status' recovery_id, recovery_new's id): its
 * escrow's eid, the first 8 bytes in hex (the platform holds that escrow:
 * no secret) */
#define NPF_RECOVERY_ID 17
void npf_recovery_id(char out[NPF_RECOVERY_ID], const uint8_t eid[16]);
/* the members "recovery":CODE,"recovery_id":ID of the code in effect, after
 * "primary":true, when primary, into m (wiped by the caller) */
void npf_acct_recovery_members(const npf_acct *a, int primary, char *m, size_t cap);
/* primary_init of the key and code kept in init (g: the registration's
 * reply to finish, or NULL); its answer (an npf_acct_op_fn) */
void npf_acct_init_request(npf_t *n, void *g);
void npf_acct_init_done(npf_t *n, const npf_env *e, int ok, void *arg);
/* the account this terminal shows itself in (the status' account): the
 * session's; before this run's first session the login kept here (its
 * certificate, account.cert), so that a start shows it logged in at once
 * and the platform's session only corrects it (a session that ended clears
 * the certificate). Shown only: requests and calls go by the session */
uint64_t npf_acct_shown(npf_t *n);
/* the status' members: approved, primary, has_primary (null: not known;
 * before this run's first session: as kept here), account_session (whether
 * they are the session's), recovery_code, approval */
void npf_acct_status(npf_t *n, npf_out *o);
/* message 3 of an approval kept (not enabled): 0, -1 not a credential for
 * this terminal, -2 not written (nothing kept: message 4 must not go) */
int  npf_acct_wait_set(npf_t *n, const npf_approve_grant *g, const uint8_t req[16], int64_t until);
/* the approval of record req was enabled here (the platform showed its
 * tcert and approved_req): 1, else 0 */
int  npf_acct_wait_took(npf_t *n, const uint8_t req[16]);
/* the approval channel's back-off of side (ACCT_T, ACCT_P): seconds still to wait, 0 none */
int64_t npf_acct_backoff(npf_t *n, int side);
void npf_acct_fail(npf_t *n, int side, int failed);
/* P: req ran already (1: its digits went into a message 1), else 0 */
int  npf_acct_req_used(npf_t *n, const uint8_t req[16]);
/* P: req taken for a run (0), or ran already (-1) */
int  npf_acct_req_take(npf_t *n, const uint8_t req[16]);
/* data (one JSON object and nothing else; NULL or "": {}) with member
 * ("key":value, or several) added before its end: malloc'd, as long as its
 * text (a password may be in it: npf_wipe_free of its strlen). NULL: not
 * an object, the result with its NUL over NPF_JSON_MAX_SIZE (no request
 * holds more), or no memory. The one place a member is added to a
 * request's data (acct.c, primary.c, terminal.c, platform.c) */
char *npf_acct_with(const char *data, const char *member);
/* reply (a whole reply's JSON) with members put into its data, malloc'd; NULL when it cannot */
char *npf_acct_reply_with(const char *reply, const char *members);
/* a reply of npf_reply_cb's form made here: ok with data (an object, NULL
 * {}), or "error" with err and msg; cb NULL: nothing */
void npf_acct_answer(npf_reply_cb cb, void *user, const char *type, int ok, const char *err, const char *msg,
                     const char *data);
/* P: the right of primary_offer held here goes (the platform voided it) */
void npf_acct_offer_void(npf_t *n);
/* ... an "error" on a later turn of n's loop (never inside the request's own call) */
void npf_acct_refuse_later(npf_t *n, npf_reply_cb cb, void *user, const char *type, const char *err, const char *msg);
/* a new recovery code for seed, the account key of (gen, kgen): code,
 * the escrow's hash and blob, checked by opening it again: 0, -1 */
int  npf_acct_escrow_new(uint64_t account, uint32_t gen, uint32_t kgen, const uint8_t seed[32],
                         char code[NPF_RECOVERY_SHOWN], uint8_t hash[32], uint8_t blob[NPF_ESCROW_BLOB]);
/* the session shows the platform took init's key: its tcert of this
 * terminal is the one of that key (every field of it): 1, else 0 */
int  npf_acct_init_took(npf_t *n);
/* init's key taken (primary_init or trust_reset took), dropped */
void npf_acct_init_take(npf_t *n);
/* this terminal's tcert of generation gen.kgen under the account key of
 * seed (deterministic: the same each time), and that key's public half */
void npf_acct_self_tcert(npf_t *n, const uint8_t seed[32], uint32_t gen, uint32_t kgen, uint8_t pub[32],
                         uint8_t out[NPF_ACCT_CRED_LEN]);
void npf_acct_init_drop(npf_acct *a);

/* ---- primary.c: the primary changing hands (device-account.md 0.6) ---- */
/* the requests npf_request hands over: recovery_set (the new code and its
 * escrow made here), trust_reset_preview (its token kept), trust_reset (the
 * account key made here); NPF_OK, or the reason in err */
/* the reply e (an npf_acct_op_fn's; NULL: none came), to cb as text with
 * members (NULL: none) put into its data */
void npf_prim_relay(npf_reply_cb cb, void *user, const npf_env *e, int ok, const char *members);
int  npf_prim_recovery_set(npf_t *n, const char *data, npf_reply_cb cb, void *user, npf_out *err);
int  npf_prim_preview(npf_t *n, const char *data, npf_reply_cb cb, void *user, npf_out *err);
int  npf_prim_reset(npf_t *n, const char *data, npf_reply_cb cb, void *user, npf_out *err);
/* N: a transfer's succ came (message 3 of type 2, its stand-by key seed):
 * kept, the terminals listed for the user to confirm (as a takeover's): 0,
 * -1 not a succession to this terminal, -2 not written (neither: not to be
 * confirmed to P) */
int  npf_prim_transfer_in(npf_t *n, const uint8_t seed[32], const npf_approve_grant *g);
/* the account logged out here (or another one logged in): the succession's
 * run ends, the caller waiting told (logged_out), what is on its way void */
void npf_prim_end(npf_t *n, const char *why);
/* the takeover by the recovery code; the succession confirmed (the user's
 * whole choice: keep and drop, terminal ids comma-separated; keep NULL:
 * every one listed but those dropped); dropped. NPF_OK (cb comes once),
 * else the reason in err */
int  npf_prim_recover(npf_t *n, const char *code, npf_reply_cb cb, void *user, npf_out *err);
int  npf_prim_commit(npf_t *n, const char *keep, const char *drop, npf_reply_cb cb, void *user, npf_out *err);
int  npf_prim_cancel(npf_t *n, npf_out *err);
/* the terminals listed again for the confirmation (cb: the list) */
int  npf_prim_list(npf_t *n, npf_reply_cb cb, void *user, npf_out *err);
/* the session's word (npf_acct_session): kept requests settled by it;
 * a login: a succession waiting goes on */
int  npf_prim_session(npf_t *n);
void npf_prim_login(npf_t *n);
/* the kept requests' answers after a restart (op_reply) */
npf_acct_op_fn npf_prim_op_default(const char *type);
/* the status' members: takeover, recovery_new */
void npf_prim_status(npf_t *n, npf_out *o);
void npf_prim_free(npf_t *n);

#endif
