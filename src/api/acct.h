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

/* An operation-numbered write request (device-account.md 0.8): fn gets the
 * answer (e NULL: the outcome is not known, the request kept to be sent
 * again as it is; ok the platform's status) */
typedef void (*npf_acct_op_fn)(npf_t *n, const npf_env *e, int ok, void *arg);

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
    int       succ_asking;              /* succ_get on its way */
    int       logout_asking;            /* account_logout on its way */
    npf_timer *t_op;                    /* a request kept, sent again */
    int       init_off;                 /* primary_init refused in this login and gen: not asked again by itself */
    uint8_t   init_off_lid[16];
    uint32_t  init_off_gen;
    /* tests: requests go here instead of the platform (0, or -1 not sent);
     * the next fail_save writes of terminal.json fail (a full or read-only disk) */
    int     (*request)(npf_t *n, const char *type, const char *data, npf_reply_fn fn, void *arg);
    int       fail_save;
} npf_acct;

/* the state in data_dir (n->acct: NULL for roles without an account) */
void npf_acct_load(npf_t *n);
void npf_acct_free(npf_t *n);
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
 * "op". keep: kept in terminal.json until answered (no secret in data).
 * NPF_OK (fn comes once, or more for a kept one), NPF_EBUSY (one waits),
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
/* trust_reset answered ok (reply): the terminal that reset trust makes the
 * account's new key (the platform's transitional reset, signaling.md
 * "终端"), once account_get shows the session's new state (its "account"
 * event comes after the reply); then as npf_acct_registered */
void npf_acct_reset_done(npf_t *n, const char *reply, npf_reply_cb cb, void *user);
int  npf_acct_recovery_ack(npf_t *n);
/* primary_init of the key and code kept in init (g: the registration's
 * reply to finish, or NULL); its answer (an npf_acct_op_fn) */
void npf_acct_init_request(npf_t *n, void *g);
void npf_acct_init_done(npf_t *n, const npf_env *e, int ok, void *arg);
/* the status' members: approved, primary, has_primary, recovery_code, approval */
void npf_acct_status(npf_t *n, npf_out *o);
/* message 3 of an approval kept (not enabled): 0, -1 not a credential for this terminal */
int  npf_acct_wait_set(npf_t *n, const npf_approve_grant *g, const uint8_t req[16], int64_t until);
/* the approval channel's back-off of side (ACCT_T, ACCT_P): seconds still to wait, 0 none */
int64_t npf_acct_backoff(npf_t *n, int side);
void npf_acct_fail(npf_t *n, int side, int failed);
/* P: req taken for a run (0), or ran already (-1) */
int  npf_acct_req_take(npf_t *n, const uint8_t req[16]);
/* data (an object, NULL {}) with member added before its end, malloc'd (secret: wiped when freed); NULL bad */
char *npf_acct_with(const char *data, const char *member);

#endif
