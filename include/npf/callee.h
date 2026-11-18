/* A node's callee state (state.json in data_dir): pairing password and lock,
 * paired callers and their roles, share codes, owner, revocations, certificate. Internal to libnpf; in
 * include/npf because npf's basic module (show, passwd, unpair) and console
 * module (enroll) read and change it through struct npf's callee. */
#ifndef NPF_CALLEE_H
#define NPF_CALLEE_H

#include <stdint.h>
#include <time.h>

#include "npf/node.h"
#include "npf/resources.h"
#include "npf/tunnel.h"

#define NPF_MAX_PAIRED  256
#define NPF_MAX_REVOKES 64
#define NPF_MAX_SHARES  16
#define NPF_SHARE_TTL   (24 * 3600)     /* a share code's default life; 30 days at most */
#define NPF_SHARE_TTL_MAX (30 * 86400)
#define NPF_SHARE_USES_MAX 100
#define NPF_LABEL_LEN   64              /* a label's bytes of UTF-8 (npf.h's NPF_LABEL_MAX) */
#define NPF_MEMBER_TTL  (365 * 86400)   /* a member's life at most (npf.h's NPF_MEMBER_TTL_MAX) */

/* role "admin" (paired with the password) or "member" (with a share code);
 * "" (a record of before the roles, without the key) is admin; a role
 * there but invalid is a member's (security.md D25). A member has a
 * scope, an expiry (security.md 8.6); any record a label, only shown. */
typedef struct npf_paired {
    uint8_t    pub[32];
    int64_t    added;
    char       role[8];
    char       label[NPF_LABEL_LEN + 1];
    int64_t    until;                   /* a member's expiry (local Unix time), 0 never */
    npf_scope *scope;                   /* a member's, NULL every resource; owned */
} npf_paired;

/* an active share code (security.md D25, 8.6), in state.json: never the code */
typedef struct npf_share {
    char       id[NPF_SHARE_ID + 1];    /* the locator: public, the platform's (it gave it) */
    char       secret[NPF_SHARE_SECRET];/* what CPace runs with: a hash of the code */
    int64_t    uses, expires, fails;    /* pairings left; wrong secrets (5 revoke it) */
    int        temp;                    /* a pairing leaves no record: the scope is the session's */
    char       label[NPF_LABEL_LEN + 1];/* its members' (or temp session's) label */
    int64_t    member_ttl;              /* its members' life from the pairing (s), 0 for ever */
    npf_scope *scope;                   /* NULL every resource; owned */
} npf_share;

typedef struct npf_callee {
    const char *state_path;
    uint64_t   number;
    uint8_t    seed[32];
    char       default_pw[64];
    char       password[128];
    npf_paired paired[NPF_MAX_PAIRED];
    int        npaired;
    int        fails;
    int64_t    locked_until;
    int64_t    lock_secs;
    uint8_t    cert[1024];
    size_t     cert_len;
    uint64_t   owner;                   /* owner account, 0 none */
    uint64_t   pending_owner;           /* a bind proof signed for it; owner once bind_committed comes */
    uint8_t    pending_op[16];
    int64_t    pending_until;
    npf_share  shares[NPF_MAX_SHARES];
    int        nshares;
    int        share_reqs;              /* share_new requests unanswered */
    int        owner_reset_pending;     /* owner_reset asked of the platform until it answers */
    int        owner_reset_asked;       /* ... its request unanswered */
    struct { uint64_t account; int64_t before; } revokes[NPF_MAX_REVOKES];
    int        nrevokes;
    int        hosted_trust;            /* platform grants accepted (default 1) */
    int        by_login;                /* the owner comes only from the login (a computer or phone its
                                           user logs in on): it is the account logged in here, as the
                                           platform says (npf_callee_owner_is); no admin binds it
                                           (bind_approve: by_login) */
    /* the state file as last read or written: time, size, content, inode
     * (a change within the same second and size is still seen) */
    time_t     state_mtime;
    long       state_mtime_ns;
    int64_t    state_size;
    uint8_t    state_hash[32];
    uint64_t   state_ino, state_dev;
    int        state_settled;
    int        state_loaded;            /* read once: a later file that does not parse is not taken */
    int        damaged;                 /* safe mode: the file and its copy were unusable at the start;
                                           every call and pairing is refused and nothing is saved */
    int        unsaved;                 /* 1 after a failed write, until one succeeds (npf_save retries) */
    int64_t    alog_at;                 /* npf_callee_admin_log: the minute's start and its lines */
    int        alog_n;
    npf_policy policy;
    npf_callee_ops ops;
    npf_node  *node;
    void     (*on_change)(void *arg);   /* after a change of who may use what (the sessions rechecked) */
    void      *on_change_arg;
    struct npf_timer *recheck;
    struct npf_timer *t_watch;
} npf_callee;

/* Loads state_path (the defaults when it is missing). A file that cannot be
 * read or parsed, or has no password string, is replaced by its copy
 * STATE.bak (written after each save);
 * if both are unusable, d is in safe mode (damaged). A repaired file is
 * taken within 5 s; npf_callee_fresh writes a new one. 0 (loaded, first
 * run, or safe mode), -1 out of memory. Copies seed; state_path must
 * outlive d. */
int  npf_callee_init(npf_callee *d, const char *state_path, uint64_t number, const uint8_t seed[32],
                     const char *default_pw);
/* Frees what d holds (the scopes); d may be wiped after. */
void npf_callee_free(npf_callee *d);
/* Writes the state file (0600), then its copy: 0, -1 the file not written
 * (unsaved set; always in safe mode, without unsaved). */
int  npf_callee_save(npf_callee *d);
/* Makes d n's callee (ops, certificate) and starts watching the state file. */
void npf_callee_attach(npf_callee *d, npf_node *n);
/* After each login: sends the paired fingerprints and lock, asks a pending owner reset. */
void npf_callee_on_login(npf_callee *d);
/* Reads the state file again if it changed; call it before a change so a local edit is kept. */
void npf_callee_refresh(npf_callee *d);
/* Leaves safe mode with a fresh state: this password, nobody paired, no
 * owner (the platform asked to forget it, as npf_callee_owner_reset), no
 * lock, no revocations. 0, -1 password not 8..127 bytes, -2 not saved. */
int  npf_callee_fresh(npf_callee *d, const char *password);
/* Sets the pairing password (8..127 bytes, not a share code's form) and
 * clears the lock. 0, -1 bad, -2 not saved (or safe mode). */
int  npf_callee_password_set(npf_callee *d, const char *password);
/* Unpairs the caller with this key (NULL: everyone), admin or not; its
 * sessions end. 0, -1 not paired, -2 not saved (or safe mode). */
int  npf_callee_unpair_key(npf_callee *d, const uint8_t *key);
/* Forgets the owner, and so the share codes; its grant sessions end. The
 * platform is asked to forget it (owner_reset) until it answers. 0, -2 not
 * saved (or safe mode). */
int  npf_callee_owner_reset(npf_callee *d);
/* by_login: the platform says who the owner is (welcome's and "account"'s
 * owner; 0 nobody): taken as said, the share codes and the grant sessions of
 * the one before gone. Not while an owner reset is yet to be answered (the
 * platform still names the one being forgotten), nor in safe mode. session:
 * the account is the one of the session this device's login brought, so it
 * logged in after the logout whose reset was still to be asked: that reset
 * is void, the account is the owner. */
void npf_callee_owner_is(npf_callee *d, uint64_t account, int session);
/* pub's record, or NULL (none, or safe mode) */
const npf_paired *npf_callee_paired(const npf_callee *d, const uint8_t pub[32]);
/* A record's scope when set_scope (taken: freed on failure too; NULL every
 * resource), a member's expiry (0 never; -1 kept), the label (NULL kept;
 * cleaned): 0, -1 not paired, -3 an admin (no scope or expiry: a label
 * only), -4 the state file would be too big, -2 not saved (or safe mode).
 * Its sessions are rechecked (npf_callee_changed). */
int  npf_callee_member_set(npf_callee *d, const uint8_t pub[32], npf_scope *scope, int set_scope, int64_t until,
                           const char *label);
/* 1 when pub is paired as an admin (security.md D25) */
int  npf_callee_is_admin(const npf_callee *d, const uint8_t pub[32]);
/* 1 for an admin's paired session (IK or PAKE): never a grant, which the
 * platform could make, a direct session or a hosted client. It may bind the
 * node and configure it (src/api/admin.c). */
int  npf_callee_admin_session(const npf_callee *d, int auth, const uint8_t pub[32]);
/* One line for a remote admin request, done (err NULL) or refused, with the caller's fingerprint;
 * at most 30 a minute, the rest counted (security.md 8.6). */
void npf_callee_admin_log(npf_callee *d, const uint8_t pub[32], const char *type, const char *err, const char *what);
/* A share code for v->uses pairings (1..100, else 1) within ttl_s seconds
 * (1..30 days, else 24 h), with v's temp, label, member_ttl and scope (the
 * caller checked it against the resources; taken, freed on failure too),
 * for members (security.md 8.6): the
 * platform gives its locator (share_new), the secret is made here. 0: fn
 * comes once with rc 0, the code (NPF_SHARE_LEN) and its record, or rc -1
 * NPF_MAX_SHARES active, -3 offline, -4 no owner (the platform's word: a
 * device enrolled with a model credential needs none), -5 refused; else
 * that rc at once, without fn (-2 safe mode, -6 temp with a member_ttl, or
 * member_ttl over a year). The code is the owner's of the time (none: the
 * device's own), and goes when the owner changes. */
typedef void (*npf_share_fn)(void *arg, int rc, const char *code, const npf_share *s);
int  npf_callee_share_new(npf_callee *d, npf_share *v, int64_t ttl_s, npf_share_fn fn, void *arg);
/* Revokes the share code with this locator: 0, -1 none, -2 not saved */
int  npf_callee_share_del(npf_callee *d, const char *id);
/* May a session (its auth, the caller's key) bind this device to an account
 * (bind_approve)? NULL yes, else the error: "forbidden" (not an admin's
 * paired session), "by_login", "conflict" (it has an owner). */
const char *npf_callee_bind_refused(const npf_callee *d, int auth, const uint8_t pub[32]);
/* leave inside the tunnel: the caller's own pairing goes (a computer that
 * logs out of its account, or forgets this device), an admin's or a
 * member's alike; only its own key, which its session proved. A session
 * not of a pairing here (a grant's, a share code's of the session only)
 * has none to remove: done all the same. NULL done, else the error
 * ("unavailable": safe mode; "internal": not saved). */
const char *npf_callee_leave(npf_callee *d, int auth, const uint8_t pub[32]);
/* The callee's tunnel control requests (bind_approve; leave: the caller's
 * own pairing removed): ops.control, which the library's admin requests
 * (src/api/admin.c) come before. */
void npf_callee_control(npf_node *n, npf_call *c, const npf_json *j, void *arg);
/* The paired list or hosted trust changed: sends paired_sync to the
 * platform and, on the next loop turn, ends the sessions the state no
 * longer admits. Loop thread. */
void npf_callee_changed(npf_callee *d);

#endif
