/* A node's callee state (state.json in data_dir): pairing password and lock,
 * who may call it (the accounts and, machine to machine, the keys) and their
 * roles, share codes, owner, revocations, certificate. Internal to libnpf; in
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
#define NPF_MAX_KEY_REVOKES 64          /* terminals revoked, each kept while a grant of before could live */
#define NPF_GRANT_TTL   600             /* a credential's life at most (s): the platform's; a longer one is refused */
#define NPF_GRANT_LIFE  (NPF_GRANT_TTL + 300)   /* ... with the clock skew allowed: how long a revocation is kept */
#define NPF_MAX_SHARES  16
#define NPF_SHARE_TTL   (24 * 3600)     /* a share code's default life; 30 days at most */
#define NPF_SHARE_TTL_MAX (30 * 86400)
#define NPF_SHARE_USES_MAX 100
#define NPF_LABEL_LEN   64              /* a label's bytes of UTF-8 (npf.h's NPF_LABEL_MAX) */
#define NPF_MEMBER_TTL  (365 * 86400)   /* a member's life at most (npf.h's NPF_MEMBER_TTL_MAX) */

/* A row of the list of who may call this device (security.md D25, 8.6): an
 * account (people connect to devices: whichever terminal shows the
 * platform's credential for it), or a key (machine to machine: a peer its
 * admin configured, only while machine_peers is on). role "admin" (the
 * password) or "member" (a share code); a member has a scope and an expiry;
 * any row a label, only shown. The owner is not a row (npf_callee.owner). */
typedef struct npf_paired {
    uint32_t   id;                      /* its number: larger than any before, never used twice (row_seq) */
    uint64_t   account;                 /* the account; 0: a key's row */
    uint32_t   gen;                     /* an account's: its trust version when the row was made */
    uint32_t   kgen;                    /* ... its account key's generation (only forward) and the key
                                           (device-account.md 0.3, 0.5): what its credentials are checked with */
    uint8_t    apk[32];
    uint8_t    pub[32];                 /* a key's row: the caller's key */
    int64_t    added;
    char       role[8];
    char       label[NPF_LABEL_LEN + 1];
    int64_t    until;                   /* a member's expiry (local Unix time), 0 never */
    npf_scope *scope;                   /* a member's, NULL every resource; owned */
    char       login[64];               /* an account's login name, masked, as the platform said
                                           (list_names); "" not known; not saved */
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
    /* the authorization of the session that made it (device-account.md 0.5):
     * the code goes with it (that row gone, the owner cleared, a revocation
     * of that key or account issued after by_issued). by_src NPF_SRC_NONE:
     * this device's own (its command line), tied to no session */
    int        by_src;                  /* NPF_SRC_OWNER, NPF_SRC_ROW (by_row: a key's row too) */
    uint32_t   by_row;
    uint64_t   by_account;              /* 0: a key's row (machine to machine) */
    uint64_t   by_key;                  /* the session's key's fingerprint */
    uint32_t   by_issued;               /* its platform credential's time of issue */
    char       by_call[32];             /* that session (npf_call_id) while the code is made; not saved */
} npf_share;

typedef struct npf_callee {
    const char *state_path;
    uint64_t   number;
    uint8_t    seed[32];
    char       default_pw[64];
    /* the state, password to nkey_revokes: what state.json holds (and the
     * login names, which go with their rows), and what a change refused
     * goes back to as one piece (callee.c tx_back). Nothing else in here */
    char       password[128];
    npf_paired paired[NPF_MAX_PAIRED];
    int        npaired;
    int        fails;
    int64_t    locked_until;
    int64_t    lock_secs;
    uint8_t    cert[1024];
    size_t     cert_len;
    uint64_t   owner;                   /* owner account, 0 none */
    /* the owner's account key (device-account.md 0.5): its trust version,
     * generation and key; owner_kgen 0 not known (an owner of before the
     * account keys, or a login whose terminal is not approved): none of its
     * credentials taken. owner_op: the operation that made it (a bind's, a
     * login's lid; owner_op_set 0 none known), what owner_reset names */
    uint32_t   owner_gen, owner_kgen;
    uint8_t    owner_apk[32];
    uint8_t    owner_op[16];
    int        owner_op_set;
    /* a bind statement signed for pending_owner, the account of row
     * pending_row (an admin's session); owner once bind_committed comes,
     * void when that row goes. In state.json */
    uint64_t   pending_owner;
    uint8_t    pending_op[16];
    int64_t    pending_until;
    uint32_t   pending_row;
    /* the owner the platform is asked to forget (owner_reset{account, op}) */
    uint64_t   reset_account;
    uint8_t    reset_op[16];
    int        reset_op_set;
    npf_share  shares[NPF_MAX_SHARES];
    int        nshares;
    int        owner_reset_pending;     /* owner_reset asked of the platform until it answers */
    uint32_t   row_seq;                 /* the last row number given */
    char       owner_login[64];         /* the owner's login name, masked (list_names); not saved */
    /* an account's credentials issued before are void (security.md 8.2),
     * kept while one of those can be alive (NPF_GRANT_LIFE). revoke_floor:
     * more of them at once than the table holds; no credential issued before
     * it is taken, whoever's (0 none; in state.json) */
    struct { uint64_t account; int64_t before; } revokes[NPF_MAX_REVOKES];
    int        nrevokes;
    int64_t    revoke_floor;
    /* one terminal of an account revoked (its key's fingerprint): its
     * sessions ended, its credentials issued before refused; dropped once
     * none of those can be alive (NPF_GRANT_LIFE) */
    struct { uint64_t account, key; int64_t before; } key_revokes[NPF_MAX_KEY_REVOKES];
    int        nkey_revokes;
    uint64_t   succ_asking;             /* succ_get on its way for this account (0 none) */
    int        share_reqs;              /* share_new requests unanswered */
    struct share_req *share_q;          /* ... each with the scope it asked: narrowed and dropped from
                                           as the kept codes' (npf_callee_narrow, npf_callee_drop) */
    int        owner_reset_asked;       /* owner_reset_pending's request unanswered */
    int        hosted_trust;            /* the platform's credentials accepted (default 1) */
    int        machine_peers;           /* npf.conf machine_peers: pairings and sessions without an
                                           account's credential (a key's rows) accepted; default 0 */
    int        names_asked;             /* list_names unanswered */
    int        by_login;                /* the owner comes only from the login (a computer or phone its
                                           user logs in on): it is the account logged in here, as the
                                           platform says (npf_callee_owner_said); no admin binds it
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
    int        unsaved;                 /* 1 after a failed write, until one succeeds (tried again every
                                           5 s and at npf_save): what took effect and is not on disk */
    int        kept_said;               /* the file was changed from outside while unsaved: said once */
    int64_t    alog_at;                 /* npf_callee_admin_log: the minute's start and its lines */
    int        alog_n;
    npf_policy policy;
    npf_callee_ops ops;
    npf_node  *node;
    void     (*on_change)(void *arg);   /* after a change of who may use what (the sessions rechecked) */
    void      *on_change_arg;
    void     (*on_save)(void *arg);     /* a write of the state ran (written or not): the state is another (arg: on_change's) */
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
/* Unix seconds for what expires in the state (members, share codes): the
 * later of this clock and the platform's (the wall clock alone before the
 * first login) */
int64_t npf_callee_now(const npf_callee *d);
/* The seconds password pairing stays locked (0: not), at most the lock's
 * own length whatever happened to the clock since */
int64_t npf_callee_lock_left(npf_callee *d);
/* Frees what d holds (the scopes); d may be wiped after. */
void npf_callee_free(npf_callee *d);
/* Writes what took effect while the state file could not be written
 * (unsaved), over a local edit of the file made meanwhile (that edit is of
 * the state before what took effect: it is made again): 0 written or
 * nothing waits, -1 still not. npf_save; by itself every 5 s. Nothing else writes
 * the file from outside: a change is written where it is made. */
int  npf_callee_flush(npf_callee *d);
/* The device's certificate (a login's, the enrolment's), kept for the next
 * start: written when it is another than the one held. */
void npf_callee_cert(npf_callee *d, const uint8_t *cert, size_t len);
/* Makes d n's callee (ops, certificate) and starts watching the state file. */
void npf_callee_attach(npf_callee *d, npf_node *n);
/* After each login: sends the list (paired_sync) and the lock, asks a pending owner reset. */
void npf_callee_on_login(npf_callee *d);
/* Reads the state file again if it changed; call it before a change so a local edit is kept. */
void npf_callee_refresh(npf_callee *d);
/* Leaves safe mode with a fresh state: this password, nobody paired, no
 * owner (the platform asked to forget it, as npf_callee_owner_reset), no
 * lock, no revocations. 0, -1 password not 8..127 bytes, -2 not written:
 * safe mode still (a restart would find the damaged file again). */
int  npf_callee_fresh(npf_callee *d, const char *password);
/* Sets the pairing password (8..127 bytes, not a share code's form) and
 * clears the lock. 0, -1 bad, -2 not saved (or safe mode). */
int  npf_callee_password_set(npf_callee *d, const char *password);
/* Removes row id (0: every row), an account's or a key's, admin or not; its
 * sessions end. 0, -1 no such row, -2 not saved (or safe mode). */
int  npf_callee_unpair(npf_callee *d, uint32_t id);
/* Forgets the owner, and so the share codes; its grant sessions end. The
 * platform is asked to forget it (owner_reset{account, op}: the operation
 * that made it) until it answers. 0, -2 not saved (or safe mode). */
int  npf_callee_owner_reset(npf_callee *d);
/* The platform names the owner (welcome's owner and owner_op, op NULL
 * none; 0 nobody). Nobody: taken (only a loss). Somebody is taken only
 * when this device knows it (device-account.md 0.5 "所有者"): by_login,
 * the account logged in here (local: the session's, or without one the
 * account recorded here, session 0), its key the terminal's
 * (npf_callee_owner_key); a device nobody logs in on, the account of a
 * bind statement still in force (as bind_committed). Anyone else is
 * refused: the platform asked to forget it (owner_reset{account, op}), the
 * owner here unchanged. An owner taken: the share codes and the sessions of
 * the one before gone. Not while an owner reset is yet to be answered (the
 * platform still names the one being forgotten; but a session of local
 * brought since voids that reset), nor in safe mode. */
void npf_callee_owner_said(npf_callee *d, uint64_t account, const uint8_t *op, uint64_t local, int session);
/* by_login: the account key the terminal here holds for the owner's
 * account (device-account.md 0.5: the owner's key is the one its terminal
 * recognises; kgen 0: none, the terminal not approved): taken when it is
 * the owner's and not older than the one held. */
void npf_callee_owner_key(npf_callee *d, uint64_t account, uint32_t gen, uint32_t kgen, const uint8_t apk[32]);
/* row id, or NULL (none, or safe mode); the row of an account (not the
 * owner: it has none) or of a key */
const npf_paired *npf_callee_row(const npf_callee *d, uint32_t id);
const npf_paired *npf_callee_account_row(const npf_callee *d, uint64_t account);
const npf_paired *npf_callee_key_row(const npf_callee *d, const uint8_t pub[32]);
/* 1 for an admin's row (security.md D25) */
int  npf_callee_row_admin(const npf_paired *p);
/* A row's scope when set_scope (taken: freed on failure too; NULL every
 * resource), a member's expiry (0 never; -1 kept), the label (NULL kept;
 * cleaned): 0, -1 no such row, -3 an admin (no scope or expiry: a label
 * only). A request that gives (a scope with something the row had not, a
 * later expiry, a label) is written or did not happen: -4 the state file
 * would be too big, -5 it cannot be written. One that only takes is in
 * force at once: -2 not written yet (also safe mode: nothing done). Its
 * sessions are rechecked (npf_callee_changed). */
int  npf_callee_member_set(npf_callee *d, uint32_t id, npf_scope *scope, int set_scope, int64_t until,
                           const char *label);
/* The members and the share codes given to's resource by its name alone
 * (every capability) have to's capabilities of it instead, the sessions on
 * a share code's own grant too (npf_scope_narrow); nothing is checked
 * against the resources published now. How many rows and codes changed
 * (their sessions rechecked), or -2: not saved, safe mode, no memory or the
 * state file too big, and then nothing changed. */
int  npf_callee_narrow(npf_callee *d, const npf_scope_ent *to);
/* Resource res forgotten: its item goes from every member's scope and every
 * share code's, however it was given (by name alone or with capabilities),
 * and from the sessions' own grants (npf_scope_drop). A member whose scope
 * named nothing else keeps an empty scope (its row stays: paired, nothing
 * to use; never NULL, which is every resource); a share code left with
 * nothing is removed, one being made (share_new unanswered) is not made. Admins and those of every resource are not touched;
 * nothing is checked against the resources published now. Returns as
 * npf_callee_narrow. */
int  npf_callee_drop(npf_callee *d, const char *res);
/* Who a session here is (device-account.md 0.5: the role is the
 * session's, fixed at its admission): an account's session is what its
 * source (npf_call_source) still is, the owner or a row's admin or member,
 * never its account looked up again; an assist code's (NPF_SRC_CODE) a
 * member without a row (the code's scope only); without an account, its
 * key's row (machine to machine) or a share code's grant of its own (temp).
 * NPF_AS_NONE: a direct session, a hosted client, one waiting for its
 * account key, its source gone, safe mode. *row (may be NULL): its row,
 * NULL the owner's or none. */
enum { NPF_AS_NONE = 0, NPF_AS_OWNER, NPF_AS_ADMIN, NPF_AS_MEMBER };
int  npf_callee_as(const npf_callee *d, const npf_call *c, const npf_paired **row);
/* 1 for a session that may administer the device (src/api/admin.c) and,
 * a device nobody logs in on, bind it: the owner's or an admin's. */
int  npf_callee_admin_session(const npf_callee *d, const npf_call *c);
/* May session c remove row id (device-account.md 2.7)? NULL yes: the owner
 * an admin or a member, an admin a member or its own row; else "forbidden"
 * (an admin another admin; anyone a key's row: those go locally only), or
 * "not_found". */
const char *npf_callee_remove_refused(const npf_callee *d, const npf_call *c, uint32_t id);
/* One line for a remote admin request, done (err NULL) or refused, with the caller's fingerprint;
 * at most 30 a minute, the rest counted (security.md 8.6). */
void npf_callee_admin_log(npf_callee *d, const uint8_t pub[32], const char *type, const char *err, const char *what);
/* The accounts' login names for the list (masked: the platform's
 * list_names) asked when some are not known yet and the node is online;
 * they are in the rows (login) and owner_login once answered. Also asked at
 * each login and change of the list. */
void npf_callee_names(npf_callee *d);
/* The authorization of session c into v's by_* (c NULL: this device's
 * own): 0, or -1 when c has none that may make codes (not an owner's or a
 * row's session) */
int  npf_callee_share_by(const npf_callee *d, const npf_call *c, npf_share *v);
/* A share code for v->uses pairings (1..100, else 1) within ttl_s seconds
 * (1..30 days, else 24 h), with v's temp, label, member_ttl and scope (the
 * caller checked it against the resources; taken, freed on failure too),
 * for members (security.md 8.6): the
 * platform gives its locator (share_new), the secret is made here. 0: fn
 * comes once with rc 0, the code (NPF_SHARE_LEN) and its record, or rc -1
 * NPF_MAX_SHARES active, -3 offline, -4 no owner (the platform's word: a
 * device enrolled with a model credential needs none), -5 refused, -7 the
 * state file not written (no code made: not kept here, the platform told
 * to forget its locator); else
 * that rc at once, without fn (-2 safe mode, -6 temp with a member_ttl, or
 * member_ttl over a year). The code is the owner's of the time (none: the
 * device's own), and goes when the owner changes; made in a session (v's
 * by_*: npf_callee_share_by), it is kept only if that session is still
 * open with its source in place when the locator comes (-5 else). */
typedef void (*npf_share_fn)(void *arg, int rc, const char *code, const npf_share *s);
int  npf_callee_share_new(npf_callee *d, npf_share *v, int64_t ttl_s, npf_share_fn fn, void *arg);
/* Revokes the share code with this locator: 0, -1 none, -2 not saved */
int  npf_callee_share_del(npf_callee *d, const char *id);
/* May session c bind this device to its own account (bind_approve)? NULL
 * yes, else the error: "forbidden" (not the session of an admin's row of an
 * account, checked with its key), "by_login", "conflict" (it has an owner). */
const char *npf_callee_bind_refused(const npf_callee *d, const npf_call *c);
/* The callee's tunnel control requests (account_key, bind_approve): ops.control, which
 * the library's admin requests (src/api/admin.c) come before. */
void npf_callee_control(npf_node *n, npf_call *c, const npf_json *j, void *arg);
/* The list or hosted trust changed: sends paired_sync to the
 * platform and, on the next loop turn, ends the sessions the state no
 * longer admits. Loop thread. */
void npf_callee_changed(npf_callee *d);

#endif
