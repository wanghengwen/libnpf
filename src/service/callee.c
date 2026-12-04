/* Callee-side local state shared by the NAS device and console nodes
 * (security.md 5.5, 8.2, 8.3, D20, D21, D25): current / default password,
 * the list of who may call (accounts and, machine to machine, keys) and
 * their roles, share codes, password lock, owner, revocations, hosted trust.
 * Kept in a JSON state file; local commands, the pairings and the
 * platform's revocations change it. */
#define _GNU_SOURCE
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#include "npf/callee.h"
#include "npf/cert.h"
#include "npf/conf.h"
#include "npf/crypto.h"
#include "npf/json.h"
#include "npf/loop.h"
#include "npf/node.h"
#include "npf/platform.h"
#include "npf/text.h"

#include "../node/msgs.h"

/* ---- state file ---- */

/* the largest without scopes is about 40 KB (256 paired with labels, 64
 * revocations, a cert); scopes take up to some 14 KB each: a pairing or a
 * scope that would not fit is refused (state_fits) */
#define STATE_MAX NPF_JSON_MAX_FILE

/* the index of row id, of an account's row, of a key's row; -1 none */
static int row_at(const npf_callee *d, uint32_t id)
{
    int i;
    for (i = 0; id && i < d->npaired; i++)
        if (d->paired[i].id == id)
            return i;
    return -1;
}

static int account_at(const npf_callee *d, uint64_t account)
{
    int i;
    for (i = 0; account && i < d->npaired; i++)
        if (d->paired[i].account == account)
            return i;
    return -1;
}

static int key_at(const npf_callee *d, const uint8_t pub[32])
{
    int i;
    for (i = 0; i < d->npaired; i++)
        if (!d->paired[i].account && npf_ct_eq(d->paired[i].pub, pub, 32) == 0)
            return i;
    return -1;
}

/* admin: paired with the password; any other role is a member's (security.md D25) */
static int is_admin(const npf_paired *p)
{
    return strcmp(p->role, "admin") == 0;
}

/* an account, or (0) the key pub, for the log */
static const char *who_is(uint64_t account, const uint8_t pub[32], char buf[40])
{
    if (account)
        snprintf(buf, 40, "account %llu", (unsigned long long)account);
    else
        snprintf(buf, 40, "key %016llx", (unsigned long long)npf_fp(pub));
    return buf;
}

/* who a row lets in */
static const char *row_who(const npf_paired *p, char buf[40])
{
    return who_is(p->account, p->pub, buf);
}

/* record k gone (its scope freed) */
static void paired_del(npf_callee *d, int k)
{
    free(d->paired[k].scope);
    memmove(&d->paired[k], &d->paired[k + 1], (size_t)(d->npaired - k - 1) * sizeof d->paired[0]);
    d->npaired--;
}

static void paired_clear(npf_callee *d)
{
    while (d->npaired)
        paired_del(d, d->npaired - 1);
}

/* share code k gone (wiped, its scope freed) */
static void share_del_at(npf_callee *d, int k)
{
    free(d->shares[k].scope);
    npf_wipe(&d->shares[k], sizeof d->shares[k]);
    memmove(&d->shares[k], &d->shares[k + 1], (size_t)(d->nshares - k - 1) * sizeof d->shares[0]);
    d->nshares--;
}

/* the platform forgets a locator (signaling.md share_del; offline: share_sync at the login) */
static void share_tell_del(npf_callee *d, const char *id)
{
    char data[40];
    snprintf(data, sizeof data, "{\"locator\":\"%s\"}", id);
    if (d->node && d->node->online)
        npf_node_send(d->node, "share_del", 1, data);
}

/* Unix seconds for what expires here (a member's until, a share code, the
 * statement of a binding): the later of this clock and the platform's. A
 * device whose clock is behind (none of its own: 1970 at each start) ends
 * them by the platform's time from its first login on, and gives a member
 * its term from then; a clock ahead counts by itself, as before
 * (security.md 8.6) */
int64_t npf_callee_now(const npf_callee *d)
{
    int64_t here = (int64_t)time(NULL), there = d->node ? npf_node_time(d->node) / 1000 : 0;
    return there > here ? there : here;
}

/* the active share code with this locator, or -1; the expired, used up
 * and revoked dropped first, and those of an empty scope (their every
 * resource forgotten, npf_callee_drop: a code that gives nothing) */
static int share_at(npf_callee *d, const char *id)
{
    int64_t now = npf_callee_now(d);
    int i, k = -1;
    for (i = d->nshares - 1; i >= 0; i--)
        if (d->shares[i].expires <= now || d->shares[i].uses <= 0 || d->shares[i].fails >= 5
            || (d->shares[i].scope && !d->shares[i].scope->n)) {
            share_tell_del(d, d->shares[i].id);
            share_del_at(d, i);
        }
    for (i = 0; id && i < d->nshares; i++)
        if (strcmp(d->shares[i].id, id) == 0)
            k = i;
    return k;
}

/* the active share code with this secret (password() gave it for a
 * locator: this code, not a newer one with that locator), or -1 */
static int share_of(npf_callee *d, const char *code)
{
    size_t l = strlen(code);
    int i, k = -1;
    share_at(d, NULL);
    for (i = 0; i < d->nshares; i++)
        if (strlen(d->shares[i].secret) == l && npf_ct_eq(d->shares[i].secret, code, l) == 0)
            k = i;
    return k;
}

static void share_sync(npf_callee *d);

/* the owner changed (unbound, bound, reset): the share codes go (the
 * platform drops their locators itself: they were the old owner's) */
static void shares_drop(npf_callee *d)
{
    while (d->nshares)
        share_del_at(d, d->nshares - 1);
}

/* the share codes made by the sessions of row id are void (that row is
 * gone: device-account.md 0.5); share_at drops them and tells the platform */
static void shares_of_row_void(npf_callee *d, uint32_t id)
{
    int i;
    for (i = 0; i < d->nshares; i++)
        if (d->shares[i].by_src == NPF_SRC_ROW && d->shares[i].by_row == id)
            d->shares[i].uses = 0;
}

/* the bind statement signed and not committed: void */
static void bind_void(npf_callee *d)
{
    d->pending_owner = 0;
    d->pending_row = 0;
    d->pending_until = 0;
    memset(d->pending_op, 0, sizeof d->pending_op);
}

/* row id is gone: the share codes its sessions made and a bind statement
 * signed for it go with it (device-account.md 0.5). row_void: in the state
 * alone (a change that may be taken back: the platform told after it) */
static void row_void(npf_callee *d, uint32_t id)
{
    if (d->pending_owner && d->pending_row == id) {
        npf_log("the bind statement signed for account %llu (row %u) is void: its row is gone",
                (unsigned long long)d->pending_owner, (unsigned)id);
        bind_void(d);
    }
    shares_of_row_void(d, id);
}

static void row_gone(npf_callee *d, uint32_t id)
{
    row_void(d, id);
    share_at(d, NULL);
}

/* row k goes, however (removed here or by the platform, expired, its trust
 * version old, its account the owner now), and what goes with it (row_gone) */
static void row_del(npf_callee *d, int k)
{
    uint32_t id = d->paired[k].id;
    paired_del(d, k);
    row_gone(d, id);
}

/* no owner from now on (its key and operation forgotten), its share codes gone */
static void owner_clear(npf_callee *d)
{
    d->owner = 0;
    d->owner_gen = d->owner_kgen = 0;
    memset(d->owner_apk, 0, sizeof d->owner_apk);
    memset(d->owner_op, 0, sizeof d->owner_op);
    d->owner_op_set = 0;
    d->owner_login[0] = 0;
    shares_drop(d);
}

#if defined(__APPLE__)
#define MTIME_NS(st) ((long)(st).st_mtimespec.tv_nsec)
#elif defined(_WIN32)
#define MTIME_NS(st) 0L
#else
#define MTIME_NS(st) ((long)(st).st_mtim.tv_nsec)
#endif

/* the state file as it is now (read or written by us) */
static void stamp(npf_callee *d, const char *buf, size_t n)
{
    npf_stat_t st;
    if (npf_stat(d->state_path, &st) == 0) {
        d->state_mtime = st.st_mtime;
        d->state_mtime_ns = MTIME_NS(st);
        d->state_size = (int64_t)st.st_size;
        d->state_ino = (uint64_t)st.st_ino;
        d->state_dev = (uint64_t)st.st_dev;
    }
    d->state_settled = 0;
    npf_kdf(d->state_hash, NULL, 0, (const uint8_t *)buf, n);
}

/* changed since: its time, size or (POSIX) file, or its content. A rewrite
 * within the time's resolution (a second on Windows) with the same size
 * shows only in the content: hashed at each check until one hash, taken
 * after that second was over, still matched */
static int state_changed(npf_callee *d)
{
    npf_stat_t st;
    char *s;
    long n;
    uint8_t h[32];
    int changed;
    if (npf_stat(d->state_path, &st) != 0)
        return 0;
    if (st.st_mtime != d->state_mtime || MTIME_NS(st) != d->state_mtime_ns || (int64_t)st.st_size != d->state_size)
        return 1;
#ifndef _WIN32
    if ((uint64_t)st.st_ino != d->state_ino || (uint64_t)st.st_dev != d->state_dev)
        return 1;
#endif
    if (d->state_settled || (n = npf_file_read(d->state_path, &s)) < 0)
        return 0;
    npf_kdf(h, NULL, 0, (const uint8_t *)s, (size_t)n);
    npf_wipe_free(s, (size_t)n);
    changed = memcmp(h, d->state_hash, 32) != 0;
    if (!changed && (int64_t)time(NULL) - (int64_t)st.st_mtime > 2)
        d->state_settled = 1;
    return changed;
}

/* a state file's text, its JSON (npf_json_free) and its password: 0; -1
 * when it cannot be read (*missing: it is not there at all), parsed, or has
 * no password (a damaged file never brings the default one back) */
static int state_read(const char *path, char **s, long *n, npf_json *j, int *missing, char *pw, size_t cap)
{
    npf_stat_t st;
    *j = (npf_json){0};
    *missing = 0;
    if ((*n = npf_file_read(path, s)) < 0) {
        *missing = npf_stat(path, &st) != 0 && errno == ENOENT;
        if (!*missing)
            npf_loge("state: cannot read %s", path);
        return -1;
    }
    if (npf_json_parse_big(j, *s, (size_t)*n) < 0 || j->tok[0].type != NPF_JT_OBJECT
        || npf_json_get_str(j, 0, "password", pw, cap) <= 0) {
        npf_loge("state: %s cannot be parsed, or has no password", path);
        npf_json_free(j);
        return -1;
    }
    return 0;
}

/* a record's scope at token t (-1: every resource) into *out: 0, or -1 no
 * memory. A scope of no item ("res": []) is nothing; one that does not
 * parse is such an empty one too, never every resource. */
static int scope_load(const npf_json *j, int t, const char *what, npf_scope **out)
{
    char err[160];
    *out = NULL;
    if (t < 0 || npf_scope_read(j, t, 1, out, err, sizeof err) == 0)
        return 0;
    if (j->tok[t].type != NPF_JT_ARRAY || j->tok[t].size)  /* (an empty one: as written, npf_callee_drop's) */
        npf_logw("state: %s: its scope cannot be read (%s): nothing until an admin sets it", what, err);
    return (*out = calloc(1, sizeof **out)) ? 0 : -1;
}

/* The next row's number: above every one given here, and no smaller than
 * the time now (Unix seconds, the platform's clock when it is known). A
 * device that lost its state counts from nothing again, and the platform
 * may still hold a removal to confirm by a number of before: a number of
 * now is larger than any given then, so that notice never meets a new row. */
static uint32_t row_next(npf_callee *d)
{
    int64_t now = d->node ? npf_node_time(d->node) / 1000 : (int64_t)time(NULL);
    uint32_t id = d->row_seq + 1;
    if (now > id && now < UINT32_MAX)
        id = (uint32_t)now;
    return d->row_seq = id;
}

static int state_save(npf_callee *d);

static int state_load(npf_callee *d)
{
    char *s = NULL, bak[1100], pw[sizeof d->password];
    long n;
    npf_json j = {0};
    npf_scope *ps[NPF_MAX_PAIRED], *ss[NPF_MAX_SHARES];
    m_state *m;
    int i, k, missing, from_bak = 0, bad = 0, old = 0, nokey = 0;
    if (state_read(d->state_path, &s, &n, &j, &missing, pw, sizeof pw) < 0) {
        if (missing) {
            n = -1;                         /* only a missing file means first run */
        } else if (d->state_loaded) {
            /* a reload: what is in force stays (told once, not at every check) */
            npf_loge("state: %s kept the state in force", d->state_path);
            if (n >= 0) {
                stamp(d, s, (size_t)n);
                npf_wipe_free(s, (size_t)n);
            }
            return -1;
        } else {
            /* the start: its copy, written after the file at each save */
            int bm;
            stamp(d, n >= 0 ? s : "", n >= 0 ? (size_t)n : 0);    /* safe mode: until the file changes */
            if (n >= 0)
                npf_wipe_free(s, (size_t)n);
            snprintf(bak, sizeof bak, "%s.bak", d->state_path);
            if (state_read(bak, &s, &n, &j, &bm, pw, sizeof pw) < 0) {
                if (n >= 0)
                    npf_wipe_free(s, (size_t)n);
                if (!d->damaged)
                    npf_loge("state: %s and %s cannot be used: safe mode, every call and pairing refused until "
                             "the file is repaired (or passwd NEW --clear writes a fresh one); never the default "
                             "authorization", d->state_path, bak);
                d->damaged = 1;
                return -1;
            }
            npf_logw("state: %s cannot be used; its copy %s taken (written again)", d->state_path, bak);
            from_bak = 1;
        }
    }
    if ((m = malloc(sizeof *m)) && (n < 0 || npf_msg_parse(&m_state_d, &j, 0, m, NULL, 0) < 0))
        memset(m, 0, sizeof *m);            /* a first run: the defaults (an object always parses) */
    for (i = 0; m && i < m->npaired; i++) {
        char what[40];
        snprintf(what, sizeof what, "row %lld", (long long)m->paired[i].id);
        bad |= scope_load(&j, m->paired[i].res, what, &ps[i]);
    }
    for (i = 0; m && i < m->nshares; i++)
        bad |= scope_load(&j, m->shares[i].res, m->shares[i].id, &ss[i]);
    if (!m || bad) {
        npf_loge("state: no memory");
        for (i = 0; m && i < m->npaired; i++)
            free(ps[i]);
        for (i = 0; m && i < m->nshares; i++)
            free(ss[i]);
        if (n >= 0)
            npf_wipe_free(s, (size_t)n);
        free(m);
        npf_json_free(&j);
        return -1;
    }
    d->state_loaded = 1;
    if (d->damaged)
        npf_log("state: %s readable again: safe mode over", d->state_path);
    d->damaged = 0;
    if (n >= 0 && !from_bak)
        stamp(d, s, (size_t)n);
    snprintf(d->password, sizeof d->password, "%s", n < 0 ? d->default_pw : pw);
    npf_wipe(pw, sizeof pw);
    paired_clear(d);
    d->row_seq = (uint32_t)m->row_seq;
    for (i = k = 0; i < m->npaired; i++) {
        npf_paired *p = &d->paired[k];
        const m_paired *q = &m->paired[i];
        uint64_t account = strtoull(q->account, NULL, 10);
        /* a row is an account's, or a key's made while machine_peers was on
         * (marked so). A key's without the mark is of before accounts were
         * what the list holds: void, removed (device-account.md 6): nobody
         * can tell a laptop once let in from a router's peer */
        if (!account && !(q->pub_len == 32 && q->machine)) {
            free(ps[i]);
            old++;
            continue;
        }
        /* an account's row without its account key: of before the keys,
         * void (device-account.md 0.10: paired again, the key noted then) */
        if (account && (q->apk_len != 32 || !q->kgen)) {
            free(ps[i]);
            nokey++;
            continue;
        }
        memset(p, 0, sizeof *p);
        p->id = (uint32_t)q->id;
        p->account = account;
        p->gen = (uint32_t)q->gen;
        if (account) {
            p->kgen = (uint32_t)q->kgen;
            memcpy(p->apk, q->apk, 32);
        } else {
            memcpy(p->pub, q->pub, 32);
        }
        p->added = q->added;
        snprintf(p->role, sizeof p->role, "%s", strcmp(q->role, "admin") == 0 ? "admin" : "member");
        memcpy(p->label, q->label, sizeof p->label);
        p->until = q->until;
        p->scope = ps[i];
        if (p->id > d->row_seq)
            d->row_seq = p->id;
        k++;
    }
    d->npaired = k;
    for (i = 0; i < d->npaired; i++)       /* (a row without a number: one now) */
        if (!d->paired[i].id)
            d->paired[i].id = row_next(d);
    if (old)
        npf_logw("state: %d pairing(s) by key of an earlier version removed: people pair again with the password "
                 "or a share code (their account is listed), configured peers once machine_peers is on", old);
    if (nokey)
        npf_logw("state: %d account row(s) without the account's key removed: they pair again with the password "
                 "or a share code", nokey);
    shares_drop(d);
    for (i = 0; i < m->nshares; i++) {
        npf_share *v = &d->shares[i];
        const m_share *q = &m->shares[i];
        memset(v, 0, sizeof *v);
        memcpy(v->id, q->id, sizeof v->id);
        memcpy(v->secret, q->secret, sizeof v->secret);
        v->uses = q->uses;
        v->expires = q->expires;
        v->fails = q->fails;
        v->temp = q->temp;
        memcpy(v->label, q->label, sizeof v->label);
        v->member_ttl = v->temp ? 0 : q->member_ttl_s;
        v->scope = ss[i];
        v->by_src = (int)q->by_src;
        v->by_row = (uint32_t)q->by_row;
        v->by_account = strtoull(q->by_account, NULL, 10);
        v->by_key = q->by_key_len == 8 ? npf_rd64(q->by_key) : 0;
        v->by_issued = (uint32_t)q->by_issued;
    }
    d->nshares = m->nshares;
    d->fails = (int)m->fails;
    d->locked_until = m->locked_until;
    d->lock_secs = m->lock_secs;
    memcpy(d->cert, m->cert, sizeof d->cert);
    d->cert_len = (size_t)m->cert_len;
    d->owner = strtoull(m->owner, NULL, 10);
    d->owner_gen = d->owner ? (uint32_t)m->owner_gen : 0;
    d->owner_kgen = d->owner && m->owner_apk_len == 32 ? (uint32_t)m->owner_kgen : 0;
    memcpy(d->owner_apk, m->owner_apk, 32);
    d->owner_op_set = d->owner && m->owner_op_len == 16;
    memcpy(d->owner_op, m->owner_op, 16);
    d->owner_reset_pending = (int)m->owner_reset_pending;
    d->reset_account = strtoull(m->reset_account, NULL, 10);
    d->reset_op_set = m->reset_op_len == 16;
    memcpy(d->reset_op, m->reset_op, 16);
    bind_void(d);
    if ((d->pending_owner = strtoull(m->bind.account, NULL, 10)) && m->bind.op_len == 16) {
        memcpy(d->pending_op, m->bind.op, 16);
        d->pending_until = m->bind.until;
        d->pending_row = (uint32_t)m->bind.row;
    }
    if (row_at(d, d->pending_row) < 0 || d->paired[row_at(d, d->pending_row)].account != d->pending_owner)
        bind_void(d);                       /* (its row gone) */
    for (i = 0; i < m->nrevokes; i++) {
        d->revokes[i].account = strtoull(m->revokes[i].account, NULL, 10);
        d->revokes[i].before = m->revokes[i].before;
    }
    d->nrevokes = m->nrevokes;
    for (i = k = 0; i < m->nkey_revokes; i++)
        if (m->key_revokes[i].key_len == 8) {
            d->key_revokes[k].account = strtoull(m->key_revokes[i].account, NULL, 10);
            d->key_revokes[k].key = npf_rd64(m->key_revokes[i].key);
            d->key_revokes[k++].before = m->key_revokes[i].before;
        }
    d->nkey_revokes = k;
    d->revoke_floor = m->revoke_floor;
    npf_wipe_free(m, sizeof *m);            /* the share secrets */
    npf_json_free(&j);
    if (n >= 0)
        npf_wipe_free(s, (size_t)n);        /* the password */
    if (from_bak || old)
        state_save(d);                      /* the file from its copy; without the void rows */
    return 0;
}

/* a scope as a record's "res" (none: every resource) */
static void scope_out(npf_out *w, const npf_scope *s)
{
    if (!s)
        return;
    npf_out_jkey(w, "res");
    npf_scope_json(w, s, 1);
}

/* the state file's text into w (failed: too big, or no memory) */
static void state_out(const npf_callee *d, npf_out *w)
{
    int i;
    npf_out_jobj(w);
    npf_out_kstr(w, "password", d->password);
    npf_out_jkey(w, "paired");
    npf_out_jarr(w);
    for (i = 0; i < d->npaired; i++) {
        const npf_paired *p = &d->paired[i];
        npf_out_jobj(w);
        npf_out_kint(w, "id", p->id);
        if (p->account) {
            char a[24];
            snprintf(a, sizeof a, "%llu", (unsigned long long)p->account);
            npf_out_kstr(w, "account", a);
            npf_out_kint(w, "gen", p->gen);
            npf_out_kint(w, "kgen", p->kgen);
            npf_out_kb64(w, "apk", p->apk, 32);
        } else {
            npf_out_kb64(w, "pub", p->pub, 32);
            npf_out_kbool(w, "machine", 1);
        }
        npf_out_kint(w, "added", p->added);
        npf_out_kstr(w, "role", is_admin(p) ? "admin" : "member");
        if (p->label[0])
            npf_out_kstr(w, "label", p->label);
        if (p->until)
            npf_out_kint(w, "until", p->until);
        scope_out(w, p->scope);
        npf_out_jend(w);
    }
    npf_out_jend(w);
    npf_out_jkey(w, "shares");
    npf_out_jarr(w);
    for (i = 0; i < d->nshares; i++) {
        const npf_share *v = &d->shares[i];
        npf_out_jobj(w);
        npf_out_kstr(w, "id", v->id);
        npf_out_kstr(w, "secret", v->secret);
        npf_out_kint(w, "uses", v->uses);
        npf_out_kint(w, "expires", v->expires);
        npf_out_kint(w, "fails", v->fails);
        if (v->temp)
            npf_out_kbool(w, "temp", 1);
        if (v->label[0])
            npf_out_kstr(w, "label", v->label);
        if (v->member_ttl)
            npf_out_kint(w, "member_ttl_s", v->member_ttl);
        scope_out(w, v->scope);
        if (v->by_src) {
            char a[24];
            uint8_t fp[8];
            snprintf(a, sizeof a, "%llu", (unsigned long long)v->by_account);
            npf_le64(fp, v->by_key);
            npf_out_kint(w, "by_src", v->by_src);
            npf_out_kint(w, "by_row", v->by_row);
            npf_out_kstr(w, "by_account", a);
            npf_out_kb64(w, "by_key", fp, 8);
            npf_out_kint(w, "by_issued", v->by_issued);
        }
        npf_out_jend(w);
    }
    npf_out_jend(w);
    npf_out_kint(w, "fails", d->fails);
    npf_out_kint(w, "locked_until", d->locked_until);
    npf_out_kint(w, "lock_secs", d->lock_secs);
    if (d->cert_len)
        npf_out_kb64(w, "cert", d->cert, d->cert_len);
    if (d->owner) {
        char a[24];
        snprintf(a, sizeof a, "%llu", (unsigned long long)d->owner);
        npf_out_kstr(w, "owner", a);
        npf_out_kint(w, "owner_gen", d->owner_gen);
        if (d->owner_kgen) {
            npf_out_kint(w, "owner_kgen", d->owner_kgen);
            npf_out_kb64(w, "owner_apk", d->owner_apk, 32);
        }
        if (d->owner_op_set)
            npf_out_kb64(w, "owner_op", d->owner_op, 16);
    }
    if (d->pending_owner) {
        char a[24];
        snprintf(a, sizeof a, "%llu", (unsigned long long)d->pending_owner);
        npf_out_jkey(w, "bind");
        npf_out_jobj(w);
        npf_out_kstr(w, "account", a);
        npf_out_kb64(w, "op", d->pending_op, 16);
        npf_out_kint(w, "until", d->pending_until);
        npf_out_kint(w, "row", d->pending_row);
        npf_out_jend(w);
    }
    npf_out_kint(w, "owner_reset_pending", d->owner_reset_pending);
    if (d->owner_reset_pending && d->reset_account) {
        char a[24];
        snprintf(a, sizeof a, "%llu", (unsigned long long)d->reset_account);
        npf_out_kstr(w, "reset_account", a);
        if (d->reset_op_set)
            npf_out_kb64(w, "reset_op", d->reset_op, 16);
    }
    npf_out_jkey(w, "revokes");
    npf_out_jarr(w);
    for (i = 0; i < d->nrevokes; i++) {
        char a[24];
        snprintf(a, sizeof a, "%llu", (unsigned long long)d->revokes[i].account);
        npf_out_jobj(w);
        npf_out_kstr(w, "account", a);
        npf_out_kint(w, "before", d->revokes[i].before);
        npf_out_jend(w);
    }
    npf_out_jend(w);
    npf_out_jkey(w, "key_revokes");
    npf_out_jarr(w);
    for (i = 0; i < d->nkey_revokes; i++) {
        char a[24];
        uint8_t fp[8];
        snprintf(a, sizeof a, "%llu", (unsigned long long)d->key_revokes[i].account);
        npf_le64(fp, d->key_revokes[i].key);
        npf_out_jobj(w);
        npf_out_kstr(w, "account", a);
        npf_out_kb64(w, "key", fp, 8);
        npf_out_kint(w, "before", d->key_revokes[i].before);
        npf_out_jend(w);
    }
    npf_out_jend(w);
    if (d->revoke_floor)
        npf_out_kint(w, "revoke_floor", d->revoke_floor);
    npf_out_kint(w, "row_seq", d->row_seq);
    npf_out_jend(w);
}

/* the state with a change made still fits its file */
static int state_fits(const npf_callee *d)
{
    npf_out w = {.max = STATE_MAX - 1, .secret = 1};
    int ok;
    state_out(d, &w);
    ok = !w.failed;
    npf_out_free(&w);
    return ok;
}

/* The state file written (0600), then its copy: 0, -1 not written (unsaved
 * set; always in safe mode, without unsaved). Only by what closes a change
 * (tx_commit, taken), a file found wanting (state_load) and what writes
 * later (npf_callee_flush) */
static int state_save(npf_callee *d)
{
    char bak[1100];
    npf_out w = {.max = STATE_MAX - 1, .secret = 1};    /* the password */
    int was = d->unsaved;
    if (d->on_save)
        d->on_save(d->on_change_arg);
    if (d->damaged)
        return -1;                      /* safe mode: the damaged file stays for its repair */
    state_out(d, &w);
    d->unsaved = w.failed || npf_file_write(d->state_path, w.p, w.len, 0600) < 0;
    if (d->unsaved) {
        if (!was)                       /* (tried again every 5 s, state_watch: said once) */
            npf_loge("state: cannot write %s: %s", d->state_path, w.failed ? "over its limit" : strerror(errno));
        npf_out_free(&w);
        return -1;
    }
    if (was)
        npf_log("state: written, with what was in force and not written since");
    d->kept_said = 0;
    stamp(d, w.p, w.len);
    /* its copy, after it: taken at the start when the file cannot be used
     * (the medium damaged it); the same content, so no change is undone */
    snprintf(bak, sizeof bak, "%s.bak", d->state_path);
    if (npf_file_write(bak, w.p, w.len, 0600) < 0)
        npf_logw("state: cannot write its copy %s: %s", bak, strerror(errno));
    npf_out_free(&w);
    return 0;
}

/* ---- the commit point (docs/design/state-commit.md) ---- */

/* A change that gives (a pairing, a wider scope, a share code) is all of
 * it or nothing: what is given and not on disk would be gone at a restart,
 * with its holder none the wiser. tx_begin keeps the state as it is (a
 * copy of it, each row's and each code's scope copied), the change is made
 * in place, and tx_commit writes it or, when it does not fit its file or
 * cannot be written, takes it back (tx_back, also for a change given up
 * halfway): so no change needs an undo of its own, and taking back cannot
 * fail. No refresh here (the operation's first line: what it found in the
 * state since must stay where it is), nobody told: what the platform or a
 * session is told comes after the commit. A change that takes (a removal,
 * a revocation, a counter) is in force at once and never taken back: it
 * needs none of this. */
#define ST_FROM offsetof(npf_callee, password)
#define ST_TO   (offsetof(npf_callee, nkey_revokes) + sizeof ((npf_callee *)0)->nkey_revokes)

typedef struct tx {
    npf_callee *was;                        /* its state's part only, the scopes its own */
} tx;

/* t is over, the state as it is now */
static void tx_end(tx *t)
{
    npf_callee *w = t->was;
    int i;
    if (!w)
        return;
    for (i = 0; i < w->npaired; i++)
        free(w->paired[i].scope);
    for (i = 0; i < w->nshares; i++)
        free(w->shares[i].scope);
    npf_wipe_free(w, sizeof *w);            /* the password, the share secrets */
    t->was = NULL;
}

/* 0, or -1 no memory: nothing to go back to, so nothing may be changed */
static int tx_begin(npf_callee *d, tx *t)
{
    npf_callee *w = t->was = malloc(sizeof *w);
    int i, bad = !w;
    if (w)
        memcpy(w, d, sizeof *w);
    for (i = 0; w && i < d->npaired; i++)
        bad |= npf_scope_copy(&w->paired[i].scope, d->paired[i].scope) < 0;     /* (NULL when it fails) */
    for (i = 0; w && i < d->nshares; i++)
        bad |= npf_scope_copy(&w->shares[i].scope, d->shares[i].scope) < 0;
    if (bad) {
        npf_loge("state: no memory to keep it as it is: not changed");
        tx_end(t);
        return -1;
    }
    return 0;
}

/* the state as tx_begin kept it, unsaved or not as it was then (what was
 * not written is not there to be written); t is over. A row is where it
 * was, a scope is not (its copy) */
static void tx_back(npf_callee *d, tx *t)
{
    npf_callee *w = t->was;
    int i;
    for (i = 0; i < d->npaired; i++)
        free(d->paired[i].scope);
    for (i = 0; i < d->nshares; i++)
        free(d->shares[i].scope);
    memcpy((char *)d + ST_FROM, (char *)w + ST_FROM, ST_TO - ST_FROM);
    d->unsaved = w->unsaved;
    w->npaired = w->nshares = 0;            /* (their scopes the state's again) */
    tx_end(t);
}

/* the change written: 0. Taken back: -1 when it does not fit its file, -2
 * when it cannot be written. t is over */
static int tx_commit(npf_callee *d, tx *t)
{
    int rc = !state_fits(d) ? -1 : state_save(d) < 0 ? -2 : 0;
    if (rc < 0)
        tx_back(d, t);
    else
        tx_end(t);
    return rc;
}

static void report_lock(npf_callee *d);
static void owner_reset_ask(npf_callee *d);
static void members_expire(npf_callee *d);

int npf_callee_flush(npf_callee *d)
{
    if (!d->unsaved)
        return 0;
    npf_callee_refresh(d);                   /* (says so when this goes over a local change) */
    return state_save(d);
}

/* reload when the local command line changed the file. Not while what is
 * in force here waits to be written (unsaved: a removal, a revocation the
 * file could not take): the file is of before it, and loading it would
 * bring back what was taken away. What is in force is written over the
 * file's change as soon as it can be (npf_callee_flush), and whoever made
 * that change makes it again (state-commit.md 2.5) */
void npf_callee_refresh(npf_callee *d)
{
    if (d->unsaved) {
        if (!d->kept_said && state_changed(d)) {
            d->kept_said = 1;
            npf_logw("state: %s was changed while a change in force here waits to be written: the file's change is "
                     "not taken (what is in force is written over it: make that change again)", d->state_path);
        }
        return;
    }
    if (state_changed(d)) {
        int64_t lock = d->locked_until;
        if (state_load(d) < 0)
            return;
        npf_log("state: reloaded (local change)");
        npf_callee_changed(d);
        if (d->locked_until != lock)
            report_lock(d);                 /* a local passwd lifted it: the platform's gate too */
    }
}

/* a local change of the state file (unpair, passwd on the command line)
 * takes effect within 5 s: its sessions end, a lock lifted is told; not only
 * at the next call that reads the state (while locked the platform lets
 * none through). What is in force and could not be written (taken) is
 * written as soon as it can be */
static void state_watch(npf_loop *loop, void *arg)
{
    npf_callee *d = arg;
    d->t_watch = npf_timer_add(loop, 5000, state_watch, d);
    npf_callee_refresh(d);
    npf_callee_flush(d);
    if (!d->damaged)
        members_expire(d);
    owner_reset_ask(d);
}

static void state_watch_start(npf_callee *d)
{
    if (d->node && !d->t_watch)
        d->t_watch = npf_timer_add(d->node->loop, 5000, state_watch, d);
}

/* the whole list to the platform (signaling.md paired_sync): the keys'
 * fingerprints (those in use: machine_peers on), the accounts' rows (never
 * a member's scope); the owner is the platform's own record */
static void sync_paired(npf_callee *d)
{
    npf_out w = {0};
    int i;
    npf_out_jobj(&w);
    npf_out_jkey(&w, "fps");
    npf_out_jarr(&w);
    for (i = 0; i < d->npaired; i++) {
        uint8_t fp[8];
        if (d->paired[i].account || !d->machine_peers)
            continue;
        npf_le64(fp, npf_fp(d->paired[i].pub));
        npf_out_jb64(&w, fp, 8);
    }
    npf_out_jend(&w);
    npf_out_jkey(&w, "rows");
    npf_out_jarr(&w);
    for (i = 0; i < d->npaired; i++) {
        const npf_paired *p = &d->paired[i];
        char a[24];
        if (!p->account)
            continue;
        snprintf(a, sizeof a, "%llu", (unsigned long long)p->account);
        npf_out_jobj(&w);
        npf_out_kstr(&w, "account", a);
        npf_out_kstr(&w, "role", is_admin(p) ? "admin" : "member");
        npf_out_kint(&w, "id", p->id);
        npf_out_kint(&w, "gen", p->gen);
        npf_out_kint(&w, "until", is_admin(p) ? 0 : p->until);
        npf_out_jend(&w);
    }
    npf_out_jend(&w);
    npf_out_jend(&w);
    if (!w.failed)
        npf_node_send(d->node, "paired_sync", 0, w.p);
    npf_out_free(&w);
}

/* the account keys' generations held here (device-account.md 0.8 key_sync):
 * the platform brings what is missing in incoming */
static void sync_keys(npf_callee *d)
{
    npf_out w = {0};
    char a[16];
    int i;
    npf_out_jobj(&w);
    npf_out_kint(&w, "owner", d->owner ? d->owner_kgen : 0);
    npf_out_jkey(&w, "rows");
    npf_out_jobj(&w);
    for (i = 0; i < d->npaired; i++)
        if (d->paired[i].account) {
            snprintf(a, sizeof a, "%u", (unsigned)d->paired[i].id);
            npf_out_kint(&w, a, d->paired[i].kgen);
        }
    npf_out_jend(&w);
    npf_out_jend(&w);
    if (!w.failed)
        npf_node_send(d->node, "key_sync", 0, w.p);
    npf_out_free(&w);
}

/* The seconds password pairing stays locked: on this clock, as it was set,
 * and never more than the lock was made for. A clock set back since (a
 * device without one: 1970 at its next start) would hold it for decades:
 * the lock starts again in full from now instead. (Set forward, it ends
 * early: so does a lock without the clamp) */
int64_t npf_callee_lock_left(npf_callee *d)
{
    int64_t now = (int64_t)time(NULL), most = d->lock_secs > 0 ? d->lock_secs : 24 * 3600;
    if (d->locked_until - now > most) {
        npf_logw("the pairing lock ran %lld s past its %lld s (the clock was set back): %lld s from now",
                 (long long)(d->locked_until - now - most), (long long)most, (long long)most);
        d->locked_until = now + most;       /* (written with the state's next change) */
    }
    return d->locked_until > now ? d->locked_until - now : 0;
}

/* the lock in the platform's time: the device's clock may be off (a NAS
 * without a clock boots at 1970), the server gate compares with its own */
static void report_lock(npf_callee *d)
{
    char data[64];
    int64_t left = npf_callee_lock_left(d);
    if (!d->node)
        return;                             /* not attached yet: told at the login */
    snprintf(data, sizeof data, "{\"locked_until\":%lld}",
             (long long)(left > 0 ? npf_node_time(d->node) / 1000 + left : 0));
    npf_node_send(d->node, "lock_report", 0, data);
}

/* the account's credentials issued before a revocation of it are void:
 * the account's, or those of the one terminal revoked (its key's fingerprint) */
static int revoked(const npf_callee *d, uint64_t account, const uint8_t pub[32], int64_t issued)
{
    uint64_t fp = npf_fp(pub);
    int i;
    for (i = 0; i < d->nrevokes; i++)
        if (d->revokes[i].account == account && issued < d->revokes[i].before)
            return 1;
    for (i = 0; i < d->nkey_revokes; i++)
        if (d->key_revokes[i].account == account && d->key_revokes[i].key == fp && issued < d->key_revokes[i].before)
            return 1;
    return 0;
}

/* 1 while the source of an account's session is in place: the owner it
 * was admitted as is the owner still, its row is there (its account's) */
static int source_there(const npf_callee *d, uint64_t account, int src, uint32_t row)
{
    int k;
    if (src == NPF_SRC_OWNER)
        return account && d->owner == account;
    if (src == NPF_SRC_ROW)
        return (k = row_at(d, row)) >= 0 && d->paired[k].account == account;
    return src == NPF_SRC_CODE;
}

/* the sessions of callers this state no longer admits end: an account's
 * whose source is gone (the owner no more, its row removed: device-account.md
 * 0.5) or its credential revoked, a key's row gone or machine_peers turned
 * off (also one paired in a session that is still open), every credential
 * when hosted trust is off; checked at the handshake only otherwise. One
 * waiting for its account key: only a revocation ends it before its time */
static const char *drop_caller(const npf_caller *w, void *arg)
{
    npf_callee *d = arg;
    if (w->account || w->hosted) {          /* a grant's, a pairing's with its identity; the hosted client's */
        if (!d->hosted_trust)
            return "hosted_trust is off";
        if (revoked(d, w->account, w->pub, w->issued))
            return "its account's credential is revoked";
        if (w->hosted)                      /* as op_grant_check: the owner's only */
            return d->owner && w->account == d->owner ? NULL : "its account is the owner no more";
        return w->pending || source_there(d, w->account, w->src, w->row) ? NULL
               : w->src == NPF_SRC_OWNER ? "its account is the owner no more" : "its account's row was removed";
    }
    if (w->auth != NPF_AUTH_IK && w->auth != NPF_AUTH_PAKE)
        return NULL;
    return !d->machine_peers ? "machine_peers is off" : key_at(d, w->pub) < 0 && !w->temp ? "its key's row was removed" : NULL;
}

static void recheck_timer(npf_loop *loop, void *arg)
{
    npf_callee *d = arg;
    (void)loop;
    d->recheck = NULL;
    npf_node_end_callers(d->node, drop_caller, d);
    if (d->on_change)
        d->on_change(d->on_change_arg);     /* what the members' sessions may use (publish.c) */
}

static void names_ask(npf_callee *d);

/* from the loop, not inside the operation that changed the state (it may
 * run during another session's handshake) */
void npf_callee_changed(npf_callee *d)
{
    if (!d->node)
        return;
    sync_paired(d);
    sync_keys(d);
    names_ask(d);                           /* (after the list: the platform names those on it) */
    if (!d->recheck)
        d->recheck = npf_timer_add(d->node->loop, 0, recheck_timer, d);
}

/* A change that takes, made (in place, its line logged): in force from
 * that moment, whatever becomes of its write. Written now, or (the file
 * full, its directory not writable) left unsaved and tried again every 5 s
 * (state_watch) and at npf_save; then who must hear of it: T_ALL the
 * platform's lists and the sessions rechecked (npf_callee_changed), T_KEYS
 * the account keys' generations alone. 0 written, -1 not yet */
enum { T_NONE, T_KEYS, T_ALL };

static int taken(npf_callee *d, int tell)
{
    int rc = state_save(d);
    if (tell == T_ALL)
        npf_callee_changed(d);
    else if (tell == T_KEYS && d->node)
        sync_keys(d);
    return rc;
}

/* ---- callee operations ---- */

/* members past their expiry leave the list (security.md 8.6 "有效期"): at
 * each session and every few seconds */
static void members_expire(npf_callee *d)
{
    int64_t now = npf_callee_now(d);
    int i, gone = 0;
    for (i = d->npaired - 1; i >= 0; i--)
        if (!is_admin(&d->paired[i]) && d->paired[i].until && d->paired[i].until <= now) {
            char who[40];
            npf_log("member %s expired (row %u)", row_who(&d->paired[i], who), (unsigned)d->paired[i].id);
            row_del(d, i);
            gone = 1;
        }
    if (gone)
        taken(d, T_ALL);
}

/* a session on a key alone: machine to machine, only while machine_peers
 * is on (off: its rows stay, out of use) */
static const char *op_authorized(npf_node *n, const uint8_t pub[32], void *arg)
{
    npf_callee *d = arg;
    (void)n;
    npf_callee_refresh(d);
    if (d->damaged)
        return "unauthorized";              /* safe mode: who is listed is not known */
    if (!d->machine_peers)
        return "need_account";
    members_expire(d);
    return key_at(d, pub) >= 0 ? NULL : "unauthorized";
}

static int op_machine(npf_node *n, void *arg)
{
    (void)n;
    return ((npf_callee *)arg)->machine_peers;
}

static const char *op_password(npf_node *n, const char *share, void *arg)
{
    npf_callee *d = arg;
    int i;
    (void)n;
    npf_callee_refresh(d);
    if (d->damaged)
        return NULL;                        /* safe mode: no pairing (never the default password) */
    return !share ? d->password : (i = share_at(d, share)) < 0 ? NULL : d->shares[i].secret;
}

/* 1 while password pairing is locked (on the local clock, as it was set) */
static int op_locked(npf_node *n, void *arg)
{
    npf_callee *d = arg;
    (void)n;
    return d->damaged || npf_callee_lock_left(d) > 0;
}

/* an account's key as a credential names it (device-account.md 0.3): the
 * trust version, the key's generation, the key */
typedef struct acct_key {
    uint32_t gen, kgen;
    uint8_t  apk[32];
} acct_key;

static void key_of_grant(acct_key *k, const npf_grant *g)
{
    k->gen = g->gen;
    k->kgen = g->kgen;
    memcpy(k->apk, g->apk, 32);
}

/* a new row for account with its key k (0: for the key pub) with role, its index; -1 the list is full */
static int row_add(npf_callee *d, uint64_t account, const uint8_t pub[32], const acct_key *k, const char *role)
{
    npf_paired *p;
    if (d->npaired >= NPF_MAX_PAIRED)
        return -1;
    p = &d->paired[d->npaired];
    memset(p, 0, sizeof *p);
    p->id = row_next(d);
    p->account = account;
    if (account) {
        p->gen = k->gen;
        p->kgen = k->kgen;
        memcpy(p->apk, k->apk, 32);
    } else {
        memcpy(p->pub, pub, 32);
    }
    p->added = time(NULL);
    snprintf(p->role, sizeof p->role, "%s", role);
    return d->npaired++;
}

/* The password's pairing of who (an account with its key, or a key; no
 * admin; its member's row k, -1 none): an admin, no scope, no expiry, in a
 * new row. A member's row goes for it (a new number: a removal of the old
 * one still on its way from the platform does not touch it) with what goes
 * with a row (row_gone: its part told to the platform after the write).
 * All of it written or nothing changed, the member what it was (taken out
 * first, its room is the new row's: the list may be full). The reason it
 * fails, NULL */
static const char *admin_paired(npf_callee *d, int k, uint64_t account, const uint8_t pub[32], const acct_key *key)
{
    char who[40];
    tx t;
    int a, rc = 0;
    if (tx_begin(d, &t) < 0)
        return "error";
    if (k >= 0) {
        row_void(d, d->paired[k].id);
        paired_del(d, k);
    }
    if ((a = row_add(d, account, pub, key, "admin")) < 0)
        tx_back(d, &t);                     /* (the member in its place again) */
    else
        rc = tx_commit(d, &t);
    if (a < 0 || rc < 0) {
        npf_logw("pairing of %s refused: %s", who_is(account, pub, who), a < 0 ? "the list is full"
                 : rc == -1 ? "the state file would be too big" : "the state cannot be written");
        return a < 0 ? "auth_failed" : rc == -1 ? "forbidden" : "error";
    }
    share_at(d, NULL);
    npf_log("paired %s by the password: an admin (row %u)", who_is(account, pub, who), (unsigned)d->paired[a].id);
    return NULL;
}

/* a share code's pairing by who (an account with its key k, or a key: its
 * row k, -1 none; no admin; a member past its expiry already gone,
 * members_expire: a new row): its member row made or joined (the scopes
 * merged, the later expiry: never if either is, the code's label for a row
 * without one), or (temp) the session's own grant. Inside share_paired's
 * change: what a failure leaves half done is taken back there. The reason
 * it fails, NULL */
static const char *share_row(npf_callee *d, npf_call *c, int k, uint64_t account, const uint8_t pub[32],
                             const acct_key *key, const npf_share *v)
{
    int64_t until = v->member_ttl ? npf_callee_now(d) + v->member_ttl : 0;
    npf_scope *sc = NULL;
    npf_paired *p;
    char who[40];
    int rc;
    who_is(account, pub, who);
    if (npf_scope_copy(&sc, v->scope) < 0)
        return "error";
    if (v->temp) {                          /* the session's alone; a member's row stays as it is */
        npf_call_grant_set(c, account || k < 0, sc, v->label);
        return NULL;
    }
    if (k < 0) {
        if ((k = row_add(d, account, pub, key, "member")) < 0) {
            free(sc);
            npf_logw("pairing of %s by share code %s refused: %d rows already", who, v->id, NPF_MAX_PAIRED);
            return "auth_failed";
        }
        memcpy(d->paired[k].label, v->label, sizeof d->paired[k].label);
        d->paired[k].until = until;
        d->paired[k].scope = sc;
        return NULL;
    }
    p = &d->paired[k];
    if (p->until && (!until || until > p->until))
        p->until = until;                   /* the later expiry (0: never) */
    if (!p->label[0])
        memcpy(p->label, v->label, sizeof p->label);
    rc = npf_scope_merge(&p->scope, sc);
    free(sc);
    if (rc < 0) {
        npf_logw("pairing of %s by share code %s refused: its scope would be over %d resources", who, v->id,
                 NPF_SCOPE_MAX);
        return "forbidden";
    }
    return NULL;
}

/* A share code (v) used once by who, as share_row (admin: the owner or an
 * admin, who stay what they are, no row touched): then a use of it gone,
 * its count of wrong secrets cleared, the code dropped once used up (the
 * platform told). A member's row made or joined is written with the use it
 * took, or nothing of it happened (no use goes): the reason, NULL. Else
 * (the session's alone, or nobody's) only the use is counted: in force,
 * whatever becomes of its write */
static const char *share_paired(npf_callee *d, npf_call *c, int k, int admin, uint64_t account, const uint8_t pub[32],
                                const acct_key *key, int v)
{
    npf_share *s = &d->shares[v];
    int temp = s->temp, give = !admin && !temp, rc;
    int64_t left;
    char who[40], id[sizeof s->id];
    const char *why;
    tx t;
    who_is(account, pub, who);
    snprintf(id, sizeof id, "%s", s->id);
    if (give && tx_begin(d, &t) < 0)
        return "error";
    if (!admin && (why = share_row(d, c, k, account, pub, key, s))) {
        if (give)
            tx_back(d, &t);
        return why;
    }
    s->fails = 0;
    if (!(left = --s->uses))
        share_del_at(d, v);                 /* used up: gone with this write, the platform told after it */
    if (!give) {
        taken(d, T_NONE);
    } else if ((rc = tx_commit(d, &t)) < 0) {
        npf_logw("pairing of %s by share code %s refused: the state %s", who, id,
                 rc == -1 ? "file would be too big" : "cannot be written");
        return rc == -1 ? "forbidden" : "error";
    }
    if (!left)
        share_tell_del(d, id);
    npf_log("paired %s by %s code %s (%lld uses left): %s", who, temp ? "assist" : "share", id, (long long)left,
            admin ? account ? "the owner or an admin already" : "an admin already"
            : temp ? "for this session" : "a member");
    return NULL;
}

/* A credential of the platform's for this device and this caller key
 * (security.md 8.2): signed by the platform's intermediate (the issuer of
 * our own certificate), in its time (5 minutes of clock skew), not older
 * than a revocation of its account or terminal. Which kind it is and what
 * that lets its account do: the caller's. 0 with *gr (its targets in g). */
static int cred_check(npf_callee *d, npf_node *n, const uint8_t *g, size_t len, const uint8_t pub[32], npf_grant *gr)
{
    npf_cert inter;
    int64_t now = npf_node_time(n) / 1000;
    if (d->damaged || !d->hosted_trust)     /* safe mode: the revocations are not known */
        return -1;
    if (n->cert_len == 0 || npf_cert_parse(n->cert, n->cert_len, &inter) < 0 || !(inter.perms & NPF_PERM_GRANT)
        || npf_grant_verify(g, len, inter.sign_pub, gr) < 0)
        return -1;
    if (gr->number != d->number || memcmp(gr->caller_dh, pub, 32) != 0)
        return -1;
    if ((int64_t)gr->expires + 300 < now || (int64_t)gr->issued > now + 300)
        return -1;
    /* (a revocation is kept only while a credential issued before it can
     * live, revokes_trim: one of a longer life than the platform gives is
     * none of its) */
    if ((int64_t)gr->expires - (int64_t)gr->issued > NPF_GRANT_TTL || (int64_t)gr->issued < d->revoke_floor)
        return -1;
    return revoked(d, gr->account, pub, (int64_t)gr->issued) ? -1 : 0;
}

/* Rule 3 (device-account.md 0.3): a credential of the platform's shows its
 * account's trust version; a record here of an older one is void and goes
 * at once, whatever the credential is for: the row (its share codes and a
 * bind statement signed for it with it), or the owner (its share codes;
 * an owner whose key is not known has no version to compare). 0, or -1
 * when the credential itself is the older one */
static int gen_seen(npf_callee *d, uint64_t account, uint32_t gen)
{
    int k = account_at(d, account), owner = account && account == d->owner && d->owner_kgen;
    if ((k >= 0 && d->paired[k].gen > gen) || (owner && d->owner_gen > gen))
        return -1;
    if (k >= 0 && d->paired[k].gen < gen) {
        npf_log("account %llu reset its trust (version %u, row %u was of %u): the row is removed",
                (unsigned long long)account, (unsigned)gen, (unsigned)d->paired[k].id, (unsigned)d->paired[k].gen);
        row_del(d, k);
    } else if (owner && d->owner_gen < gen) {
        npf_log("account %llu reset its trust (version %u, the owner of %u): no owner any more",
                (unsigned long long)account, (unsigned)gen, (unsigned)d->owner_gen);
        owner_clear(d);
    } else {
        return 0;
    }
    taken(d, T_ALL);
    return 0;
}

/* the account key held here for an account: its record's (the owner's, or
 * its row's); 0 none */
typedef struct keyref {
    uint32_t *gen, *kgen;
    uint8_t  *apk;
    int       owner;
} keyref;

static int key_of(npf_callee *d, uint64_t account, keyref *r)
{
    int k;
    if (account && account == d->owner) {
        *r = (keyref){&d->owner_gen, &d->owner_kgen, d->owner_apk, 1};
        return 1;
    }
    if ((k = account_at(d, account)) < 0)
        return 0;
    *r = (keyref){&d->paired[k].gen, &d->paired[k].kgen, d->paired[k].apk, 0};
    return 1;
}

/* the platform's successions for an account (succ_get), when a credential
 * names a generation the call's entries did not reach (signaling.md:
 * incoming carries at most 32): the key followed as far as they go, for
 * the caller's next try */
static void succ_got(npf_node *n, const npf_env *e, int ok, void *arg)
{
    npf_callee *d = arg;
    uint64_t account = d->succ_asking;
    uint8_t buf[32 * 113];
    npf_acct_cred nx;
    keyref r;
    int arr, i, m = 0, moved = 0;
    (void)n;
    d->succ_asking = 0;
    if (e && ok)
        npf_callee_refresh(d);              /* a local change first: not saved over */
    if (!e || !ok || !key_of(d, account, &r) || !*r.kgen) {
        if (e && !ok)
            npf_logw("succ_get for account %llu refused (%s)", (unsigned long long)account, e->error);
        return;
    }
    arr = npf_json_get(e->j, e->data, "entries");
    for (i = 0; arr >= 0 && i < e->j->tok[arr].size && m < 32; i++)
        if (npf_json_b64(e->j, npf_json_item(e->j, arr, i), buf + (size_t)m * 113, 113) == 113)
            m++;
    while (npf_acct_succ_find(buf, m, account, *r.gen, *r.kgen, r.apk, &nx) >= 0) {
        *r.kgen = nx.kgen;
        memcpy(r.apk, nx.key, 32);
        moved = 1;
    }
    if (moved) {
        npf_log("account %llu: its key caught up to generation %u (succ_get)", (unsigned long long)account,
                (unsigned)*r.kgen);
        taken(d, T_KEYS);
    }
}

/* what was done about it, for the log: one request at a time (an answer
 * of 32 entries is 5 KiB: not one per refused call); the caller's next try
 * asks when this one could not */
static const char *succ_ask(npf_callee *d, uint64_t account, uint32_t from)
{
    char data[80];
    if (!d->node)
        return "no platform to ask";
    if (d->succ_asking)
        return d->succ_asking == account ? "the platform is being asked" : "the platform is being asked for another "
                                                                           "account, this one at its next call";
    snprintf(data, sizeof data, "{\"account\":\"%llu\",\"from\":%u}", (unsigned long long)account, (unsigned)from);
    if (npf_node_request(d->node, "succ_get", data, succ_got, d) < 0)
        return "the platform cannot be asked now, at its next call";
    d->succ_asking = account;
    return "asking the platform";
}

/* Rule 1: the key r holds for account advanced to generation kgen along
 * session c's succession entries (incoming's: the platform's, committed),
 * each verified with the key before it and kept; 0 there, -1 not (the
 * generations verified stay: the platform's history) */
static int key_advance(npf_callee *d, const npf_call *c, uint64_t account, const keyref *r, uint32_t kgen)
{
    npf_acct_cred nx;
    const uint8_t *e;
    int n, moved = 0;
    e = npf_call_succ(c, &n);
    while (*r->kgen < kgen && npf_acct_succ_find(e, n, account, *r->gen, *r->kgen, r->apk, &nx) >= 0) {
        *r->kgen = nx.kgen;
        memcpy(r->apk, nx.key, 32);
        moved = 1;
    }
    if (moved) {
        npf_log("account %llu: its key advanced to generation %u", (unsigned long long)account, (unsigned)*r->kgen);
        taken(d, T_KEYS);
    }
    if (*r->kgen != kgen) {                 /* (short of it: the rest asked for, this call refused) */
        const char *did = succ_ask(d, account, *r->kgen);
        npf_logw("account %llu: its credential names key generation %u, the entries reach %u: %s",
                 (unsigned long long)account, (unsigned)kgen, (unsigned)*r->kgen, did);
        return -2;
    }
    return 0;
}

/* tcert (len bytes) a terminal credential of account at k's generation for
 * the key pub, signed with apk: 0, or -1 */
static int tcert_ok(const uint8_t *t, size_t len, const uint8_t apk[32], uint64_t account, const acct_key *k,
                    const uint8_t pub[32])
{
    npf_acct_cred tc;
    return t && npf_acct_cred_verify(t, len, NPF_TCERT, apk, &tc) == 0 && tc.account == account && tc.gen == k->gen
           && tc.kgen == k->kgen && memcmp(tc.key, pub, 32) == 0 ? 0 : -1;
}

/* Rules 1 and 2 (device-account.md 0.3, 0.5): a credential naming the
 * account's key k, with the terminal's tcert, checked only with the key
 * held here (r), advanced first when k is newer; an older one, one not
 * reached, a key not known here, or a key other than the one held: -1 */
static int key_check(npf_callee *d, const npf_call *c, uint64_t account, const keyref *r, const acct_key *k,
                     const uint8_t *t, size_t len, const uint8_t pub[32])
{
    int rc;
    if (!*r->kgen || *r->gen != k->gen || k->kgen < *r->kgen)
        return -1;
    if (k->kgen > *r->kgen && (rc = key_advance(d, c, account, r, k->kgen)) < 0)
        return rc;
    if (memcmp(r->apk, k->apk, 32) != 0)
        return -1;
    return tcert_ok(t, len, r->apk, account, k, pub);
}

/* a pairing's account waiting for its key (npf_call_hold) */
typedef struct key_wait {
    uint64_t account;
    acct_key k;                             /* the identity's */
    int      by_code;                       /* a share code's (code: its secret), else the password */
    char     code[NPF_SHARE_SECRET];
} key_wait;

static void key_wait_free(void *p)
{
    npf_wipe_free(p, sizeof(key_wait));
}

/* an assist code (temp) with the identity of an account that is nobody
 * here (device-account.md 0.5): the code's scope for this session alone;
 * its account key neither looked at nor kept */
static const char *assist_paired(npf_callee *d, npf_call *c, uint64_t account, int v)
{
    const char *why = share_paired(d, c, -1, 0, account, NULL, NULL, v);
    if (why)
        return why;
    npf_call_source_set(c, NPF_SRC_CODE, 0);
    return NULL;
}

/* A pairing (device-account.md 2.6, 0.5). With the platform's identity for
 * the caller's key: an assist code admits this session at once (its scope
 * alone) unless the identity names the owner or an admin; otherwise the
 * session waits for the account's key (account_key), nothing changed yet. Without an identity the key itself pairs, machine to
 * machine, while machine_peers is on: by the password an admin, by a share
 * code a member or (temp) the session alone. */
static const char *op_paired(npf_node *n, npf_call *c, const uint8_t pub[32], const char *code, const uint8_t *ident,
                             size_t ident_len, void *arg)
{
    npf_callee *d = arg;
    npf_grant g = {0};
    key_wait *w;
    const char *why = NULL;
    int k, v, admin;
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    members_expire(d);
    if (ident_len) {
        if (cred_check(d, n, ident, ident_len, pub, &g) < 0 || g.kind != NPF_GRANT_IDENT
            || gen_seen(d, g.account, g.gen) < 0) {
            npf_logw("pairing of %016llx refused: the platform's credential with it is not valid here",
                     (unsigned long long)npf_fp(pub));
            return "forbidden";
        }
    } else if (!d->machine_peers) {
        npf_logw("pairing of %016llx refused: no account's credential with it (machine_peers is off)",
                 (unsigned long long)npf_fp(pub));
        return "need_account";
    }
    if (!code && (d->fails || d->lock_secs)) {  /* the password was right: its count starts again, */
        d->fails = 0;                           /* whatever becomes of this pairing */
        d->lock_secs = 0;
        taken(d, T_NONE);
    }
    v = code ? share_of(d, code) : -1;
    if (code && v < 0) {
        npf_logw("pairing of %016llx refused: its share code used up, expired or deleted meanwhile",
                 (unsigned long long)npf_fp(pub));
        return "auth_failed";
    }
    if (ident_len) {
        npf_call_account_set(c, g.account, g.issued);
        /* an assist code admits at once, its scope alone, an account that
         * is nobody here; one on the list (the owner, an admin, a member)
         * is what it is here, once its account key passed (key_admit), as
         * with an invitation code, a member with the code's scope too for
         * this session: else that session, kept, has less than the
         * account's own (what was shared with it gone from its list, its
         * own computer's desktop a stranger's) */
        k = account_at(d, g.account);
        if (v >= 0 && d->shares[v].temp && g.account != d->owner && k < 0)
            return assist_paired(d, c, g.account, v);
        if (!(w = calloc(1, sizeof *w)))
            return "error";
        w->account = g.account;
        key_of_grant(&w->k, &g);
        w->by_code = code != NULL;
        if (code)
            snprintf(w->code, sizeof w->code, "%s", code);
        npf_call_hold(c, w, key_wait_free);
        npf_log("pairing of account %llu: its account key awaited", (unsigned long long)g.account);
        return NULL;
    }
    k = key_at(d, pub);
    admin = k >= 0 && is_admin(&d->paired[k]);
    if (code)
        why = share_paired(d, c, k, admin, 0, pub, NULL, v);
    else if (!admin)
        why = admin_paired(d, k, 0, pub, NULL);
    if (!why)
        npf_callee_changed(d);              /* its other sessions may use more now */
    return why;
}

/* A pairing's admission once its account key passed (device-account.md
 * 2.6): by the password an admin (a member's row replaced by a new one), by
 * a share code a member (the owner and an admin stay what they are, a
 * member's scope grows: by an assist code this session's alone), a use of
 * the code gone; the session's source fixed. NULL, or why it ends */
static const char *key_admit(npf_callee *d, npf_call *c, const key_wait *w)
{
    int k = account_at(d, w->account), owner = w->account == d->owner, v;
    int admin = owner || (k >= 0 && is_admin(&d->paired[k]));
    const char *why = NULL;
    if (w->by_code) {
        if ((v = share_of(d, w->code)) < 0) {
            npf_logw("pairing of account %llu refused: its share code used up, expired or deleted meanwhile",
                     (unsigned long long)w->account);
            return "auth_failed";
        }
        why = share_paired(d, c, k, admin, w->account, NULL, &w->k, v);
    } else if (!admin) {
        why = admin_paired(d, k, w->account, NULL, &w->k);
    }
    if (why)
        return why;                         /* (the list as it was) */
    k = account_at(d, w->account);
    if (owner)
        npf_call_source_set(c, NPF_SRC_OWNER, 0);
    else if (k >= 0)
        npf_call_source_set(c, NPF_SRC_ROW, d->paired[k].id);
    else if (npf_call_temp(c))              /* its row went while its key was awaited: the code's alone */
        npf_call_source_set(c, NPF_SRC_CODE, 0);
    npf_callee_changed(d);                  /* its other sessions may use more now */
    return !owner && k < 0 && !npf_call_temp(c) ? "error" : NULL;
}

/* account_key{apk, tcert} of a pairing (device-account.md 0.5 "待交公钥"):
 * the key it brings is the identity's; an account without a record here
 * shows that key and that credential go together (nothing of it here to be
 * taken over), an account with one is checked with the key held here only
 * (a pairing never replaces it: else a share code and a forged identity
 * would inherit its role), the one exception an owner of before the
 * account keys at its first pairing by the password (a device nobody logs
 * in on). Then the pairing's admission (key_admit). NULL, or why it ends.
 * A session not waiting (an assist code's) is answered ok, unlooked at. */
static const char *account_key(npf_callee *d, npf_call *c, const npf_json *j, const m_env *e)
{
    const key_wait *w = npf_call_pending(c);
    const uint8_t *pub = npf_call_peer_pub(c);
    m_account_key m;
    keyref r;
    const char *why;
    if (!w)
        return NULL;
    npf_callee_refresh(d);
    members_expire(d);
    if (d->damaged || npf_msg_parse(&m_account_key_d, j, e->data, &m, NULL, 0) < 0
        || memcmp(m.apk, w->k.apk, 32) != 0 || gen_seen(d, w->account, w->k.gen) < 0) {
        why = "not the identity's key, or an old trust version";
    } else if (!key_of(d, w->account, &r)) {
        why = tcert_ok(m.tcert, sizeof m.tcert, m.apk, w->account, &w->k, pub) < 0 ? "its credential is not of that key"
              : NULL;
        if (!why)
            return key_admit(d, c, w);
    } else if (r.owner && !*r.kgen) {
        why = w->by_code || d->by_login ? "the owner's key is not known here"
              : tcert_ok(m.tcert, sizeof m.tcert, m.apk, w->account, &w->k, pub) < 0 ? "its credential is not of that key"
              : NULL;
        if (!why) {                         /* filled once, never replaced (device-account.md 0.10) */
            tx t;
            int rc;
            if (tx_begin(d, &t) < 0)
                return "error";
            d->owner_gen = w->k.gen;
            d->owner_kgen = w->k.kgen;
            memcpy(d->owner_apk, m.apk, 32);
            if ((rc = tx_commit(d, &t)) < 0) {  /* (its credentials taken from now on: written, or not noted) */
                npf_logw("pairing of account %llu refused: the state with the owner's account key %s",
                         (unsigned long long)w->account, rc == -1 ? "would be too big" : "cannot be written");
                return rc == -1 ? "forbidden" : "error";
            }
            npf_log("owner %llu: its account key noted (generation %u)", (unsigned long long)w->account,
                    (unsigned)w->k.kgen);
            return key_admit(d, c, w);
        }
    } else {
        int rc = key_check(d, c, w->account, &r, &w->k, m.tcert, sizeof m.tcert, pub);
        if (rc == -2)
            return "unavailable";           /* (its successions on their way: tried again) */
        why = rc < 0 ? "not the key held here for it" : NULL;
        if (!why)
            return key_admit(d, c, w);
    }
    npf_logw("pairing of account %llu refused: %s", (unsigned long long)w->account, why);
    return "forbidden";
}

/* 5 wrong passwords in a row lock 15 minutes, each failure after that
 * doubles it, up to 24 hours (security.md 8.3); a pairing or a new password
 * starts the count again. A share code counts its own: 5 revoke it, the
 * password (the admins') is not locked by them (D25). */
static void op_pair_failed(npf_node *n, const char *code, void *arg)
{
    npf_callee *d = arg;
    int k;
    (void)n;
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (code) {
        if ((k = share_of(d, code)) >= 0 && ++d->shares[k].fails >= 5) {
            npf_logw("share code %s revoked after 5 wrong secrets", d->shares[k].id);
            share_at(d, NULL);
        }
        taken(d, T_NONE);
        return;
    }
    d->fails++;
    if (d->fails >= 5) {
        d->lock_secs = d->lock_secs >= 12 * 3600 ? 24 * 3600
                       : d->lock_secs ? d->lock_secs * 2 : 15 * 60;
        d->locked_until = time(NULL) + d->lock_secs;
        state_watch_start(d);
        npf_logw("pairing locked for %lld s after repeated wrong passwords", (long long)d->lock_secs);
        report_lock(d);
    }
    taken(d, T_NONE);
}

/* A grant (security.md 8.2): the platform's credential for this caller key
 * (cred_check). An account's: the owner's or of an account on the list (an
 * admin, a member not expired), with the terminal's tcert checked with the
 * account key held here (key_check; device-account.md 0.5); its source the
 * session's. A hosted client's: the owner's only (8.4: then only the
 * grant's targets). */
static int op_grant_check(npf_node *n, npf_call *c, const uint8_t *g, size_t len, const uint8_t pub[32],
                          uint64_t *account, npf_grant *out, void *arg)
{
    npf_callee *d = arg;
    npf_grant gr;
    npf_callee_refresh(d);
    if (cred_check(d, n, g, len, pub, &gr) < 0)
        return -1;
    if (gr.kind == NPF_GRANT_HOSTED) {
        if (!d->owner || gr.account != d->owner)
            return -1;
    } else if (gr.kind == NPF_GRANT_ACCOUNT) {
        const uint8_t *t;
        size_t tl;
        acct_key k;
        keyref r;
        int rc = 0;
        members_expire(d);
        key_of_grant(&k, &gr);
        t = npf_call_tcert(c, &tl);
        if (gen_seen(d, gr.account, gr.gen) < 0 || !key_of(d, gr.account, &r)
            || (rc = key_check(d, c, gr.account, &r, &k, t, tl, pub)) < 0) {
            if (rc == -2)
                return -2;                  /* (its successions on their way) */
            npf_logw("call of account %llu (key %016llx) refused: not on the list, or its account key does not "
                     "check here", (unsigned long long)gr.account, (unsigned long long)npf_fp(pub));
            return -1;
        }
        if (!npf_call_hosted(c))
            npf_call_source_set(c, r.owner ? NPF_SRC_OWNER : NPF_SRC_ROW,
                                r.owner ? 0 : d->paired[account_at(d, gr.account)].id);
    } else {
        return -1;                          /* an identity admits nobody by itself */
    }
    *account = gr.account;
    *out = gr;
    return 0;
}

/* the sessions of an account (key: of its one terminal with this key's
 * fingerprint) whose credential was issued before (a removal: all of them) */
typedef struct revoke_who {
    uint64_t account, key;
    int      has_key;
    int64_t  before;
} revoke_who;

static const char *revoke_drop(const npf_caller *w, void *arg)
{
    const revoke_who *r = arg;
    return w->account == r->account && (!r->has_key || npf_fp(w->pub) == r->key) && (int64_t)w->issued < r->before
           ? "the platform revoked its account's credential" : NULL;
}

/* the revocations (the accounts', the terminals', the floor) no credential
 * issued before can outlive go: cred_check takes none of a longer life */
static void revokes_trim(npf_callee *d, int64_t now)
{
    int i, k;
    for (i = k = 0; i < d->nrevokes; i++)
        if (d->revokes[i].before + NPF_GRANT_LIFE >= now)
            d->revokes[k++] = d->revokes[i];
    d->nrevokes = k;
    for (i = k = 0; i < d->nkey_revokes; i++)
        if (d->key_revokes[i].before + NPF_GRANT_LIFE >= now)
            d->key_revokes[k++] = d->key_revokes[i];
    d->nkey_revokes = k;
    if (d->revoke_floor + NPF_GRANT_LIFE < now)
        d->revoke_floor = 0;
}

/* the account's credentials issued before are void from now on (one time
 * an account, the latest): the time in force. The table full of live ones
 * (revokes_trim first): the one of the earliest time makes room, and no
 * credential issued before that time is taken from anybody (revoke_floor:
 * more refused, never a revoked one let in) */
static int64_t account_revoked(npf_callee *d, uint64_t account, int64_t before)
{
    int i, k;
    for (i = 0; i < d->nrevokes; i++)
        if (d->revokes[i].account == account)
            break;
    if (i == d->nrevokes) {
        if (d->nrevokes == NPF_MAX_REVOKES) {
            for (i = k = 0; i < d->nrevokes; i++)
                if (d->revokes[i].before < d->revokes[k].before)
                    k = i;
            if (d->revokes[k].before > d->revoke_floor)
                d->revoke_floor = d->revokes[k].before;
            npf_logw("revocations: over %d accounts at once: every credential issued before %lld is refused",
                     NPF_MAX_REVOKES, (long long)d->revoke_floor);
            d->revokes[k] = d->revokes[--d->nrevokes];
            i = d->nrevokes;
        }
        d->nrevokes++;
        d->revokes[i].before = 0;
    }
    d->revokes[i].account = account;
    if (before > d->revokes[i].before)
        d->revokes[i].before = before;
    return d->revokes[i].before;
}

/* the share codes made under an authorization a revocation voids
 * (device-account.md 0.5): of the account (key: of its terminal with this
 * key's fingerprint) whose credential was issued before; the platform told */
static void shares_revoked(npf_callee *d, uint64_t account, uint64_t key, int has_key, int64_t before)
{
    int i;
    for (i = 0; i < d->nshares; i++) {
        const npf_share *v = &d->shares[i];
        if (v->by_src && v->by_account == account && (!has_key || v->by_key == key) && (int64_t)v->by_issued < before) {
            npf_log("share code %s revoked: made in a session of a revoked %s", v->id, has_key ? "terminal" : "account");
            d->shares[i].uses = 0;
        }
    }
    share_at(d, NULL);
}

/* The platform's revoke (device-account.md 2.3). One terminal's (has_key):
 * that key's sessions of the account end, however admitted (a share code's
 * of the session too), its credentials issued before are refused; the row
 * and the account's other terminals stay. A row's (remove): the row goes
 * only if it still has that number (one made since stays, with its
 * sessions), and with it the account's sessions end. Else the account's: its
 * credentials issued before are void, its sessions end; owner: it is the
 * owner no more. */
static int op_revoke(npf_node *n, const npf_revoke *r, void *arg)
{
    npf_callee *d = arg;
    revoke_who who = {r->account, r->key, r->has_key, INT64_MAX};
    int64_t now = npf_node_time(n) / 1000;
    int i, rc;
    npf_callee_refresh(d);
    if (d->damaged)
        return -1;                          /* (safe mode: done once the file is repaired, sent again then) */
    revokes_trim(d, now);
    if (r->has_key) {
        for (i = 0; i < d->nkey_revokes; i++)
            if (d->key_revokes[i].account == r->account && d->key_revokes[i].key == r->key)
                break;
        if (i == d->nkey_revokes) {
            if (d->nkey_revokes == NPF_MAX_KEY_REVOKES) {   /* full: the account's every credential instead (more, never less) */
                npf_revoke all = {.account = r->account, .before = r->before};
                return op_revoke(n, &all, arg);
            }
            d->nkey_revokes++;
            d->key_revokes[i].before = 0;
        }
        d->key_revokes[i].account = r->account;
        d->key_revokes[i].key = r->key;
        if (r->before > d->key_revokes[i].before)
            d->key_revokes[i].before = r->before;
        who.before = d->key_revokes[i].before;
        shares_revoked(d, r->account, r->key, 1, r->before);
        npf_log("revoked terminal %016llx of account %llu", (unsigned long long)r->key, (unsigned long long)r->account);
    } else {
        if (r->remove) {
            int k = account_at(d, r->account);
            if (k < 0 || d->paired[k].id != r->remove) {
                npf_log("revoke: row %u of account %llu is not here (%s): nothing to remove", (unsigned)r->remove,
                        (unsigned long long)r->account, k < 0 ? "no row" : "a newer row");
                /* (removed by this notice before, its write failed: the
                 * notice again is that write tried again) */
                return d->unsaved ? taken(d, T_NONE) : 0;
            }
            row_del(d, k);
        }
        /* (a row removed: no time kept. Without a row no grant of the
         * account is taken anyway, and it may pair again at once: an
         * identity credential of a moment ago is as good as before) */
        if (!r->remove) {
            who.before = account_revoked(d, r->account, r->before);
            shares_revoked(d, r->account, 0, 0, r->before);
        }
        if (r->owner && d->owner == r->account)
            owner_clear(d);
        npf_log("revoked account %llu%s", (unsigned long long)r->account,
                r->owner ? " (owner)" : r->remove ? " (its row removed)" : "");
    }
    /* in force at once: the sessions of a credential issued before end now
     * (a removal: all of the account's); acknowledged only once on disk. The
     * notice again tries the write again, and never ends a session set up
     * since with a credential issued after it (the terminal logged in again:
     * finding 7 of the seventh review) */
    rc = taken(d, T_ALL);
    npf_node_end_callers(n, revoke_drop, &who);
    return rc;
}

/* the owner is not a row: an admin's or member's row of the account that
 * becomes the owner goes */
static void owner_row_drop(npf_callee *d)
{
    int k = account_at(d, d->owner);
    if (k >= 0)
        row_del(d, k);
}

static void owner_reset_ask(npf_callee *d);

/* the platform asked to forget account as the owner it made by op (NULL
 * none): owner_reset{account, op} until it answers (device-account.md 0.5) */
static void owner_refuse(npf_callee *d, uint64_t account, const uint8_t *op)
{
    d->owner_reset_pending = 1;
    d->reset_account = account;
    d->reset_op_set = op != NULL;
    if (op)
        memcpy(d->reset_op, op, 16);
    taken(d, T_NONE);
    owner_reset_ask(d);
}

/* The bind statement signed for account by op is still in force: account
 * is the owner, with the account key of its row as that row is now (it may
 * have advanced since the statement: never the generation of then), the row
 * gone (the owner is not a row). 1 taken, 0 not (no such statement, or
 * expired, or its row gone, or an owner here already). */
static int bind_take(npf_callee *d, uint64_t account, const uint8_t op[16])
{
    int k = row_at(d, d->pending_row);
    if (!account || d->owner || d->pending_owner != account || memcmp(d->pending_op, op, 16) != 0
        || npf_callee_now(d) > d->pending_until || k < 0 || d->paired[k].account != account)
        return 0;
    bind_void(d);
    owner_clear(d);                         /* (the codes of no owner's: a model device's) */
    d->owner = account;
    d->owner_gen = d->paired[k].gen;
    d->owner_kgen = d->paired[k].kgen;
    memcpy(d->owner_apk, d->paired[k].apk, 32);
    memcpy(d->owner_op, op, 16);
    d->owner_op_set = 1;
    row_del(d, k);
    npf_log("owner is now account %llu (bound)", (unsigned long long)account);
    taken(d, T_ALL);                        /* (the platform's word, committed there: in force as it is said) */
    return 1;
}

static void op_bind_committed(npf_node *n, uint64_t account, const uint8_t op[16], void *arg)
{
    npf_callee *d = arg;
    (void)n;
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (d->damaged || d->by_login || (d->owner && d->owner == account) || bind_take(d, account, op))
        return;
    npf_logw("bind of account %llu committed by the platform refused: no bind statement in force for it here",
             (unsigned long long)account);
    owner_refuse(d, account, op);
}

#define ADMIN_LOG_MAX 30       /* lines a minute at most: sessions cannot flood the log (the rest counted) */

void npf_callee_admin_log(npf_callee *d, const uint8_t pub[32], const char *type, const char *err, const char *what)
{
    unsigned long long who = (unsigned long long)npf_fp(pub);
    int64_t now = npf_mono_ms();
    if (!d->alog_at || now - d->alog_at >= 60000) {
        if (d->alog_n > ADMIN_LOG_MAX)
            npf_logw("admin: %d more requests in that minute not logged", d->alog_n - ADMIN_LOG_MAX);
        d->alog_at = now;
        d->alog_n = 0;
    }
    if (d->alog_n++ >= ADMIN_LOG_MAX)
        return;
    if (err)
        npf_log("admin %016llx: %s refused (%s)", who, type, what && *what ? what : err);
    else
        npf_log("admin %016llx: %s (%s)", who, what && *what ? what : "done", type);
}

/* the proof this node signs to accept account as its owner (the platform's
 * operation, challenge and expiry of bind_begin; security.md 8.2), naming
 * the account's row and its trust version (device-account.md 0.5), the
 * bind noted (with that row, in state.json) until bind_committed comes: 0,
 * -1 no certificate to read the key's generation from */
static int bind_sign(npf_callee *d, npf_node *n, uint64_t account, const uint8_t op[16], const uint8_t challenge[16],
                     int64_t expires, uint32_t row, uint32_t gen, uint8_t sig[64], uint32_t *key_gen)
{
    uint8_t msg[NPF_BIND_MSG_LEN];
    npf_cert inter, leaf;
    npf_identity id;
    if (npf_cert_chain_parse((const uint8_t (*)[32])n->cfg.roots, n->cfg.nroots, n->cert, n->cert_len, &inter, &leaf,
                             0) < 0)
        return -1;
    d->pending_owner = account;
    memcpy(d->pending_op, op, 16);
    d->pending_until = npf_callee_now(d) + 600;     /* (kept in the state: no clock of this run's alone) */
    d->pending_row = row;
    npf_bind_proof_msg(msg, d->number, leaf.key_gen, account, op, challenge, expires, row, gen);
    npf_identity_from_seed(&id, d->seed);
    npf_sign2(sig, id.sign_sk, NPF_BIND_DOMAIN, strlen(NPF_BIND_DOMAIN), msg, sizeof msg);
    npf_identity_wipe(&id);
    *key_gen = leaf.key_gen;
    return 0;
}

void npf_callee_owner_said(npf_callee *d, uint64_t account, const uint8_t *op, uint64_t local, int session)
{
    int mine = d->by_login && session && account && account == local, changed = 0;
    if (d->damaged)
        return;
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (d->damaged)
        return;
    if (!account) {                         /* nobody: only a loss, taken as said (a reset pending too) */
        if (!d->owner)
            return;
        npf_log("no owner any more (the platform says so)");
        owner_clear(d);
        taken(d, T_ALL);                    /* the grant sessions of the one before end */
        return;
    }
    if (d->owner_reset_pending && !mine)
        return;
    if (d->owner_reset_pending) {
        /* logged out and in again before the platform heard of the logout:
         * the owner it has is the account logged in now, nothing to forget */
        d->owner_reset_pending = 0;
        d->reset_account = 0;
        npf_log("owner_reset: not asked (logged in again since)");
        changed = 1;
    }
    if (account && account == d->owner) {
        if (op && (!d->owner_op_set || memcmp(d->owner_op, op, 16) != 0)) {
            memcpy(d->owner_op, op, 16);    /* (a login of the same account again: its new one) */
            d->owner_op_set = 1;
            npf_log("owner %llu: logged in here again (its operation noted)", (unsigned long long)account);
            changed = 1;
        }
        if (changed)
            taken(d, T_NONE);
        return;
    }
    if (!d->by_login) {
        if (!op || !bind_take(d, account, op)) {
            npf_logw("the platform names account %llu the owner: no bind statement in force for it here, refused",
                     (unsigned long long)account);
            owner_refuse(d, account, op);
        }
        return;
    }
    if (!local || account != local) {
        npf_logw("the platform names account %llu the owner: not the account logged in here, refused",
                 (unsigned long long)account);
        owner_refuse(d, account, op);
        return;
    }
    owner_clear(d);                         /* the owner before's codes */
    d->owner = account;
    d->owner_op_set = op != NULL;
    if (op)
        memcpy(d->owner_op, op, 16);
    bind_void(d);
    owner_row_drop(d);
    npf_log("owner is now account %llu (logged in here)", (unsigned long long)account);
    taken(d, T_ALL);                        /* the grant sessions of the one before end */
}

void npf_callee_owner_key(npf_callee *d, uint64_t account, uint32_t gen, uint32_t kgen, const uint8_t apk[32])
{
    if (!d->by_login || d->damaged)
        return;
    npf_callee_refresh(d);
    if (d->damaged || !account || account != d->owner)
        return;
    if (kgen && d->owner_kgen && (gen < d->owner_gen || (gen == d->owner_gen && kgen <= d->owner_kgen)))
        return;                             /* only forward (the same: nothing to do) */
    if (!kgen && !d->owner_kgen)
        return;
    d->owner_gen = kgen ? gen : 0;          /* none: its credentials not taken until there is one */
    d->owner_kgen = kgen;
    memset(d->owner_apk, 0, 32);
    if (kgen)
        memcpy(d->owner_apk, apk, 32);
    npf_log("owner %llu: %s", (unsigned long long)account, kgen ? "its account key from the terminal here"
            : "no account key (the terminal here is not approved)");
    taken(d, T_KEYS);
}

const char *npf_callee_bind_refused(const npf_callee *d, const npf_call *c)
{
    const npf_paired *p;
    uint32_t row;
    /* an admin's row of an account, its key checked (not a key's row, an assist code's, the owner's) */
    if (npf_callee_as(d, c, &p) != NPF_AS_ADMIN || !p || !p->account || npf_call_source(c, &row) != NPF_SRC_ROW)
        return "forbidden";
    if (d->by_login)
        return "by_login";                  /* its owner is the account logged in on it, nobody binds it */
    return d->owner ? "conflict" : NULL;
}

/* bind_approve inside the tunnel (signaling.md "隧道内控制消息"): for the
 * session's own account only, its row and that row's trust version signed
 * in and told (device-account.md 0.5) */
static const char *bind_approve(npf_callee *d, npf_node *n, npf_call *c, const npf_json *j, const m_env *e)
{
    char reply[256], b[NPF_B64_LEN(64)];
    uint8_t sig[64];
    uint32_t kg;
    m_bind_approve m;
    const npf_paired *p;
    const char *no;
    tx t;
    npf_callee_refresh(d);
    if ((no = npf_callee_bind_refused(d, c)))
        return no;
    npf_callee_as(d, c, &p);
    if (npf_msg_parse(&m_bind_approve_d, j, e->data, &m, NULL, 0) < 0)
        return "bad_request";
    if (strtoull(m.account_id, NULL, 10) != p->account)
        return "forbidden";                 /* another account's: never */
    if (tx_begin(d, &t) < 0)
        return "internal_error";
    if (bind_sign(d, n, p->account, m.operation_id, m.challenge, m.expires, p->id, p->gen, sig, &kg) < 0) {
        tx_end(&t);
        return "bad_request";
    }
    /* a proof whose statement a restart would not know is not given out:
     * the platform would commit an owner this device then refuses */
    if (tx_commit(d, &t) < 0) {
        npf_logw("bind of account %llu refused: its statement cannot be written", (unsigned long long)p->account);
        return "internal_error";
    }
    npf_b64url_encode(sig, 64, b);
    snprintf(reply, sizeof reply, "{\"proof\":\"%s\",\"key_gen\":%u,\"row\":%u,\"gen\":%u}", b, kg,
             (unsigned)p->id, (unsigned)p->gen);
    npf_call_ctl_reply(c, e->type, j, "ok", NULL, reply);
    return NULL;
}

void npf_callee_control(npf_node *n, npf_call *c, const npf_json *j, void *arg)
{
    npf_callee *d = arg;
    const char *err;
    char what[64];
    m_env e;
    uint8_t pub[32];
    if (node_env(j, &e) < 0)
        return;
    memcpy(pub, npf_call_peer_pub(c), 32);
    if (strcmp(e.type, "account_key") == 0) {
        if ((err = account_key(d, c, j, &e))) {
            npf_call_end(c, err);
            return;
        }
        npf_call_ctl_reply(c, e.type, j, "ok", NULL, NULL);
        npf_call_release(c);                /* (nothing waiting: nothing to do) */
        return;
    }
    if (strcmp(e.type, "bind_approve") != 0) {
        npf_call_ctl_reply(c, e.type, j, "error", "unsupported_type", NULL);
        return;
    }
    if ((err = bind_approve(d, n, c, j, &e)))
        npf_call_ctl_reply(c, e.type, j, "error", err, NULL);
    snprintf(what, sizeof what, "bind requested for account %llu", (unsigned long long)d->pending_owner);
    npf_callee_admin_log(d, pub, e.type, err,
                         err && strcmp(err, "forbidden") == 0 ? "not an admin" : err ? err : what);
}

void npf_callee_cert(npf_callee *d, const uint8_t *cert, size_t len)
{
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (len > sizeof d->cert || (len == d->cert_len && memcmp(d->cert, cert, len) == 0))
        return;                             /* (each login brings it: mostly the one kept) */
    memcpy(d->cert, cert, len);
    d->cert_len = len;
    npf_log("state: a new certificate of this device kept");
    taken(d, T_NONE);
}

static void on_cert(npf_node *n, void *arg)
{
    npf_callee_cert(arg, n->cert, n->cert_len);
}

int npf_callee_init(npf_callee *d, const char *state_path, uint64_t number, const uint8_t seed[32],
                    const char *default_pw)
{
    memset(d, 0, sizeof *d);
    d->state_path = state_path;
    d->number = number;
    memcpy(d->seed, seed, 32);
    snprintf(d->default_pw, sizeof d->default_pw, "%s", default_pw);
    if (npf_share_parse(default_pw, NULL, NULL) == 0)  /* a caller would send it as a share code */
        npf_loge("pairing: the default password has a share code's form: nobody can pair with it; "
                 "set another one (npf passwd)");
    d->hosted_trust = 1;
    npf_policy_refresh(&d->policy);
    if (state_load(d) < 0 && !d->damaged)
        return -1;
    return 0;                           /* loaded, first run, or safe mode (d->damaged) */
}

void npf_callee_attach(npf_callee *d, npf_node *n)
{
    d->node = n;
    d->ops.authorized = op_authorized;
    d->ops.machine = op_machine;
    d->ops.password = op_password;
    d->ops.locked = op_locked;
    d->ops.paired = op_paired;
    d->ops.pair_failed = op_pair_failed;
    d->ops.grant_check = op_grant_check;
    d->ops.revoke = op_revoke;
    d->ops.bind_committed = op_bind_committed;
    d->ops.control = npf_callee_control;
    d->ops.policy = &d->policy;
    n->callee = &d->ops;
    n->callee_arg = d;
    n->on_cert = on_cert;
    n->on_cert_arg = d;
    if (d->cert_len) {
        memcpy(n->cert, d->cert, d->cert_len);
        n->cert_len = d->cert_len;
    }
    state_watch_start(d);
}

/* owner_reset asked of the platform until it answers (signaling.md
 * owner_reset): now, at each login, and every 5 s (state_watch) after an
 * error; the flag is cleared only by the answer */
static void owner_reset_done(npf_node *n, const npf_env *e, int ok, void *arg)
{
    npf_callee *d = arg;
    (void)n;
    d->owner_reset_asked = 0;
    if (!ok) {
        if (e)
            npf_logw("owner_reset refused (%s): asked again", e->error);
        return;
    }
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (d->owner_reset_pending) {
        d->owner_reset_pending = 0;
        d->reset_account = 0;
        taken(d, T_NONE);
    }
    npf_log("owner_reset: the platform forgot the owner (if it was the one asked)");
}

static void owner_reset_ask(npf_callee *d)
{
    char data[96], op[NPF_B64_LEN(16) + 1] = "";
    if (!d->owner_reset_pending || d->owner_reset_asked || d->damaged || !d->node || !d->node->online
        || !d->node->cfg.callable)
        return;                             /* (on the node's own connection: the platform takes no owner from a client's) */
    if (!d->reset_account) {                /* nobody to name: nothing to ask (device-account.md 0.5) */
        d->owner_reset_pending = 0;
        npf_log("owner_reset: nobody to name, not asked");
        taken(d, T_NONE);
        return;
    }
    if (d->reset_op_set)
        op[npf_b64url_encode(d->reset_op, 16, op)] = 0;
    snprintf(data, sizeof data, "{\"account\":\"%llu\",\"op\":\"%s\"}", (unsigned long long)d->reset_account, op);
    if (npf_node_request(d->node, "owner_reset", data, owner_reset_done, d) == 0)
        d->owner_reset_asked = 1;
}

void npf_callee_on_login(npf_callee *d)
{
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (d->damaged)
        npf_loge("state: %s damaged: online, but every call and pairing refused (safe mode)", d->state_path);
    sync_paired(d);
    sync_keys(d);
    names_ask(d);
    report_lock(d);
    share_sync(d);
    state_watch_start(d);
    owner_reset_ask(d);
}

/* safe mode left by writing a fresh state: this password, nobody paired,
 * no owner, no lock (the revocations are lost: grants made before them
 * work again until they expire) */
int npf_callee_fresh(npf_callee *d, const char *np)
{
    int was[2] = {d->damaged, d->state_loaded};
    if (strlen(np) < 8 || strlen(np) >= sizeof d->password || npf_share_parse(np, NULL, NULL) == 0)
        return -1;                      /* a share code's form would be taken for one */
    d->damaged = 0;
    d->state_loaded = 1;
    snprintf(d->password, sizeof d->password, "%s", np);
    paired_clear(d);
    d->fails = 0;
    d->locked_until = 0;
    d->lock_secs = 0;
    d->cert_len = 0;
    owner_clear(d);
    bind_void(d);
    d->nrevokes = 0;
    d->nkey_revokes = 0;
    d->revoke_floor = 0;
    /* the owner is not known: nothing asked; the next welcome names it and
     * this device refuses it (no statement here, device-account.md 0.5) */
    d->owner_reset_pending = 0;
    d->reset_account = 0;
    if (state_save(d) < 0) {                /* not written: a restart would find the damaged file again */
        d->damaged = was[0];
        d->state_loaded = was[1];
        d->unsaved = 0;                     /* (nothing in force waits) */
        return -2;
    }
    npf_logw("state: %s written afresh (safe mode over): a new password, no paired callers", d->state_path);
    npf_callee_changed(d);
    return 0;
}

int npf_callee_password_set(npf_callee *d, const char *np)
{
    if (strlen(np) < 8 || strlen(np) >= sizeof d->password || npf_share_parse(np, NULL, NULL) == 0)
        return -1;                      /* a share code's form would be taken for one */
    npf_callee_refresh(d);
    if (d->damaged)
        return -2;                      /* safe mode: npf_callee_fresh writes a fresh state */
    if (strcmp(d->password, np) != 0)       /* (never the password itself) */
        npf_log("pairing: the password was changed on this device");
    snprintf(d->password, sizeof d->password, "%s", np);
    d->fails = 0;
    d->locked_until = 0;
    d->lock_secs = 0;
    report_lock(d);
    return taken(d, T_NONE) < 0 ? -2 : 0;   /* (the old password is void from here on) */
}

int npf_callee_unpair(npf_callee *d, uint32_t id)
{
    int k;
    npf_callee_refresh(d);
    if (d->damaged)
        return -2;
    if (!id) {
        npf_log("pairing: every row removed (%d)", d->npaired);
        while (d->npaired)
            row_del(d, d->npaired - 1);
    } else if ((k = row_at(d, id)) < 0) {
        return -1;
    } else {
        npf_log("pairing: row %u removed", (unsigned)id);
        row_del(d, k);
    }
    return taken(d, T_ALL) < 0 ? -2 : 0;
}

int npf_callee_owner_reset(npf_callee *d)
{
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (d->damaged)
        return -2;
    npf_log("owner: forgotten on this device (owner-reset; it was %llu)", (unsigned long long)d->owner);
    if (d->owner) {                         /* the platform forgets the one it made by that operation */
        d->owner_reset_pending = 1;
        d->reset_account = d->owner;
        d->reset_op_set = d->owner_op_set;
        memcpy(d->reset_op, d->owner_op, 16);
    }
    owner_clear(d);
    if (taken(d, T_ALL) < 0)                /* the old owner's grant sessions end */
        return -2;
    owner_reset_ask(d);
    return 0;
}

const npf_paired *npf_callee_row(const npf_callee *d, uint32_t id)
{
    int i = d->damaged ? -1 : row_at(d, id);
    return i >= 0 ? &d->paired[i] : NULL;
}

const npf_paired *npf_callee_account_row(const npf_callee *d, uint64_t account)
{
    int i = d->damaged ? -1 : account_at(d, account);
    return i >= 0 ? &d->paired[i] : NULL;
}

const npf_paired *npf_callee_key_row(const npf_callee *d, const uint8_t pub[32])
{
    int i = d->damaged ? -1 : key_at(d, pub);
    return i >= 0 ? &d->paired[i] : NULL;
}

int npf_callee_row_admin(const npf_paired *p)
{
    return is_admin(p);
}

int npf_callee_member_set(npf_callee *d, uint32_t id, npf_scope *scope, int set_scope, int64_t until,
                          const char *label)
{
    npf_paired *p;
    tx t;
    int k = -1, give, rc = 0;
    npf_callee_refresh(d);
    if (d->damaged || (k = row_at(d, id)) < 0 || ((set_scope || until >= 0) && is_admin(&d->paired[k]))) {
        free(scope);
        return d->damaged ? -2 : k < 0 ? -1 : -3;
    }
    p = &d->paired[k];
    /* more than the row had (a scope with something new, a later expiry) is
     * given: written, or nothing of the request happened; so a label (it
     * takes nothing from anybody, and may not fit). Less is taken */
    give = label || (set_scope && !npf_scope_within(scope, p->scope))
           || (until >= 0 && p->until && (!until || until > p->until));
    if (give && tx_begin(d, &t) < 0) {
        free(scope);
        return -5;
    }
    if (set_scope) {
        free(p->scope);
        p->scope = scope;
    }
    if (until >= 0)
        p->until = until;
    if (label) {
        snprintf(p->label, sizeof p->label, "%s", label);
        npf_text_display(p->label, NPF_LABEL_LEN);
    }
    if (give && (rc = tx_commit(d, &t)) < 0)
        return rc == -1 ? -4 : -5;
    npf_log("pairing: row %u: %s%s%sset", (unsigned)id, set_scope ? "scope " : "", until >= 0 ? "expiry " : "",
            label ? "label " : "");
    if (!give)
        return taken(d, T_ALL) < 0 ? -2 : 0;    /* a smaller scope ends its sessions (publish.c) */
    npf_callee_changed(d);
    return 0;
}

static void share_reqs_change(npf_callee *d, const char *res, const npf_scope_ent *to);

/* npf_callee_narrow (to) and npf_callee_drop (to NULL) of resource res */
static int scopes_change(npf_callee *d, const char *res, const npf_scope_ent *to)
{
    int i, m = 0, live = 0, codes;
    tx t;
    npf_callee_refresh(d);
    if (d->damaged)
        return -2;
    for (i = 0; i < d->npaired + d->nshares; i++) {
        npf_scope *s = i < d->npaired ? d->paired[i].scope : d->shares[i - d->npaired].scope;
        if (!(to ? npf_scope_whole(s, res) : npf_scope_names(s, res)))
            continue;
        if (!m++ && tx_begin(d, &t) < 0)
            return -2;
        if (to)
            npf_scope_narrow(s, to);
        else
            npf_scope_drop(s, res);         /* (its last item: an empty scope, nothing; never NULL) */
    }
    if (m && tx_commit(d, &t) < 0)
        return -2;                          /* as it was: its caller turns nothing on */
    codes = d->nshares;
    share_at(d, NULL);                      /* a code left with nothing goes, the platform told */
    if (d->nshares != codes)
        taken(d, T_NONE);                   /* (not written: such a code is dropped when read too) */
    share_reqs_change(d, res, to);
    if (d->node)
        live = to ? npf_node_grants_narrow(d->node, to) : npf_node_grants_drop(d->node, res);
    if (m || live)
        npf_callee_changed(d);              /* what their sessions may use (publish.c) */
    return m;
}

int npf_callee_narrow(npf_callee *d, const npf_scope_ent *to)
{
    return scopes_change(d, to->res, to);
}

int npf_callee_drop(npf_callee *d, const char *res)
{
    return scopes_change(d, res, NULL);
}

int npf_callee_as(const npf_callee *d, const npf_call *c, const npf_paired **row)
{
    const npf_paired *p = NULL;
    uint64_t account = npf_call_account(c);
    int auth = npf_call_auth(c), src;
    uint32_t id;
    if (row)
        *row = NULL;
    if (d->damaged || npf_call_hosted(c) || npf_call_pending(c)
        || (auth != NPF_AUTH_IK && auth != NPF_AUTH_PAKE && auth != NPF_AUTH_GRANT))
        return NPF_AS_NONE;
    if (account) {                          /* what its admission fixed, never its account looked up again */
        src = npf_call_source(c, &id);
        if (!source_there(d, account, src, id))
            return NPF_AS_NONE;             /* (gone: the session is about to end) */
        if (src != NPF_SRC_ROW)
            return src == NPF_SRC_OWNER ? NPF_AS_OWNER : NPF_AS_MEMBER;
        p = &d->paired[row_at(d, id)];
        if (row)
            *row = p;
        return is_admin(p) ? NPF_AS_ADMIN : NPF_AS_MEMBER;
    }
    /* a key's row lets a key alone in, and only while machine_peers is on */
    p = d->machine_peers ? npf_callee_key_row(d, npf_call_peer_pub(c)) : NULL;
    if (row)
        *row = p;
    return p && is_admin(p) ? NPF_AS_ADMIN : NPF_AS_MEMBER;  /* no row: a share code's session of its own */
}

int npf_callee_admin_session(const npf_callee *d, const npf_call *c)
{
    int as = npf_callee_as(d, c, NULL);
    return as == NPF_AS_OWNER || as == NPF_AS_ADMIN;
}

const char *npf_callee_remove_refused(const npf_callee *d, const npf_call *c, uint32_t id)
{
    const npf_paired *mine, *p = npf_callee_row(d, id);
    int as = npf_callee_as(d, c, &mine);
    if (!p)
        return "not_found";
    if (!p->account)
        return "forbidden";                 /* a configured peer: removed on the device itself only */
    if (p == mine || as == NPF_AS_OWNER || (as == NPF_AS_ADMIN && !is_admin(p)))
        return NULL;
    return "forbidden";
}

/* ---- the accounts' names, for the list as people read it ---- */

static void names_got(npf_node *n, const npf_env *e, int ok, void *arg)
{
    npf_callee *d = arg;
    char a[24];
    int names, i;
    (void)n;
    d->names_asked = 0;
    if (!e || !ok || (names = npf_json_get(e->j, e->data, "names")) < 0)
        return;
    snprintf(a, sizeof a, "%llu", (unsigned long long)d->owner);
    if (d->owner && npf_json_get_str(e->j, names, a, d->owner_login, sizeof d->owner_login) > 0)
        npf_text_display(d->owner_login, sizeof d->owner_login - 1);
    for (i = 0; i < d->npaired; i++) {
        npf_paired *p = &d->paired[i];
        snprintf(a, sizeof a, "%llu", (unsigned long long)p->account);
        if (p->account && npf_json_get_str(e->j, names, a, p->login, sizeof p->login) > 0)
            npf_text_display(p->login, sizeof p->login - 1);
    }
}

/* the names not known yet asked of the platform (list_names: it answers
 * for the owner and the accounts of the list it was sent) */
static void names_ask(npf_callee *d)
{
    npf_out w = {0};
    char a[24];
    int i, k = 0;
    if (d->damaged || d->names_asked || !d->node || !d->node->online || !d->node->cfg.callable)
        return;
    npf_out_jobj(&w);
    npf_out_jkey(&w, "accounts");
    npf_out_jarr(&w);
    if (d->owner && !d->owner_login[0]) {
        snprintf(a, sizeof a, "%llu", (unsigned long long)d->owner);
        npf_out_jstr(&w, a);
        k++;
    }
    for (i = 0; i < d->npaired; i++)
        if (d->paired[i].account && !d->paired[i].login[0]) {
            snprintf(a, sizeof a, "%llu", (unsigned long long)d->paired[i].account);
            npf_out_jstr(&w, a);
            k++;
        }
    npf_out_jend(&w);
    npf_out_jend(&w);
    if (k && !w.failed && npf_node_request(d->node, "list_names", w.p, names_got, d) == 0)
        d->names_asked = 1;
    npf_out_free(&w);
}

void npf_callee_names(npf_callee *d)
{
    names_ask(d);
}

/* n random characters of the alphabet */
static void share_rand(char *out, int n)
{
    uint8_t r;
    int i;
    for (i = 0; i < n; i++) {
        do                                  /* uniform: 248 = 8 * 31 */
            npf_random(&r, 1);
        while (r >= 248);
        out[i] = NPF_SHARE_ABC[r % 31];
    }
    r = 0;
}

/* the platform kept these of our locators: the others' codes go (it lost them, or they expired there) */
static void share_synced(npf_node *n, const npf_env *e, int ok, void *arg)
{
    npf_callee *d = arg;
    char id[8];
    int a, i, k, kept, codes;
    (void)n;
    if (!e || !ok || (a = npf_json_get(e->j, e->data, "locators")) < 0 || e->j->tok[a].type != NPF_JT_ARRAY)
        return;
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    codes = d->nshares;
    for (k = 0; k < d->nshares; k++) {
        for (i = 0, kept = 0; i < e->j->tok[a].size && !kept; i++)
            kept = npf_json_str(e->j, npf_json_item(e->j, a, i), id, sizeof id) > 0 && strcmp(id, d->shares[k].id) == 0;
        if (!kept) {
            npf_logw("share code %s revoked: the platform no longer has it", d->shares[k].id);
            d->shares[k].uses = 0;
        }
    }
    share_at(d, NULL);
    if (d->nshares != codes)
        taken(d, T_NONE);
}

/* at the login: our active locators; the platform drops its others and answers those it kept */
static void share_sync(npf_callee *d)
{
    npf_out w = {0};
    int i;
    if (d->damaged)
        return;
    share_at(d, NULL);
    npf_out_jobj(&w);
    npf_out_jkey(&w, "locators");
    npf_out_jarr(&w);
    for (i = 0; i < d->nshares; i++)
        npf_out_jstr(&w, d->shares[i].id);
    npf_out_jend(&w);
    npf_out_jend(&w);
    if (!w.failed)
        npf_node_request(d->node, "share_sync", w.p, share_synced, d);
    npf_out_free(&w);
}

int npf_callee_share_by(const npf_callee *d, const npf_call *c, npf_share *v)
{
    const npf_paired *p;
    int as;
    v->by_src = NPF_SRC_NONE;
    v->by_row = 0;
    v->by_account = v->by_key = 0;
    v->by_issued = 0;
    v->by_call[0] = 0;
    if (!c)
        return 0;
    if ((as = npf_callee_as(d, c, &p)) == NPF_AS_OWNER) {
        v->by_src = NPF_SRC_OWNER;
    } else if (as == NPF_AS_ADMIN && p) {
        v->by_src = NPF_SRC_ROW;            /* (a key's row too: its codes go with it) */
        v->by_row = p->id;
    } else {
        return -1;
    }
    v->by_account = npf_call_account(c);
    v->by_key = npf_fp(npf_call_peer_pub(c));
    v->by_issued = npf_call_issued(c);
    snprintf(v->by_call, sizeof v->by_call, "%s", npf_call_id(c));
    return 0;
}

/* the session a code is being made in is still open, as it was admitted,
 * its source in place (device-account.md 0.5); a code of this device's own: yes */
static int share_session_there(npf_callee *d, const npf_share *v)
{
    npf_call *c;
    uint32_t row;
    int k;
    if (!v->by_src)
        return 1;
    if (!d->node || !(c = npf_node_call(d->node, v->by_call)) || npf_call_pending(c)
        || npf_fp(npf_call_peer_pub(c)) != v->by_key || npf_call_account(c) != v->by_account)
        return 0;
    if (!v->by_account)                     /* a key's row */
        return (k = row_at(d, v->by_row)) >= 0 && !d->paired[k].account;
    return npf_call_source(c, &row) == v->by_src && row == v->by_row
           && source_there(d, v->by_account, v->by_src, v->by_row);
}

typedef struct share_req {
    npf_callee  *d;
    npf_share    v;                     /* what the code gives (uses, temp, label, member_ttl, scope) */
    int64_t      ttl_s;
    uint64_t     owner;                 /* the owner when asked: the code is its */
    npf_share_fn fn;
    void        *arg;
    struct share_req *next;             /* npf_callee.share_q */
} share_req;

/* the codes being made: their scopes as the kept ones' (scopes_change) */
static void share_reqs_change(npf_callee *d, const char *res, const npf_scope_ent *to)
{
    share_req *q;
    for (q = d->share_q; q; q = q->next)
        if (to)
            npf_scope_narrow(q->v.scope, to);
        else
            npf_scope_drop(q->v.scope, res);
}

/* the platform's locator for a new code: the secret made here, the code
 * kept (never the code itself), and fn told */
static void share_made(npf_node *n, const npf_env *e, int ok, void *arg)
{
    share_req *q = arg;
    npf_callee *d = q->d;
    char loc[8] = "", k[16], code[NPF_SHARE_LEN] = "";
    int64_t exp = 0;
    npf_share v = q->v;
    share_req **at;
    tx t;
    int rc = -3;
    (void)n;
    d->share_reqs--;
    for (at = &d->share_q; *at && *at != q; at = &(*at)->next)
        ;
    if (*at)
        *at = q->next;
    if (e && !ok)
        rc = strcmp(e->error, "no_owner") == 0 ? -4 : strcmp(e->error, "rate_limited") == 0 ? -1 : -5;
    if (e && ok && npf_json_get_str(e->j, e->data, "locator", loc, sizeof loc) == NPF_SHARE_ID
        && strspn(loc, NPF_SHARE_ABC) == NPF_SHARE_ID && npf_json_get_int(e->j, e->data, "expires", 0, INT64_MAX, &exp) == 0) {
        npf_callee_refresh(d);
        share_at(d, NULL);
        memcpy(k, loc, NPF_SHARE_ID);
        share_rand(k + NPF_SHARE_ID, 8);
        snprintf(code, sizeof code, "%.4s-%.4s-%.4s", k, k + 4, k + 8);
        npf_wipe(k, sizeof k);
        npf_share_parse(code, v.id, v.secret);
        /* the platform's time, but never later than asked by the clock the
         * codes end by (npf_callee_now) */
        v.expires = exp < npf_callee_now(d) + q->ttl_s ? exp : npf_callee_now(d) + q->ttl_s;
        /* (its every resource forgotten meanwhile, npf_callee_drop: a code of nothing is not made) */
        rc = d->damaged || d->owner != q->owner || d->nshares >= NPF_MAX_SHARES || !share_session_there(d, &v)
             || (v.scope && !v.scope->n) ? -5 : 0;
        v.by_call[0] = 0;
        /* a code a restart would not know is not given out */
        if (rc == 0 && (rc = tx_begin(d, &t) < 0 ? -7 : 0) == 0) {
            d->shares[d->nshares++] = v;    /* the scope its */
            if (tx_commit(d, &t) < 0) {
                v.scope = NULL;             /* (freed with the state taken back) */
                rc = -7;
            } else {
                npf_log("share code %s made (uses %lld%s)", v.id, (long long)v.uses, v.temp ? ", its session only" : "");
            }
        }
        if (rc)
            share_tell_del(d, loc);         /* not kept: the platform forgets it too */
    }
    q->fn(q->arg, rc, rc ? NULL : code, rc ? NULL : &v);
    if (rc)
        free(v.scope);
    npf_wipe(code, sizeof code);
    npf_wipe(&v, sizeof v);
    free(q);
}

/* the code's request checked: 0, or the rc (callee.h) */
static int share_check(npf_callee *d, const npf_share *v)
{
    npf_callee_refresh(d);
    if (d->damaged)
        return -2;
    if (v->member_ttl < 0 || v->member_ttl > NPF_MEMBER_TTL || (v->temp && v->member_ttl))
        return -6;
    share_at(d, NULL);
    if (d->nshares + d->share_reqs >= NPF_MAX_SHARES)
        return -1;
    return !d->node || !d->node->online ? -3 : 0;
}

int npf_callee_share_new(npf_callee *d, npf_share *v, int64_t ttl_s, npf_share_fn fn, void *arg)
{
    char data[64];
    share_req *q = NULL;
    int rc = share_check(d, v);
    if (rc || !(q = calloc(1, sizeof *q))) {
        free(v->scope);
        return rc ? rc : -5;
    }
    q->d = d;
    q->owner = d->owner;
    q->v = *v;                              /* the scope taken */
    q->v.uses = v->uses < 1 || v->uses > NPF_SHARE_USES_MAX ? 1 : v->uses;
    q->ttl_s = ttl_s < 1 || ttl_s > NPF_SHARE_TTL_MAX ? NPF_SHARE_TTL : ttl_s;
    npf_text_display(q->v.label, NPF_LABEL_LEN);
    q->fn = fn;
    q->arg = arg;
    snprintf(data, sizeof data, "{\"ttl_s\":%lld,\"uses\":%d}", (long long)q->ttl_s, (int)q->v.uses);
    if (npf_node_request(d->node, "share_new", data, share_made, q) < 0) {
        free(q->v.scope);
        free(q);
        return -3;
    }
    d->share_reqs++;
    q->next = d->share_q;
    d->share_q = q;
    return 0;
}

void npf_callee_free(npf_callee *d)
{
    paired_clear(d);
    shares_drop(d);
}

int npf_callee_share_del(npf_callee *d, const char *id)
{
    int i;
    npf_callee_refresh(d);
    if ((i = share_at(d, id)) < 0)
        return -1;
    npf_log("share code %s deleted", d->shares[i].id);
    d->shares[i].uses = 0;
    share_at(d, NULL);
    return taken(d, T_NONE) < 0 ? -2 : 0;
}
