/* Callee-side local state shared by the NAS device and console nodes
 * (security.md 5.5, 8.2, 8.3, D20, D21, D25): current / default password,
 * the list of who may call (accounts and, machine to machine, keys) and
 * their roles, share codes, password lock, owner, revocations, hosted trust.
 * Kept in a JSON state file; local commands, the pairings and the
 * platform's revocations change it. */
#define _GNU_SOURCE
#include <errno.h>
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

/* who a row lets in, for the log */
static const char *row_who(const npf_paired *p, char buf[40])
{
    if (p->account)
        snprintf(buf, 40, "account %llu", (unsigned long long)p->account);
    else
        snprintf(buf, 40, "key %016llx", (unsigned long long)npf_fp(p->pub));
    return buf;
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

/* the active share code with this locator, or -1; the expired, used up
 * and revoked dropped first */
static int share_at(npf_callee *d, const char *id)
{
    int i, k = -1;
    for (i = d->nshares - 1; i >= 0; i--)
        if (d->shares[i].expires <= (int64_t)time(NULL) || d->shares[i].uses <= 0 || d->shares[i].fails >= 5) {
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
 * memory. A scope that does not parse is an empty one (nothing), never
 * every resource. */
static int scope_load(const npf_json *j, int t, const char *what, npf_scope **out)
{
    char err[160];
    *out = NULL;
    if (t < 0 || npf_scope_read(j, t, 1, out, err, sizeof err) == 0)
        return 0;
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

static int state_load(npf_callee *d)
{
    char *s = NULL, bak[1100], pw[sizeof d->password];
    long n;
    npf_json j = {0};
    npf_scope *ps[NPF_MAX_PAIRED], *ss[NPF_MAX_SHARES];
    m_state *m;
    int i, k, missing, from_bak = 0, bad = 0, old = 0;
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
        memset(p, 0, sizeof *p);
        p->id = (uint32_t)q->id;
        p->account = account;
        p->gen = (uint32_t)q->gen;
        if (!account)
            memcpy(p->pub, q->pub, 32);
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
    }
    d->nshares = m->nshares;
    d->fails = (int)m->fails;
    d->locked_until = m->locked_until;
    d->lock_secs = m->lock_secs;
    memcpy(d->cert, m->cert, sizeof d->cert);
    d->cert_len = (size_t)m->cert_len;
    d->owner = strtoull(m->owner, NULL, 10);
    d->owner_reset_pending = (int)m->owner_reset_pending;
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
    npf_wipe_free(m, sizeof *m);            /* the share secrets */
    npf_json_free(&j);
    if (n >= 0)
        npf_wipe_free(s, (size_t)n);        /* the password */
    if (from_bak || old)
        npf_callee_save(d);                      /* the file from its copy; without the void rows */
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
    }
    npf_out_kint(w, "owner_reset_pending", d->owner_reset_pending);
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

int npf_callee_save(npf_callee *d)
{
    char bak[1100];
    npf_out w = {.max = STATE_MAX - 1, .secret = 1};    /* the password */
    if (d->damaged)
        return -1;                      /* safe mode: the damaged file stays for its repair */
    state_out(d, &w);
    d->unsaved = w.failed || npf_file_write(d->state_path, w.p, w.len, 0600) < 0;
    if (d->unsaved) {
        npf_loge("state: cannot write %s: %s", d->state_path, strerror(errno));
        npf_out_free(&w);
        return -1;
    }
    stamp(d, w.p, w.len);
    /* its copy, after it: taken at the start when the file cannot be used
     * (the medium damaged it); the same content, so no change is undone */
    snprintf(bak, sizeof bak, "%s.bak", d->state_path);
    if (npf_file_write(bak, w.p, w.len, 0600) < 0)
        npf_logw("state: cannot write its copy %s: %s", bak, strerror(errno));
    npf_out_free(&w);
    return 0;
}

static void report_lock(npf_callee *d);
static void owner_reset_ask(npf_callee *d);
static void members_expire(npf_callee *d);

/* reload when the local command line changed the file */
void npf_callee_refresh(npf_callee *d)
{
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
 * none through) */
static void state_watch(npf_loop *loop, void *arg)
{
    npf_callee *d = arg;
    d->t_watch = npf_timer_add(loop, 5000, state_watch, d);
    npf_callee_refresh(d);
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

/* the lock in the platform's time: the device's clock may be off (a NAS
 * without a clock boots at 1970), the server gate compares with its own */
static void report_lock(npf_callee *d)
{
    char data[64];
    int64_t left = d->locked_until - (int64_t)time(NULL);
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

/* the sessions of callers this state no longer admits end: an account off
 * the list (or its credential revoked), a key's row gone or machine_peers
 * turned off (also one paired in a session that is still open), every
 * credential when hosted trust is off; checked at the handshake only otherwise */
static int drop_caller(const npf_caller *w, void *arg)
{
    npf_callee *d = arg;
    if (w->hosted)                          /* as op_grant_check: trust off, not the owner's, or revoked */
        return !d->hosted_trust || !d->owner || w->account != d->owner || revoked(d, w->account, w->pub, w->issued);
    if (w->account)                         /* a grant's, or a pairing's with its identity */
        return !d->hosted_trust || revoked(d, w->account, w->pub, w->issued)
               || (!w->temp && w->account != d->owner && account_at(d, w->account) < 0);
    return (w->auth == NPF_AUTH_IK || w->auth == NPF_AUTH_PAKE)
           && (!d->machine_peers || (key_at(d, w->pub) < 0 && !w->temp));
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
    names_ask(d);                           /* (after the list: the platform names those on it) */
    if (!d->recheck)
        d->recheck = npf_timer_add(d->node->loop, 0, recheck_timer, d);
}

/* ---- callee operations ---- */

/* members past their expiry leave the list (security.md 8.6 "有效期"): at
 * each session and every few seconds */
static void members_expire(npf_callee *d)
{
    int64_t now = (int64_t)time(NULL);
    int i, gone = 0;
    for (i = d->npaired - 1; i >= 0; i--)
        if (!is_admin(&d->paired[i]) && d->paired[i].until && d->paired[i].until <= now) {
            char who[40];
            npf_log("member %s expired (row %u)", row_who(&d->paired[i], who), (unsigned)d->paired[i].id);
            paired_del(d, i);
            gone = 1;
        }
    if (gone) {
        npf_callee_save(d);
        npf_callee_changed(d);
    }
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
    return d->damaged || d->locked_until > (int64_t)time(NULL);
}

/* a new row for account (0: for the key pub) with role, its index; -1 the list is full */
static int row_add(npf_callee *d, uint64_t account, const uint8_t pub[32], uint32_t gen, const char *role)
{
    npf_paired *p;
    if (d->npaired >= NPF_MAX_PAIRED)
        return -1;
    p = &d->paired[d->npaired];
    memset(p, 0, sizeof *p);
    p->id = row_next(d);
    p->account = account;
    p->gen = account ? gen : 0;
    if (!account)
        memcpy(p->pub, pub, 32);
    p->added = time(NULL);
    snprintf(p->role, sizeof p->role, "%s", role);
    return d->npaired++;
}

/* a share code's pairing by who (an account, or a key: its row k, -1 none;
 * no admin): its member row made or joined, or (temp) the session's own
 * grant; the reason it fails, NULL */
static const char *share_paired(npf_callee *d, npf_call *c, int k, uint64_t account, const uint8_t pub[32], uint32_t gen,
                                const npf_share *v)
{
    int64_t until = v->member_ttl ? (int64_t)time(NULL) + v->member_ttl : 0;
    npf_scope *sc = NULL, *old;
    char who[40];
    if (account)
        snprintf(who, sizeof who, "account %llu", (unsigned long long)account);
    else
        snprintf(who, sizeof who, "key %016llx", (unsigned long long)npf_fp(pub));
    if (npf_scope_copy(&sc, v->scope) < 0)
        return "error";
    if (v->temp) {                          /* the session's alone; a member's row stays as it is */
        npf_call_grant_set(c, k < 0, sc, v->label);
        return NULL;
    }
    if (k >= 0 && d->paired[k].until != until) {
        free(sc);
        npf_logw("pairing of %s by share code %s refused: a member already, until another time "
                 "(an admin changes its row)", who, v->id);
        return "already_member";
    }
    if (k < 0) {
        if ((k = row_add(d, account, pub, gen, "member")) < 0) {
            free(sc);
            npf_logw("pairing of %s by share code %s refused: %d rows already", who, v->id, NPF_MAX_PAIRED);
            return "auth_failed";
        }
        memcpy(d->paired[k].label, v->label, sizeof d->paired[k].label);
        d->paired[k].until = until;
        d->paired[k].scope = sc;
        if (!state_fits(d)) {
            paired_del(d, k);
            npf_logw("pairing of %s by share code %s refused: the state file would be too big", who, v->id);
            return "forbidden";
        }
        return NULL;
    }
    old = d->paired[k].scope;               /* the same expiry: the scopes joined */
    if (npf_scope_copy(&d->paired[k].scope, old) < 0 || npf_scope_merge(&d->paired[k].scope, sc) < 0
        || !state_fits(d)) {
        free(d->paired[k].scope);
        d->paired[k].scope = old;
        free(sc);
        npf_logw("pairing of %s by share code %s refused: its scope would be over %d resources (or the "
                 "state file too big)", who, v->id, NPF_SCOPE_MAX);
        return "forbidden";
    }
    free(old);
    free(sc);
    if (!d->paired[k].label[0])
        memcpy(d->paired[k].label, v->label, sizeof d->paired[k].label);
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
    return revoked(d, gr->account, pub, (int64_t)gr->issued) ? -1 : 0;
}

/* a credential shows its account's trust version: a row made under an
 * older one is void (the account reset its trust since: device-account.md
 * 2.1) and goes; 0, or -1 when the credential itself is the older one */
static int gen_seen(npf_callee *d, uint64_t account, uint32_t gen)
{
    int k = account_at(d, account);
    if (k < 0 || d->paired[k].gen == gen)
        return 0;
    if (d->paired[k].gen > gen)
        return -1;
    npf_log("account %llu reset its trust (version %u, row %u was of %u): the row is removed",
            (unsigned long long)account, (unsigned)gen, (unsigned)d->paired[k].id, (unsigned)d->paired[k].gen);
    paired_del(d, k);
    npf_callee_save(d);
    npf_callee_changed(d);
    return 0;
}

/* a terminal's verification (device-account.md 2.1): it showed the
 * password and the platform's credential for it (this device, its
 * challenge): for the owner's or an admin's account the statement is
 * signed, for the session to hand over; the list does not change and the
 * session carries nothing */
static const char *verify_paired(npf_callee *d, npf_node *n, npf_call *c, const npf_grant *g)
{
    uint8_t st[NPF_STATEMENT_LEN];
    npf_identity id;
    int k = account_at(d, g->account);
    if (g->account != d->owner && !(k >= 0 && is_admin(&d->paired[k]))) {
        npf_logw("terminal verification for account %llu refused: neither the owner nor an admin here",
                 (unsigned long long)g->account);
        return "forbidden";
    }
    npf_identity_from_seed(&id, d->seed);
    npf_terminal_statement(st, id.sign_sk, d->number, g, (uint32_t)(npf_node_time(n) / 1000));
    npf_identity_wipe(&id);
    npf_call_statement_set(c, st, sizeof st);
    if (!npf_call_inert(c))
        return "error";
    npf_call_account_set(c, g->account, g->issued);
    npf_log("terminal %016llx of account %llu verified with the password: statement signed",
            (unsigned long long)npf_fp(g->caller_dh), (unsigned long long)g->account);
    return NULL;
}

/* A pairing (device-account.md 2.6). With the platform's identity for the
 * caller's key, its account is who pairs: by the password an admin (a
 * member's row replaced by a new one), by a share code a member (the owner
 * and an admin stay what they are, a member's scope grows) or, temp, a
 * grant of the session alone; a use of the code gone. A terminal's
 * verification changes nothing (verify_paired). Without an identity the
 * key itself pairs, machine to machine, while machine_peers is on. */
static const char *op_paired(npf_node *n, npf_call *c, const uint8_t pub[32], const char *code, const uint8_t *ident,
                             size_t ident_len, void *arg)
{
    npf_callee *d = arg;
    npf_grant g = {0};
    uint64_t account = 0;
    const char *why = NULL;
    char who[40];
    int k, admin;
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    members_expire(d);
    if (ident_len) {
        if (cred_check(d, n, ident, ident_len, pub, &g) < 0 || (g.kind != NPF_GRANT_IDENT && g.kind != NPF_GRANT_VERIFY)
            || gen_seen(d, g.account, g.gen) < 0) {
            npf_logw("pairing of %016llx refused: the platform's credential with it is not valid here",
                     (unsigned long long)npf_fp(pub));
            return "forbidden";
        }
        account = g.account;
        snprintf(who, sizeof who, "account %llu", (unsigned long long)account);
    } else {
        if (!d->machine_peers) {
            npf_logw("pairing of %016llx refused: no account's credential with it (machine_peers is off)",
                     (unsigned long long)npf_fp(pub));
            return "need_account";
        }
        snprintf(who, sizeof who, "key %016llx", (unsigned long long)npf_fp(pub));
    }
    if (!code) {                            /* the password was right */
        d->fails = 0;
        d->lock_secs = 0;
    }
    if (g.kind == NPF_GRANT_VERIFY) {
        why = code ? "forbidden" : verify_paired(d, n, c, &g);
        npf_callee_save(d);
        return why;
    }
    k = account ? account_at(d, account) : key_at(d, pub);
    admin = (account && account == d->owner) || (k >= 0 && is_admin(&d->paired[k]));
    if (account)
        npf_call_account_set(c, account, g.issued);
    if (code) {
        int v = share_of(d, code);
        if (v < 0) {
            npf_logw("pairing of %s refused: its share code used up, expired or deleted meanwhile", who);
            return "auth_failed";
        }
        if (!admin && (why = share_paired(d, c, k, account, pub, g.gen, &d->shares[v])))
            return why;                     /* (before a use goes) */
        d->shares[v].uses--;
        d->shares[v].fails = 0;
        npf_log("paired %s by share code %s (%lld uses left): %s", who, d->shares[v].id,
                (long long)d->shares[v].uses, admin ? "the owner or an admin already"
                : d->shares[v].temp ? "for this session" : "a member");
        share_at(d, NULL);
    } else if (!admin) {
        /* an admin: no scope, no expiry. A member's row goes for a new one
         * (a new number: a removal of the old one still on its way from the
         * platform does not touch it) */
        if (k >= 0)
            paired_del(d, k);
        if ((k = row_add(d, account, pub, g.gen, "admin")) < 0) {
            npf_logw("pairing of %s refused: %d rows already", who, NPF_MAX_PAIRED);
            npf_callee_save(d);
            npf_callee_changed(d);
            return "auth_failed";
        }
        npf_log("paired %s by the password: an admin (row %u)", who, (unsigned)d->paired[k].id);
    }
    npf_callee_save(d);
    npf_callee_changed(d);                  /* its other sessions may use more now */
    return NULL;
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
        npf_callee_save(d);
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
    npf_callee_save(d);
}

/* A grant (security.md 8.2): the platform's credential for this caller key
 * (cred_check), the account's: the owner's, or of an account on the list
 * (an admin, a member not expired); or a hosted client's, the owner's only
 * (8.4: then only the grant's targets) */
static int op_grant_check(npf_node *n, const uint8_t *g, size_t len, const uint8_t pub[32], uint64_t *account,
                          npf_grant *out, void *arg)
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
        members_expire(d);
        if (gen_seen(d, gr.account, gr.gen) < 0 || (gr.account != d->owner && account_at(d, gr.account) < 0))
            return -1;
    } else {
        return -1;                          /* an identity admits nobody by itself */
    }
    *account = gr.account;
    *out = gr;
    return 0;
}

/* the sessions of an account (key: of its one terminal with this key's fingerprint) */
typedef struct revoke_who {
    uint64_t account, key;
    int      has_key;
} revoke_who;

static int revoke_drop(const npf_caller *w, void *arg)
{
    const revoke_who *r = arg;
    return w->account == r->account && (!r->has_key || npf_fp(w->pub) == r->key);
}

/* the terminals' revocations no credential issued before can outlive go */
static void key_revokes_trim(npf_callee *d, int64_t now)
{
    int i, k;
    for (i = k = 0; i < d->nkey_revokes; i++)
        if (d->key_revokes[i].before + NPF_GRANT_LIFE >= now)
            d->key_revokes[k++] = d->key_revokes[i];
    d->nkey_revokes = k;
}

/* the account's credentials issued before are void from now on (one time
 * an account, the latest; the oldest account's goes when the table is full) */
static void account_revoked(npf_callee *d, uint64_t account, int64_t before)
{
    int i;
    for (i = 0; i < d->nrevokes; i++)
        if (d->revokes[i].account == account)
            break;
    if (i == d->nrevokes) {
        if (d->nrevokes == NPF_MAX_REVOKES) {
            memmove(&d->revokes[0], &d->revokes[1], (NPF_MAX_REVOKES - 1) * sizeof d->revokes[0]);
            d->nrevokes--;
            i = d->nrevokes;
        }
        d->nrevokes++;
        d->revokes[i].before = 0;
    }
    d->revokes[i].account = account;
    if (before > d->revokes[i].before)
        d->revokes[i].before = before;
}

/* The platform's revoke (device-account.md 2.3). One terminal's (has_key):
 * that key's sessions of the account end, however admitted (a share code's
 * of the session too), its credentials issued before are refused; the row
 * and the account's other terminals stay. A row's (remove): the row goes
 * only if it still has that number (one made since stays, with its
 * sessions), and with it the account's sessions end. Else the account's: its
 * credentials issued before are void, its sessions end; owner: it is the
 * owner no more. */
static void op_revoke(npf_node *n, const npf_revoke *r, void *arg)
{
    npf_callee *d = arg;
    revoke_who who = {r->account, r->key, r->has_key};
    int64_t now = npf_node_time(n) / 1000;
    int i;
    npf_callee_refresh(d);
    if (d->damaged)
        return;
    if (r->has_key) {
        key_revokes_trim(d, now);
        for (i = 0; i < d->nkey_revokes; i++)
            if (d->key_revokes[i].account == r->account && d->key_revokes[i].key == r->key)
                break;
        if (i == d->nkey_revokes) {
            if (d->nkey_revokes == NPF_MAX_KEY_REVOKES) {   /* full: the account's every credential instead (more, never less) */
                npf_revoke all = {.account = r->account, .before = r->before};
                op_revoke(n, &all, arg);
                return;
            }
            d->nkey_revokes++;
            d->key_revokes[i].before = 0;
        }
        d->key_revokes[i].account = r->account;
        d->key_revokes[i].key = r->key;
        if (r->before > d->key_revokes[i].before)
            d->key_revokes[i].before = r->before;
        npf_log("revoked terminal %016llx of account %llu", (unsigned long long)r->key, (unsigned long long)r->account);
    } else {
        if (r->remove) {
            int k = account_at(d, r->account);
            if (k < 0 || d->paired[k].id != r->remove) {
                npf_log("revoke: row %u of account %llu is not here (%s): nothing to remove", (unsigned)r->remove,
                        (unsigned long long)r->account, k < 0 ? "no row" : "a newer row");
                return;
            }
            paired_del(d, k);
        }
        /* (a row removed: no time kept. Without a row no grant of the
         * account is taken anyway, and it may pair again at once: an
         * identity credential of a moment ago is as good as before) */
        if (!r->remove)
            account_revoked(d, r->account, r->before);
        if (r->owner && d->owner == r->account) {
            d->owner = 0;
            shares_drop(d);
        }
        npf_log("revoked account %llu%s", (unsigned long long)r->account,
                r->owner ? " (owner)" : r->remove ? " (its row removed)" : "");
    }
    npf_callee_save(d);
    npf_node_end_callers(n, revoke_drop, &who);     /* now, whenever their credentials were issued */
    npf_callee_changed(d);
}

/* the owner is not a row: an admin's or member's row of the account that
 * becomes the owner goes */
static void owner_row_drop(npf_callee *d)
{
    int k = account_at(d, d->owner);
    if (k >= 0)
        paired_del(d, k);
}

static void op_bind_committed(npf_node *n, uint64_t account, const uint8_t op[16], void *arg)
{
    npf_callee *d = arg;
    (void)n;
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (d->pending_owner != account || memcmp(d->pending_op, op, 16) != 0 || time(NULL) > d->pending_until)
        return;
    d->owner = account;
    d->pending_owner = 0;
    d->owner_login[0] = 0;
    owner_row_drop(d);
    shares_drop(d);                          /* those of no owner's (a model device's) */
    npf_callee_save(d);
    npf_callee_changed(d);
    npf_log("owner is now account %llu", (unsigned long long)account);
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
 * operation, challenge and expiry of bind_begin; security.md 8.2), the bind
 * noted until bind_committed comes: 0, -1 no certificate to read the key's
 * generation from */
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
    d->pending_until = time(NULL) + 600;
    npf_bind_proof_msg(msg, d->number, leaf.key_gen, account, op, challenge, expires, row, gen);
    npf_identity_from_seed(&id, d->seed);
    npf_sign2(sig, id.sign_sk, NPF_BIND_DOMAIN, strlen(NPF_BIND_DOMAIN), msg, sizeof msg);
    npf_identity_wipe(&id);
    *key_gen = leaf.key_gen;
    return 0;
}

void npf_callee_owner_is(npf_callee *d, uint64_t account, int session)
{
    if (!d->by_login || d->damaged || (d->owner_reset_pending && !session))
        return;
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (d->damaged || (d->owner_reset_pending && !session) || (d->owner == account && !d->owner_reset_pending))
        return;
    if (d->owner_reset_pending) {
        /* logged out and in again before the platform heard of the logout:
         * the owner it has is the account logged in now, nothing to forget */
        d->owner_reset_pending = 0;
        npf_log("owner_reset: not asked (logged in again since)");
    }
    d->owner = account;
    d->pending_owner = 0;
    d->owner_login[0] = 0;
    owner_row_drop(d);
    shares_drop(d);                          /* the owner before's */
    if (account)
        npf_log("owner is now account %llu (logged in here)", (unsigned long long)account);
    else
        npf_log("no owner any more (the account left this device)");
    npf_callee_save(d);
    npf_callee_changed(d);                  /* the grant sessions of the one before end */
}

const char *npf_callee_bind_refused(const npf_callee *d, const npf_call *c)
{
    if (!npf_callee_admin_session(d, c))
        return "forbidden";                 /* a member binds it to no account */
    if (d->by_login)
        return "by_login";                  /* its owner is the account logged in on it, nobody binds it */
    return d->owner ? "conflict" : NULL;
}

/* bind_approve inside the tunnel (signaling.md "隧道内控制消息") */
static const char *bind_approve(npf_callee *d, npf_node *n, npf_call *c, const npf_json *j, const m_env *e)
{
    char reply[256], b[NPF_B64_LEN(64)];
    uint8_t sig[64];
    uint32_t kg;
    m_bind_approve m;
    const char *no;
    npf_callee_refresh(d);
    if ((no = npf_callee_bind_refused(d, c)))
        return no;
    if (npf_msg_parse(&m_bind_approve_d, j, e->data, &m, NULL, 0) < 0
        || bind_sign(d, n, strtoull(m.account_id, NULL, 10), m.operation_id, m.challenge, m.expires, 0, 0, sig, &kg) < 0)
        return "bad_request";
    npf_b64url_encode(sig, 64, b);
    snprintf(reply, sizeof reply, "{\"proof\":\"%s\",\"key_gen\":%u}", b, kg);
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

static void on_cert(npf_node *n, void *arg)
{
    npf_callee *d = arg;
    (void)n;
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    memcpy(d->cert, n->cert, n->cert_len);
    d->cert_len = n->cert_len;
    npf_callee_save(d);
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
        npf_callee_save(d);
    }
    npf_log("owner_reset: the platform forgot the owner");
}

static void owner_reset_ask(npf_callee *d)
{
    /* (on the node's own connection: the platform takes no owner from a client's) */
    if (d->owner_reset_pending && !d->owner_reset_asked && !d->damaged && d->node && d->node->online
        && d->node->cfg.callable && npf_node_request(d->node, "owner_reset", NULL, owner_reset_done, d) == 0)
        d->owner_reset_asked = 1;
}

void npf_callee_on_login(npf_callee *d)
{
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (d->damaged)
        npf_loge("state: %s damaged: online, but every call and pairing refused (safe mode)", d->state_path);
    sync_paired(d);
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
    if (strlen(np) < 8 || strlen(np) >= sizeof d->password || npf_share_parse(np, NULL, NULL) == 0)
        return -1;                      /* a share code's form would be taken for one */
    npf_logw("state: %s written afresh (safe mode over): a new password, no paired callers", d->state_path);
    d->damaged = 0;
    d->state_loaded = 1;
    snprintf(d->password, sizeof d->password, "%s", np);
    paired_clear(d);
    d->fails = 0;
    d->locked_until = 0;
    d->lock_secs = 0;
    d->cert_len = 0;
    d->owner = 0;
    shares_drop(d);
    d->nrevokes = 0;
    d->nkey_revokes = 0;
    d->owner_reset_pending = 1;             /* the platform forgets the owner it may still know */
    npf_callee_changed(d);
    if (npf_callee_save(d) < 0)
        return -2;
    owner_reset_ask(d);
    return 0;
}

int npf_callee_password_set(npf_callee *d, const char *np)
{
    if (strlen(np) < 8 || strlen(np) >= sizeof d->password || npf_share_parse(np, NULL, NULL) == 0)
        return -1;                      /* a share code's form would be taken for one */
    npf_callee_refresh(d);
    if (d->damaged)
        return -2;                      /* safe mode: npf_callee_fresh writes a fresh state */
    snprintf(d->password, sizeof d->password, "%s", np);
    d->fails = 0;
    d->locked_until = 0;
    d->lock_secs = 0;
    report_lock(d);
    return npf_callee_save(d) < 0 ? -2 : 0;
}

int npf_callee_unpair(npf_callee *d, uint32_t id)
{
    int k;
    npf_callee_refresh(d);
    if (d->damaged)
        return -2;
    if (!id)
        paired_clear(d);
    else if ((k = row_at(d, id)) < 0)
        return -1;
    else
        paired_del(d, k);
    npf_callee_changed(d);
    return npf_callee_save(d) < 0 ? -2 : 0;
}

int npf_callee_owner_reset(npf_callee *d)
{
    npf_callee_refresh(d);                   /* a local change first: not saved over */
    if (d->damaged)
        return -2;
    d->owner = 0;
    shares_drop(d);
    d->owner_reset_pending = 1;
    npf_callee_changed(d);                  /* the old owner's grant sessions end */
    if (npf_callee_save(d) < 0)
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
    npf_scope *old;
    int k = -1;
    npf_callee_refresh(d);
    if (d->damaged || (k = row_at(d, id)) < 0 || ((set_scope || until >= 0) && is_admin(&d->paired[k]))) {
        free(scope);
        return d->damaged ? -2 : k < 0 ? -1 : -3;
    }
    old = d->paired[k].scope;
    if (set_scope) {
        d->paired[k].scope = scope;
        if (!state_fits(d)) {
            d->paired[k].scope = old;
            free(scope);
            return -4;
        }
        free(old);
    }
    if (until >= 0)
        d->paired[k].until = until;
    if (label) {
        snprintf(d->paired[k].label, sizeof d->paired[k].label, "%s", label);
        npf_text_display(d->paired[k].label, NPF_LABEL_LEN);
    }
    npf_callee_changed(d);                  /* a smaller scope ends its sessions (publish.c) */
    return npf_callee_save(d) < 0 ? -2 : 0;
}

int npf_callee_as(const npf_callee *d, const npf_call *c, const npf_paired **row)
{
    const npf_paired *p = NULL;
    uint64_t account = npf_call_account(c);
    int auth = npf_call_auth(c), as;
    if (row)
        *row = NULL;
    if (d->damaged || npf_call_hosted(c) || npf_call_inert(c)    /* (a terminal's verification: nobody's session) */
        || (auth != NPF_AUTH_IK && auth != NPF_AUTH_PAKE && auth != NPF_AUTH_GRANT))
        return NPF_AS_NONE;
    if (account && account == d->owner)
        return NPF_AS_OWNER;
    /* a key's row lets a key alone in, and only while machine_peers is on */
    p = account ? npf_callee_account_row(d, account) : d->machine_peers ? npf_callee_key_row(d, npf_call_peer_pub(c)) : NULL;
    as = p && is_admin(p) ? NPF_AS_ADMIN : NPF_AS_MEMBER;   /* no row: a share code's session of its own, or one about to end */
    if (row)
        *row = p;
    return as;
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
    int a, i, k, kept;
    (void)n;
    if (!e || !ok || (a = npf_json_get(e->j, e->data, "locators")) < 0 || e->j->tok[a].type != NPF_JT_ARRAY)
        return;
    for (k = 0; k < d->nshares; k++) {
        for (i = 0, kept = 0; i < e->j->tok[a].size && !kept; i++)
            kept = npf_json_str(e->j, npf_json_item(e->j, a, i), id, sizeof id) > 0 && strcmp(id, d->shares[k].id) == 0;
        if (!kept) {
            npf_logw("share code %s revoked: the platform no longer has it", d->shares[k].id);
            d->shares[k].uses = 0;
        }
    }
    share_at(d, NULL);
    npf_callee_save(d);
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

typedef struct share_req {
    npf_callee  *d;
    npf_share    v;                     /* what the code gives (uses, temp, label, member_ttl, scope) */
    int64_t      ttl_s;
    uint64_t     owner;                 /* the owner when asked: the code is its */
    npf_share_fn fn;
    void        *arg;
} share_req;

/* the platform's locator for a new code: the secret made here, the code
 * kept (never the code itself), and fn told */
static void share_made(npf_node *n, const npf_env *e, int ok, void *arg)
{
    share_req *q = arg;
    npf_callee *d = q->d;
    char loc[8] = "", k[16], code[NPF_SHARE_LEN] = "";
    int64_t exp = 0;
    npf_share v = q->v;
    int rc = -3;
    (void)n;
    d->share_reqs--;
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
        /* the platform's time, but never later than asked by our clock (the lock's rule, 8.3) */
        v.expires = exp < (int64_t)time(NULL) + q->ttl_s ? exp : (int64_t)time(NULL) + q->ttl_s;
        rc = d->damaged || d->owner != q->owner || d->nshares >= NPF_MAX_SHARES ? -5 : 0;
        if (rc == 0) {
            d->shares[d->nshares++] = v;    /* the scope its */
            npf_callee_save(d);
        } else {
            share_tell_del(d, loc);         /* not kept: the platform forgets it too */
        }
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
    d->shares[i].uses = 0;
    share_at(d, NULL);
    return npf_callee_save(d) < 0 ? -2 : 0;
}
