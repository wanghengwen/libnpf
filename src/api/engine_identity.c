/* libnpf: device identity, enrolment and account certificate persistence. */
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "npf/sys.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api_internal.h"

/* ---- account certificate (data_dir/account.cert) ---- */

void npf_save_account_cert(npf_t *n)
{
    char out[NPF_B64_LEN(1024) + 2];
    size_t l = npf_b64url_encode(n->node.account_cert, n->node.account_cert_len, out);
    out[l++] = '\n';
    if (npf_file_write(n->cert_path, out, l, 0600) < 0)
        npf_loge("cannot write %s", n->cert_path);
}

void npf_engine_account_load(npf_t *n)
{
    char *s;
    long len = npf_file_read(n->cert_path, &s);
    int r;
    if (len < 0)
        return;
    if (len == 0) {                         /* an empty file: its buffer all the same */
        free(s);
        return;
    }
    s[strcspn(s, "\r\n")] = 0;
    r = npf_b64url_decode(s, strlen(s), n->node.account_cert, sizeof n->node.account_cert);
    n->node.account_cert_len = r > 0 ? (size_t)r : 0;
    free(s);
}

void npf_forget_account(npf_t *n)
{
    npf_remove(n->cert_path);
    n->node.account_cert_len = 0;
    n->node.account_id = 0;
    n->account_login[0] = 0;
    npf_ev_account(n);
}

static void account_got(npf_node *node, const npf_env *e, int ok, void *arg)
{
    npf_t *n = arg;
    npf_acct_sess s;
    char id[24] = "";
    if (!ok)
        return;
    /* the session's state (device-account.md 0.12), of this session only */
    npf_json_get_str(e->j, e->data, "account_id", id, sizeof id);
    if (node->account_id && (!id[0] || strtoull(id, NULL, 10) == node->account_id)
        && npf_acct_sess_parse(e->j, e->data, &s) == 0) {
        node->sess = s;
        npf_acct_session(n);
    }
    if (npf_json_get_str(e->j, e->data, "email", n->account_login, sizeof n->account_login) <= 0
        && npf_json_get_str(e->j, e->data, "phone", n->account_login, sizeof n->account_login) <= 0)
        npf_json_get_str(e->j, e->data, "name", n->account_login, sizeof n->account_login);
    /* by_login: kept with the account's peers, for the login page when the session is lost */
    if (n->by_login && n->lc.account && n->lc.account == node->account_id
        && strcmp(n->lc.account_login, n->account_login) != 0) {
        snprintf(n->lc.account_login, sizeof n->lc.account_login, "%s", n->account_login);
        if (npf_local_save(&n->lc) < 0)
            npf_loge("cannot write %s", n->lc.path);
    }
}

void npf_account_info(npf_t *n)
{
    n->account_login[0] = 0;
    if (n->node.online && n->node.account_id && !n->node.cfg.hosted_exec)
        npf_node_request(&n->node, "account_get", "{}", account_got, n);
}

/* ---- identity ---- */

/* one key per device: "NPFD1." + b64url(vendor | product | number | seed | chk) (security.md 4.2) */
static int parse_cred(const char *s, uint64_t *number, uint8_t seed[32])
{
    uint8_t b[64], h[32];
    int r = -1;
    if (strncmp(s, "NPFD1.", 6) == 0 && npf_b64url_decode(s + 6, strlen(s + 6), b, sizeof b) == 52) {
        npf_kdf(h, NULL, 0, b, 48);
        if (memcmp(h, b + 48, 4) == 0) {
            *number = npf_rd64(b + 8);
            memcpy(seed, b + 16, 32);
            r = 0;
        }
    }
    npf_wipe(b, sizeof b);              /* the seed, also when the check failed */
    return r;
}

static void random_password(char out[10])
{
    static const char alpha[] = "23456789ABCDEFGHJKMNPQRSTUVWXYZ";
    int i, o = 0;
    for (i = 0; i < 8; i++) {
        uint8_t r;
        do {
            npf_random(&r, 1);
        } while (r >= 248);         /* 248 = 8 * 31: no modulo bias */
        if (i == 4)
            out[o++] = '-';
        out[o++] = alpha[r % 31];
    }
    out[o] = 0;
}

/* node.json at path: the number and its default password; 0 or -1 */
static int write_node(const char *path, uint64_t number, const char *pw)
{
    npf_out o = {.secret = 1};              /* the default password: wiped */
    char num[24];
    int r;
    snprintf(num, sizeof num, "%llu", (unsigned long long)number);
    npf_out_jobj(&o);
    npf_out_kstr(&o, "number", num);
    npf_out_kstr(&o, "password", pw);
    npf_out_jend(&o);
    npf_out_write(&o, "\n", 1);
    r = o.failed ? -1 : npf_file_write(path, o.p, o.len, 0600);
    npf_out_free(&o);
    return r;
}

/* a node.json: 0, -1 when it cannot be read, -2 when it is there but not
 * npf's (damaged) */
static int load_node_file(npf_t *n, const char *path)
{
    npf_jtok tok[32];
    char *s, num[24];
    long len = npf_file_read(path, &s);
    npf_json j;
    int ok;
    if (len < 0)
        return -1;
    ok = npf_json_parse(&j, s, (size_t)len, tok, 32) == 0 && npf_json_get_str(&j, 0, "number", num, sizeof num) > 0
         && npf_json_get_str(&j, 0, "password", n->default_pw, sizeof n->default_pw) > 0
         && strtoull(num, NULL, 10) != 0;
    npf_wipe_free(s, (size_t)len);      /* the default password */
    if (!ok) {
        n->default_pw[0] = 0;
        return -2;
    }
    n->number = strtoull(num, NULL, 10);
    return 0;
}

/* data_dir/node.json: {"number", "password"} of an enrolled identity; a
 * damaged one: its copy (node.json.bak, written with it), and the file
 * written again from it. 0, -1 none (or unreadable), -2 damaged, its copy too */
static int load_node(npf_t *n)
{
    char bak[1100];
    int r = load_node_file(n, n->node_path);
    if (r != -2)
        return r;
    snprintf(bak, sizeof bak, "%s.bak", n->node_path);
    if (load_node_file(n, bak) != 0)
        return -2;
    npf_logw("%s is damaged: its copy %s taken (written again)", n->node_path, bak);
    if (write_node(n->node_path, n->number, n->default_pw) < 0)
        npf_logw("cannot write %s", n->node_path);
    return 0;
}

/* a MAC address the manufacturer burnt in (universally administered), not
 * one made up by the system: a private Wi-Fi address, a bridge, a VM */
static int mac_universal(const char *mac)
{
    return (strtol(mac, NULL, 16) & 0x02) == 0;
}

/* the physical network cards' addresses, sorted (npf_host_info_get), into
 * m: only the burnt-in ones when there are any (made-up ones change); their
 * count */
static int macs_of(const npf_host_info *hi, const char *m[NPF_HOST_MAX_MACS])
{
    int i, k = 0, uni = 0;
    for (i = 0; i < hi->nmacs; i++)
        uni |= mac_universal(hi->macs[i]);
    for (i = 0; i < hi->nmacs; i++)
        if (!uni || mac_universal(hi->macs[i]))
            m[k++] = hi->macs[i];
    return k;
}

/* the network cards' items of the fingerprint: one per card (at most 4), so
 * that a card added or gone leaves the others matching; the kind is "mac"
 * and 8 hex of the card's own hash, not its place in the list (kinds are
 * matched, and a card added would move the others) */
#define HW_MACS 4
static int hw_macs(const npf_host_info *hi, const uint8_t seed[32], npf_hw_item *it)
{
    const char *m[NPF_HOST_MAX_MACS];
    uint8_t h[32];
    int i, k = macs_of(hi, m);
    for (i = 0; i < k && i < HW_MACS; i++) {
        npf_kdf2(h, seed, 32, "npf hwfp mac", 12, m[i], strlen(m[i]));
        snprintf(it[i].kind, sizeof it[i].kind, "mac%02x%02x%02x%02x", h[0], h[1], h[2], h[3]);
        snprintf(it[i].value, sizeof it[i].value, "%s", m[i]);
    }
    return i;
}

/* a serial number from the host when the vendor gives none: the machine id
 * (Windows' MachineGuid, the Mac's IOPlatformUUID, /etc/machine-id: a card
 * added or gone does not change it), else the lowest burnt-in address of the
 * physical network cards; never as it is (the platform must not hold a
 * host's addresses or ids): "hw-" and 24 hex of its hash keyed with the
 * model's seed, which the platform does not have */
static int auto_serial(const npf_host_info *hi, const uint8_t seed[32], char *out, size_t cap)
{
    const char *m[NPF_HOST_MAX_MACS], *raw;
    uint8_t h[32];
    int i;
    size_t o;
    if (hi->machine_id[0])
        raw = hi->machine_id;
    else if (macs_of(hi, m) > 0)
        raw = m[0];
    else
        return -1;
    npf_kdf2(h, seed, 32, "npf serial v1", 13, raw, strlen(raw));
    o = (size_t)snprintf(out, cap, "hw-");
    for (i = 0; i < 12 && o + 2 < cap; i++, o += 2)
        snprintf(out + o, cap - o, "%02x", h[i]);
    return 0;
}

/* the hardware fingerprint (security.md 5.2): items of the board that stay
 * for its life, each hashed with the model seed, so that a device whose
 * part was replaced still matches most of them (5.3). hw_info "a|b|c": the
 * vendor's items (v1, v2, ...); else the network cards, the eMMC, the board
 * and SoC serials found here; the machine id only when there is nothing else
 * (it changes when the system is reinstalled) */
static int hw_fingerprint(npf_t *n, const npf_host_info *hi, const uint8_t seed[32], char *err, size_t errcap)
{
    npf_hw_item it[8];
    npf_enroll_req *e = &n->enroll;
    const char *cfg = npf_conf_get(&n->conf, "hw_info", NULL);
    uint8_t buf[16 + 8 * (1 + 16 + 16)], h[32];
    size_t o;
    int k = 0, i, j;
    if (cfg) {
        const char *p = cfg;
        while (*p && k < 8) {
            size_t l = strcspn(p, "|");
            snprintf(it[k].kind, sizeof it[k].kind, "v%d", k + 1);
            snprintf(it[k].value, sizeof it[k].value, "%.*s", (int)l, p);
            if (it[k].value[0])
                k++;
            p += l + (p[l] == '|');
        }
    } else {
        k = hw_macs(hi, seed, it);
        k += npf_hw_items(it + k, NPF_HW_MAX);
        if (k == 0 && hi->machine_id[0]) {
            snprintf(it[0].kind, sizeof it[0].kind, "mid");
            snprintf(it[0].value, sizeof it[0].value, "%s", hi->machine_id);
            k = 1;
        }
    }
    if (k == 0) {
        snprintf(err, errcap, "config: no hardware to tell this device by: give 'hw_info'");
        return -1;
    }
    for (i = 1; i < k; i++)                                 /* sorted by kind */
        for (j = i; j > 0 && strcmp(it[j - 1].kind, it[j].kind) > 0; j--) {
            npf_hw_item t = it[j];
            it[j] = it[j - 1];
            it[j - 1] = t;
        }
    memcpy(buf, "npf-hw-v2", 9);
    o = 9;
    for (i = 0; i < k; i++) {
        char v[200];
        size_t kl = strlen(it[i].kind);
        int vl = snprintf(v, sizeof v, "%s%c%s", it[i].kind, 0, it[i].value);
        npf_kdf2(h, seed, 32, "npf hwfp v2", 11, v, (size_t)vl);
        snprintf(e->hw_kind[i], sizeof e->hw_kind[i], "%.*s", (int)sizeof e->hw_kind[i] - 1, it[i].kind);
        memcpy(e->hw_hash[i], h, 16);
        buf[o++] = (uint8_t)kl;
        memcpy(buf + o, it[i].kind, kl);
        o += kl;
        memcpy(buf + o, h, 16);
        o += 16;
    }
    e->nhw = k;
    npf_kdf(e->hw_fp, NULL, 0, buf, o);
    npf_wipe(it, sizeof it);
    return 0;
}

/* one key per model (security.md 4.1, 5.2): the credential (the chain vendor
 * certificate | model certificate, then the model's seed; model_cred, or the
 * first line of model_cred_file: a file only npf may read while npf.conf
 * stays everyone's, as a Windows service's tray reads it), the serial number
 * (configured, or made from the hardware), the hardware fingerprint
 * BLAKE2b(key = model_seed, "npf hwfp v1" | hw_info) */
static int model_setup(npf_t *n, char *err, size_t errcap)
{
    const char *s = npf_conf_get(&n->conf, "model_cred", NULL), *sf;
    char *file = NULL;
    long flen = 0;
    uint8_t b[1200], h[32], seed[32];
    npf_identity mid;
    npf_cert vc, mc;
    npf_host_info hi;
    int len = 0, n1 = -1, n2 = -1;
    if (!s && (sf = npf_conf_get(&n->conf, "model_cred_file", NULL)) != NULL) {
        if ((flen = npf_file_read(sf, &file)) < 0) {
            snprintf(err, errcap, "config: cannot read model_cred_file %s", sf);
            return -1;
        }
        file[strcspn(file, "\r\n")] = 0;
        s = file;
    }
    if (!s)
        return 0;
    if (strncmp(s, "NPFV2.", 6) == 0 && (len = npf_b64url_decode(s + 6, strlen(s + 6), b, sizeof b)) > 36) {
        n1 = npf_cert_parse(b, (size_t)len - 36, &vc);
        if (n1 > 0)
            n2 = npf_cert_parse(b + n1, (size_t)len - 36 - (size_t)n1, &mc);
    }
    if (n1 <= 0 || n2 <= 0 || n1 + n2 + 36 != len || vc.type != NPF_CERT_VENDOR || mc.type != NPF_CERT_MODEL
        || (npf_kdf(h, NULL, 0, b, (size_t)len - 4), memcmp(h, b + len - 4, 4) != 0)
        || (size_t)(n1 + n2) > sizeof n->enroll.model_chain) {
        snprintf(err, errcap, "config: bad 'model_cred' (an NPFV2 model credential from npf-vendor model)");
        goto fail;
    }
    if (n->has_number) {
        /* enrolled already: the serial number and the fingerprint are for
         * enrolling only (an unreadable serial_file stopped a start that
         * needed neither), the model's key is not needed either */
        n->model_dev = 1;
        goto out;
    }
    n->enroll.model_chain_len = (size_t)(n1 + n2);
    memcpy(n->enroll.model_chain, b, n->enroll.model_chain_len);
    memcpy(seed, b + len - 36, 32);
    npf_identity_from_seed(&mid, seed);
    memcpy(n->enroll.model_sk, mid.sign_sk, 64);
    npf_identity_wipe(&mid);
    npf_host_info_get(&hi);
    if ((sf = npf_conf_get(&n->conf, "serial", NULL)) != NULL) {
        snprintf(n->enroll.serial, sizeof n->enroll.serial, "%s", sf);
    } else if ((sf = npf_conf_get(&n->conf, "serial_file", NULL)) != NULL) {
        char *t;
        if (npf_file_read(sf, &t) < 0) {
            snprintf(err, errcap, "config: cannot read serial_file %s", sf);
            goto fail;
        }
        t[strcspn(t, "\r\n")] = 0;
        snprintf(n->enroll.serial, sizeof n->enroll.serial, "%s", t);
        free(t);
    } else if (auto_serial(&hi, seed, n->enroll.serial, sizeof n->enroll.serial) < 0) {
        snprintf(err, errcap, "config: 'model_cred' needs the device's serial number ('serial' or 'serial_file'): "
                              "this host has neither a network card address nor a machine id");
        goto fail;
    }
    if (!n->enroll.serial[0]) {
        snprintf(err, errcap, "config: the serial number is empty");
        goto fail;
    }
    if (hw_fingerprint(n, &hi, seed, err, errcap) < 0)
        goto fail;
    n->model_dev = 1;
out:
    npf_wipe(seed, sizeof seed);
    npf_wipe(b, sizeof b);
    if (file)
        npf_wipe_free(file, (size_t)flen);
    return 0;
fail:                                       /* the credential and the model's seed wiped on every way out */
    npf_wipe(seed, sizeof seed);
    npf_wipe(b, sizeof b);
    if (file)
        npf_wipe_free(file, (size_t)flen);
    return -1;
}

/* the callee taken onto the node, with the configuration's hosted trust */
void npf_engine_callee_attach(npf_t *n)
{
    n->callee->hosted_trust = (int)npf_conf_int(&n->conf, "hosted_trust");
    n->callee->machine_peers = strcmp(npf_conf_get(&n->conf, "machine_peers", "off"), "on") == 0;
    n->callee->by_login = n->by_login;
    npf_callee_attach(n->callee, &n->node);
    n->callee->on_change = npf_pub_changed;
    n->callee->on_change_arg = n;
    n->callee->on_save = npf_touch_cb;
    n->callee->ops.control = npf_admin_control;  /* the admin device's requests first */
}

/* a number for this identity (one key per model, or node_enroll): node.json,
 * the callee state, and callable from now on */
int npf_become_node(npf_t *n, uint64_t number)
{
    char pw[10], bak[1100];
    if (!n->callee && !(n->callee = calloc(1, sizeof *n->callee))) {
        npf_loge("no memory for the callee state");
        return -1;                          /* before the number: has_number means a callee (cmd.c) */
    }
    random_password(pw);
    if (npf_callee_init(n->callee, n->state_path, number, n->node.id.seed, pw) < 0) {
        npf_loge("cannot load authorization state %s", n->state_path);
        npf_wipe(pw, sizeof pw);
        return -1;
    }
    if (write_node(n->node_path, number, pw) < 0) {
        npf_loge("cannot write %s: the number is lost at the next start", n->node_path);
        npf_wipe(pw, sizeof pw);            /* the default password */
        return -1;
    }
    /* its copy: taken when the medium damages the file (load_node) */
    snprintf(bak, sizeof bak, "%s.bak", n->node_path);
    if (write_node(bak, number, pw) < 0)
        npf_logw("cannot write %s", bak);
    n->number = number;
    n->has_number = 1;
    /* callable from now on: at each login the callee's work runs (on_login:
     * it never did until a restart, unpairings and an owner reset were not
     * reported) */
    n->node.cfg.callable = 1;
    n->node.cfg.number = number;
    snprintf(n->default_pw, sizeof n->default_pw, "%s", pw);
    /* the published resources make the callee's policy now; without it an
     * exit node enrolled at run time refused every internet target until a
     * restart (2026-10-13) */
    npf_pub_apply(n);
    memcpy(n->callee->cert, n->node.cert, n->node.cert_len);
    n->callee->cert_len = n->node.cert_len;
    npf_callee_save(n->callee);
    npf_engine_callee_attach(n);
    npf_user_sync(n);                       /* by_login: its owner is the account logged in */
    npf_wipe(pw, sizeof pw);
    npf_emit(n, "enrolled", "{\"number\":\"%llu\"}", (unsigned long long)number);
    return 0;
}

/* the identity: a device credential, or data_dir/identity (with node.json and
 * a model credential); the callee state when there is a number */
int npf_engine_identity_load(npf_t *n, char *err, size_t errcap)
{
    const char *cred = npf_conf_get(&n->conf, "cred", NULL);
    char seed_path[1100];
    uint8_t seed[32];
    int ln;
    memset(seed, 0, sizeof seed);
    if (cred) {                             /* a device credential (read-only) */
        if (parse_cred(cred, &n->number, seed) < 0) {
            snprintf(err, errcap, "config: bad 'cred' (NPFD1 device credential)");
            goto fail;
        }
        n->cred = 1;
        n->has_number = 1;
        snprintf(n->default_pw, sizeof n->default_pw, "%s", npf_conf_get(&n->conf, "password", ""));
        if (!n->default_pw[0]) {
            snprintf(err, errcap, "config: 'password' (the device's default password) goes with 'cred'");
            goto fail;
        }
    } else {                                /* the key in data_dir/identity */
        snprintf(seed_path, sizeof seed_path, "%s/identity", n->data_dir);
        if (npf_seed_file(seed_path, seed, 1) < 0) {
            snprintf(err, errcap, "cannot read or make %s", seed_path);
            goto fail;
        }
        ln = load_node(n);
        n->has_number = ln == 0;
        if (ln == -2) {
            /* not taken for "not enrolled": that would enroll again (another
             * number, the owner's binding and the pairings gone with it) */
            snprintf(err, errcap, "%s is damaged (and its copy): repair it, or move it away to enroll again "
                     "(a new number)", n->node_path);
            goto fail;
        }
        if (!n->has_number && npf_file_unreadable(n->node_path)) {
            /* there but not readable now: not enrolled again over it */
            snprintf(err, errcap, "cannot read %s", n->node_path);
            goto fail;
        }
        if (model_setup(n, err, errcap) < 0)
            goto fail;
    }
    npf_identity_from_seed(&n->id, seed);
    if (n->has_number) {
        if (!(n->callee = calloc(1, sizeof *n->callee))) {
            snprintf(err, errcap, "no memory");
            goto fail;
        }
        if (npf_callee_init(n->callee, n->state_path, n->number, seed, n->default_pw) < 0) {
            snprintf(err, errcap, "cannot load authorization state %s", n->state_path);
            goto fail;
        }
    }
    npf_wipe(seed, sizeof seed);
    return 0;
fail:                                       /* the seed wiped on every way out */
    npf_wipe(seed, sizeof seed);
    return -1;
}
