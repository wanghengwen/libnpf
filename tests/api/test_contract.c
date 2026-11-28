/* The public API's contracts, on npf.h alone: the initialisers write only
 * the caller's size; a change in effect that cannot be saved says so
 * (NPF_ESAVE, exit code 3) and is written with the next change saved; a
 * change refused in safe mode says that instead; a shared runtime's
 * callback never waits for another thread; the admin device in the
 * pairing list by rows. */
#define _DEFAULT_SOURCE                     /* mkdtemp */
#include <stddef.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <time.h>

#include "api_test.h"

/* an account row's key in state.json (device-account.md 0.5: a row without one is dropped) */
#define AKEY "\"kgen\":1,\"apk\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\""

/* bytes from off on are all v */
static int all(const unsigned char *b, size_t off, size_t end, unsigned char v)
{
    for (; off < end; off++)
        if (b[off] != v)
            return 0;
    return 1;
}

static void inits(void)
{
    unsigned char buf[sizeof(npf_options) + 64];
    npf_options *o = (npf_options *)(void *)buf;
    npf_callbacks *cb = (npf_callbacks *)(void *)buf;
    npf_media_opt *mo = (npf_media_opt *)(void *)buf;
    npf_channel_opt *co = (npf_channel_opt *)(void *)buf;
    size_t small = offsetof(npf_options, cb) + sizeof o->cb;     /* an older application's build */

    memset(buf, 0xaa, sizeof buf);
    npf_options_init_size(o, small);
    check(o->size == small && o->log_level == -1 && all(buf, small, sizeof buf, 0xaa),
          "options: an older, smaller structure: written up to its size only");
    memset(buf, 0xaa, sizeof buf);
    npf_options_init_size(o, sizeof buf);
    check(o->size == sizeof buf && o->log_level == -1 && all(buf, sizeof(npf_options), sizeof buf, 0),
          "options: a newer, larger structure: the rest zero, its size kept");
    memset(buf, 0xaa, sizeof buf);
    npf_callbacks_init_size(cb, offsetof(npf_callbacks, log));
    check(cb->size == offsetof(npf_callbacks, log) && all(buf, offsetof(npf_callbacks, log), sizeof buf, 0xaa),
          "callbacks: written up to the caller's size only");
    memset(buf, 0xaa, sizeof buf);
    npf_media_opt_init(mo);
    check(mo->size == sizeof *mo && all(buf, sizeof *mo, sizeof buf, 0xaa), "media options: the macro passes sizeof");
    memset(buf, 0xaa, sizeof buf);
    npf_channel_opt_init(co);
    check(co->size == sizeof *co && co->tag == 0 && co->prio == 2 && all(buf, sizeof *co, sizeof buf, 0xaa),
          "channel options: the macro passes sizeof, prio 2");
}

static void unsaved(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300], val[64], js[8192];
    const char *set[] = {"set", "punch_sockets", "8"};
    npf_t *n;
    int rc;
    if (!mkdtemp(dir) || !(n = instance(dir, NPF_ROLE_DIRECT, "udp_port = 0\n", NULL, err, sizeof err))
        || npf_start(n) != NPF_OK) {
        check(0, "an instance");
        return;
    }
    chmod(dir, 0500);                       /* local.json cannot be written now */
    if (access(dir, W_OK) == 0) {
        printf("SKIP unsaved changes: the directory stays writable (root?)\n");
    } else {
        rc = npf_config_set(n, "peer_idle", "30", 1, NULL, err, sizeof err);
        check(rc == NPF_ESAVE && strstr(err, "in effect now") && strstr(err, "cannot write"),
              "set: in effect, not written: NPF_ESAVE with the reason");
        check(npf_config_get(n, "peer_idle", val, sizeof val) == NPF_OK && strcmp(val, "30") == 0,
              "set: get shows the value in effect");
        rc = cmd(n, 3, set);
        check(rc == 3 && strstr(cmd_text, "punch_sockets = 8") && strstr(cmd_text, "cannot write"),
              "the set command: in effect, not written: exit code 3, both said");
        {
            npf_resource r;
            npf_resource_info ri[4];
            size_t count = 0;
            npf_resource_init(&r);
            r.type = NPF_RES_TCP;
            r.name = "ssh";
            r.service.host = "127.0.0.1";
            r.service.port = 22;
            r.flags = NPF_PERSIST;
            rc = npf_resource_put(n, &r, err, sizeof err);
            check(rc == NPF_ESAVE && strstr(err, "cannot write"), "resource put: in effect, not written: NPF_ESAVE");
            check(npf_resource_list(n, 0, ri, 4, &count) == NPF_OK && count == 1 && strcmp(ri[0].name, "ssh") == 0,
                  "resource put: in effect");
        }
        chmod(dir, 0700);
        file_text(dir, "local.json", js, sizeof js);
        check(!strstr(js, "ssh") && !strstr(js, "peer_idle") && !strstr(js, "punch_sockets"),
              "nothing of them in local.json yet");
        check(npf_config_set(n, "max_calls", "20", 1, NULL, err, sizeof err) == NPF_OK, "a later change saved");
        file_text(dir, "local.json", js, sizeof js);
        check(strstr(js, "max_calls") && strstr(js, "peer_idle") && strstr(js, "punch_sockets") && strstr(js, "ssh"),
              "the later save writes them too");
    }
    chmod(dir, 0700);
    npf_destroy(n);
    rm_dir(dir);
}

/* where to connect, what to trust, the files written: never through set,
 * never from local.json (another local user may hold the control token) */
static void file_only(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300], val[300], path[400];
    npf_t *n;
    int rc;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return;
    }
    snprintf(val, sizeof val,
             "{\"settings\":{\"root\":\"AAAA\",\"state\":\"%s/planted.json\",\"peer_idle\":\"7\",\"max_calls\":\"9999\"}}\n",
             dir);
    put_file(dir, "local.json", val);
    if (!(n = instance(dir, NPF_ROLE_DIRECT, "udp_port = 0\n", NULL, err, sizeof err))) {
        check(0, "an instance");
        return;
    }
    check(npf_config_get(n, "peer_idle", val, sizeof val) == NPF_OK && strcmp(val, "7") == 0,
          "local.json: an ordinary setting taken");
    check(npf_config_get(n, "root", val, sizeof val) == NPF_OK && strcmp(val, "AAAA") != 0,
          "local.json: root ignored");
    check(npf_config_get(n, "state", val, sizeof val) == NPF_OK && !strstr(val, "planted"), "local.json: state ignored");
    check(npf_config_get(n, "max_calls", val, sizeof val) == NPF_OK && strcmp(val, "32") == 0,
          "local.json: a value out of the key's range taken");
    check(npf_config_set(n, "max_calls", "4097", 0, NULL, err, sizeof err) == NPF_EINVAL && strstr(err, "0 to 4096"),
          "set max_calls 4097: taken");
    check(npf_config_set(n, "root", "BBBB", 1, NULL, err, sizeof err) != NPF_OK && strstr(err, "npf.conf"),
          "set root: refused, only in npf.conf");
    check(npf_config_set(n, "serverlist_saved", "/tmp/x", 0, NULL, err, sizeof err) != NPF_OK, "set serverlist_saved: refused");
    check(npf_config_set(n, "direct_psk", "x", 0, NULL, err, sizeof err) != NPF_OK, "set direct_psk: refused");
    npf_destroy(n);
    snprintf(path, sizeof path, "%s/planted.log", dir);
    check(access(path, F_OK) != 0, "the planted log path not written");
    n = instance(dir, NPF_ROLE_DIRECT, "udp_port = 70000\n", &rc, err, sizeof err);   /* each source's values as the key table says */
    check(rc == NPF_EINVAL && strstr(err, "overrides: udp_port: a number from 0 to 65535"), "overrides: udp_port 70000 taken");
    rm_dir(dir);
}

/* a damaged node.json (an enrolled identity's number) is not "not enrolled",
 * which would enroll again under another number: its copy node.json.bak is
 * taken, and without one npf_create says so */
static void node_json(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300] = "", text[200];
    int rc;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return;
    }
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    put_file(dir, "node.json", "{\"number\":\"1234");
    npf_destroy(instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", &rc, err, sizeof err));
    check(rc != NPF_OK && strstr(err, "node.json is damaged"), "a damaged node.json: npf_create says so");
    put_file(dir, "node.json.bak", "{\"number\":\"123456789\",\"password\":\"AB\\\"CD-EFGH\"}\n");
    npf_destroy(instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err));
    /* (no server list here: npf_create stops later, at the configuration) */
    check(!strstr(err, "damaged") && strstr(file_text(dir, "node.json", text, sizeof text), "123456789")
              && strstr(text, "\"password\":\"AB\\\"CD-EFGH\""),
          "its copy taken, and the file written again (the password JSON-escaped)");
    rm_dir(dir);
}

/* safe mode (state.json and its copy damaged): the pairing calls neither
 * read nor change anything and say so (NPF_ESTATE, not NPF_ESAVE's "in
 * effect, not written"); a repaired file is taken at the next call */
static void safe_mode(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300] = "", pw[64];
    npf_pairing pr[4];
    size_t count = 9;
    npf_t *n;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return;
    }
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    put_file(dir, "node.json", "{\"number\":\"123456789\",\"password\":\"ABCD-EFGH\"}\n");
    put_file(dir, "state.json", "{\"password\":");
    put_file(dir, "state.json.bak", "not json");
    if (!(n = instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err))) {
        printf("     (%s)\n", err);
        check(0, "a node with a number");
        rm_dir(dir);
        return;
    }
    check(npf_pairing_password_set(n, "new-password-1", err, sizeof err) == NPF_ESTATE && strstr(err, "safe mode")
              && strstr(err, "not changed"),
          "safe mode: password set NPF_ESTATE, \"not changed ... safe mode\"");
    check(npf_pairing_password_get(n, pw, sizeof pw) == NPF_ESTATE && !pw[0], "password get: NPF_ESTATE, nothing");
    check(npf_pairing_list(n, pr, 4, &count) == NPF_ESTATE, "pairing list: NPF_ESTATE (who is paired is not known)");
    check(npf_pairing_remove(n, 0) == NPF_ESTATE && npf_owner_reset(n) == NPF_ESTATE,
          "unpair and owner reset: NPF_ESTATE");
    put_file(dir, "state.json", "{\"password\":\"repaired-pw-1\",\"paired\":[]}\n");
    check(npf_pairing_password_set(n, "new-password-1", err, sizeof err) == NPF_OK
              && npf_pairing_password_get(n, pw, sizeof pw) == NPF_OK && strcmp(pw, "new-password-1") == 0,
          "the file repaired: taken, the password set");
    npf_destroy(n);
    rm_dir(dir);
}

/* the list of who may call (security.md D25, device-account.md 2.6):
 * npf_pairing_list gives each row's number, its account (a configured
 * peer: its key) and role; rows by key of an earlier version are not there;
 * a smaller npf_pairing (its first members) is still filled; an owner
 * reset keeps the rows; npf_pairing_remove by the row's number */
static void roles(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300] = "";
    /* keys 0x01.. and 0x02.. (Base64url of 32 bytes) */
    const char *ka = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", *kb = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    uint8_t b[32] = {2}, zero[32] = {0};
    npf_pairing pr[4];
    struct { uint32_t row; uint64_t account; } old[4];      /* npf_pairing's first members only */
    char st[1200];
    size_t count = 0;
    npf_t *n;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return;
    }
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    put_file(dir, "node.json", "{\"number\":\"123456789\",\"password\":\"ABCD-EFGH\"}\n");
    snprintf(st, sizeof st, "{\"password\":\"pw-123456\",\"owner\":\"77\",\"paired\":[{\"pub\":\"%s\"},"
             "{\"id\":3,\"account\":\"500\",\"added\":5,\"role\":\"admin\",%s},"
             "{\"id\":4,\"account\":\"501\",\"added\":6,\"role\":\"member\",%s},"
             "{\"id\":5,\"pub\":\"%s\",\"machine\":true,\"added\":7,\"role\":\"member\"}]}", ka, AKEY, AKEY, kb);
    put_file(dir, "state.json", st);
    if (!(n = instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err))) {
        printf("     (%s)\n", err);
        check(0, "a node with a number");
        rm_dir(dir);
        return;
    }
    check(npf_pairing_list(n, pr, 4, &count) == NPF_OK && count == 3 && pr[0].row == 3 && pr[0].account == 500 && pr[0].admin
              && pr[0].since == 5 && memcmp(pr[0].key, zero, 32) == 0 && pr[1].row == 4 && pr[1].account == 501 && !pr[1].admin
              && pr[2].row == 5 && !pr[2].account && memcmp(pr[2].key, b, 32) == 0 && !pr[2].admin && !pr[0].login[0],
          "pairing list: the accounts' rows with their numbers and roles, a configured peer's by its key; a row by "
          "key of an earlier version is gone");
    check(npf_pairing_list_size(n, (npf_pairing *)(void *)old, sizeof old[0], 4, &count) == NPF_OK && count == 3
              && old[1].row == 4 && old[1].account == 501 && old[2].row == 5,
          "a smaller npf_pairing (its first members) is filled as far as it goes");
    check(npf_owner_reset(n) == NPF_OK && npf_pairing_list(n, pr, 4, &count) == NPF_OK && count == 3 && pr[0].admin && !pr[1].admin
              && strstr(file_text(dir, "state.json", st, sizeof st), "\"account\":\"500\",\"gen\":0," AKEY ",\"added\":5,"
                                                                      "\"role\":\"admin\"")
              && strstr(st, "\"machine\":true") && !strstr(st, ka),
          "an owner reset keeps the rows; state.json writes them (an account's, a key's marked)");
    check(npf_pairing_remove(n, 9) == NPF_ENOENT && npf_pairing_remove(n, 4) == NPF_OK
              && npf_pairing_list(n, pr, 4, &count) == NPF_OK && count == 2 && pr[1].row == 5
              && npf_pairing_remove(n, 0) == NPF_OK && npf_pairing_list(n, pr, 4, &count) == NPF_OK && count == 0,
          "pairing remove: by the row's number (NPF_ENOENT none), 0 all of them");
    npf_destroy(n);
    rm_dir(dir);
}

static void no_share(void *user, int rc, const char *code, const npf_share_info *s)
{
    (void)user, (void)rc, (void)code, (void)s;
}

/* resource scopes (security.md 8.6): a member's record as npf_pairing_list
 * shows it; npf_pairing_scope_set takes resources here, not admin-only,
 * can among an app's caps; until within a year; a label up to 64 bytes;
 * none of it for an admin; npf_share_new checks its options before asking */
static void scopes(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300] = "", st[600];
    static const char *caps[] = {"view", "control"}, *proto[] = {"rustdesk/1"}, *view[] = {"view"}, *bad[] = {"file"};
    const uint32_t a = 1, b = 2, z = 9;     /* the rows: an admin's, a member's, none */
    long long now = (long long)time(NULL);
    npf_scope_item it[2] = {{"desk", view, 1}, {"ssh", NULL, 0}}, x;
    npf_share_opt o;
    npf_pairing pr[4];
    npf_resource r;
    size_t count = 0;
    npf_t *n;
    int rc;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return;
    }
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    put_file(dir, "node.json", "{\"number\":\"123456789\",\"password\":\"ABCD-EFGH\"}\n");
    snprintf(st, sizeof st, "{\"password\":\"pw-123456\",\"owner\":\"77\",\"paired\":[{\"id\":1,\"account\":\"500\","
             "\"role\":\"admin\",%s},{\"id\":2,\"account\":\"501\",\"role\":\"member\",%s,\"label\":\"Bob\","
             "\"until\":%lld,\"res\":[\"ssh\"]}]}", AKEY, AKEY, now + 3600);
    put_file(dir, "state.json", st);
    if (!(n = instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err))) {
        printf("     (%s)\n", err);
        check(0, "a node with a number");
        rm_dir(dir);
        return;
    }
    npf_resource_init(&r);
    r.type = NPF_RES_TCP, r.name = "ssh", r.service.host = "127.0.0.1", r.service.port = 22;
    rc = npf_resource_put(n, &r, err, sizeof err);
    r.name = "adm", r.access = NPF_ACCESS_ADMIN;
    rc |= npf_resource_put(n, &r, err, sizeof err);
    npf_resource_init(&r);
    r.type = NPF_RES_APP, r.name = "desk", r.svc = "rustdesk", r.proto = proto, r.nproto = 1, r.caps = caps, r.ncaps = 2;
    rc |= npf_resource_put(n, &r, err, sizeof err);
    check(rc == NPF_OK, "three resources");
    check(npf_pairing_list(n, pr, 4, &count) == NPF_OK && count == 2 && !pr[0].scoped && !pr[0].label[0]
              && pr[1].scoped && strcmp(pr[1].label, "Bob") == 0 && pr[1].until == now + 3600,
          "pairing list: a member's scope, label and expiry; an admin none");
    x = (npf_scope_item){"adm", NULL, 0};
    check(npf_pairing_scope_set(n, b, &x, 1, err, sizeof err) == NPF_EINVAL && strstr(err, "admins"),
          "scope set: an admin-only resource refused");
    x = (npf_scope_item){"ssh", view, 1};
    check(npf_pairing_scope_set(n, b, &x, 1, err, sizeof err) == NPF_EINVAL && strstr(err, "an app's"),
          "scope set: capabilities of a tcp resource refused");
    x = (npf_scope_item){"desk", bad, 1};
    check(npf_pairing_scope_set(n, b, &x, 1, err, sizeof err) == NPF_EINVAL && strstr(err, "file"),
          "scope set: a capability the app does not have refused");
    check(npf_pairing_scope_set(n, a, it, 2, err, sizeof err) == NPF_EINVAL
              && npf_pairing_scope_set(n, z, it, 2, err, sizeof err) == NPF_ENOENT,
          "scope set: an admin NPF_EINVAL, no such row NPF_ENOENT");
    check(npf_pairing_scope_set(n, b, it, 2, err, sizeof err) == NPF_OK
              && strstr(file_text(dir, "state.json", st, sizeof st), "\"svc\":\"rustdesk\""),
          "scope set: written, the app item with its service type");
    check(npf_pairing_until_set(n, b, now - 1) == NPF_EINVAL && npf_pairing_until_set(n, b, now + 400 * 86400) == NPF_EINVAL
              && npf_pairing_until_set(n, a, now + 60) == NPF_EINVAL && npf_pairing_until_set(n, b, 0) == NPF_OK
              && npf_pairing_list(n, pr, 4, &count) == NPF_OK && pr[1].until == 0,
          "until set: past, over a year, an admin refused; 0 for ever");
    check(npf_pairing_label_set(n, b, "0123456789012345678901234567890123456789012345678901234567890123x") == NPF_EINVAL
              && npf_pairing_label_set(n, a, "me") == NPF_OK && npf_pairing_label_set(n, b, "") == NPF_OK
              && npf_pairing_list(n, pr, 4, &count) == NPF_OK && strcmp(pr[0].label, "me") == 0 && !pr[1].label[0],
          "label set: up to 64 bytes, an admin's too, \"\" removes it");
    chmod(dir, 0500);                       /* state.json cannot be written now */
    if (access(dir, W_OK) == 0) {
        printf("SKIP a member set, not saved: the directory stays writable (root?)\n");
    } else {
        /* the member b: desk to view and ssh, for ever, no label */
        check(npf_pairing_until_set(n, b, now + 3600) == NPF_ESAVE && npf_pairing_scope_set(n, b, &it[1], 1, err, sizeof err) == NPF_ESAVE
                  && strstr(err, "in effect") && npf_pairing_list(n, pr, 4, &count) == NPF_OK && pr[1].until == now + 3600
                  && strstr(file_text(dir, "state.json", st, sizeof st), "rustdesk"),
              "not saved, less (an expiry, a scope without a resource): NPF_ESAVE, in effect");
        x = (npf_scope_item){"desk", NULL, 0};
        check(npf_pairing_until_set(n, b, 0) == NPF_EKEEP && npf_pairing_until_set(n, b, now + 7200) == NPF_EKEEP
                  && npf_pairing_label_set(n, b, "Bob") == NPF_EKEEP && npf_pairing_scope_set(n, b, &x, 1, err, sizeof err) == NPF_EKEEP
                  && strstr(err, "not changed") && npf_pairing_list(n, pr, 4, &count) == NPF_OK && pr[1].until == now + 3600
                  && !pr[1].label[0],
              "not saved, more (no expiry, a later one, a label, a scope with a resource more): NPF_EKEEP, nothing changed");
        check(npf_pairing_until_set(n, b, now + 1800) == NPF_ESAVE && npf_pairing_until_set(n, b, now + 2700) == NPF_EKEEP
                  && npf_pairing_list(n, pr, 4, &count) == NPF_OK && pr[1].until == now + 1800,
              "until set by its code alone: sooner NPF_ESAVE (in effect), later NPF_EKEEP (as it was)");
        chmod(dir, 0700);
        check(npf_save(n) == NPF_OK && !strstr(file_text(dir, "state.json", st, sizeof st), "rustdesk")
                  && !strstr(st, "Bob") && strstr(st, "\"until\""), "writable again: npf_save writes what was in effect, that alone");
        x = (npf_scope_item){"desk", bad, 1};
    }
    chmod(dir, 0700);
    npf_share_opt_init(&o);
    o.temp = 1, o.member_ttl_s = 86400;
    check(npf_share_new(n, &o, no_share, NULL, err, sizeof err) == NPF_EINVAL, "share new: temp with a member ttl refused");
    o.temp = 0, o.member_ttl_s = NPF_MEMBER_TTL_MAX + 1;
    check(npf_share_new(n, &o, no_share, NULL, err, sizeof err) == NPF_EINVAL, "share new: a member ttl over a year refused");
    o.member_ttl_s = 0, o.resources = &x, o.nresources = 1;
    check(npf_share_new(n, &o, no_share, NULL, err, sizeof err) == NPF_EINVAL && strstr(err, "file"),
          "share new: a bad scope refused, the reason in err");
    o.resources = it, o.nresources = 2, o.label = "Carol";
    check(npf_share_new(n, &o, no_share, NULL, err, sizeof err) == NPF_ESTATE, "share new: a good one asks the platform");
    npf_destroy(n);
    rm_dir(dir);
}

/* share codes: npf_share_list gives the live ones (not expired, not used
 * up) without their secrets, npf_share_del revokes one (unknown:
 * NPF_ENOENT), npf_share_new needs the platform (offline: NPF_ESTATE, no
 * callback) and a callback; a device with no owner may ask (the platform
 * decides) */
static void shares(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300] = "", st[1200], sec[44];
    npf_share_info sh[4];
    npf_share_opt o;
    size_t count = 9;
    long long now = (long long)time(NULL);
    npf_t *n;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return;
    }
    memset(sec, 'x', 43);
    sec[43] = 0;
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    put_file(dir, "node.json", "{\"number\":\"123456789\",\"password\":\"ABCD-EFGH\"}\n");
    snprintf(st, sizeof st, "{\"password\":\"pw-123456\",\"shares\":["
             "{\"id\":\"K7Q2\",\"secret\":\"%s\",\"uses\":2,\"expires\":%lld},"
             "{\"id\":\"AAAA\",\"secret\":\"%s\",\"uses\":2,\"expires\":%lld},"
             "{\"id\":\"BBBB\",\"secret\":\"%s\",\"uses\":0,\"expires\":%lld}]}",
             sec, now + 3600, sec, now - 10, sec, now + 3600);
    put_file(dir, "state.json", st);
    if (!(n = instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err))) {
        printf("     (%s)\n", err);
        check(0, "a node with a number");
        rm_dir(dir);
        return;
    }
    check(npf_share_list(n, sh, 4, &count) == NPF_OK && count == 1 && strcmp(sh[0].locator, "K7Q2") == 0
              && sh[0].uses == 2 && sh[0].expires == now + 3600,
          "share list: the live code (not the expired, not the used up)");
    npf_share_opt_init(&o);
    o.uses = 100;
    o.ttl_s = 4 * 3600;
    check(npf_share_new(n, &o, no_share, NULL, err, sizeof err) == NPF_ESTATE
              && npf_share_new(n, NULL, NULL, NULL, err, sizeof err) == NPF_EINVAL,
          "share new: offline NPF_ESTATE (no owner: asked all the same), no callback NPF_EINVAL");
    check(npf_share_del(n, "ZZZZ") == NPF_ENOENT && npf_share_del(n, "K7Q2-") == NPF_ENOENT
              && npf_share_del(n, NULL) == NPF_EINVAL, "share del: unknown NPF_ENOENT, NULL NPF_EINVAL");
    check(npf_share_del(n, "K7Q2") == NPF_OK && npf_share_list(n, sh, 4, &count) == NPF_OK && count == 0
              && !strstr(file_text(dir, "state.json", st, sizeof st), "K7Q2"),
          "share del: gone, from state.json too");
    npf_destroy(n);
    rm_dir(dir);
}

/* npf_resource_grants_narrow: those given a resource by its name alone (a
 * member, a share code not used yet) get the capabilities named instead,
 * also while the resource is not published and with another of the scope
 * gone (what npf_pairing_scope_set refuses); those given capabilities by
 * name, of every resource, the admins: as they were; not saved: NPF_EKEEP
 * and nothing changed */
static void narrow(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300] = "", st[2400], was[2400], sec[44];
    static const char *rd[] = {"read"}, *bad[] = {"Read"};
    static const char one[] = "{\"res\":\"docs\",\"can\":[\"read\"]}";
    npf_scope_item it[2] = {{"docs", rd, 1}, {"gone", NULL, 0}};
    long long now = (long long)time(NULL);
    const char *p;
    npf_t *n;
    int k = 0;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return;
    }
    memset(sec, 'x', 43);
    sec[43] = 0;
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    put_file(dir, "node.json", "{\"number\":\"123456789\",\"password\":\"ABCD-EFGH\"}\n");
    snprintf(st, sizeof st, "{\"password\":\"pw-123456\",\"owner\":\"77\",\"paired\":["
             "{\"id\":1,\"account\":\"500\",\"role\":\"admin\",%s},"
             "{\"id\":2,\"account\":\"501\",\"role\":\"member\",%s,\"res\":[\"docs\",\"gone\"]},"
             "{\"id\":3,\"account\":\"502\",\"role\":\"member\",%s,\"res\":[{\"res\":\"docs\",\"can\":[\"read\",\"write\"]}]},"
             "{\"id\":4,\"account\":\"503\",\"role\":\"member\",%s}],"
             "\"shares\":[{\"id\":\"K7Q2\",\"secret\":\"%s\",\"uses\":2,\"expires\":%lld,\"res\":[\"docs\"]}]}",
             AKEY, AKEY, AKEY, AKEY, sec, now + 3600);
    put_file(dir, "state.json", st);
    if (!(n = instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err))) {
        printf("     (%s)\n", err);
        check(0, "a node with a number");
        rm_dir(dir);
        return;
    }
    check(npf_resource_grants_narrow(n, "docs", NULL, 0) == NPF_EINVAL && npf_resource_grants_narrow(n, "a b", rd, 1) == NPF_EINVAL
              && npf_resource_grants_narrow(n, "docs", bad, 1) == NPF_EINVAL && npf_resource_grants_narrow(n, NULL, rd, 1) == NPF_EINVAL,
          "grants narrow: no capabilities, a bad name, a bad capability: NPF_EINVAL");
    check(npf_pairing_scope_set(n, 2, it, 2, err, sizeof err) == NPF_EINVAL,
          "(scope set of the same refuses: neither resource is published)");
    check(npf_pairing_label_set(n, 1, "me") == NPF_OK, "(the state written as this version writes it)");
    file_text(dir, "state.json", was, sizeof was);
    chmod(dir, 0500);                       /* state.json cannot be written now */
    if (access(dir, W_OK) == 0) {
        printf("SKIP grants narrow not saved: the directory stays writable (root?)\n");
    } else {
        check(npf_resource_grants_narrow(n, "docs", rd, 1) == NPF_EKEEP, "grants narrow: not saved: NPF_EKEEP");
        chmod(dir, 0700);
        check(npf_pairing_label_set(n, 1, "me") == NPF_OK && strcmp(file_text(dir, "state.json", st, sizeof st), was) == 0,
              "... and then nothing changed: the state written next the same as before");
    }
    chmod(dir, 0700);
    check(npf_resource_grants_narrow(n, "docs", rd, 1) == NPF_OK, "grants narrow: with nothing published");
    for (p = file_text(dir, "state.json", st, sizeof st); (p = strstr(p, one)); p += sizeof one - 1)
        k++;
    check(k == 2 && strstr(st, "\"res\":[{\"res\":\"docs\",\"can\":[\"read\"]},\"gone\"]"),
          "grants narrow: the member and the share code given it by name read it only, the rest of a scope as it was");
    p = strstr(st, "\"account\":\"503\"");     /* its row: to the next brace */
    check(strstr(st, "{\"res\":\"docs\",\"can\":[\"read\",\"write\"]}") && p && strstr(p, "\"res\"") > strchr(p, '}'),
          "grants narrow: one given capabilities by name and one of every resource as they were");
    check(npf_resource_grants_narrow(n, "docs", rd, 1) == NPF_OK && npf_resource_grants_narrow(n, "other", rd, 1) == NPF_OK,
          "grants narrow: nobody left to change, nobody given it: NPF_OK");
    npf_destroy(n);
    rm_dir(dir);
}

/* npf_resource_grants_drop: a resource forgotten goes from the scopes of
 * the members and the share codes, given by name alone or with
 * capabilities; a member left with nothing keeps its row and an empty scope
 * ("res": [], over a restart too: never no scope, which is every
 * resource), a share code left with nothing is removed; an admin, a member
 * and a code of every resource: as they were; not saved: NPF_EKEEP and
 * nothing changed */
static void forget(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300] = "", st[3000], was[3000], sec[44];
    npf_pairing pr[8];
    npf_share_info sh[4];
    size_t count = 0;
    long long now = (long long)time(NULL);
    const char *p;
    npf_t *n;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return;
    }
    memset(sec, 'x', 43);
    sec[43] = 0;
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    put_file(dir, "node.json", "{\"number\":\"123456789\",\"password\":\"ABCD-EFGH\"}\n");
    snprintf(st, sizeof st, "{\"password\":\"pw-123456\",\"owner\":\"77\",\"paired\":["
             "{\"id\":1,\"account\":\"500\",\"role\":\"admin\",%s},"
             "{\"id\":2,\"account\":\"501\",\"role\":\"member\",%s,\"res\":[\"docs\",\"other\"]},"
             "{\"id\":3,\"account\":\"502\",\"role\":\"member\",%s,\"res\":[{\"res\":\"docs\",\"can\":[\"read\"]}]},"
             "{\"id\":4,\"account\":\"503\",\"role\":\"member\",%s}],"
             "\"shares\":[{\"id\":\"K7Q2\",\"secret\":\"%s\",\"uses\":2,\"expires\":%lld,\"res\":[\"docs\"]},"
             "{\"id\":\"AAAA\",\"secret\":\"%s\",\"uses\":2,\"expires\":%lld,\"res\":[\"other\",\"docs\"]},"
             "{\"id\":\"BBBB\",\"secret\":\"%s\",\"uses\":2,\"expires\":%lld}]}",
             AKEY, AKEY, AKEY, AKEY, sec, now + 3600, sec, now + 3600, sec, now + 3600);
    put_file(dir, "state.json", st);
    if (!(n = instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err))) {
        printf("     (%s)\n", err);
        check(0, "a node with a number");
        rm_dir(dir);
        return;
    }
    check(npf_resource_grants_drop(n, NULL) == NPF_EINVAL && npf_resource_grants_drop(n, "a b") == NPF_EINVAL
              && npf_resource_grants_drop(n, "") == NPF_EINVAL, "grants drop: no name, a bad name: NPF_EINVAL");
    check(npf_pairing_label_set(n, 1, "me") == NPF_OK, "(the state written as this version writes it)");
    file_text(dir, "state.json", was, sizeof was);
    chmod(dir, 0500);                       /* state.json cannot be written now */
    if (access(dir, W_OK) == 0) {
        printf("SKIP grants drop not saved: the directory stays writable (root?)\n");
    } else {
        check(npf_resource_grants_drop(n, "docs") == NPF_EKEEP, "grants drop: not saved: NPF_EKEEP");
        chmod(dir, 0700);
        check(npf_share_list(n, sh, 4, &count) == NPF_OK && count == 3 && npf_pairing_label_set(n, 1, "me") == NPF_OK
                  && strcmp(file_text(dir, "state.json", st, sizeof st), was) == 0,
              "... and then nothing changed: the codes all there, the state written next the same as before");
    }
    chmod(dir, 0700);
    check(npf_resource_grants_drop(n, "docs") == NPF_OK, "grants drop: with nothing published");
    file_text(dir, "state.json", st, sizeof st);
    check(!strstr(st, "docs") && strstr(st, "\"account\":\"501\"") && strstr(st, "\"res\":[\"other\"]"),
          "grants drop: gone from every scope, given by name or with capabilities; the rest of a scope as it was");
    p = strstr(st, "\"account\":\"502\"");
    check(p && strstr(p, "\"res\":[]") && strstr(p, "\"res\":[]") < strchr(p, '}')
              && npf_pairing_list(n, pr, 8, &count) == NPF_OK && count == 4 && pr[2].row == 3 && pr[2].scoped && !pr[2].admin,
          "grants drop: the member it was all of stays paired, its scope empty (\"res\": []), not none");
    p = strstr(st, "\"account\":\"503\"");
    check(p && strstr(p, "\"res\"") > strchr(p, '}') && !pr[3].scoped && pr[0].admin && !pr[0].scoped && pr[1].scoped,
          "grants drop: a member of every resource and an admin as they were");
    check(npf_share_list(n, sh, 4, &count) == NPF_OK && count == 2 && strcmp(sh[0].locator, "AAAA") == 0
              && sh[0].nresources == 1 && strcmp(sh[0].resources[0], "other") == 0 && strcmp(sh[1].locator, "BBBB") == 0
              && sh[1].nresources == 0 && !strstr(st, "K7Q2"),
          "grants drop: the code of it alone removed (it would give nothing), one of it and another keeps the other, "
          "one of every resource as it was");
    check(npf_resource_grants_drop(n, "docs") == NPF_OK && npf_resource_grants_drop(n, "nobody") == NPF_OK,
          "grants drop: nobody left to change, nobody given it: NPF_OK");
    /* the state read again: the empty scope is an empty scope still */
    npf_destroy(n);
    if (!(n = instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err))) {
        check(0, "the node again");
        rm_dir(dir);
        return;
    }
    count = 0;
    check(npf_pairing_list(n, pr, 8, &count) == NPF_OK && count == 4 && pr[2].row == 3 && pr[2].scoped && !pr[3].scoped
              && npf_pairing_label_set(n, 3, "Bo") == NPF_OK && (p = strstr(file_text(dir, "state.json", st, sizeof st),
                                                                           "\"account\":\"502\""))
              && strstr(p, "\"res\":[]") && strstr(p, "\"res\":[]") < strchr(p, '}'),
          "restarted: the member of nothing is still paired and still scoped, written again as an empty scope");
    npf_destroy(n);
    rm_dir(dir);
}

/* a structure not initialised (no _init: its size 0) or NULL: NPF_EINVAL
 * naming the _init, the number out 0, nothing made */
static void not_initialised(void)
{
    char dir[] = "/tmp/npf-contract-XXXXXX", err[300];
    npf_options zo;
    npf_peer_opt po;
    npf_forward_opt fo;
    npf_resource r;
    npf_media_opt mo;
    npf_channel_opt co;
    npf_resource_info ri[1];
    npf_t *n = NULL;
    uint32_t id = 7;
    size_t count = 9;
    memset(&zo, 0, sizeof zo);
    check(npf_create(&zo, &n, err, sizeof err) == NPF_EINVAL && !n && strstr(err, "(npf_options_init)"),
          "npf_create: options not initialised");
    check(npf_create(NULL, &n, err, sizeof err) == NPF_EINVAL && !n, "npf_create: no options");
    if (!mkdtemp(dir) || !(n = instance(dir, NPF_ROLE_DIRECT, "udp_port = 0\n", NULL, err, sizeof err))) {
        check(0, "an instance");
        return;
    }
    memset(&po, 0, sizeof po);
    memset(&fo, 0, sizeof fo);
    memset(&r, 0, sizeof r);
    memset(&mo, 0, sizeof mo);
    memset(&co, 0, sizeof co);
    check(npf_peer_create(n, &po, &id, err, sizeof err) == NPF_EINVAL && id == 0 && strstr(err, "(npf_peer_opt_init)"),
          "npf_peer_create: options not initialised");
    id = 7;
    check(npf_peer_create(n, NULL, &id, err, sizeof err) == NPF_EINVAL && id == 0, "npf_peer_create: no options");
    id = 7;
    check(npf_forward_create(n, 1, &fo, &id, err, sizeof err) == NPF_EINVAL && id == 0
          && strstr(err, "(npf_forward_opt_init)"), "npf_forward_create: options not initialised");
    check(npf_resource_put(n, &r, err, sizeof err) == NPF_EINVAL && strstr(err, "(npf_resource_init)"),
          "npf_resource_put: not initialised");
    id = 7;
    check(npf_media_open(n, 1, &mo, &id) == NPF_EINVAL && id == 0, "npf_media_open: options not initialised");
    id = 7;
    check(npf_media_open(n, 1, NULL, &id) == NPF_EINVAL && id == 0, "npf_media_open: no options");
    id = 7;
    check(npf_channel_open(n, 1, &co, &id) == NPF_EINVAL && id == 0, "npf_channel_open: options not initialised");
    id = 7;
    check(npf_channel_open(n, 1, NULL, &id) == NPF_EINVAL && id == 0, "npf_channel_open: no options");
    check(npf_peer_list(n, NULL, 0, &count) == NPF_OK && count == 0
          && npf_resource_list(n, 0, ri, 1, &count) == NPF_OK && count == 0, "nothing made");
    npf_destroy(n);
    rm_dir(dir);
}

/* a shared runtime's callback never waits for another thread: a call for
 * an instance there, and npf_destroy, are refused (else two such calls at
 * once, each for the other's thread, would hang both) */
static npf_t *rt_n[3];
static int rt_rc[5];

static void on_runtime(void *user, int code, const char *text)
{
    char v[32];
    (void)user, (void)code, (void)text;
    rt_rc[0] = npf_config_get(rt_n[1], "max_calls", v, sizeof v);     /* B: on the other thread */
    rt_rc[1] = npf_config_get(rt_n[2], "max_calls", v, sizeof v);     /* C: on this one */
    rt_rc[2] = npf_config_get(rt_n[0], "max_calls", v, sizeof v);     /* A itself */
    rt_rc[3] = npf_destroy(rt_n[1]);
    rt_rc[4] = npf_destroy(rt_n[0]);
}

static void runtime_guard(void)
{
    char dirs[3][32], err[300], v[32];
    const char *set[] = {"set", "max_calls", "30", "--no-save"};
    npf_runtime *rt = npf_runtime_new(2);
    npf_options o;
    int i, ok = rt != NULL;
    for (i = 0; i < 3; i++) {               /* A and C on the first thread, B on the second */
        snprintf(dirs[i], sizeof dirs[i], "/tmp/npf-contract-XXXXXX");
        npf_options_init(&o);
        o.conf_dir = mkdtemp(dirs[i]);
        o.role = NPF_ROLE_DIRECT;
        o.overrides = "udp_port = 0\n";
        o.runtime = rt;
        rt_n[i] = NULL;
        ok = ok && o.conf_dir && npf_create(&o, &rt_n[i], err, sizeof err) == NPF_OK && npf_start(rt_n[i]) == NPF_OK;
    }
    check(ok, "three instances on a runtime of two threads");
    if (ok) {
        check(npf_command(rt_n[0], 4, set, on_runtime, NULL) == NPF_OK && rt_rc[0] == NPF_ESTATE,
              "from a runtime's callback, a call for an instance on another thread: NPF_ESTATE, no wait");
        check(rt_rc[1] == NPF_OK && rt_rc[2] == NPF_OK, "for one on the same thread, and its own: done");
        check(rt_rc[3] == NPF_ESTATE && rt_rc[4] == NPF_ESTATE
              && npf_config_get(rt_n[1], "max_calls", v, sizeof v) == NPF_OK
              && npf_config_get(rt_n[0], "max_calls", v, sizeof v) == NPF_OK,
              "npf_destroy from there, of another thread's instance and of its own: NPF_ESTATE, both go on");
    }
    for (i = 0; i < 3; i++) {
        check(npf_destroy(rt_n[i]) == NPF_OK, "npf_destroy from another thread: done");
        rm_dir(dirs[i]);
    }
    check(npf_destroy(NULL) == NPF_OK, "npf_destroy of nothing");
    check(npf_runtime_free(rt) == NPF_OK, "the runtime freed");
}

int main(void)
{
    alarm(30);
    inits();
    not_initialised();
    unsaved();
    file_only();
    node_json();
    safe_mode();
    roles();
    shares();
    narrow();
    forget();
    scopes();
    runtime_guard();
    return fails != 0;
}
