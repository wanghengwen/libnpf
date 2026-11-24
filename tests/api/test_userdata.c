/* The account's peers on a device its user logs in on (src/api/userdata.c;
 * npf_t's by_login, set here by a module's create as npf's console module
 * sets it), on instances with a number, not started, the platform's words
 * given by hand (the node's account_id and owner, then npf_user_sync):
 * nobody logged in: the saved peers of local.json do not come back, a peer
 * is refused (NPF_EACCOUNT, need_account) but for one of the program's
 * configuration (NPF_CONFIGURED), the status says owner, locked,
 * owner_login and unpaired; the same account logs in: they are back; on a
 * terminal the platform has not verified for the account a peer is refused
 * (NPF_EACCOUNT, terminal_unverified), the configuration's is not; its
 * session ended by the platform with the owner kept: out of the run, the
 * records kept (locked); another account logs in: the records of the one
 * before go (the configuration's stays), the owner follows; the owner gone
 * at the platform without a session (removed from the account elsewhere):
 * gone too; records of nobody (an earlier version's) are the first
 * account's that logs in; an owner named that is not logged in here is
 * refused; account_logout offline: gone here at once,
 * answered ok, the owner reset left for the platform, and no login until it
 * is answered; none of it without the switch (a device: its saved peers
 * come back, peers are added, account_logout offline is NPF_ESTATE). */
#define _DEFAULT_SOURCE                     /* mkdtemp */
#include <stdlib.h>

#include "api_test.h"
#include "api_internal.h"

/* an account row's key in state.json (device-account.md 0.5: a row without one is dropped) */
#define AKEY "\"kgen\":1,\"apk\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\""

static int g_by_login, g_wiped;

static int ud_create(npf_t *n, char *err, size_t errcap)
{
    (void)err, (void)errcap;
    n->by_login = g_by_login;
    return 0;
}

static const npf_module ud_module = {.name = "userdata_test", .create = ud_create};

static void on_event(void *user, const char *name, const char *json)
{
    (void)user, (void)json;
    g_wiped += strcmp(name, "user_data") == 0;
}

/* the k-th valid device number from 100000000 on (its check digit) */
static uint64_t number(int k)
{
    uint64_t v;
    char s[16];
    for (v = 100000000; ; v++) {
        snprintf(s, sizeof s, "%llu", (unsigned long long)v);
        if (npf_number_parse(s) && v != 123456789 && k-- == 0)
            return v;
    }
}

static const char *num(int k)
{
    static char s[4][24];
    static int i;
    i = (i + 1) % 4;
    snprintf(s[i], sizeof s[i], "%llu", (unsigned long long)number(k));
    return s[i];
}

static void files(const char *dir)
{
    char lj[1600];
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    put_file(dir, "node.json", "{\"number\":\"123456789\",\"password\":\"ABCD-EFGH\"}\n");
    put_file(dir, "state.json", "{\"password\":\"pw-123456\",\"owner\":\"1001\",\"paired\":["
                                "{\"id\":1,\"account\":\"500\",\"added\":5,\"role\":\"admin\"," AKEY "},"
                                "{\"id\":2,\"account\":\"501\",\"added\":6,\"role\":\"member\"," AKEY "}]}");
    /* account 1001's: number(0) saved, with a pinned key, a name and a forward; number(1) a pinned key and a
     * nick; number(2) the configuration's (conf) */
    snprintf(lj, sizeof lj,
             "{\"account\": \"1001\", \"account_login\": \"li@example.com\", \"devices\": {"
             "\"%llu\": {\"name\": \"nas\", \"save\": true, \"key\": \"BwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA\", "
             "\"forwards\": [{\"kind\": \"local\", \"proto\": \"tcp\", \"listen\": \"127.0.0.1\", \"port\": 25311, "
             "\"host\": \"127.0.0.1\", \"hostport\": 22}], \"apps\": [{\"name\": \"web\"}]}, "
             "\"%llu\": {\"nick\": \"living room\", \"key\": \"CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA\"}, "
             "\"%llu\": {\"key\": \"CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEA\", \"conf\": true}}}\n",
             (unsigned long long)number(0), (unsigned long long)number(1), (unsigned long long)number(2));
    put_file(dir, "local.json", lj);
}

static npf_t *make(const char *dir, char *err, size_t cap)
{
    npf_options o;
    npf_callbacks cb;
    npf_t *n = NULL;
    npf_options_init(&o);
    npf_callbacks_init(&cb);
    cb.event = on_event;
    o.cb = &cb;
    o.conf_dir = dir;
    o.role = NPF_ROLE_NODE;
    o.overrides = "udp_port = 0\n";
    npf_create(&o, &n, err, cap);
    return n;
}

static int add(npf_t *n, int k, int flags, char *err, size_t cap)
{
    npf_peer_opt po;
    uint32_t id = 0;
    npf_peer_opt_init(&po);
    po.target = NPF_TARGET_NUMBER;
    po.number = number(k);
    po.flags = flags;
    err[0] = 0;
    return npf_peer_create(n, &po, &id, err, cap);
}

static int has(npf_t *n, int k) { return npf_local_dev(&n->lc, num(k), 0) != NULL; }
static int runs(npf_t *n, int k) { return npf_peers_find(n->peers, num(k)) != NULL; }

/* the platform said: this session (its terminal approved), this owner */
static void said(npf_t *n, uint64_t account, uint64_t owner)
{
    n->node.account_id = account;
    n->node.approved = account != 0;
    memset(&n->node.sess, 0, sizeof n->node.sess);
    n->node.sess.has = account != 0;        /* (its login's id: the logout names it) */
    n->node.sess.taken = account != 0;      /* (judged: the status shows the node's approved) */
    memset(n->node.sess.lid, (int)(account & 0xff), sizeof n->node.sess.lid);
    n->node.owner = owner;
    n->node.online = 1;
    npf_user_sync(n);
    n->node.online = 0;
}

static int g_replies, g_ok;
static char g_reply[200];

static void on_reply(void *user, int ok, const char *reply)
{
    (void)user;
    g_replies++;
    g_ok = ok;
    snprintf(g_reply, sizeof g_reply, "%s", reply ? reply : "");
}

int main(void)
{
    char dir[] = "/tmp/npf-userdata-XXXXXX", dir2[] = "/tmp/npf-userdata-XXXXXX", err[300] = "", text[4096], *st;
    npf_t *n;
    if (!mkdtemp(dir) || !mkdtemp(dir2)) {
        check(0, "directories");
        return 1;
    }
    check(npf_register_module(&ud_module) == 0, "the module that says by_login");

    /* ---- nobody logged in (the session was lost before: locked) ---- */
    files(dir);
    g_by_login = 1;
    if (!(n = make(dir, err, sizeof err)) || !n->callee) {
        printf("     (%s)\n", err);
        check(0, "a node with a number");
        return 1;
    }
    check(n->by_login && n->callee->by_login && n->lc.account == 1001, "by_login: the callee's switch, the records' account");
    check(npf_peers_count(n->peers) == 0 && has(n, 0) && has(n, 1),
          "no session: the account's saved peer does not come back, its records stay");
    check(npf_user_anon(n) && npf_user_locked(n) && npf_user_owner(n) == 1001, "an owner and no session: locked");
    st = npf_status_json(n);
    check(st && strstr(st, "\"owner\":\"1001\"") && strstr(st, "\"locked\":true") && strstr(st, "\"owner_login\":\"li@example.com\"")
              && strstr(st, "\"unpaired\":2") && strstr(st, "\"account\":null") && strstr(st, "\"approved\":null")
              && strstr(st, "\"peers\":[]"),
          "status: owner, locked, owner_login, unpaired (the list's rows), no account (approved: null), no peers");
    npf_free(st);
    check(add(n, 3, 0, err, sizeof err) == NPF_EACCOUNT && strncmp(err, "need_account", 12) == 0 && !runs(n, 3),
          "a peer without a session: NPF_EACCOUNT, the message starts with need_account");
    check(add(n, 3, NPF_PERSIST, err, sizeof err) == NPF_EACCOUNT, "a saved one too");
    check(add(n, 3, NPF_CONFIGURED | NPF_PERSIST, err, sizeof err) == NPF_EINVAL, "NPF_CONFIGURED with NPF_PERSIST: NPF_EINVAL");
    check(add(n, 2, NPF_CONFIGURED, err, sizeof err) == NPF_OK && runs(n, 2) && npf_peer_conf(npf_peers_find(n->peers, num(2))),
          "a peer of the configuration (NPF_CONFIGURED): added without a session");
    {
        npf_peer_info pi;
        uint32_t id = 0;
        check(npf_peer_find(n, num(2), &id) == NPF_OK && npf_peer_get(n, id, &pi) == NPF_OK && pi.flags == NPF_CONFIGURED,
              "its flags say so");
    }
    check(npf_local_dev(&n->lc, num(1), 0) && npf_user_hidden(n, npf_local_dev(&n->lc, num(1), 0))
              && !npf_user_hidden(n, npf_local_dev(&n->lc, num(2), 0)),
          "the account's records are hidden without its session, the configuration's is not");

    /* ---- the same account logs in ---- */
    said(n, 1001, 1001);
    check(runs(n, 0) && npf_peers_count(n->peers) == 2 && !npf_user_anon(n) && !npf_user_locked(n) && n->lc.account == 1001
              && g_wiped == 0,
          "the same account logs in: its saved peer is back, nothing removed");
    {
        npf_forward_info fi[4];
        uint32_t id = 0, fw[4];
        size_t nf = 0;
        check(npf_peer_find(n, num(0), &id) == NPF_OK && npf_forward_list(n, id, fw, 4, &nf) == NPF_OK && nf == 1
                  && npf_forward_get(n, fw[0], &fi[0]) == NPF_OK && fi[0].target_port == 22 && (fi[0].flags & NPF_PERSIST),
              "with its saved forward");
    }
    st = npf_status_json(n);
    check(st && strstr(st, "\"account\":\"1001\"") && strstr(st, "\"owner\":\"1001\"") && strstr(st, "\"locked\":false")
              && strstr(st, "\"owner_login\":\"li@example.com\"") && strstr(st, "\"approved\":true")
              && npf_user_approved(n) == 1,
          "status: the account, its owner (owner_login whenever known), not locked, this terminal approved");
    npf_free(st);

    /* ---- logged in, the terminal not approved (device-account.md 0.3) ---- */
    n->node.approved = 0;
    st = npf_status_json(n);
    check(npf_user_approved(n) == 0 && st && strstr(st, "\"approved\":false") && strstr(st, "\"account\":\"1001\""),
          "this terminal holds no tcert of the account: the status says it is not approved");
    npf_free(st);
    check(add(n, 3, NPF_PERSIST, err, sizeof err) == NPF_EACCOUNT && strncmp(err, "terminal_unverified:", 20) == 0 && !runs(n, 3)
              && !has(n, 3), "a peer on an unverified terminal: NPF_EACCOUNT, the message starts with terminal_unverified");
    check(add(n, 6, NPF_CONFIGURED, err, sizeof err) == NPF_OK && npf_peer_remove(n, npf_peer_id(npf_peers_find(n->peers, num(6)))) == NPF_OK,
          "one of the configuration needs no account: added");
    check(npf_terminal_code(n, on_reply, NULL) == NPF_ESTATE
              && npf_terminal_approve(n, "12345", "1234567", on_reply, NULL) == NPF_EINVAL
              && npf_terminal_approve(n, "", "123456", on_reply, NULL) == NPF_EINVAL,
          "npf_terminal_code offline: NPF_ESTATE; approve: bad digits, no id: NPF_EINVAL");
    n->node.approved = 1;
    check(npf_user_approved(n) == 1, "approved");
    check(add(n, 3, NPF_PERSIST, err, sizeof err) == NPF_OK && runs(n, 3) && has(n, 3), "with the session a peer is added and saved");

    /* ---- the platform ends the session, the owner stays: locked ---- */
    said(n, 0, 1001);
    check(!runs(n, 0) && !runs(n, 3) && runs(n, 2) && has(n, 0) && has(n, 3) && n->lc.account == 1001 && g_wiped == 0
              && npf_user_locked(n) && n->callee->owner == 1001,
          "the session ended by the platform: the account's peers leave the run, their records stay; the configuration's runs on");
    check(strstr(file_text(dir, "local.json", text, sizeof text), "\"account\": \"1001\"") && strstr(text, num(3)),
          "local.json keeps them, with whose they are");
    said(n, 1001, 1001);
    check(runs(n, 0) && runs(n, 3) && g_wiped == 0, "the account logs in again: back as they were");

    /* ---- another account logs in ---- */
    said(n, 0, 1001);
    said(n, 2002, 2002);
    check(!has(n, 0) && !has(n, 1) && !has(n, 3) && has(n, 2) && runs(n, 2) && npf_peers_count(n->peers) == 1 && g_wiped == 1,
          "another account logs in: the records of the one before are removed, the configuration's stays");
    check(n->lc.account == 2002 && !n->lc.account_login[0] && n->callee->owner == 2002 && n->callee->npaired == 2,
          "the records are the new account's from now on, the owner follows, the list of who may call stays");
    check(strstr(file_text(dir, "local.json", text, sizeof text), "\"account\": \"2002\"") && !strstr(text, num(0))
              && !strstr(text, "living room") && strstr(text, num(2)) && !strstr(text, "li@example.com"),
          "local.json: the new account, nothing of the old one's");
    check(strstr(file_text(dir, "state.json", text, sizeof text), "\"owner\":\"2002\"") != NULL, "state.json: the new owner");

    /* ---- removed from the account elsewhere: no session, no owner ---- */
    check(add(n, 4, NPF_PERSIST, err, sizeof err) == NPF_OK && has(n, 4), "account 2002 saves a peer");
    said(n, 0, 0);
    check(!has(n, 4) && !runs(n, 4) && has(n, 2) && n->lc.account == 0 && n->callee->owner == 0 && g_wiped == 2
              && !npf_user_locked(n) && npf_user_anon(n),
          "no session and no owner at the platform (removed from the account elsewhere): its peers are removed, not locked");
    st = npf_status_json(n);
    check(st && strstr(st, "\"owner\":null") && strstr(st, "\"locked\":false"), "status: no owner, not locked");
    npf_free(st);

    /* ---- records of nobody (kept by an earlier version): the first account's ---- */
    {
        npf_ldev *d = npf_local_dev(&n->lc, num(5), 1);
        d->has_key = 1;
        d->save = 1;
        memset(d->key, 5, 32);
    }
    said(n, 0, 0);
    check(has(n, 5) && !runs(n, 5) && g_wiped == 2, "records of nobody, nobody logged in: kept, out of use");
    said(n, 3003, 3003);
    check(has(n, 5) && runs(n, 5) && n->lc.account == 3003 && g_wiped == 2,
          "the first account that logs in: they are its, the saved peer runs");

    /* ---- account_logout offline ---- */
    n->node.account_cert_len = 0;
    check(npf_request(n, "account_get", NULL, 0, on_reply, NULL) == NPF_ESTATE, "offline: another request is NPF_ESTATE");
    check(npf_request(n, "account_logout", NULL, 0, on_reply, NULL) == NPF_OK && !has(n, 5) && !runs(n, 5) && has(n, 2)
              && n->lc.account == 0 && g_wiped == 3 && g_replies == 0,
          "offline: account_logout is taken, the account's peers are removed at once");
    check(npf_request(n, "account_logout", NULL, 0, on_reply, NULL) == NPF_ESTATE && g_replies == 0,
          "another at once: nothing of an account is left here, the platform's request (offline: NPF_ESTATE)");
    npf_loop_once(n->loop, 50);
    check(g_replies == 1 && g_ok == 1 && strstr(g_reply, "\"status\":\"ok\"") && strstr(g_reply, "\"later\":true"),
          "answered ok on a later turn (later: the platform hears of it at the next login)");
    check(n->node.account_id == 0 && n->callee->owner == 0 && !n->callee->owner_reset_pending && !npf_user_locked(n)
              && n->acct && n->acct->logout_account == 3003 && n->node.logout_account == 3003
              && n->node.logout_lid[0] == (3003 & 0xff),
          "logged out here: no session, no owner; the logout {account, lid} kept for the platform (every login carries it)");
    {
        char st2[2048], *t;
        int len = -1;
        FILE *f;
        snprintf(st2, sizeof st2, "%s/terminal.json", n->data_dir);
        if ((f = fopen(st2, "rb"))) {
            len = (int)fread(st2, 1, sizeof st2 - 1, f);
            fclose(f);
        }
        st2[len > 0 ? len : 0] = 0;
        t = strstr(st2, "\"logout\":{\"account\":\"3003\"");
        check(t != NULL, "the logout to settle is in terminal.json");
    }
    n->node.online = 1;
    check(npf_request(n, "account_login", "{\"login\":\"a\"}", 1, on_reply, NULL) == NPF_EUNAVAIL,
          "no login on a platform whose welcome said no acct 2 (platform_mismatch)");
    {
        char *st = npf_status_json(n);
        check(st && strstr(st, "\"platform_mismatch\":true"), "the status says platform_mismatch (online, no acct 2)");
        npf_free(st);
        n->node.acct_ver = 2;
        st = npf_status_json(n);
        check(st && !strstr(st, "platform_mismatch"), "... not with acct 2");
        npf_free(st);
        n->node.acct_ver = 0;
    }
    n->node.online = 0;
    check(npf_request(n, "account_logout", NULL, 0, on_reply, NULL) == NPF_ESTATE,
          "nothing of an account left here: account_logout is the platform's again (offline: NPF_ESTATE)");
    said(n, 0, 2002);
    check(n->callee->owner == 0 && n->callee->owner_reset_pending && n->callee->reset_account == 2002 && !npf_user_locked(n)
              && n->lc.account == 0 && has(n, 2),
          "an owner the platform names that is not logged in here (device-account.md 0.5): refused, owner_reset asked, "
          "nothing taken or removed");
    npf_destroy(n);

    /* ---- without the switch: a device ---- */
    files(dir2);
    g_by_login = 0;
    g_wiped = 0;
    if (!(n = make(dir2, err, sizeof err)) || !n->callee) {
        printf("     (%s)\n", err);
        check(0, "a device");
        return 1;
    }
    check(!n->by_login && !n->callee->by_login && runs(n, 0) && !npf_user_anon(n) && !npf_user_locked(n),
          "no switch: the saved peer comes back without a session");
    check(add(n, 3, NPF_PERSIST, err, sizeof err) == NPF_OK, "a peer is added without a session");
    said(n, 2002, 2002);
    check(n->callee->owner == 1001 && n->callee->owner_reset_pending && n->callee->reset_account == 2002,
          "another owner named (no bind statement for it here): refused, owner_reset asked");
    n->callee->owner_reset_pending = 0;
    said(n, 0, 1001);
    check(runs(n, 0) && has(n, 1) && n->callee->owner == 1001 && n->lc.account == 1001 && g_wiped == 0,
          "sessions come and go: its peers, its records and its owner are not touched");
    check(npf_request(n, "account_logout", NULL, 0, on_reply, NULL) == NPF_ESTATE, "account_logout offline: NPF_ESTATE as ever");
    st = npf_status_json(n);
    check(st && strstr(st, "\"owner\":\"1001\"") && strstr(st, "\"locked\":false"), "status: its owner, never locked");
    npf_free(st);
    npf_destroy(n);

    rm_dir(dir);
    rm_dir(dir2);
    printf("%s (%d failed)\n", fails ? "FAILED" : "ok", fails);
    return fails != 0;
}
