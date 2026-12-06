/* The account logged in on an instance (src/api/session.c; account-slim.md
 * 5), on an instance with a number, not started, the platform's words
 * given by hand (the node's account_id and sess, then npf_login_word), a
 * module standing in for npf's account module (its hooks "session" and
 * "save", its credential):
 * the first start takes account, lid and the logout to settle from the
 * terminal.json of before and writes login.json; a session's word is
 * kept (the account, its login's id) and told to the module; the module's
 * credential makes this terminal approved, for its own account's session
 * only, and gives the device side of the computer the owner's key; a
 * session the platform ended changes nothing kept here; another account's
 * login drops the credential of the one before; a logout whose state
 * cannot be written changes nothing (NPF_EKEEP); a logout: login.json
 * first (nobody here, the logout to settle), then the module (it sees
 * nobody logged in), then the data; npf_save and npf_node_get ask the module
 * for its file; only the five requests that log in are taken, and none on
 * a platform of another version. */
#define _DEFAULT_SOURCE                     /* mkdtemp */
#include <stdlib.h>

#include "api_test.h"
#include "api_internal.h"

#define AKEY "\"kgen\":1,\"apk\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\""

static int g_words, g_saves, g_unsaved, g_account_on;
static uint64_t g_local;                    /* npf_account_local as the hook last saw it */

static int st_create(npf_t *n, char *err, size_t errcap)
{
    (void)err, (void)errcap;
    n->by_login = 1;
    return 0;
}

static void st_session(npf_t *n)
{
    g_words++;
    g_local = npf_account_local(n);
}

static int st_save(npf_t *n, int now)
{
    (void)n;
    if (now && g_unsaved) {
        g_saves++;
        g_unsaved = 0;
    }
    return g_unsaved ? -1 : 0;
}

static void st_account(npf_t *n, int on)
{
    (void)n;
    g_account_on += on;
}

static const npf_module st_module = {.name = "session_test", .create = st_create, .session = st_session,
                                     .save = st_save, .account = st_account};

static void files(const char *dir)
{
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n");
    put_file(dir, "node.json", "{\"number\":\"123456789\",\"password\":\"ABCD-EFGH\"}\n");
    put_file(dir, "state.json", "{\"password\":\"pw-123456\",\"owner\":\"1001\",\"paired\":[]}");
    put_file(dir, "local.json", "{\"account\": \"1001\", \"devices\": {}}\n");
    /* 0.9.34's: the account key and an operation with it (the module's), the login's (the library's) */
    put_file(dir, "terminal.json", "{\"account\":\"1001\",\"gen\":1,\"kgen\":1,\"key\":\"AAAA\","
                                   "\"lid\":\"AQEBAQEBAQEBAQEBAQEBAQ\",\"n\":7,"
                                   "\"logout\":{\"account\":\"900\",\"lid\":\"AgICAgICAgICAgICAgICAg\"}}\n");
}

static npf_t *make(const char *dir, char *err, size_t cap)
{
    npf_options o;
    npf_t *n = NULL;
    npf_options_init(&o);
    o.conf_dir = dir;
    o.role = NPF_ROLE_NODE;
    o.overrides = "udp_port = 0\n";
    npf_create(&o, &n, err, cap);
    return n;
}

/* the platform's word: this session (lid: sixteen bytes of it), this owner */
static void said(npf_t *n, uint64_t account, int lid, uint64_t owner)
{
    n->node.account_id = account;
    memset(&n->node.sess, 0, sizeof n->node.sess);
    n->node.sess.has = account != 0;
    n->node.sess.gen = n->node.sess.kgen = 1;
    n->node.sess.pseq = 1;
    memset(n->node.sess.lid, lid, sizeof n->node.sess.lid);
    n->node.owner = owner;
    n->node.online = 1;
    npf_login_word(n);
    npf_user_sync(n);
    n->node.online = 0;
}

static npf_account_cred cred_of(uint64_t account, uint8_t fill)
{
    npf_account_cred c;
    memset(&c, 0, sizeof c);
    c.account = account;
    c.gen = c.kgen = 1;
    memset(c.apk, fill, sizeof c.apk);
    memset(c.tcert, fill + 1, sizeof c.tcert);
    return c;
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

static int status_has(npf_t *n, const char *what)
{
    char *st = npf_status_json(n);
    int r = st && strstr(st, what) != NULL;
    npf_free(st);
    return r;
}

int main(void)
{
    char dir[] = "/tmp/npf-session-XXXXXX", err[300] = "", text[2048];
    npf_account_cred c;
    npf_node_info info;
    npf_t *n;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return 1;
    }
    check(npf_register_module(&st_module) == 0, "the module standing in for the account module");
    files(dir);
    if (!(n = make(dir, err, sizeof err)) || !n->callee || !n->login) {
        printf("     (%s)\n", err);
        check(0, "an instance");
        return 1;
    }

    /* ---- the first start after an upgrade ---- */
    check(npf_account_local(n) == 1001 && n->login->has_lid && n->login->lid[0] == 1 && n->login->logout_account == 900
              && n->node.logout_account == 900 && n->node.logout_lid[0] == 2,
          "login.json's three taken from terminal.json: the account, its login's id, the logout to settle (the node's "
          "logins carry it)");
    file_text(dir, "login.json", text, sizeof text);
    check(strstr(text, "\"account\":\"1001\"") && strstr(text, "\"lid\":\"AQEBAQEBAQEBAQEBAQEBAQ\"")
              && strstr(text, "\"logout\":{\"account\":\"900\"") && !strstr(text, "key"),
          "login.json written at once, nothing of the account key in it");
    file_text(dir, "terminal.json", text, sizeof text);
    check(strstr(text, "\"key\":\"AAAA\"") != NULL, "terminal.json left as it is (the module's)");
    check(!npf_account_session(n) && npf_user_approved(n) == -1 && status_has(n, "\"account_session\":null"),
          "no session: none to read, approved not known");

    /* ---- the module's credential, a session's word ---- */
    c = cred_of(1001, 0x11);
    check(npf_account_cred_set(n, &c) == 0 && !n->node.approved && !n->node.acct_keyed,
          "a credential without a session: kept, nothing approved yet");
    g_words = 0;
    said(n, 1001, 3, 1001);
    check(g_words == 1 && g_local == 1001 && npf_account_session(n) && npf_account_session(n)->pseq == 1,
          "a session's word: the module's hook, the state to read");
    check(n->node.approved == 1 && npf_user_approved(n) == 1 && n->node.acct_keyed && n->node.acct_apk[0] == 0x11
              && n->node.acct_tcert[0] == 0x12 && status_has(n, "\"approved\":true")
              && status_has(n, "\"account_session\":true"),
          "the credential is its account's: approved, the tcert and the key for its calls");
    check(n->callee->owner == 1001 && n->callee->owner_kgen == 1 && n->callee->owner_apk[0] == 0x11,
          "the owner's key on this computer's device side");
    file_text(dir, "login.json", text, sizeof text);
    check(n->login->lid[0] == 3 && strstr(text, "\"lid\":\"AwMDAwMDAwMDAwMDAwMDAw\""), "the login's new id kept");
    said(n, 1001, 3, 1001);
    check(g_words == 2 && n->node.approved == 1, "the same word again: told again, nothing changed");
    {   /* an answer's state: taken; one read before it and arriving after it: not */
        static const char *const st[] = {
            "{\"lid\":\"AwMDAwMDAwMDAwMDAwMDAw\",\"gen\":1,\"kgen\":1,\"pseq\":4,\"tv\":2,\"escrow\":{\"ver\":0}}",
            "{\"lid\":\"AwMDAwMDAwMDAwMDAwMDAw\",\"gen\":1,\"kgen\":1,\"pseq\":3,\"tv\":2,\"escrow\":{\"ver\":0}}",
            "{\"lid\":\"AwMDAwMDAwMDAwMDAwMDAw\",\"gen\":1,\"kgen\":1,\"pseq\":4,\"tv\":1,\"escrow\":{\"ver\":0}}",
            "{\"lid\":\"AwMDAwMDAwMDAwMDAwMDAw\",\"gen\":1,\"kgen\":1,\"pseq\":4,\"tv\":3,\"escrow\":{\"ver\":0}}",
            "{\"lid\":\"BAQEBAQEBAQEBAQEBAQEBA\",\"gen\":1,\"kgen\":1,\"pseq\":1,\"tv\":0,\"escrow\":{\"ver\":0}}",
            "{\"account_id\":\"1002\",\"lid\":\"BAQEBAQEBAQEBAQEBAQEBA\",\"gen\":9,\"kgen\":1}",
        };
        npf_json j;
        int r[6], i;
        uint64_t pseq[6], tv[6];
        n->node.online = 1;
        g_words = 0;
        for (i = 0; i < 6; i++) {
            r[i] = npf_json_parse_big(&j, st[i], strlen(st[i])) == 0 ? npf_account_session_take(n, &j, 0) : -9;
            npf_json_free(&j);
            pseq[i] = npf_account_session(n)->pseq;
            tv[i] = npf_account_session(n)->tv;
        }
        n->node.online = 0;
        check(r[0] == 0 && pseq[0] == 4 && tv[0] == 2, "npf_account_session_take: an answer's state is the platform's word");
        check(r[1] == 0 && pseq[1] == 4 && r[2] == 0 && tv[2] == 2,
              "a state read before the one held (an older sequence number of the primary, an older version of the "
              "approved terminals): not taken, the word held stands");
        check(r[3] == 0 && tv[3] == 3, "a newer one: taken");
        check(r[4] == 0 && pseq[4] == 1 && tv[4] == 0, "another login's: taken as it is");
        check(r[5] == -1 && g_words == 3, "another account's: -1; the module's hook ran for each word taken, not for the others");
        said(n, 1001, 3, 1001);
    }
    c = cred_of(1001, 0x11);
    c.tcert[5] = 0x77;
    check(npf_account_cred_set(n, &c) == 0 && n->node.acct_tcert[5] == 0x77 && n->node.approved == 1,
          "a tcert signed again: the one its calls carry from now on");
    check(npf_account_cred_set(n, NULL) == 0 && n->node.approved == 0 && !n->node.acct_keyed
              && status_has(n, "\"approved\":false") && n->callee->owner_kgen == 0,
          "no credential: not approved, the device side holds no owner's key");
    check(npf_account_cred_set(n, &c) == 0 && n->node.approved == 1 && n->callee->owner_kgen == 1, "(back)");

    /* ---- the platform ends the session ---- */
    said(n, 0, 0, 1001);
    check(npf_account_local(n) == 1001 && g_local == 1001 && n->node.approved == 0 && npf_user_approved(n) == -1
              && n->login->has_cred && n->callee->owner_kgen == 1 && npf_user_locked(n),
          "a session the platform ended: still logged in here (locked), the credential and the owner's key stay");
    said(n, 1001, 4, 1001);
    check(n->node.approved == 1 && n->login->lid[0] == 4, "the same account logs in again: approved at once");

    /* ---- another account's login ---- */
    g_words = 0;
    said(n, 2002, 5, 2002);
    check(g_words == 1 && g_local == 2002 && npf_account_local(n) == 2002 && !n->login->has_cred && n->node.approved == 0,
          "another account's login: logged in here now, the credential of the one before is gone before the module hears");
    c = cred_of(1001, 0x11);
    check(npf_account_cred_set(n, &c) == 0 && n->node.approved == 0, "a credential of another account than the session's: not approved");
    c = cred_of(2002, 0x21);
    check(npf_account_cred_set(n, &c) == 0 && n->node.approved == 1 && n->node.acct_apk[0] == 0x21, "its own: approved");

    /* ---- npf_save, npf_node_get: the module's file ---- */
    g_unsaved = 1;
    check(npf_node_get(n, &info) == NPF_OK && info.unsaved && g_saves == 0, "the module's file unsaved: npf_node_get says so, writes nothing");
    check(npf_save(n) == NPF_OK && g_saves == 1 && npf_node_get(n, &info) == NPF_OK && !info.unsaved,
          "npf_save has the module write it");

    /* ---- a logout whose state cannot be written ---- */
    g_words = 0;
    n->login->fail_save = 1;
    check(npf_account_logout(n, on_reply, NULL) == NPF_EKEEP && npf_account_local(n) == 2002 && n->login->has_cred
              && n->node.approved == 1 && g_words == 0 && n->lc.account == 2002 && g_replies == 0
              && n->login->logout_account == 900,
          "login.json not written: NPF_EKEEP, still logged in, nothing told, nothing wiped");
    npf_save(n);

    /* ---- a logout (offline) ---- */
    check(npf_account_logout(n, on_reply, NULL) == NPF_OK && g_words == 1 && g_local == 0 && npf_account_local(n) == 0
              && !n->login->has_cred && n->node.approved == 0 && n->lc.account == 0,
          "logged out: the module hears with nobody logged in here, the credential and the account's data gone");
    check(n->login->logout_account == 2002 && n->login->logout_lid[0] == 5 && n->node.logout_account == 2002,
          "the logout to settle: this login's (the next login carries it)");
    file_text(dir, "login.json", text, sizeof text);
    check(strstr(text, "\"account\":null") && strstr(text, "\"logout\":{\"account\":\"2002\"") && !strstr(text, "\"lid\":\"BQUF\""),
          "login.json: nobody, the logout");
    npf_loop_once(n->loop, 50);
    check(g_replies == 1 && g_ok == 1 && strstr(g_reply, "\"later\":true"), "answered ok on a later turn (the platform hears at the next login)");

    /* ---- the requests that log in ---- */
    n->node.online = 1;
    n->node.acct_ver = 3;
    check(npf_account_login(n, "account_login", "[1]", on_reply, NULL) == NPF_EINVAL && n->node.login_asked == 0,
          "npf_account_login: data that is no object: NPF_EINVAL, nothing sent");
    n->node.acct_ver = 2;
    check(npf_account_login(n, "account_login", "{\"login\":\"a\"}", on_reply, NULL) == NPF_EUNAVAIL
              && n->node.login_asked == 0 && status_has(n, "\"platform_mismatch\":true"),
          "a platform before acct 3: not logged in (platform_mismatch), nothing sent");
    n->node.online = 0;
    check(npf_account_login(n, "account_login", "{\"login\":\"a\"}", on_reply, NULL) == NPF_ESTATE, "offline: NPF_ESTATE");
    npf_destroy(n);

    /* ---- the next start reads login.json ---- */
    put_file(dir, "terminal.json", "{\"account\":\"1001\",\"lid\":\"AQEBAQEBAQEBAQEBAQEBAQ\"}\n");
    if (!(n = make(dir, err, sizeof err)) || !n->login) {
        printf("     (%s)\n", err);
        check(0, "an instance again");
        return 1;
    }
    check(npf_account_local(n) == 0 && !n->login->has_lid && n->login->logout_account == 2002,
          "the next start: login.json's word (nobody, the logout to settle), terminal.json not read again");
    npf_destroy(n);
    rm_dir(dir);
    printf("%s\n", fails ? "FAILED" : "ok");
    return fails != 0;
}
