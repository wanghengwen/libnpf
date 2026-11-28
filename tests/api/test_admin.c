/* The owner's and the admins' requests on a node (security.md D25,
 * device-account.md 2.7, src/api/admin.c), the authorization matrix on an
 * instance with a number, not started. Who may is the role of the session's
 * account on the node's list, however the session was admitted (a grant, a
 * pairing with the account's identity): the owner and an admin may, a
 * member gets its role only and is refused the rest, a hosted client's and
 * a direct session are refused, a configured peer's key counts only while
 * machine_peers is on; remote_admin members refuses resources, off
 * everything; paging (100 a page), the share codes listed without their
 * secrets; rows by their numbers: the owner removes an admin or a member,
 * an admin a member or itself, nobody a configured peer; unknown rows,
 * names and locators are not_found, a resource of npf.conf cannot be
 * replaced or removed, a bad resource says why; a share code needs the
 * platform (offline), which says whether it needs an owner (no_owner: a
 * model device's does not), its uses and ttl bounded, and the code made
 * later goes only to the session of the admin that asked; there are no role
 * changes; each request is logged with the caller's fingerprint, at most 30
 * lines a minute.
 * The node's peers (remote-peers.md): listed with their forwards and who
 * added them; a device paired before is added without a share code, one
 * already a peer is existing, any other needs a share code (a password is
 * refused), at most 8 added remotely; a -L only to a service the peer
 * published, on loopback or every address, ports from 1024, at most 8 a
 * peer, the adder kept in local.json; remote admins remove only what remote
 * admins added; members, hosted clients and remote_admin members are
 * refused. A member asking for an admins-only app resource: forbidden. */
#define _DEFAULT_SOURCE                     /* mkdtemp */
#include <stdlib.h>

#include "api_test.h"
#include "api_internal.h"
#include "call_internal.h"
#include "msgs.h"
#include "peers_internal.h"

/* the accounts of the list below */
enum { OWNER = 77, ADMIN = 1000, ADMIN2 = 1001, ADMIN3 = 1002, MEMBER = 1003, STRANGER = 555 };

/* the key of account's terminal (below 50: a machine's own, of no account) */
static void key_of(uint64_t account, uint8_t k[32])
{
    memset(k, 0, 32);
    npf_le64(k, account + 1);
    k[31] = 0x40;
}

/* account's key (device-account.md 0.3: generation 1), its public half in base64 */
static void akey(uint64_t account, npf_identity *id)
{
    uint8_t s[32] = {0xa5};
    npf_le64(s + 1, account);
    npf_identity_from_seed(id, s);
}

static const char *apk64(uint64_t account)
{
    static char b[2][NPF_B64_LEN(32) + 1];
    static int i;
    npf_identity id;
    char *o = b[i++ & 1];
    akey(account, &id);
    o[npf_b64url_encode(id.sign_pub, 32, o)] = 0;
    return o;
}

static int hosted;                          /* the next sessions: a hosted client's */
static const npf_callee *src_d;             /* the callee whose admission the sessions had */

/* a session admitted by auth for account (0: by its key alone, who's), its
 * source as its admission fixed it (the owner, the account's row) */
static void session(npf_call *c, int auth, uint64_t who)
{
    const npf_paired *p;
    memset(c, 0, sizeof *c);
    c->auth = auth;
    c->st = CS_UP;
    c->hosted_grant = hosted;
    key_of(who, c->peer_pub);
    if (who >= 50)
        npf_call_account_set(c, who, (uint32_t)time(NULL));
    if (who >= 50 && src_d && who == src_d->owner)
        npf_call_source_set(c, NPF_SRC_OWNER, 0);
    else if (who >= 50 && src_d && (p = npf_callee_account_row(src_d, who)))
        npf_call_source_set(c, NPF_SRC_ROW, p->id);
    snprintf(c->call_id_s, sizeof c->call_id_s, "call-%llu", (unsigned long long)who);
}

/* the request {type, data} from such a session: its error ("" done) and
 * the reply's data in out */
static const char *req(npf_t *n, int auth, uint64_t who, const char *type, const char *data, char *out, size_t cap)
{
    static npf_jtok tok[256];
    static char err[32];
    static npf_call c;
    char msg[512];
    npf_json j;
    npf_env e;
    npf_out o = {0};
    const char *r;
    session(&c, auth, who);
    snprintf(msg, sizeof msg, "{\"v\":1,\"type\":\"%s\",\"id\":\"r1\",\"data\":%s}", type, data);
    if (npf_json_parse(&j, msg, strlen(msg), tok, 256) < 0 || node_env(&j, &e) < 0)
        return "unparsed";
    r = npf_admin_do(n, &c, &e, &o);
    npf_out_jend(&o);
    snprintf(out, cap, "%s", o.p ? o.p : "");
    npf_out_free(&o);
    snprintf(err, sizeof err, "%s", r ? r : "");
    return err;
}
#define G NPF_AUTH_GRANT

static int ok(const char *e) { return e[0] == 0; }

static void svc_request_any(void *user, uint32_t session, uint32_t service, const char *res, const char *svc,
                            const char *proto, const char *can, const char *body)
{
    (void)user, (void)session, (void)service, (void)res, (void)svc, (void)proto, (void)can, (void)body;
}
static int is(const char *e, const char *want) { return strcmp(e, want) == 0; }

/* the platform's intermediate into the node (as a login gives it) and the
 * identity it signs for account's terminal key (device-account.md 11.1) */
static npf_identity iss;

static void issuer(npf_node *node)
{
    uint8_t seed[32] = {9}, *c = node->cert;
    npf_identity_from_seed(&iss, seed);
    memset(c, 0, 164);
    c[0] = 1, c[1] = NPF_CERT_INTERMEDIATE;
    npf_le32(c + 26, 0xffffffffu);
    c[30] = 4;
    c[32] = 5, c[33] = 2, c[34] = (uint8_t)NPF_PERM_GRANT, c[35] = (uint8_t)(NPF_PERM_GRANT >> 8);
    memcpy(c + 36, iss.sign_pub, 32);
    node->cert_len = 164;
}

/* why the session ended (the node's hook, while its account key goes in) */
static char why_end[32];
static void why_ended(npf_node *nn, npf_call *c, int state, const char *why, void *arg)
{
    (void)nn, (void)c, (void)arg;
    if (state == NPF_CALL_CLOSED)
        snprintf(why_end, sizeof why_end, "%s", why ? why : "");
}

/* account pairs in the session c with the password (code NULL) or a share
 * code's secret, showing its identity (0: a key with none), then, when the
 * session waits for it, its account key (device-account.md 0.5): the
 * callee's answer (NULL: paired) */
static const char *pair(npf_t *n, npf_call *c, uint64_t account, const char *code)
{
    static npf_jtok tok[32];
    uint8_t g[NPF_GRANT_MAX], k[32], t[NPF_ACCT_CRED_LEN];
    uint32_t at = (uint32_t)time(NULL);
    size_t p = 100;
    char ts[NPF_B64_LEN(NPF_ACCT_CRED_LEN) + 1], msg[400];
    npf_acct_cred tc = {.account = account, .gen = 1, .kgen = 1};
    npf_node_hooks old;
    npf_identity a;
    npf_json j;
    const char *r;
    key_of(account, k);
    session(c, NPF_AUTH_PAKE, 0);
    c->st = CS_HALF;                        /* (not up: no timer of its own armed in this test's memory) */
    c->n = &n->node;
    memcpy(c->peer_pub, k, 32);
    akey(account, &a);
    memset(g, 0, sizeof g);
    g[0] = 2, g[1] = NPF_GRANT_IDENT;
    npf_le64(g + 2, 123456789);
    memcpy(g + 10, k, 32);
    npf_le64(g + 42, account);
    npf_le32(g + 50, 1);
    npf_le32(g + 54, 1);
    memcpy(g + 58, a.sign_pub, 32);
    npf_le32(g + 90, at);
    npf_le32(g + 94, at + 600);
    npf_le32(g + p, (uint32_t)npf_fp(iss.sign_pub));
    p += 4;
    npf_sign2(g + p, iss.sign_sk, "npf-grant-ident-v1", 18, g, p);
    r = n->callee->ops.paired(&n->node, c, k, code, account ? g : NULL, account ? p + 64 : 0, n->callee);
    if (r || !npf_call_pending(c))
        return r;
    memcpy(tc.key, k, 32);
    npf_acct_cred_sign(t, NPF_TCERT, &tc, a.sign_sk);
    ts[npf_b64url_encode(t, sizeof t, ts)] = 0;
    snprintf(msg, sizeof msg, "{\"v\":1,\"type\":\"account_key\",\"id\":\"k1\",\"data\":{\"apk\":\"%s\",\"tcert\":\"%s\"}}",
             apk64(account), ts);
    if (npf_json_parse(&j, msg, strlen(msg), tok, 32) < 0)
        return "unparsed";
    c->t_free = (npf_timer *)(void *)c;     /* (an end frees nothing of this test's memory) */
    old = n->node.hooks;
    n->node.hooks.on_call_state = why_ended;
    why_end[0] = 0;
    npf_callee_control(&n->node, c, &j, n->callee);
    n->node.hooks = old;
    c->t_free = NULL;
    free(c->own);
    c->own = NULL;
    npf_call_seen_set(c, NULL);
    if (c->pend && c->pend_free)
        c->pend_free(c->pend);
    c->pend = NULL;
    if (c->st == CS_CLOSED)
        return why_end;
    c->st = CS_UP;
    return NULL;
}

static npf_paired *row_of(npf_callee *d, uint64_t account)
{
    int i;
    for (i = 0; i < d->npaired; i++)
        if (d->paired[i].account == account)
            return &d->paired[i];
    return NULL;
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

/* the id after "id": in a reply */
static long id_in(const char *s)
{
    const char *p = strstr(s, "\"id\":");
    return p ? atol(p + 5) : 0;
}

static int count(const char *s, const char *sub)
{
    int k = 0;
    for (; (s = strstr(s, sub)); s++)
        k++;
    return k;
}

int main(void)
{
    char dir[] = "/tmp/npf-admin-XXXXXX", err[300] = "", out[16384], sec[NPF_SHARE_SECRET];
    npf_out st = {0};
    npf_t *n;
    int i;
    if (!mkdtemp(dir)) {
        check(0, "a directory");
        return 1;
    }
    put_file(dir, "npf.conf", "root = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\nserver = wss://127.0.0.1:1/v1/ws\n"
                              "server_pub = nvwgWTOBpFl_zXsDesOy2N9KGi56wOLQRngcgZkD_xM\n"
                              "resource = reverse 25200-25210 rev | fixed\n");
    put_file(dir, "node.json", "{\"number\":\"123456789\",\"password\":\"ABCD-EFGH\"}\n");
    /* the list: rows 1..3 the admins 1000..1002, rows 4..150 the members 1003..1149, row 151 a configured
     * peer (by key, an admin); account 77 the owner; a share code */
    npf_share_parse("K7Q2-ABCD-EFGH", NULL, sec);
    npf_out_printf(&st, "{\"password\":\"pw-123456\",\"owner\":\"77\",\"owner_gen\":1,\"owner_kgen\":1,"
                        "\"owner_apk\":\"%s\",\"row_seq\":151,\"paired\":[", apk64(OWNER));
    for (i = 0; i < 150; i++)
        npf_out_printf(&st, "{\"id\":%d,\"account\":\"%d\",\"gen\":1,\"added\":%d,\"role\":\"%s\",\"kgen\":1,\"apk\":\"%s\"},",
                       i + 1, 1000 + i, 1000 + i, i < 3 ? "admin" : "member", apk64(1000 + (uint64_t)i));
    {
        uint8_t k[32];
        char b[NPF_B64_LEN(32)];
        key_of(7, k);
        b[npf_b64url_encode(k, 32, b)] = 0;
        npf_out_printf(&st, "{\"id\":151,\"pub\":\"%s\",\"machine\":true,\"added\":1150,\"role\":\"admin\"}", b);
    }
    npf_out_printf(&st, "],\"shares\":[{\"id\":\"K7Q2\",\"secret\":\"%s\",\"uses\":3,\"expires\":%lld}]}", sec,
                   (long long)time(NULL) + 3600);
    put_file(dir, "state.json", st.p);
    npf_out_free(&st);
    /* local.json: number(0) a saved peer with a service and a forward of its own, number(1) paired before only */
    {
        uint8_t k[32];
        char b[NPF_B64_LEN(32)], lj[1200];
        key_of(7, k);
        b[npf_b64url_encode(k, 32, b)] = 0;
        snprintf(lj, sizeof lj, "{\"devices\": {\"%llu\": {\"save\": true, \"key\": \"%s\", \"forwards\": [{\"kind\": "
                 "\"local\", \"proto\": \"tcp\", \"listen\": \"127.0.0.1\", \"port\": 25301, \"host\": \"127.0.0.1\", "
                 "\"hostport\": 22}], \"resources\": [{\"name\": \"web\", \"type\": \"tcp\", \"svc\": \"http\", "
                 "\"target\": \"127.0.0.1:8080\"}]}, \"%llu\": {\"key\": \"%s\"}}}\n",
                 (unsigned long long)number(0), b, (unsigned long long)number(1), b);
        put_file(dir, "local.json", lj);
    }
    if (!(n = instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err)) || !n->callee) {
        printf("     (%s)\n", err);
        check(0, "a node with a number");
        rm_dir(dir);
        return 1;
    }
    src_d = n->callee;

    issuer(&n->node);

    /* who may: the owner's and an admin's sessions; a member its role only */
    check(ok(req(n, G, ADMIN, "admin_get", "{}", out, sizeof out)) && strstr(out, "{\"role\":\"admin\",\"owner\":\"77\",")
              && strstr(out, "\"total\":151") && count(out, "\"account\":") == 100 && count(out, "\"self\":true") == 1
              && count(out, "\"role\":\"admin\"") == 4
              && strstr(out, "{\"id\":1,\"account\":\"1000\",\"since\":1000,\"role\":\"admin\",\"self\":true,\"removable\":true}")
              && strstr(out, "{\"id\":2,\"account\":\"1001\",\"since\":1001,\"role\":\"admin\",\"self\":false,\"removable\":false}")
              && strstr(out, "{\"id\":4,\"account\":\"1003\",\"since\":1003,\"role\":\"member\",\"self\":false,\"removable\":true}")
              && !strstr(out, "\"key\":"),
          "an admin's grant session: admin_get lists a page of 100 rows by account, their numbers and roles, itself "
          "once, and which it may remove (the members and itself, not another admin)");
    check(strstr(out, "\"shares\":[{\"locator\":\"K7Q2\",\"uses\":3,\"expires\":") && !strstr(out, sec) && !strstr(out, "ABCD"),
          "and the share codes: locator, uses, expiry, never the secret");
    check(ok(req(n, G, ADMIN, "admin_get", "{\"offset\":100}", out, sizeof out)) && strstr(out, "\"total\":151")
              && !strstr(out, "\"self\":true") && strstr(out, "\"since\":1149") && count(out, "\"account\":") == 50
              && count(out, "\"key\":\"") == 1 && strstr(out, "\"since\":1150,\"role\":\"admin\",\"self\":false,\"removable\":false}"),
          "offset 100: the rest (50), and the configured peer by its key, removed by nobody in a session");
    check(is(req(n, G, ADMIN, "admin_get", "{\"offset\":300}", out, sizeof out), "bad_request"),
          "an offset out of range: bad_request");
    check(ok(req(n, NPF_AUTH_PAKE, ADMIN, "admin_get", "{}", out, sizeof out)) && strstr(out, "{\"role\":\"admin\","),
          "an admin's pairing session (with its identity) may too");
    check(ok(req(n, G, OWNER, "admin_get", "{}", out, sizeof out)) && strstr(out, "{\"role\":\"owner\",\"owner\":\"77\",")
              && !strstr(out, "\"self\":true") && count(out, "\"removable\":true") == 100 && strstr(out, "\"bindable\":false"),
          "the owner's session: role owner, no row of its own, it may remove every person");
    check(ok(req(n, G, MEMBER, "admin_get", "{}", out, sizeof out)) && is(out, "{\"role\":\"member\"}"),
          "a member: its role only, no rows, no codes");
    check(is(req(n, G, MEMBER, "admin_unpair", "{\"id\":5}", out, sizeof out), "forbidden")
              && is(req(n, G, MEMBER, "admin_share_new", "{}", out, sizeof out), "forbidden")
              && is(req(n, G, MEMBER, "admin_share_del", "{\"locator\":\"K7Q2\"}", out, sizeof out), "forbidden")
              && is(req(n, G, MEMBER, "admin_res_del", "{\"name\":\"x\"}", out, sizeof out), "forbidden")
              && is(req(n, G, STRANGER, "admin_unpair", "{\"id\":5}", out, sizeof out), "forbidden")
              && n->callee->npaired == 151 && n->callee->nshares == 1,
          "a member's unpair, share codes, resources, and an account not on the list: forbidden, nothing changed");
    hosted = 1;
    check(is(req(n, G, OWNER, "admin_get", "{}", out, sizeof out), "forbidden")
              && is(req(n, G, OWNER, "admin_unpair", "{\"id\":5}", out, sizeof out), "forbidden"),
          "a hosted client's session (the owner's account): forbidden");
    hosted = 0;
    check(is(req(n, NPF_AUTH_DIRECT, ADMIN, "admin_get", "{}", out, sizeof out), "forbidden"), "a direct session: forbidden");
    /* a configured peer's key (row 151, an admin): only while machine_peers is on */
    check(ok(req(n, NPF_AUTH_IK, 7, "admin_get", "{}", out, sizeof out)) && is(out, "{\"role\":\"member\"}")
              && is(req(n, NPF_AUTH_IK, 7, "admin_unpair", "{\"id\":5}", out, sizeof out), "forbidden"),
          "machine_peers off: the key of an admin's row by key administers nothing");
    n->callee->machine_peers = 1;
    check(ok(req(n, NPF_AUTH_IK, 7, "admin_get", "{\"offset\":100}", out, sizeof out)) && strstr(out, "{\"role\":\"admin\",")
              && count(out, "\"self\":true") == 1
              && is(req(n, NPF_AUTH_IK, 8, "admin_unpair", "{\"id\":5}", out, sizeof out), "forbidden"),
          "machine_peers on: it does (its own row); a key with no row does not");
    n->callee->machine_peers = 0;
    check(is(req(n, G, ADMIN, "admin_set", "{\"id\":5}", out, sizeof out), "unsupported_type")
              && is(req(n, G, ADMIN, "admin_transfer", "{\"id\":5}", out, sizeof out), "unsupported_type")
              && is(req(n, G, ADMIN, "admin_unpair", "{\"id\":\"5\"}", out, sizeof out), "bad_request")
              && is(req(n, G, ADMIN, "admin_unpair", "{\"key\":\"AAAA\"}", out, sizeof out), "bad_request")
              && is(req(n, G, ADMIN, "admin_unpair", "{}", out, sizeof out), "bad_request"),
          "no role changes (admin_set, admin_transfer unknown); a row is named by its number only");

    /* unpair (device-account.md 2.7) */
    check(is(req(n, G, ADMIN, "admin_unpair", "{\"id\":2}", out, sizeof out), "forbidden") && strstr(out, "only the owner")
              && n->callee->npaired == 151, "an admin removing another admin: forbidden, the message says who may");
    check(ok(req(n, G, ADMIN2, "admin_unpair", "{\"id\":2}", out, sizeof out)) && n->callee->npaired == 150
              && !row_of(n->callee, ADMIN2), "an admin removes itself");
    check(is(req(n, G, ADMIN2, "admin_get", "{}", out, sizeof out), "forbidden"),
          "and administers nothing from then on (nobody: its session's row is gone)");
    check(ok(req(n, G, OWNER, "admin_unpair", "{\"id\":3}", out, sizeof out)) && n->callee->npaired == 149
              && !row_of(n->callee, ADMIN3), "the owner removes an admin");
    check(is(req(n, G, ADMIN, "admin_unpair", "{\"id\":151}", out, sizeof out), "forbidden") && strstr(out, "configured peer")
              && is(req(n, G, OWNER, "admin_unpair", "{\"id\":151}", out, sizeof out), "forbidden") && n->callee->npaired == 149,
          "a configured peer: removed by no session, the owner's neither (on the device itself)");
    check(is(req(n, G, ADMIN, "admin_unpair", "{\"id\":999}", out, sizeof out), "not_found")
              && is(req(n, G, ADMIN, "admin_unpair", "{\"id\":2}", out, sizeof out), "not_found"),
          "no such row, a row removed already: not_found");
    check(ok(req(n, G, ADMIN, "admin_unpair", "{\"id\":150}", out, sizeof out)) && n->callee->npaired == 148
              && !row_of(n->callee, 1149), "an admin removes a member");

    /* resources: as the local command; npf.conf's fixed */
    check(ok(req(n, G, ADMIN, "admin_res_put",
                 "{\"resource\":{\"name\":\"web\",\"type\":\"tcp\",\"svc\":\"http\",\"target\":\"127.0.0.1:8080\"}}", out,
                 sizeof out)) && n->nres == 2 && strcmp(n->res[1].name, "web") == 0 && n->res[1].persist,
          "admin_res_put publishes (saved, as the command line's)");
    check(is(req(n, G, ADMIN, "admin_res_put", "{\"resource\":{\"name\":\"rev\",\"type\":\"tcp\",\"target\":"
                                                     "\"127.0.0.1:1\"}}", out, sizeof out), "forbidden")
              && strstr(out, "fixed"), "a fixed resource cannot be replaced: forbidden, the message says why");
    check(is(req(n, G, ADMIN, "admin_res_put", "{\"resource\":{\"name\":\"x\",\"type\":\"tcp\",\"target\":"
                                                     "\"*\"}}", out, sizeof out), "bad_request")
              && strstr(out, "\"message\":") && n->nres == 2, "a bad resource: bad_request with the reason, nothing published");
    check(is(req(n, G, ADMIN, "admin_res_del", "{\"name\":\"rev\"}", out, sizeof out), "forbidden")
              && is(req(n, G, ADMIN, "admin_res_del", "{\"name\":\"none\"}", out, sizeof out), "not_found")
              && n->nres == 2, "a fixed resource cannot be removed (forbidden), an unknown one is not_found");

    /* share codes */
    check(is(req(n, G, ADMIN, "admin_share_new", "{\"uses\":2,\"ttl_s\":3600}", out, sizeof out), "offline")
              && n->callee->nshares == 1, "admin_share_new offline: the platform gives the locator");
    check(is(req(n, G, ADMIN, "admin_share_new", "{\"uses\":101}", out, sizeof out), "bad_request")
              && is(req(n, G, ADMIN, "admin_share_new", "{\"ttl_s\":2592001}", out, sizeof out), "bad_request")
              && is(req(n, G, ADMIN, "admin_share_new", "{\"uses\":0}", out, sizeof out), "bad_request"),
          "uses over 100 or 0, a ttl over 30 days: bad_request");
    check(is(req(n, G, ADMIN, "admin_share_del", "{\"locator\":\"ZZZZ\"}", out, sizeof out), "not_found")
              && ok(req(n, G, ADMIN, "admin_share_del", "{\"locator\":\"K7Q2\"}", out, sizeof out))
              && n->callee->nshares == 0, "admin_share_del: revoked; an unknown locator not_found");

    /* scopes (security.md 8.6): a member's row set and listed; what a
     * session may use (npf_res_access); share codes of a scope, temp, a
     * member ttl: a member's joined (the later expiry), a session's own */
    {
        static const char *caps[] = {"view", "control"}, *proto[] = {"rustdesk/1"}, *view[] = {"view"};
        npf_scope_item di = {"desk", view, 1}, wi = {"web", NULL, 0};
        npf_call *c = calloc(1, sizeof *c);
        npf_callee *d = n->callee;
        npf_resource rs;
        npf_res r;
        npf_scope *sc;
        char rq[400], s2[NPF_SHARE_SECRET], s7[NPF_SHARE_SECRET];
        int64_t now = (int64_t)time(NULL);
        uint32_t rid;
        int np, rc;
        npf_resource_init(&rs);
        rs.type = NPF_RES_APP, rs.name = "desk", rs.svc = "rustdesk", rs.proto = proto, rs.nproto = 1;
        rs.caps = caps, rs.ncaps = 2;
        rc = npf_resource_put(n, &rs, err, sizeof err);
        npf_resource_init(&rs);
        rs.type = NPF_RES_TCP, rs.name = "adm", rs.service.host = "127.0.0.1", rs.service.port = 22;
        rs.access = NPF_ACCESS_ADMIN;
        check(rc == NPF_OK && npf_resource_put(n, &rs, err, sizeof err) == NPF_OK, "an app and an admin-only resource");
        /* row 6: the member 1005 */
        snprintf(rq, sizeof rq, "{\"id\":6,\"resources\":[\"web\",{\"res\":\"desk\",\"can\":[\"view\"]}],\"until\":%lld}",
                 (long long)now + 86400);
        check(ok(req(n, G, ADMIN, "admin_member_set", rq, out, sizeof out))
                  && ok(req(n, G, ADMIN, "admin_get", "{}", out, sizeof out))
                  && strstr(out, "\"resources\":[\"web\",{\"res\":\"desk\",\"can\":[\"view\"]}]")
                  && count(out, "\"until\":") == 1,
              "admin_member_set: a member's scope and expiry by its row, listed by admin_get");
        check(ok(req(n, G, ADMIN, "admin_label", "{\"id\":6,\"label\":\"Bob's phone\"}", out, sizeof out))
                  && ok(req(n, G, ADMIN, "admin_get", "{}", out, sizeof out)) && strstr(out, "\"label\":\"Bob's phone\"")
                  && ok(req(n, G, ADMIN, "admin_label", "{\"id\":1,\"label\":\"me\"}", out, sizeof out))
                  && is(req(n, G, ADMIN, "admin_label", "{\"id\":999,\"label\":\"x\"}", out, sizeof out), "not_found"),
              "admin_label: a row's name (an admin's too); no such row: not_found");
        rc = is(req(n, G, ADMIN, "admin_member_set", "{\"id\":6,\"resources\":[]}", out, sizeof out), "bad_request");
        rc = rc && is(req(n, G, ADMIN, "admin_member_set", "{\"id\":6,\"resources\":[\"adm\"]}", out, sizeof out), "bad_request")
             && strstr(out, "admins");
        rc = rc && is(req(n, G, ADMIN, "admin_member_set", "{\"id\":6,\"resources\":[{\"res\":\"web\",\"can\":[\"view\"]}]}", out,
                          sizeof out), "bad_request");
        snprintf(rq, sizeof rq, "{\"id\":6,\"until\":%lld}", (long long)now - 5);
        rc = rc && is(req(n, G, ADMIN, "admin_member_set", rq, out, sizeof out), "bad_request");
        snprintf(rq, sizeof rq, "{\"id\":6,\"until\":%lld}", (long long)now + 400 * 86400);
        rc = rc && is(req(n, G, ADMIN, "admin_member_set", rq, out, sizeof out), "bad_request");
        check(rc && is(req(n, G, ADMIN, "admin_member_set", "{\"id\":1,\"resources\":[\"web\"]}", out, sizeof out), "forbidden")
                  && is(req(n, G, OWNER, "admin_member_set", "{\"id\":1,\"resources\":[\"web\"]}", out, sizeof out), "forbidden")
                  && is(req(n, G, MEMBER, "admin_member_set", "{\"id\":6,\"resources\":[\"web\"]}", out, sizeof out), "forbidden")
                  && is(req(n, G, ADMIN, "admin_member_set", "{\"id\":999,\"resources\":[\"web\"]}", out, sizeof out), "not_found"),
              "never every resource ([]), an admin-only one, an app's can on tcp, a past or far expiry: bad_request; "
              "an admin's row (the owner asking too), a member asking: forbidden; no such row: not_found");

        /* the state cannot be written (state-commit.md): a request that
         * gives the member more is refused whole and says so, one that
         * takes is done and answers so */
        chmod(dir, 0500);
        if (access(dir, W_OK) == 0) {
            printf("SKIP admin requests with the state not written: the directory stays writable (root?)\n");
        } else {
            snprintf(rq, sizeof rq, "{\"id\":6,\"until\":%lld}", (long long)now + 2 * 86400);
            rc = is(req(n, G, ADMIN, "admin_member_set", rq, out, sizeof out), "internal_error")
                 && is(req(n, G, ADMIN, "admin_member_set", "{\"id\":6,\"resources\":[\"web\",\"desk\"]}", out, sizeof out),
                       "internal_error")
                 && is(req(n, G, ADMIN, "admin_label", "{\"id\":6,\"label\":\"Bob\"}", out, sizeof out), "internal_error");
            check(rc && !d->unsaved && ok(req(n, G, ADMIN, "admin_get", "{}", out, sizeof out))
                      && strstr(out, "\"resources\":[\"web\",{\"res\":\"desk\",\"can\":[\"view\"]}]")
                      && strstr(out, "\"label\":\"Bob's phone\"") && row_of(d, 1005)->until == now + 86400,
                  "the state not written: a later expiry, a scope with more, a label: internal_error, the row as it was");
            snprintf(rq, sizeof rq, "{\"id\":6,\"resources\":[\"web\"],\"until\":%lld}", (long long)now + 3600);
            check(ok(req(n, G, ADMIN, "admin_member_set", rq, out, sizeof out)) && d->unsaved && row_of(d, 1005)->scope->n == 1
                      && row_of(d, 1005)->until == now + 3600,
                  "... a scope with less and a sooner expiry: done (ok), in force, written later");
            d->shares[d->nshares] = (npf_share){.id = "D3L3", .uses = 5, .expires = now + 3600};
            snprintf(d->shares[d->nshares++].secret, NPF_SHARE_SECRET, "ABCDEFGH");
            np = d->npaired;
            check(ok(req(n, G, ADMIN, "admin_share_del", "{\"locator\":\"D3L3\"}", out, sizeof out)) && d->nshares == 0
                      && ok(req(n, G, ADMIN, "admin_unpair", "{\"id\":100}", out, sizeof out)) && d->npaired == np - 1
                      && d->unsaved, "... a share code revoked, a member removed: done (ok), in force");
            chmod(dir, 0700);
            check(npf_save(n) == NPF_OK && !d->unsaved, "writable again: npf_save writes them");
        }
        chmod(dir, 0700);
        snprintf(rq, sizeof rq, "{\"id\":6,\"resources\":[\"web\",{\"res\":\"desk\",\"can\":[\"view\"]}],\"until\":%lld}",
                 (long long)now + 86400);
        check(ok(req(n, G, ADMIN, "admin_member_set", rq, out, sizeof out)) && !d->unsaved, "(the member as it was again)");

        /* what each session may use */
        session(c, G, 1005);
        check(npf_res_access(n, c, "web", &r) == NPF_OK && !r.can && npf_res_access(n, c, "desk", &r) == NPF_OK && r.can
                  && r.ncaps == 1 && strcmp(r.caps[0], "view") == 0 && npf_res_access(n, c, "adm", NULL) == NPF_EUNAVAIL
                  && npf_res_access(n, c, "rev", NULL) == NPF_EUNAVAIL && npf_res_access(n, c, "none", NULL) == NPF_ENOENT,
              "a member: its scope (an app's can intersected with its caps), never an admin-only resource");
        session(c, G, OWNER);
        rc = npf_res_access(n, c, "adm", &r) == NPF_OK && npf_res_access(n, c, "desk", &r) == NPF_OK && r.ncaps == 2;
        session(c, G, ADMIN);
        check(rc && npf_res_access(n, c, "adm", NULL) == NPF_OK && npf_res_access(n, c, "desk", &r) == NPF_OK
                  && r.ncaps == 2, "the owner's and an admin's session: everything, every capability");
        {   /* the session's role, account and row (npf_session_get) */
            npf_session_info si;
            npf_sess one = {.id = 77, .call = c}, *was = n->sess;
            int ra, ro, rm, rh, nwas = n->nsess;
            n->sess = &one, n->nsess = 1;
            ra = npf_session_get(n, 77, &si) == NPF_OK && si.account == ADMIN && si.row == 1 ? si.role : -1;
            session(c, G, OWNER);
            ro = npf_session_get(n, 77, &si) == NPF_OK && si.account == OWNER && si.row == 0 ? si.role : -1;
            session(c, NPF_AUTH_PAKE, 1005);
            rm = npf_session_get(n, 77, &si) == NPF_OK && si.account == 1005 && si.row == 6 ? si.role : -1;
            session(c, G, OWNER);
            c->hosted_grant = 1;
            rh = npf_session_get(n, 77, &si) == NPF_OK ? si.role : -1;
            n->sess = was, n->nsess = nwas;
            check(ra == NPF_SESSION_ADMIN && ro == NPF_SESSION_OWNER && rm == NPF_SESSION_MEMBER && rh == 0,
                  "session role: an admin's, the owner's, a member's with its account and row; a hosted client's none");
        }
        session(c, G, 1006);
        check(npf_res_access(n, c, "rev", NULL) == NPF_OK && npf_res_access(n, c, "adm", NULL) == NPF_EUNAVAIL,
              "a member of no scope: every resource but the admin-only");
        snprintf(n->res[n->nres - 2].svc, sizeof r.svc, "camera");     /* desk */
        session(c, G, 1005);
        check(npf_res_access(n, c, "desk", NULL) == NPF_EUNAVAIL, "an app of another service type by that name: not in it");
        snprintf(n->res[n->nres - 2].svc, sizeof r.svc, "rustdesk");

        /* share codes of a scope */
        npf_share_parse("T3MP-ABCD-EFGH", NULL, s2);
        d->shares[d->nshares] = (npf_share){.id = "T3MP", .uses = 5, .expires = now + 3600, .temp = 1, .label = "visit"};
        memcpy(d->shares[d->nshares].secret, s2, sizeof s2);
        npf_scope_items(&di, 1, &sc, err, sizeof err);
        npf_scope_check(sc, n->res, n->nres, err, sizeof err);
        d->shares[d->nshares++].scope = sc;
        np = d->npaired;
        check(!pair(n, c, 2000, s2) && d->npaired == np && npf_call_temp(c) && npf_call_account(c) == 2000
                  && strcmp(npf_call_label(c), "visit") == 0 && d->shares[d->nshares - 1].uses == 4
                  && npf_res_access(n, c, "desk", &r) == NPF_OK && r.ncaps == 1 && npf_res_access(n, c, "web", NULL) == NPF_EUNAVAIL,
              "a temp code with an account's identity: no row, the session's own scope and label, a use gone");
        free(c->scope);
        npf_scope_items(&wi, 1, &sc, err, sizeof err);
        npf_scope_check(sc, n->res, n->nres, err, sizeof err);
        npf_callee_member_set(d, 6, sc, 1, -1, NULL);
        check(!pair(n, c, 1005, s2) && d->npaired == np && npf_call_temp(c) && d->shares[d->nshares - 1].uses == 3
                  && npf_res_access(n, c, "desk", &r) == NPF_OK && r.ncaps == 1 && npf_res_access(n, c, "web", NULL) == NPF_OK
                  && npf_res_access(n, c, "rev", NULL) == NPF_EUNAVAIL && row_of(d, 1005)->scope->n == 1,
              "a member by a temp code: this session its row's scope and the code's (its account key checked), its row as it was");
        free(c->scope);
        npf_share_parse("M1M1-ABCD-EFGH", NULL, s2);
        d->shares[d->nshares] = (npf_share){.id = "M1M1", .uses = 5, .expires = now + 3600, .label = "Ann"};
        memcpy(d->shares[d->nshares].secret, s2, sizeof s2);
        npf_scope_items(&(npf_scope_item){"rev", NULL, 0}, 1, &sc, err, sizeof err);
        npf_scope_check(sc, n->res, n->nres, err, sizeof err);
        d->shares[d->nshares++].scope = sc;
        check(!pair(n, c, 2001, s2) && d->npaired == np + 1 && row_of(d, 2001) && !row_of(d, 2001)->until
                  && row_of(d, 2001)->id > 151 && strcmp(row_of(d, 2001)->label, "Ann") == 0 && row_of(d, 2001)->scope
                  && row_of(d, 2001)->scope->n == 1, "a code of a scope: a member's row (a new number) of that scope, its label");
        npf_share_parse("M2M2-ABCD-EFGH", NULL, s2);
        d->shares[d->nshares] = (npf_share){.id = "M2M2", .uses = 5, .expires = now + 3600, .label = "Other"};
        memcpy(d->shares[d->nshares].secret, s2, sizeof s2);
        npf_scope_items(&wi, 1, &sc, err, sizeof err);
        npf_scope_check(sc, n->res, n->nres, err, sizeof err);
        d->shares[d->nshares++].scope = sc;
        check(!pair(n, c, 2001, s2) && d->npaired == np + 1 && row_of(d, 2001)->scope->n == 2
                  && strcmp(row_of(d, 2001)->label, "Ann") == 0, "another code of the same expiry: the scopes joined, the label kept");
        npf_share_parse("M4M4-ABCD-EFGH", NULL, s7);   /* 7 days, desk */
        d->shares[d->nshares] = (npf_share){.id = "M4M4", .uses = 9, .expires = now + 3600, .member_ttl = 7 * 86400};
        memcpy(d->shares[d->nshares].secret, s7, sizeof s7);
        npf_scope_items(&di, 1, &sc, err, sizeof err);
        npf_scope_check(sc, n->res, n->nres, err, sizeof err);
        d->shares[d->nshares++].scope = sc;
        rid = row_of(d, 2001)->id;
        check(!pair(n, c, 2001, s7) && row_of(d, 2001)->id == rid && row_of(d, 2001)->scope->n == 3
                  && !row_of(d, 2001)->until && strcmp(row_of(d, 2001)->label, "Ann") == 0 && d->shares[d->nshares - 1].uses == 8,
              "a member of no expiry with a 7-day code: the scopes joined, still no expiry, a use gone");
        check(!pair(n, c, 2003, s7) && row_of(d, 2003)->until >= now + 7 * 86400 && row_of(d, 2003)->scope->n == 1
                  && (rid = row_of(d, 2003)->id) && !pair(n, c, 2003, s2) && row_of(d, 2003)->id == rid
                  && !row_of(d, 2003)->until && row_of(d, 2003)->scope->n == 2,
              "a 7-day member with a code of no expiry: the scopes joined, no expiry");
        npf_share_parse("M3M3-ABCD-EFGH", NULL, s2);   /* 1 day, every resource */
        d->shares[d->nshares] = (npf_share){.id = "M3M3", .uses = 5, .expires = now + 3600, .member_ttl = 86400};
        memcpy(d->shares[d->nshares++].secret, s2, sizeof s2);
        check(!pair(n, c, 2002, s2) && d->npaired == np + 3 && row_of(d, 2002)->until >= now + 86400
                  && row_of(d, 2002)->until <= (int64_t)time(NULL) + 86400 && !row_of(d, 2002)->scope,
              "a member ttl: the row's expiry from the pairing; no scope: every resource");
        check(!pair(n, c, 2002, s7) && row_of(d, 2002)->until >= now + 7 * 86400 && !row_of(d, 2002)->scope
                  && !pair(n, c, 2002, s2) && row_of(d, 2002)->until >= now + 7 * 86400 && d->npaired == np + 3,
              "two expiries: the later one (a 7-day code after a day's; a day's again does not shorten it)");
        row_of(d, 2003)->until = now - 1;
        check(!pair(n, c, 2003, s7) && row_of(d, 2003)->id != rid && row_of(d, 2003)->until >= now + 7 * 86400
                  && row_of(d, 2003)->scope->n == 1 && d->npaired == np + 3,
              "an expired member with a code: a new row of the code's scope and expiry alone");
        check(is(pair(n, c, 0, s2), "need_account") && d->npaired == np + 3 && d->shares[d->nshares - 1].uses == 3,
              "a share code with no identity (machine_peers off): need_account, no use gone");
        row_of(d, 2002)->until = row_of(d, 2003)->until = now - 1;
        check(!pair(n, c, ADMIN, NULL) && d->npaired == np + 1 && row_of(d, ADMIN)->id == 1 && !row_of(d, 2002)
                  && !row_of(d, 2003),
              "an expired member: gone at the next pairing (an admin's, with the password: its row as it was)");
        free(c);
        while (d->nshares > 0)
            npf_callee_share_del(d, d->shares[0].id);
        npf_resource_remove(n, "desk");
        npf_resource_remove(n, "adm");
        npf_callee_unpair(d, row_of(d, 2001)->id);
        d->alog_at = d->alog_n = 0;          /* the log's test below starts a minute of its own */
    }

    /* the code made later goes to the admin's session that asked only: not
     * to another session with that call id (the platform names it) */
    {
        npf_call *c = calloc(1, sizeof *c), *was = n->node.calls;
        uint8_t k0[32], k1[32];
        key_of(ADMIN, k0), key_of(OWNER, k1);
#define AS(who) (session(c, G, (who)), snprintf(c->call_id_s, sizeof c->call_id_s, "call-1"), c->next = was, n->node.calls = c)
        AS(ADMIN);
        check(npf_admin_session_again(n, "call-1", k0) == c && !npf_admin_session_again(n, "call-2", k0),
              "the admin's session that asked: found again by its id");
        c->hosted_grant = 1;
        check(!npf_admin_session_again(n, "call-1", k0), "the id now a hosted client's session with that key: not that admin's");
        AS(OWNER);
        check(!npf_admin_session_again(n, "call-1", k0) && npf_admin_session_again(n, "call-1", k1) == c,
              "the id now the owner's session (another key): not the one that asked");
        AS(MEMBER);
        key_of(ADMIN, c->peer_pub);
        check(!npf_admin_session_again(n, "call-1", k0), "a member's with that key: never");
        AS(ADMIN);
        c->st = CS_CLOSED;
        check(!npf_admin_session_again(n, "call-1", k0), "ended: nobody");
#undef AS
        n->node.calls = was;
        free(c);
    }

    /* the log: a line a request, refused ones too, with the caller's
     * fingerprint; 30 a minute, the rest counted in the next minute's first */
    {
        static char lg[NPF_LOG_RING];
        char want[96];
        const char *p;
        uint8_t k3[32];
        key_of(1004, k3);
        n->callee->alog_at = 0;
        req(n, G, 1004, "admin_unpair", "{\"id\":149}", out, sizeof out);
        for (i = 0; i < 34; i++)
            req(n, G, ADMIN, "admin_get", "{}", out, sizeof out);
        npf_log_recent(lg, sizeof lg);
        snprintf(want, sizeof want, "admin %016llx: admin_unpair refused (not an admin)",
                 (unsigned long long)npf_fp(k3));
        check((p = strstr(lg, want)) && count(p, "(admin_get)") == 29,
              "the log: a member's refused request with its fingerprint; 30 lines a minute");
        n->callee->alog_at -= 60000;
        req(n, G, ADMIN, "admin_get", "{}", out, sizeof out);
        npf_log_recent(lg, sizeof lg);
        check(p && (p = strstr(lg, "admin: 5 more requests in that minute not logged")) && count(p, "(admin_get)") == 1,
              "the next minute: how many were not logged, then the lines again");
    }

    /* the node's peers and forwards */
    {
        static char lj_buf[65536];
        char rq[300], by[17], *lj;
        long a, b = 0, f = 0, local_f = 0;
        {
            uint8_t ka[32];
            key_of(ADMIN, ka);
            snprintf(by, sizeof by, "%016llx", (unsigned long long)npf_fp(ka));
        }
        check(is(req(n, G, MEMBER, "admin_peer_ls", "{}", out, sizeof out), "forbidden")
                  && is(req(n, G, STRANGER, "admin_peer_ls", "{}", out, sizeof out), "forbidden")
                  && is(req(n, NPF_AUTH_DIRECT, ADMIN, "admin_peer_ls", "{}", out, sizeof out), "forbidden")
                  && is(req(n, G, MEMBER, "admin_fwd_add", "{\"id\":1,\"target\":\"127.0.0.1:8080\"}", out,
                            sizeof out), "forbidden"),
              "the peers: the requests of a member, an account not on the list, a direct session: forbidden");
        check(ok(req(n, G, ADMIN, "admin_peer_ls", "{}", out, sizeof out)) && count(out, "\"saved\":") == 1
                  && strstr(out, "\"saved\":true,\"by\":\"\"") && strstr(out, "\"listen\":\"127.0.0.1:25301\"")
                  && (local_f = id_in(strstr(out, "\"forwards\":"))) > 0,
              "admin_peer_ls: the saved peer, added here, with its forward");
        a = id_in(out);
        snprintf(rq, sizeof rq, "{\"number\":%llu}", (unsigned long long)number(0));
        check(ok(req(n, G, ADMIN, "admin_peer_add", rq, out, sizeof out)) && id_in(out) == a
                  && strstr(out, "\"existing\":true"), "a peer already: its id, existing");
        snprintf(rq, sizeof rq, "{\"number\":%llu}", (unsigned long long)number(2));
        check(is(req(n, G, ADMIN, "admin_peer_add", rq, out, sizeof out), "need_share"),
              "not paired here, no share code: need_share");
        snprintf(rq, sizeof rq, "{\"number\":%llu,\"share\":\"ABCD-EFGH\"}", (unsigned long long)number(2));
        check(is(req(n, G, ADMIN, "admin_peer_add", rq, out, sizeof out), "bad_request")
                  && is(req(n, G, ADMIN, "admin_peer_add", "{\"number\":123456789,\"share\":\"K7Q2-ABCD-EFGH\"}",
                            out, sizeof out), "bad_request")
                  && is(req(n, G, ADMIN, "admin_peer_add", "{\"number\":123456780}", out, sizeof out), "bad_request"),
              "a password instead of a share code, this node, a bad number: bad_request");
        snprintf(rq, sizeof rq, "{\"number\":%llu,\"name\":\"nas2\"}", (unsigned long long)number(1));
        check(ok(req(n, G, ADMIN, "admin_peer_add", rq, out, sizeof out)) && strstr(out, "\"existing\":false")
                  && (b = id_in(out)) > 0 && npf_local_by_name(&n->lc, "nas2")
                  && strcmp(npf_local_by_name(&n->lc, "nas2")->by, by) == 0 && npf_local_by_name(&n->lc, "nas2")->save,
              "paired here before: added without a share code, saved, the adder's fingerprint kept");
        /* somebody is logged in on this node: a peer an admin adds remotely
         * with a share code is paired by the node's own key (machine to
         * machine, remote-peers.md 10) from its first call: the identity of
         * the account logged in is not asked of the platform for it, as it
         * is for a peer the person here adds */
        {
            npf_peer_opt po;
            npf_peer *rp, *lp;
            uint32_t lid = 0;
            uint64_t acc = n->node.account_id;
            int started = n->started, online = n->node.online, approved = n->node.approved, rc, lrc;
            char t[24];
            n->started = 1, n->node.online = 1, n->node.account_id = 4242, n->node.approved = 1;
            snprintf(t, sizeof t, "%llu", (unsigned long long)number(2));
            snprintf(rq, sizeof rq, "{\"number\":%s,\"share\":\"K7Q2-ABCD-EFGH\"}", t);
            rc = ok(req(n, G, ADMIN, "admin_peer_add", rq, out, sizeof out));
            rp = npf_peers_find(n->peers, t);
            npf_peer_opt_init(&po);
            po.target = NPF_TARGET_NUMBER, po.number = number(10), po.password = "K7Q2-ABCD-EFGH";
            lrc = npf_peer_create(n, &po, &lid, err, sizeof err);
            snprintf(t, sizeof t, "%llu", (unsigned long long)number(10));
            lp = npf_peers_find(n->peers, t);
            check(rc && rp && !rp->asked_ident && !rp->by_account && npf_local_dev(&n->lc, npf_peer_name(rp), 0)
                      && strcmp(npf_local_dev(&n->lc, npf_peer_name(rp), 0)->by, by) == 0,
                  "added remotely with an account logged in here: the account's identity is not asked for its pairing");
            check(lrc == NPF_OK && lp && lp->asked_ident,
                  "(a peer the person here adds with a share code: the account's identity is)");
            npf_peer_remove(n, lid);
            n->started = started, n->node.online = online, n->node.account_id = acc, n->node.approved = approved;
        }
        for (i = 2; i < 9; i++) {
            snprintf(rq, sizeof rq, "{\"number\":%llu,\"share\":\"K7Q2-ABCD-EFGH\"}", (unsigned long long)number(i));
            if (!ok(req(n, G, ADMIN, "admin_peer_add", rq, out, sizeof out)))
                break;
        }
        snprintf(rq, sizeof rq, "{\"number\":%llu,\"share\":\"K7Q2-ABCD-EFGH\"}", (unsigned long long)number(9));
        check(i == 9 && is(req(n, G, ADMIN, "admin_peer_add", rq, out, sizeof out), "limit"),
              "with a share code; 8 added remotely, the 9th: limit");

        /* forwards */
        snprintf(rq, sizeof rq, "{\"id\":%ld,\"target\":\"127.0.0.1:8080\",\"port\":25302}", a);
        check(ok(req(n, G, ADMIN, "admin_fwd_add", rq, out, sizeof out)) && (f = id_in(out)) > 0
                  && strstr(out, "\"listen\":\"127.0.0.1:"), "admin_fwd_add: a -L on loopback to a service it published");
        snprintf(rq, sizeof rq, "{\"id\":%ld,\"target\":\"127.0.0.1:8080\",\"port\":25303,\"lan\":true}", a);
        check(ok(req(n, G, ADMIN, "admin_fwd_add", rq, out, sizeof out))
                  && strstr(out, "\"listen\":\"0.0.0.0:"), "lan: on every address (LAN connections only)");
        snprintf(rq, sizeof rq, "{\"id\":%ld,\"target\":\"127.0.0.1:22\"}", a);
        check(is(req(n, G, ADMIN, "admin_fwd_add", rq, out, sizeof out), "forbidden"),
              "a target it did not publish: forbidden");
        snprintf(rq, sizeof rq, "{\"id\":%ld,\"target\":\"127.0.0.1:8080\",\"port\":80}", a);
        check(is(req(n, G, ADMIN, "admin_fwd_add", rq, out, sizeof out), "bad_request"), "a port below 1024: bad_request");
        snprintf(rq, sizeof rq, "{\"id\":%ld,\"target\":\"127.0.0.1:8080\"}", b);
        check(is(req(n, G, ADMIN, "admin_fwd_add", rq, out, sizeof out), "forbidden")
                  && is(req(n, G, ADMIN, "admin_fwd_add", "{\"id\":9999,\"target\":\"127.0.0.1:8080\"}", out,
                            sizeof out), "not_found"),
              "a peer whose resources were never heard: forbidden; no such peer: not_found");
        for (i = 2; i < 8; i++) {
            snprintf(rq, sizeof rq, "{\"id\":%ld,\"target\":\"127.0.0.1:8080\",\"port\":%d}", a, 25302 + i);
            if (!ok(req(n, G, ADMIN, "admin_fwd_add", rq, out, sizeof out)))
                break;
        }
        snprintf(rq, sizeof rq, "{\"id\":%ld,\"target\":\"127.0.0.1:8080\",\"port\":25399}", a);
        check(i == 8 && is(req(n, G, ADMIN, "admin_fwd_add", rq, out, sizeof out), "limit"),
              "8 forwards added remotely on a peer, the 9th: limit");
        lj = file_text(dir, "local.json", lj_buf, sizeof lj_buf);
        check(lj && count(lj, "\"by\": \"") == 8 + 8, "local.json: the adder of each remote peer and forward");
        check(ok(req(n, G, ADMIN, "admin_peer_ls", "{}", out, sizeof out)) && count(out, "\"by\":\"\"") == 2
                  && count(out, by) == 8 + 8, "admin_peer_ls: who added each");
        check(ok(req(n, G, ADMIN, "admin_peer_res", (snprintf(rq, sizeof rq, "{\"id\":%ld}", a), rq), out,
                     sizeof out)) && strstr(out, "\"resources\":[{") && strstr(out, "127.0.0.1:8080")
                  && strstr(out, "\"connected\":false"), "admin_peer_res: its services as last heard");
        check(is(req(n, G, ADMIN, "admin_peer_res", (snprintf(rq, sizeof rq, "{\"id\":%ld}", b), rq), out,
                     sizeof out), "offline"), "never heard: offline");

        /* removing: only what remote admins added */
        check(is(req(n, G, ADMIN, "admin_fwd_del", (snprintf(rq, sizeof rq, "{\"id\":%ld}", local_f), rq), out,
                     sizeof out), "forbidden")
                  && is(req(n, G, ADMIN, "admin_peer_del", (snprintf(rq, sizeof rq, "{\"id\":%ld}", a), rq), out,
                            sizeof out), "forbidden"),
              "a forward and a peer added here: forbidden");
        check(ok(req(n, G, ADMIN, "admin_fwd_del", (snprintf(rq, sizeof rq, "{\"id\":%ld}", f), rq), out,
                     sizeof out))
                  && is(req(n, G, ADMIN, "admin_fwd_del", rq, out, sizeof out), "not_found"),
              "admin_fwd_del: a forward added remotely; again: not_found");
        check(ok(req(n, G, ADMIN, "admin_peer_del", (snprintf(rq, sizeof rq, "{\"id\":%ld}", b), rq), out,
                     sizeof out)) && !peer_of(n, (uint32_t)b) && npf_local_by_name(&n->lc, "nas2")
                  && !npf_local_by_name(&n->lc, "nas2")->save && !npf_local_by_name(&n->lc, "nas2")->by[0],
              "admin_peer_del: a peer added remotely, gone (its pinned key and name kept)");

        npf_conf_set(&n->conf, "remote_admin", "members");
        check(is(req(n, G, ADMIN, "admin_peer_ls", "{}", out, sizeof out), "forbidden"),
              "remote_admin members: the peers refused");
        npf_conf_set(&n->conf, "remote_admin", "on");
    }

    /* remote_admin */
    npf_conf_set(&n->conf, "remote_admin", "members");
    i = n->callee->npaired;
    check(is(req(n, G, ADMIN, "admin_res_del", "{\"name\":\"web\"}", out, sizeof out), "forbidden")
              && is(req(n, G, ADMIN, "admin_share_new", "{}", out, sizeof out), "offline")
              && ok(req(n, G, ADMIN, "admin_unpair", "{\"id\":149}", out, sizeof out)) && n->nres == 2
              && n->callee->npaired == i - 1,
          "remote_admin members: resources refused, members and share codes not");
    npf_conf_set(&n->conf, "remote_admin", "off");
    check(is(req(n, G, ADMIN, "admin_get", "{}", out, sizeof out), "forbidden")
              && is(req(n, G, MEMBER, "admin_get", "{}", out, sizeof out), "forbidden"),
          "remote_admin off: everything refused, the role too");
    npf_conf_set(&n->conf, "remote_admin", "on");
    check(ok(req(n, G, ADMIN, "admin_res_del", "{\"name\":\"web\"}", out, sizeof out)) && n->nres == 1,
          "on again: admin_res_del removes it");

    /* no owner: its codes go; whether one is made now is the platform's word (a model
     * device's: yes; offline here); the roles stay */
    check(npf_owner_reset(n) == NPF_OK && n->callee->nshares == 0
              && is(req(n, G, ADMIN, "admin_share_new", "{}", out, sizeof out), "offline")
              && ok(req(n, G, ADMIN, "admin_get", "{}", out, sizeof out)) && strstr(out, "{\"role\":\"admin\",\"bindable\":true,")
              && is(req(n, G, OWNER, "admin_get", "{}", out, sizeof out), "forbidden"),
          "no owner (owner reset): the codes gone, admin_share_new asks the platform, the admins stay (one may bind "
          "it), the account that owned it is nobody (its session: about to end)");

    /* services (data-channel.md 14): an admins-only app resource is forbidden
     * to a member's session, as one not there; an admin's may ask */
    {
        npf_call *c = calloc(1, sizeof *c);
        npf_res r;
        session(c, G, MEMBER);
        n->cb.service_request = svc_request_any;
        check(svc_publish(n, "cam", NPF_ACCESS_ADMIN, NULL, 0) == NPF_OK
                  && svc_publish(n, "pub", NPF_ACCESS_ALL, NULL, 0) == NPF_OK, "app resources published");
        check(is(npf_services_check(n, c, "cam", "", &r), "forbidden")
                  && is(npf_services_check(n, c, "none", "", &r), "forbidden") && !npf_services_check(n, c, "pub", "", &r),
              "a member: an admins-only service forbidden (as none), one for all not");
        session(c, G, ADMIN);
        check(!npf_services_check(n, c, "cam", "", &r), "an admin: the admins-only service");
        session(c, G, OWNER);
        check(is(npf_services_check(n, c, "cam", "", &r), "forbidden"), "(the account that owned it, after the owner reset: not)");
        {   /* a hosted client's session (a public mapping, security.md 8.4):
             * its grant's targets and nothing else. No resource is its (the
             * list it is sent is those npf_res_access gives: none), no
             * application service is its to ask for, an admins-only one no
             * more than another; its targets go by the node's policy */
            struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(8080)};
            npf_policy *pol = calloc(1, sizeof *pol);
            npf_resource rs;
            const char *why;
            int k, mine = 0, rc;
            npf_resource_init(&rs);
            rs.type = NPF_RES_TCP, rs.name = "hweb", rs.service.host = "127.0.0.1", rs.service.port = 8080;
            rc = npf_resource_put(n, &rs, err, sizeof err);
            to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            session(c, G, ADMIN);
            c->hosted_grant = 1;
            for (k = 0; k < n->nres; k++)
                mine += npf_res_access(n, c, n->res[k].name, NULL) == NPF_OK;
            check(rc == NPF_OK && n->nres >= 3 && !mine && npf_res_access(n, c, "cam", NULL) == NPF_EUNAVAIL
                      && npf_res_access(n, c, "pub", NULL) == NPF_EUNAVAIL && npf_res_access(n, c, "hweb", NULL) == NPF_EUNAVAIL,
                  "a hosted client's session: no resource is its (none in its list), app, admins-only or tcp");
#define REFUSED(res) ((why = npf_services_check(n, c, (res), "", &r)) && is(why, "forbidden"))
            check(REFUSED("cam") && REFUSED("pub") && REFUSED("none"),
                  "a hosted client's session: every application service forbidden, as one not there (svc_open's one "
                  "check before the application's service_request)");
#undef REFUSED
            check(pol && npf_pub_session_policy(&n->node, c, pol, n) == 0 && !c->own
                      && npf_policy_allowed(&n->callee->policy, (struct sockaddr *)&to),
                  "a hosted client's targets: by the node's policy (a published tcp resource opens: its grant names which)");
            free(pol);
        }
        free(c);
    }

    /* the preface of a tcp service with capabilities (data-channel.md 7.3):
     * written to every connection that reaches its address, however the
     * caller spelled it and whichever resource let it through; a service
     * switched off is still told (nothing given), never left to take a
     * preface the caller wrote for one */
    {
        static const char *caps[] = {"read", "write"};
        static const char *const sp[] = {"127.0.0.1", "0.0.0.0", "::ffff:127.0.0.1", "::ffff:0.0.0.0"};
        npf_call *c = calloc(1, sizeof *c);
        npf_resource rs;
        npf_preface p;
        struct sockaddr_storage to;
        uint8_t hd[NPF_TUNNEL_PREFACE_MAX];
        size_t len, l;
        int i, told = 0, off = 0;
        npf_resource_init(&rs);
        rs.type = NPF_RES_TCP, rs.name = "door", rs.service.host = "127.0.0.1", rs.service.port = 8080;
        rs.caps = caps, rs.ncaps = 2;
        check(npf_resource_put(n, &rs, err, sizeof err) == NPF_OK, "a tcp service with capabilities");
        session(c, G, ADMIN);
        for (i = 0; i < 4; i++) {
            npf_addr_ip(sp[i], 8080, &to);
            len = npf_pub_target_preface(&n->node, c, (struct sockaddr *)&to, hd, sizeof hd, n);
            told += len && npf_preface_read(hd, len, &p, &l) == 1 && strcmp(p.can, "read write") == 0
                    && strcmp(p.res, "door") == 0 && strncmp(p.from, "admin", 5) == 0;
        }
        npf_addr_ip("127.0.0.1", 8081, &to);
        check(told == 4 && !npf_pub_target_preface(&n->node, c, (struct sockaddr *)&to, hd, sizeof hd, n),
              "its preface whatever the spelling of its address (0.0.0.0, v4-mapped); another port: none");
        rs.off = 1;
        check(npf_resource_put(n, &rs, err, sizeof err) == NPF_OK, "the service switched off");
        for (i = 0; i < 4; i++) {
            npf_addr_ip(sp[i], 8080, &to);
            len = npf_pub_target_preface(&n->node, c, (struct sockaddr *)&to, hd, sizeof hd, n);
            off += len && npf_preface_read(hd, len, &p, &l) == 1 && !p.can[0] && strcmp(p.res, "door") == 0;
        }
        check(off == 4, "switched off and reached through another resource: a preface that gives nothing");
        npf_resource_remove(n, "door");
        free(c);
    }

    /* a resource forgotten (npf_resource_grants_drop): its item goes from
     * the scopes however it was given; a member it was all of keeps an
     * empty scope, which is nothing of any resource (never every one), also
     * once the state is read again; a session on a share code of its own
     * that had only it ends; one of every resource, an admin: as they were */
    {
        static const char *caps[] = {"read", "write"}, *rd[] = {"read"};
        npf_scope_item one = {"docs", rd, 1}, two[2] = {{"docs", NULL, 0}, {"other", NULL, 0}};
        npf_call *c = calloc(1, sizeof *c), *t = calloc(1, sizeof *t), *was = n->node.calls;
        npf_callee *d = n->callee;
        npf_resource rs, ro;
        npf_node_hooks old;
        npf_res r;
        npf_scope *sc;
        char s2[NPF_SHARE_SECRET];
        int ns;
        npf_resource_init(&rs);
        rs.type = NPF_RES_TCP, rs.name = "docs", rs.service.host = "127.0.0.1", rs.service.port = 8081;
        rs.caps = caps, rs.ncaps = 2;
        npf_resource_init(&ro);
        ro.type = NPF_RES_TCP, ro.name = "other", ro.service.host = "127.0.0.1", ro.service.port = 8082;
        check(npf_resource_put(n, &rs, err, sizeof err) == NPF_OK && npf_resource_put(n, &ro, err, sizeof err) == NPF_OK,
              "a resource to forget, and another");
        npf_scope_items(&one, 1, &sc, err, sizeof err);
        npf_callee_member_set(d, row_of(d, 1010)->id, sc, 1, -1, NULL);
        npf_scope_items(two, 2, &sc, err, sizeof err);
        npf_callee_member_set(d, row_of(d, 1011)->id, sc, 1, -1, NULL);
        npf_share_parse("D0CS-ABCD-EFGH", NULL, s2);
        d->shares[d->nshares] = (npf_share){.id = "D0CS", .uses = 5, .expires = (int64_t)time(NULL) + 3600};
        memcpy(d->shares[d->nshares].secret, s2, sizeof s2);
        npf_scope_items(&one, 1, &d->shares[d->nshares++].scope, err, sizeof err);
        ns = d->nshares;
        /* a stranger's session on an assist code of docs alone, the only one the node has */
        session(t, G, 3000);
        t->n = &n->node;
        npf_call_source_set(t, NPF_SRC_CODE, 0);
        npf_scope_items(&one, 1, &sc, err, sizeof err);
        npf_call_grant_set(t, 1, sc, "visit");
        t->t_free = (npf_timer *)(void *)t; /* (an end frees nothing of this test's memory) */
        n->node.calls = t;
        npf_call_seen_set(t, strdup("docs read\n"));
        session(c, G, 1010);
        check(npf_res_access(n, c, "docs", &r) == NPF_OK && r.ncaps == 1 && npf_res_access(n, c, "other", NULL) == NPF_EUNAVAIL
                  && npf_res_access(n, t, "docs", &r) == NPF_OK && r.ncaps == 1,
              "before: the member and the code's session read docs, nothing else");
        check(npf_resource_grants_drop(n, "docs") == NPF_OK && row_of(d, 1010) && row_of(d, 1010)->scope
                  && row_of(d, 1010)->scope->n == 0,
              "grants drop: the member it was all of keeps its row and an empty scope (not NULL: that is every resource)");
        check(npf_res_access(n, c, "docs", NULL) == NPF_EUNAVAIL && npf_res_access(n, c, "other", NULL) == NPF_EUNAVAIL
                  && npf_res_access(n, c, "rev", NULL) == NPF_EUNAVAIL,
              "... and may use nothing: not the resource (still published), not any other");
        check(ok(req(n, G, ADMIN, "admin_get", "{\"from\":0}", out, sizeof out)) && strstr(out, "\"resources\":[]"),
              "... told to the console as a scope of nothing");
        check(row_of(d, 1011)->scope->n == 1 && strcmp(row_of(d, 1011)->scope->g[0].res, "other") == 0,
              "grants drop: one given it among others keeps the others");
        check(d->nshares == ns - 1 && !row_of(d, 1012)->scope && !row_of(d, ADMIN)->scope,
              "grants drop: the share code of it alone removed; a member of every resource, an admin untouched");
        session(c, G, 1012);
        check(npf_res_access(n, c, "docs", &r) == NPF_OK && r.ncaps == 2, "... who still use it");
        check(d->recheck && t->scope && t->scope->n == 0 && npf_res_access(n, t, "docs", NULL) == NPF_EUNAVAIL
                  && npf_res_access(n, t, "other", NULL) == NPF_EUNAVAIL,
              "grants drop: the session's own grant is of nothing, the sessions to be rechecked");
        old = n->node.hooks;
        n->node.hooks.on_call_state = why_ended;
        why_end[0] = 0;
        npf_pub_changed(n);                 /* (the recheck's timer: no loop runs here) */
        n->node.hooks = old;
        check(t->st == CS_CLOSED && is(why_end, "revoked"), "... and that session, with nothing left of what it had, ends");
        n->node.calls = was;
        t->t_free = NULL;
        free(t->scope);
        npf_call_seen_set(t, NULL);
        free(t);
        /* the state read again: an empty scope is still nothing */
        npf_destroy(n);
        n = instance(dir, NPF_ROLE_NODE, "udp_port = 0\n", NULL, err, sizeof err);
        if (!n || !n->callee) {
            check(0, "the node again");
            return 1;
        }
        src_d = d = n->callee;
        check(npf_resource_put(n, &rs, err, sizeof err) == NPF_OK && npf_resource_put(n, &ro, err, sizeof err) == NPF_OK
                  && row_of(d, 1010) && row_of(d, 1010)->scope
                  && row_of(d, 1010)->scope->n == 0 && row_of(d, 1011)->scope && row_of(d, 1011)->scope->n == 1
                  && !row_of(d, 1012)->scope,
              "restarted: the empty scope read back as an empty one, the others as they were");
        session(c, G, 1010);
        check(npf_res_access(n, c, "docs", NULL) == NPF_EUNAVAIL && npf_res_access(n, c, "other", NULL) == NPF_EUNAVAIL
                  && npf_res_access(n, c, "rev", NULL) == NPF_EUNAVAIL,
              "restarted: still paired, still nothing of any resource (docs published again, the others)");
        session(c, G, 1012);
        check(npf_res_access(n, c, "docs", NULL) == NPF_OK && npf_res_access(n, c, "other", NULL) == NPF_OK,
              "restarted: a member of every resource uses them all");
        free(c);
    }

    /* a resource of the same name led elsewhere (security.md 8.6): the
     * member's session that had it ends, its open sublinks and UDP flows
     * with it (they went to the old target); published again as it was, or
     * with another title, it stays. Any other target: a wider one too (not
     * told from a narrower) */
    {
        npf_call *m = calloc(1, sizeof *m), *was = n->node.calls;
        npf_policy *pol = calloc(1, sizeof *pol);
        npf_node_hooks old = n->node.hooks;
        npf_resource net, tcp;
        int k, rc;
        static const struct { int tcp; const char *rule; int port; const char *title; int ends; const char *what; } step[] = {
            {0, "192.168.0.0/16", 0, NULL, 0, "a net resource put again as it was: the session stays"},
            {0, "192.168.0.0/16", 0, "the LAN", 0, "... with another title: stays"},
            {1, NULL, 8090, NULL, 0, "a tcp resource put again as it was: stays"},
            {0, "192.168.1.0/24", 0, NULL, 1, "the net resource cut to a subnet: the member's session ends (revoked)"},
            {1, NULL, 8091, NULL, 1, "the tcp resource pointed at another port: ends"},
            {1, NULL, 8091, NULL, 0, "(that one again: stays)"},
            {0, "192.168.0.0/16", 0, NULL, 1, "the net resource made wider again: ends too (any other target)"},
            {0, "192.168.0.0/16:1-65535", 0, NULL, 1, "... its ports: ends"},
        };
        npf_resource_init(&net);
        net.type = NPF_RES_NET, net.name = "lan0", net.rule = "192.168.0.0/16";
        npf_resource_init(&tcp);
        tcp.type = NPF_RES_TCP, tcp.name = "svc0", tcp.service.host = "127.0.0.1", tcp.service.port = 8090;
        rc = npf_resource_put(n, &net, err, sizeof err) == NPF_OK && npf_resource_put(n, &tcp, err, sizeof err) == NPF_OK;
        n->node.hooks.on_call_state = why_ended;
        n->node.calls = m;
        check(rc && m && pol, "a net and a tcp resource for the member of every resource");
        for (k = 0; rc && m && pol && k < (int)(sizeof step / sizeof step[0]); k++) {
            int over;
            session(m, G, 1012);
            m->n = &n->node;
            m->t_free = (npf_timer *)(void *)m;     /* (an end frees nothing of this test's memory) */
            npf_pub_session_policy(&n->node, m, pol, n);    /* its tunnel starts: what it may use now is kept */
            why_end[0] = 0;
            net.rule = step[k].tcp ? net.rule : step[k].rule;
            net.title = step[k].tcp ? net.title : step[k].title;
            tcp.service.port = step[k].tcp ? (uint16_t)step[k].port : tcp.service.port;
            rc = npf_resource_put(n, step[k].tcp ? &tcp : &net, err, sizeof err) == NPF_OK;
            over = m->st == CS_CLOSED && is(why_end, "revoked");
            check(rc && npf_call_seen(m) && (step[k].ends ? over : m->st == CS_UP && !why_end[0]), step[k].what);
            free(m->own);
            m->own = NULL;
            npf_call_seen_set(m, NULL);
        }
        n->node.hooks = old;
        n->node.calls = was;
        free(pol);
        free(m);
    }

    npf_destroy(n);
    rm_dir(dir);
    printf("%s\n", fails ? "FAILED" : "all passed");
    return fails != 0;
}
