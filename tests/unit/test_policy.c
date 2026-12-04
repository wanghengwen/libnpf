/* Callee target policy (security.md D22, data-channel.md 7): only what the
 * published resources cover; "lan" is the host itself and its directly
 * attached private subnets, "*" everything; nothing published, nothing
 * allowed. And the resources themselves (resources.h), and scopes: read,
 * checked against the resources, joined, written; whether a usable set
 * still covers an older one (security.md 8.6 "范围变小"). */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "npf.h"
#include "npf/out.h"
#include "npf/peers.h"
#include "npf/resources.h"
#include "npf/tunnel.h"
#include "test.h"

/* ip:port of family as a sockaddr (one at a time) */
static struct sockaddr *sa(int family, const char *ip, int port)
{
    static struct sockaddr_storage ss;
    memset(&ss, 0, sizeof ss);
    ss.ss_family = (sa_family_t)family;
    if (family == AF_INET) {
        ((struct sockaddr_in *)&ss)->sin_port = htons((uint16_t)port);
        inet_pton(AF_INET, ip, &((struct sockaddr_in *)&ss)->sin_addr);
    } else {
        ((struct sockaddr_in6 *)&ss)->sin6_port = htons((uint16_t)port);
        inet_pton(AF_INET6, ip, &((struct sockaddr_in6 *)&ss)->sin6_addr);
    }
    return (struct sockaddr *)&ss;
}
#define allowed4(p, ip, port) npf_policy_allowed(p, sa(AF_INET, ip, port))
#define allowed6(p, ip, port) npf_policy_allowed(p, sa(AF_INET6, ip, port))
#define udp4(p, ip, port)     npf_policy_udp_allowed(p, sa(AF_INET, ip, port))

int test_policy(void)
{
    npf_policy p;
    memset(&p, 0, sizeof p);
    CHECK(!allowed4(&p, "127.0.0.1", 80) && !allowed4(&p, "192.168.1.1", 80), "nothing published, nothing allowed");
    CHECK(npf_policy_add(&p, "lan") == 0 && p.lan && p.nrules == 0, "lan");

    CHECK(!allowed4(NULL, "127.0.0.1", 0), "no policy allows nothing");
    CHECK(allowed4(&p, "127.0.0.1", 80), "loopback allowed");
    CHECK(allowed4(&p, "127.5.6.7", 22), "all of 127/8 allowed");
    CHECK(allowed4(&p, "0.0.0.0", 80), "0.0.0.0 is the host itself");
    CHECK(allowed6(&p, "::1", 80), "::1 allowed");
    CHECK(!allowed4(&p, "1.1.1.1", 80), "public IPv4 refused");
    CHECK(!allowed6(&p, "2001:4860:4860::8888", 53), "public IPv6 refused");
    CHECK(!allowed6(&p, "::ffff:1.1.1.1", 80), "v4-mapped public address refused");
    CHECK(allowed6(&p, "::ffff:127.0.0.1", 80), "v4-mapped loopback allowed");
    /* the interface addresses themselves are local (there is at least loopback) */
    CHECK(p.nlocal >= 2, "local rules computed (%d)", p.nlocal);

    /* resource targets: network, single host with a port range */
    CHECK(npf_policy_add(&p, "10.1.0.0/16") == 0, "add a /16");
    CHECK(npf_policy_add(&p, "192.0.2.10:80-443") == 0, "add host:ports");
    CHECK(npf_policy_add(&p, "[2001:db8::]/32") == 0, "add an IPv6 prefix");
    CHECK(npf_policy_add(&p, "[2001:db9::5]:8080") == 0, "add IPv6 host:port");
    CHECK(allowed4(&p, "10.1.200.3", 9999), "inside the /16");
    CHECK(!allowed4(&p, "10.2.0.1", 80), "outside the /16");
    CHECK(allowed4(&p, "192.0.2.10", 443), "host in the port range");
    CHECK(!allowed4(&p, "192.0.2.10", 8080), "host outside the port range");
    CHECK(!allowed4(&p, "192.0.2.11", 443), "neighbour of the host refused");
    CHECK(allowed6(&p, "2001:db8:ffff::1", 1), "inside the IPv6 prefix");
    CHECK(!allowed6(&p, "2001:db7::1", 1), "outside the IPv6 prefix");
    CHECK(allowed6(&p, "2001:db9::5", 8080), "IPv6 host:port");
    CHECK(!allowed6(&p, "2001:db9::5", 8081), "IPv6 host, other port");
    CHECK(npf_policy_add(&p, "[2001:dba::]/48:443") == 0, "add an IPv6 prefix with a port");
    CHECK(allowed6(&p, "2001:dba:0:1::7", 443), "inside the IPv6 prefix, its port");
    CHECK(!allowed6(&p, "2001:dba:0:1::7", 80), "inside the IPv6 prefix, another port");
    CHECK(npf_policy_add(&p, "[2001:dba::]/48:") < 0 && npf_policy_add(&p, "[2001:dba::]/129:443") < 0,
          "IPv6 prefix with a bad port or prefix rejected");

    CHECK(npf_policy_add(&p, "300.1.1.1") < 0, "bad address rejected");
    CHECK(npf_policy_add(&p, "10.0.0.0/33") < 0, "bad prefix rejected");
    CHECK(npf_policy_add(&p, "[2001:db8::") < 0, "unclosed bracket rejected");
    CHECK(npf_policy_add(&p, "nonsense") < 0, "name rejected");
    {   /* R6: wrong numbers are refused, not read loosely (/typo was /0: everything) */
        static const char *const bad[] = {"10.0.0.0/", "10.0.0.0/typo", "10.0.0.0/24junk", "10.0.0.0/-1",
                                          "10.0.0.0/99999999999999999999", "192.0.2.1:", "192.0.2.1:65536",
                                          "192.0.2.1:65537", "192.0.2.1:-5", "192.0.2.1:0", "192.0.2.1:443-80",
                                          "192.0.2.1:80-", "192.0.2.1:80x", "192.0.2.1:80-90-100",
                                          "[2001:db8::]/abc", "[2001:db8::]/129", "[2001:db8::5]:70000",
                                          "[2001:db8::5]:", "[2001:db8::]/32:", "[2001:db8::]/32:0", NULL};
        int i, before = p.nrules;
        for (i = 0; bad[i]; i++)
            CHECK(npf_policy_add(&p, bad[i]) < 0, "bad rule %s rejected", bad[i]);
        CHECK(p.nrules == before, "no bad rule entered the table");
        CHECK(!allowed4(&p, "203.0.113.9", 443), "a public address stays refused");
        CHECK(npf_policy_add(&p, "198.51.100.0/24:1-65535") == 0 && allowed4(&p, "198.51.100.7", 65535),
              "full port range");
    }
    {
        int before = p.nrules, i;
        for (i = 0; i < 80; i++)
            npf_policy_add(&p, "10.9.9.9");
        CHECK(p.nrules <= 64 && p.nrules >= before, "rule table bounded (%d)", p.nrules);
    }
    CHECK(npf_policy_add(&p, "*") == 0 && allowed4(&p, "1.1.1.1", 80), "* allows everything (an exit node)");
    npf_policy_clear(&p);
    CHECK(!allowed4(&p, "127.0.0.1", 80) && !p.lan && !p.any, "cleared: nothing allowed");

    /* an allow_from list: the address, whatever the rules' ports (a range
     * once matched only when it ended at 65535 or began at 0) */
    {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons(40000);
        CHECK(npf_policy_add(&p, "192.0.2.0/24:80-443") == 0 && npf_policy_add(&p, "198.51.100.7") == 0,
              "two source rules");
        inet_pton(AF_INET, "192.0.2.9", &a.sin_addr);
        CHECK(npf_policy_rules_match(p.rules, p.nrules, (struct sockaddr *)&a), "in a rule with a port range");
        inet_pton(AF_INET, "198.51.100.7", &a.sin_addr);
        CHECK(npf_policy_rules_match(p.rules, p.nrules, (struct sockaddr *)&a), "an address rule");
        inet_pton(AF_INET, "192.0.3.9", &a.sin_addr);
        CHECK(!npf_policy_rules_match(p.rules, p.nrules, (struct sockaddr *)&a), "outside the rules");
        npf_policy_clear(&p);
    }

    /* resources: the policy they make; the fields checked */
    {
        npf_res r[4];
        char e[200];
        memset(r, 0, sizeof r);
        CHECK(npf_res_from_line(&r[0], "tcp/http 127.0.0.1:8080/admin nas  NAS 管理  | 网页管理界面", e, sizeof e) == 0
                  && strcmp(r[0].name, "nas") == 0 && strcmp(r[0].title, "NAS 管理") == 0
                  && strcmp(r[0].target, "127.0.0.1:8080") == 0 && !r[0].admin
                  && strcmp(r[0].type, "tcp") == 0 && strcmp(r[0].svc, "http") == 0 && npf_res_is_web(&r[0])
                  && strcmp(r[0].path, "/admin") == 0 && strcmp(r[0].desc, "网页管理界面") == 0 && r[0].fixed,
              "a conf line: %s", e);
        CHECK(npf_res_from_line(&r[1], "tcp/ssh localhost:22 ssh", e, sizeof e) == 0 && strcmp(r[1].svc, "ssh") == 0
                  && !npf_res_is_web(&r[1]), "localhost, a service: %s", e);
        CHECK(npf_res_from_line(&r[2], "net 192.168.50.0/24 office", e, sizeof e) == 0, "a net: %s", e);
        CHECK(npf_res_from_line(&r[3], "socks * exit | the internet", e, sizeof e) == 0, "socks *: %s", e);
        CHECK(npf_res_rules(&p, r, 3) == 0, "rules of three");
        CHECK(allowed4(&p, "127.0.0.1", 8080) && !allowed4(&p, "127.0.0.1", 8081), "a service: its port only");
        CHECK(allowed4(&p, "127.0.0.1", 22) && allowed6(&p, "::1", 22), "localhost: v4 and v6");
        CHECK(allowed4(&p, "0.0.0.0", 8080), "0.0.0.0 is the host itself");
        CHECK(allowed4(&p, "192.168.50.9", 445) && !allowed4(&p, "192.168.51.9", 445), "a net");
        CHECK(!allowed4(&p, "1.1.1.1", 80) && !p.lan, "nothing else");
        CHECK(npf_res_rules(&p, r, 4) == 0 && allowed4(&p, "1.1.1.1", 80), "with the exit");
        CHECK(npf_res_rules(&p, r, 0) == 0 && !allowed4(&p, "127.0.0.1", 8080), "none: nothing");
        r[3].off = 1;                       /* paused: no rule while it is */
        CHECK(npf_res_rules(&p, r, 4) == 0 && !allowed4(&p, "1.1.1.1", 80) && allowed4(&p, "127.0.0.1", 8080),
              "a paused one: none of its targets, the others' still");
        r[3].off = 0;
        {   /* one that does not fit: nothing of the list, the policy as it was */
            npf_res bad[2];
            CHECK(npf_res_rules(&p, r, 1) == 0, "a service");
            bad[0] = r[2];
            bad[1] = r[0];
            snprintf(bad[1].type, sizeof bad[1].type, "bogus");
            CHECK(npf_res_rules(&p, bad, 2) < 0 && allowed4(&p, "127.0.0.1", 8080) && !allowed4(&p, "192.168.50.9", 445),
                  "a list that does not fit: -1, the policy unchanged (not half of the new list)");
        }
        {   /* reverse: the ports a caller may have this node listen on (-R) */
            npf_res rv[2];
            CHECK(!npf_policy_reverse_ok(&p, 8000, 0) && !npf_policy_reverse_ok(NULL, 8000, 0), "no reverse resource: -R refused");
            CHECK(npf_res_from_line(&rv[0], "reverse 8000-8009 rv", e, sizeof e) == 0, "reverse range: %s", e);
            CHECK(npf_res_rules(&p, rv, 1) == 0 && npf_policy_reverse_ok(&p, 8000, 0) && npf_policy_reverse_ok(&p, 8009, 0)
                      && !npf_policy_reverse_ok(&p, 8010, 0) && !npf_policy_reverse_ok(&p, 0, 0)
                      && !npf_policy_reverse_ok(&p, 8000, 1)
                      && !allowed4(&p, "127.0.0.1", 8000),
                  "reverse 8000-8009: those ports on loopback, no system-chosen one, not for the LAN, no target");
            CHECK(npf_res_from_line(&rv[1], "reverse * any", e, sizeof e) == 0, "reverse *: %s", e);
            CHECK(npf_res_rules(&p, rv, 2) == 0 && npf_policy_reverse_ok(&p, 0, 0) && npf_policy_reverse_ok(&p, 65535, 0)
                      && !npf_policy_reverse_ok(&p, 1023, 0),
                  "reverse *: 1024 and up, and one the system picks");
            CHECK(npf_res_from_line(&rv[1], "reverse lan:9000-9001 lan", e, sizeof e) == 0, "reverse lan:: %s", e);
            CHECK(npf_res_rules(&p, rv, 2) == 0 && npf_policy_reverse_ok(&p, 9000, 1) && npf_policy_reverse_ok(&p, 9001, 0)
                      && !npf_policy_reverse_ok(&p, 8000, 1) && npf_policy_reverse_ok(&p, 8000, 0)
                      && !npf_policy_reverse_ok(&p, 9002, 1),
                  "reverse lan:9000-9001: those ports on every address too; 8000-8009 on loopback only");
            {
                struct sockaddr_in a;
                memset(&a, 0, sizeof a);
                a.sin_family = AF_INET;
                inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
                CHECK(npf_policy_lan_peer(&p, (struct sockaddr *)&a), "lan peer: this host");
                inet_pton(AF_INET, "1.1.1.1", &a.sin_addr);
                CHECK(!npf_policy_lan_peer(&p, (struct sockaddr *)&a), "lan peer: not the internet");
            }
            npf_policy_clear(&p);
            CHECK(!npf_policy_reverse_ok(&p, 8000, 0), "cleared: no -R");
        }
        {
            static const char *const bad[] = {"web 127.0.0.1:80 x", "tcp/http example.com:80 x", "tcp/http 127.0.0.1 x",
                                              "tcp/http 127.0.0.1:0 x", "tcp/http 127.0.0.1:80", "tcp 127.0.0.1:22/a x",
                                              "net 10.0.0.0/33 x", "socks nowhere x", "tcp/http ::1:80 x",
                                              "http 127.0.0.1:80 x", "tcp/rdp 127.0.0.1:3389/a x", "tcp/RDP 127.0.0.1:3389 x",
                                              "tcp/ 127.0.0.1:3389 x", "tcp/abcdefghijklmnop 127.0.0.1:1 x", "net/rdp lan x",
                                              "tcp/r_p 127.0.0.1:3389 x", "tcp 127.0.0.1:+80 x", "tcp [::1]:080 x",
                                              "reverse 80 x", "reverse 9000-8000 x", "reverse 70000 x", "reverse lan: x", "reverse wan:8000 x",
                                              "reverse lan x", "tcp 127.0.0.1:80 Web", "tcp 127.0.0.1:80 a/b",
                                              "tcp 127.0.0.1:80 a:b", "net lan 局域网", "app x", "app/rustdesk 127.0.0.1:1 x",
                                              "app/Rust x", "app/com.acme x", "app/com..acme.x x", "tcp/com.acme.web 127.0.0.1:80 x",
                                              "app/abcdefghijklmnop x", "user:tcp 127.0.0.1:80 x", "admin: tcp 127.0.0.1:80 x",
                                              "tcp 127.0.0.1:80 x 12345678901234567890123456789012345678901234567890123456789012345",
                                              NULL};
            int i;
            npf_res b;
            for (i = 0; bad[i]; i++)
                CHECK(npf_res_from_line(&b, bad[i], e, sizeof e) < 0, "bad resource %s refused", bad[i]);
        }
        {   /* -R ports: digits only, as the other rules' ports */
            static const char *const bad[] = {"+2000", " 2000", "2000x", "2000-", "-2000", "1023", "2000-0x8000",
                                              "lan:+2000", "02000", "2000-03000", "lan:02000", "", NULL};
            npf_policy p;
            int i;
            memset(&p, 0, sizeof p);
            for (i = 0; bad[i]; i++)
                CHECK(npf_policy_add_reverse(&p, bad[i]) < 0, "reverse ports \"%s\" refused", bad[i]);
            CHECK(p.nrev == 0 && npf_policy_add_reverse(&p, "lan:2000-2001") == 0 && npf_policy_add_reverse(&p, "1024") == 0
                      && p.nrev == 2 && p.rev[0].lo == 2000 && p.rev[0].hi == 2001 && p.rev[0].lan && p.rev[1].lo == 1024,
                  "reverse ports taken: lan:2000-2001, 1024");
        }
        {   /* apps (no target, a service type), access, titles (data-channel.md 7.2) */
            npf_res a;
            npf_out o = {0};
            CHECK(npf_res_from_line(&a, "admin:app/rustdesk desktop 远程桌面 | the desktop", e, sizeof e) == 0
                      && strcmp(a.type, "app") == 0 && strcmp(a.svc, "rustdesk") == 0 && strcmp(a.name, "desktop") == 0
                      && strcmp(a.title, "远程桌面") == 0 && !a.target[0] && a.admin && a.up && a.fixed,
                  "an app line, admins only: %s", e);
            CHECK(npf_res_rules(&p, &a, 1) == 0 && !p.nrules && !p.nudp && !p.nrev && !p.lan && !p.any, "an app opens no target");
            CHECK(npf_res_from_line(&a, "app/com.acme_x.printer_2 p1", e, sizeof e) == 0 && !a.admin,
                  "a namespaced service type: %s", e);
            npf_res_json1(&o, &a);
            CHECK(o.p && strstr(o.p, "\"up\":true") && !strstr(o.p, "target") && !strstr(o.p, "access"),
                  "an app's JSON: up, no target: %s", o.p ? o.p : "-");
            npf_out_free(&o);
            {
                static const char ok[] = "{\"name\":\"cam-3f2a\",\"type\":\"app\",\"svc\":\"camera\",\"title\":\" 门\\u0007口\\u202e \","
                                         "\"proto\":[\"camera/2\",\"camera/1\"],\"caps\":[\"view\",\"ptz\"],\"up\":false,"
                                         "\"access\":\"admin\"}";
                static const char *const bad[] = {
                    "{\"name\":\"c\",\"type\":\"app\",\"svc\":\"camera\",\"proto\":[\"rustdesk/1\"]}",
                    "{\"name\":\"c\",\"type\":\"app\",\"svc\":\"camera\",\"proto\":[\"camera/x\"]}",
                    "{\"name\":\"c\",\"type\":\"app\",\"svc\":\"camera\",\"proto\":[\"camera/1\",\"camera/2\",\"camera/3\",\"camera/4\",\"camera/5\"]}",
                    "{\"name\":\"c\",\"type\":\"app\",\"svc\":\"camera\",\"caps\":[\"PTZ\"]}",
                    "{\"name\":\"c\",\"type\":\"app\",\"svc\":\"camera\",\"target\":\"127.0.0.1:1\"}",
                    "{\"name\":\"c\",\"type\":\"app\"}",
                    "{\"name\":\"c\",\"type\":\"net\",\"target\":\"lan\",\"caps\":[\"view\"]}",
                    "{\"name\":\"c\",\"target\":\"127.0.0.1:1\",\"access\":\"root\"}",
                    "{\"name\":\"c\",\"type\":\"app\",\"svc\":\"camera\",\"up\":\"no\"}",
                    "{\"name\":\"c\",\"target\":\"127.0.0.1:1\",\"off\":1}",
                    "{\"name\":\"c\"}", NULL};
                npf_jtok tk[64];
                npf_json jj;
                int i;
                CHECK(npf_json_parse(&jj, ok, strlen(ok), tk, 64) == 0 && npf_res_obj(&jj, 0, &a, e, sizeof e) == 0
                          && a.admin && !a.up && a.nproto == 2 && strcmp(a.proto[1], "camera/1") == 0 && a.ncaps == 2
                          && strcmp(a.caps[1], "ptz") == 0 && strcmp(a.title, "门口") == 0,
                      "an app object: versions, capabilities, up, access, the title cleaned: %s %s", e, a.title);
                npf_res_json1(&o, &a);
                CHECK(o.p && strstr(o.p, "\"access\":\"admin\",\"proto\":[\"camera/2\",\"camera/1\"],\"up\":false,"
                                         "\"caps\":[\"view\",\"ptz\"]"),
                      "written back: %s", o.p ? o.p : "-");
                npf_out_free(&o);
                for (i = 0; bad[i]; i++)
                    CHECK(npf_json_parse(&jj, bad[i], strlen(bad[i]), tk, 64) == 0 && npf_res_obj(&jj, 0, &a, e, sizeof e) < 0,
                          "bad resource object %s refused", bad[i]);
                {
                    static const char paused[] = "{\"name\":\"nas\",\"target\":\"127.0.0.1:5000\",\"off\":true}";
                    CHECK(npf_json_parse(&jj, paused, strlen(paused), tk, 64) == 0 && npf_res_obj(&jj, 0, &a, e, sizeof e) == 0
                              && a.off,
                          "a paused one: %s", e);
                    npf_res_json1(&o, &a);
                    CHECK(o.p && strstr(o.p, "\"off\":true"), "written back paused: %s", o.p ? o.p : "-");
                    npf_out_free(&o);
                }
            }
        }
        {   /* JSON there and back; names unique */
            npf_out o = {0};
            char *n1, *n2;
            npf_res_json(&o, r, 4);
            n1 = npf_res_normalize(o.p, o.len);
            n2 = n1 ? npf_res_normalize(n1, strlen(n1)) : NULL;
            CHECK(n1 && n2 && strcmp(n1, n2) == 0 && strstr(n1, "\"path\":\"/admin\"")
                      && strstr(n1, "\"type\":\"tcp\",\"svc\":\"http\"") && strstr(n1, "\"fixed\":true"),
                  "JSON round trip, a list's fixed kept: %s", n1 ? n1 : "-");
            {   /* one object (admin_res_put's): fixed not taken */
                static const char one[] = "{\"name\":\"a\",\"target\":\"127.0.0.1:1\",\"fixed\":true}";
                npf_jtok tk[16];
                npf_json jj;
                npf_res x;
                CHECK(npf_json_parse(&jj, one, strlen(one), tk, 16) == 0 && npf_res_obj(&jj, 0, &x, e, sizeof e) == 0 && !x.fixed,
                      "a single resource object: \"fixed\" not read");
            }
            free(n1);
            free(n2);
            static const char dup[] = "[{\"name\":\"a\",\"target\":\"127.0.0.1:1\"},"
                                      "{\"name\":\"a\",\"target\":\"127.0.0.1:2\"}]";
            errno = 0;
            n1 = npf_res_normalize(dup, strlen(dup));
            CHECK(!n1 && errno == EINVAL, "two of one name refused (EINVAL)");
            free(n1);
            npf_out_free(&o);
        }
    }


    /* UDP (data-channel.md 15): only "udp" resources let it through; "lan"
     * and "*" (net, socks) are TCP only, and a udp resource opens no TCP */
    {
        npf_policy q;
        npf_res r[3];
        memset(&q, 0, sizeof q);
        memset(r, 0, sizeof r);
        strcpy(r[0].name, "dns");
        strcpy(r[0].type, "udp");
        strcpy(r[0].target, "localhost:53");
        strcpy(r[1].name, "all");
        strcpy(r[1].type, "net");
        strcpy(r[1].target, "*");
        strcpy(r[2].name, "game");
        strcpy(r[2].type, "udp");
        strcpy(r[2].target, "192.0.2.7:27015");
        {
            char err[160];
            CHECK(npf_res_check(&r[0], err, sizeof err) == 0, "a udp resource is valid: %s", err);
        }
        CHECK(npf_res_rules(&q, r, 3) == 0 && q.nudp == 3, "udp rules (localhost is two): %d", q.nudp);
        CHECK(udp4(&q, "127.0.0.1", 53) && udp4(&q, "192.0.2.7", 27015), "the udp resources allow UDP");
        CHECK(!udp4(&q, "127.0.0.1", 54) && !udp4(&q, "10.0.0.1", 53), "nothing else: net * is TCP only");
        CHECK(allowed4(&q, "192.0.2.8", 80), "net * allows TCP");
        npf_policy_clear(&q);
        CHECK(q.nudp == 0 && !udp4(&q, "127.0.0.1", 53), "clear takes the udp rules too");
        memset(&q, 0, sizeof q);
        CHECK(npf_res_rules(&q, r, 1) == 0 && !allowed4(&q, "127.0.0.1", 53), "a udp resource opens no TCP");
        /* udp "*" and networks (the global TUN mode, tun.md): every UDP target,
         * or a network's (its ports); still no TCP, and no service type */
        {
            npf_res u[3];
            char err[160];
            memset(u, 0, sizeof u);
            strcpy(u[0].name, "lan10");
            strcpy(u[0].type, "udp");
            strcpy(u[0].target, "10.1.0.0/16");
            strcpy(u[1].name, "range");
            strcpy(u[1].type, "udp");
            strcpy(u[1].target, "192.0.2.9:5000-5100");
            strcpy(u[2].name, "any");
            strcpy(u[2].type, "udp");
            strcpy(u[2].target, "*");
            CHECK(npf_res_check(&u[0], err, sizeof err) == 0 && npf_res_check(&u[1], err, sizeof err) == 0
                      && npf_res_check(&u[2], err, sizeof err) == 0, "udp networks and * are valid: %s", err);
            CHECK(!npf_res_is_service(&u[0]) && !npf_res_is_service(&u[2]) && npf_res_is_service(&r[2]),
                  "a udp network is not a service, one HOST:PORT is");
            memset(&q, 0, sizeof q);
            CHECK(npf_res_rules(&q, u, 2) == 0 && udp4(&q, "10.1.200.3", 9) && udp4(&q, "192.0.2.9", 5050)
                      && !udp4(&q, "10.2.0.1", 9) && !udp4(&q, "192.0.2.9", 5101) && !allowed4(&q, "10.1.200.3", 9),
                  "a udp network: its addresses and ports, UDP only");
            memset(&q, 0, sizeof q);
            CHECK(npf_res_rules(&q, u, 3) == 0 && q.udp_any && udp4(&q, "203.0.113.5", 443) && !allowed4(&q, "203.0.113.5", 443),
                  "udp *: every UDP target, no TCP");
            npf_policy_clear(&q);
            CHECK(!q.udp_any && !udp4(&q, "203.0.113.5", 443), "clear takes udp * too");
            strcpy(u[0].svc, "dns");
            CHECK(npf_res_check(&u[0], err, sizeof err) < 0, "a service type is for one HOST:PORT only");
            strcpy(u[0].svc, "");
            strcpy(u[0].target, "lan");
            CHECK(npf_res_check(&u[0], err, sizeof err) == 0, "udp lan is valid: %s", err);
            memset(&q, 0, sizeof q);
            CHECK(npf_res_rules(&q, u, 1) == 0 && q.udp_lan && udp4(&q, "127.0.0.1", 53) && !udp4(&q, "203.0.113.5", 53)
                      && !allowed4(&q, "127.0.0.1", 53),
                  "udp lan: this host (and its private networks), UDP only, not the internet");
            npf_policy_clear(&q);
            CHECK(!q.udp_lan && !udp4(&q, "127.0.0.1", 53), "clear takes udp lan too");
            strcpy(u[0].target, "10.1.0.0/40");
            CHECK(npf_res_check(&u[0], err, sizeof err) < 0, "a bad prefix refused");
        }
    }

    /* the control interface (the web console) is never a forward's target */
    {
        struct sockaddr_storage g;
        struct sockaddr_in d;
        npf_res r;
        char err[200];
        memset(&g, 0, sizeof g);
        ((struct sockaddr_in *)&g)->sin_family = AF_INET;
        ((struct sockaddr_in *)&g)->sin_port = htons(24411);
        inet_pton(AF_INET, "127.158.73.84", &((struct sockaddr_in *)&g)->sin_addr);
        memset(&d, 0, sizeof d);
        d.sin_family = AF_INET;
        d.sin_port = htons(24411);
        inet_pton(AF_INET, "127.158.73.84", &d.sin_addr);
        CHECK(!npf_guard_blocked((struct sockaddr *)&d), "nothing guarded yet");
        CHECK(npf_guard_control(&g, 1) == 0 && npf_guard_control(&g, 1) == 0, "guarded (twice: once)");
        CHECK(npf_guard_blocked((struct sockaddr *)&d), "its own address and port");
        inet_pton(AF_INET, "127.0.0.1", &d.sin_addr);
        CHECK(npf_guard_blocked((struct sockaddr *)&d), "another loopback address, the same port");
        d.sin_port = htons(24412);
        CHECK(!npf_guard_blocked((struct sockaddr *)&d), "another port");
        d.sin_port = htons(24411);
        inet_pton(AF_INET, "192.0.2.9", &d.sin_addr);
        CHECK(!npf_guard_blocked((struct sockaddr *)&d), "another host's port");
        {   /* at most 4 at once: one more fails; one gone, its port free again */
            struct sockaddr_storage more[4];
            int i, ok = 1;
            for (i = 0; i < 4; i++) {
                more[i] = g;
                ((struct sockaddr_in *)&more[i])->sin_port = htons((uint16_t)(24420 + i));
                ok = ok && npf_guard_control(&more[i], 1) == (i < 3 ? 0 : -1);
            }
            CHECK(ok, "a fifth address: -1");
            for (i = 0; i < 3; i++)
                npf_guard_control(&more[i], 0);
            inet_pton(AF_INET, "127.0.0.1", &d.sin_addr);
            CHECK(npf_guard_blocked((struct sockaddr *)&d), "the others removed: the first stays");
            CHECK(npf_guard_control(&g, 0) == 0 && !npf_guard_blocked((struct sockaddr *)&d), "removed: not blocked");
        }
        memset(&r, 0, sizeof r);
        strcpy(r.name, "console");
        strcpy(r.type, "tcp");
        strcpy(r.target, "localhost:24411");
        CHECK(npf_res_check(&r, err, sizeof err) == 0, "a resource naming it is taken (the connection is what fails): %s", err);
    }
    {   /* scopes */
        static const char *view[] = {"view"};
        const char *js = "[\"web\",{\"res\":\"desk\",\"can\":[\"view\"]}]";
        npf_scope_item it[2] = {{"desk", NULL, 0}, {"cam", view, 1}};
        npf_jtok tk[32];
        npf_json jj;
        npf_res rs[3];
        npf_scope *a = NULL, *b = NULL;
        npf_out o = {0};
        char e[160];
        memset(rs, 0, sizeof rs);
        strcpy(rs[0].name, "web"), strcpy(rs[0].type, "tcp");
        strcpy(rs[1].name, "desk"), strcpy(rs[1].type, "app"), strcpy(rs[1].svc, "rustdesk");
        strcpy(rs[1].caps[0], "view"), strcpy(rs[1].caps[1], "control"), rs[1].ncaps = 2;
        strcpy(rs[2].name, "adm"), strcpy(rs[2].type, "tcp"), rs[2].admin = 1;
        CHECK(npf_json_parse(&jj, js, strlen(js), tk, 32) == 0 && npf_scope_read(&jj, 0, 0, &a, e, sizeof e) == 0
                  && a->n == 2 && a->g[0].ncan == -1 && a->g[1].ncan == 1 && npf_scope_check(a, rs, 3, e, sizeof e) == 0
                  && strcmp(a->g[1].svc, "rustdesk") == 0 && !a->g[0].svc[0],
              "a scope read and checked: an app item records its service type");
        npf_scope_json(&o, a, 0);
        CHECK(o.p && strcmp(o.p, js) == 0, "written as read (no service type): %s", o.p ? o.p : "");
        npf_out_free(&o);
        npf_scope_json(&o, a, 1);
        CHECK(o.p && strstr(o.p, "\"svc\":\"rustdesk\""), "stored: with it");
        npf_out_free(&o);
        CHECK(npf_json_parse(&jj, "[]", 2, tk, 32) == 0 && npf_scope_read(&jj, 0, 0, &b, e, sizeof e) < 0 && !b,
              "an empty list: not a scope (every resource is no list)");
        CHECK(npf_scope_items(it, 2, &b, e, sizeof e) == 0 && npf_scope_check(b, rs, 3, e, sizeof e) < 0
                  && strstr(e, "cam: no such resource"), "a resource not here: %s", e);
        free(b);
        strcpy(rs[2].name, "cam");
        CHECK(npf_scope_items(it, 2, &b, e, sizeof e) == 0 && npf_scope_check(b, rs, 3, e, sizeof e) < 0
                  && strstr(e, "for admins only"), "an admin-only one: %s", e);
        free(b);
        rs[2].admin = 0;
        CHECK(npf_scope_items(it, 2, &b, e, sizeof e) == 0 && npf_scope_check(b, rs, 3, e, sizeof e) < 0
                  && strstr(e, "an app's"), "a can of a tcp resource: %s", e);
        free(b);
        {   /* a tcp service with capabilities (a file share: read, write): given like an app's;
             * what its session was given goes to it before each connection's bytes */
            static const char *rd[] = {"read"}, *del[] = {"delete"};
            npf_res f, bad;
            npf_preface p, q;
            uint8_t hd[NPF_PREFACE_MAX];
            struct sockaddr_in sa;
            struct sockaddr_in6 s6;
            size_t n, len = 0;
            int k, part = 1;
            memset(&f, 0, sizeof f);
            strcpy(f.name, "cam"), strcpy(f.type, "tcp"), strcpy(f.svc, "http"), strcpy(f.target, "127.0.0.1:8080");
            strcpy(f.caps[0], "read"), strcpy(f.caps[1], "write"), f.ncaps = 2;
            bad = f;
            strcpy(bad.type, "net"), bad.svc[0] = 0, strcpy(bad.target, "lan");
            CHECK(npf_res_check(&f, e, sizeof e) == 0 && npf_res_check(&bad, e, sizeof e) < 0 && strstr(e, "tcp service's"),
                  "capabilities: a tcp service may have them, a network not: %s", e);
            rs[2] = f;
            it[1] = (npf_scope_item){"cam", rd, 1};
            CHECK(npf_scope_items(it, 2, &b, e, sizeof e) == 0 && npf_scope_check(b, rs, 3, e, sizeof e) == 0
                      && b->g[1].ncan == 1 && !b->g[1].svc[0], "a can of a tcp service with capabilities: taken");
            free(b);
            it[1] = (npf_scope_item){"cam", del, 1};
            CHECK(npf_scope_items(it, 2, &b, e, sizeof e) == 0 && npf_scope_check(b, rs, 3, e, sizeof e) < 0
                      && strstr(e, "no capability delete"), "one it does not have: %s", e);
            free(b);
            it[1] = (npf_scope_item){"cam", view, 1};
            memset(&rs[2], 0, sizeof rs[2]);
            strcpy(rs[2].name, "cam"), strcpy(rs[2].type, "tcp");
            memset(&sa, 0, sizeof sa);
            sa.sin_family = AF_INET, sa.sin_port = htons(8080), sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            memset(&s6, 0, sizeof s6);
            s6.sin6_family = AF_INET6, s6.sin6_port = htons(8080), s6.sin6_addr = in6addr_loopback;
            /* a loopback target: its port on every loopback address, of
             * either family (a service on localhost listens on both, and
             * a net of lan reaches each of them) */
            k = npf_res_target_is(&f, (struct sockaddr *)&sa) && npf_res_target_is(&f, (struct sockaddr *)&s6);
            sa.sin_port = htons(8081), s6.sin6_port = htons(8081);
            k = k && !npf_res_target_is(&f, (struct sockaddr *)&sa) && !npf_res_target_is(&f, (struct sockaddr *)&s6);
            sa.sin_port = htons(8080), s6.sin6_port = htons(8080), sa.sin_addr.s_addr = htonl(0x7f000002);
            k = k && npf_res_target_is(&f, (struct sockaddr *)&sa);
            strcpy(f.target, "[::1]:8080");
            k = k && npf_res_target_is(&f, (struct sockaddr *)&sa) && npf_res_target_is(&f, (struct sockaddr *)&s6);
            strcpy(f.target, "localhost:8080");
            k = k && npf_res_target_is(&f, (struct sockaddr *)&sa) && npf_res_target_is(&f, (struct sockaddr *)&s6);
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            CHECK(k && npf_res_target_is(&f, (struct sockaddr *)&sa),
                  "a resource's target on a loopback address and an address reached: any loopback address, the same port");
            /* another address: that one alone, and no loopback address */
            strcpy(f.target, "192.168.7.5:8080");
            k = !npf_res_target_is(&f, (struct sockaddr *)&sa) && !npf_res_target_is(&f, (struct sockaddr *)&s6);
            sa.sin_addr.s_addr = htonl(0xc0a80705);
            k = k && npf_res_target_is(&f, (struct sockaddr *)&sa);
            sa.sin_addr.s_addr = htonl(0xc0a80706);
            CHECK(k && !npf_res_target_is(&f, (struct sockaddr *)&sa),
                  "a target that is not a loopback address: the same address and port only");
            sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            strcpy(f.target, "localhost:8080");
            {
                /* every spelling of an address that the resource's own rule
                 * lets through is the resource's target too (its connection
                 * gets the preface: publish.c): never allowed and not it */
                static const char *const tgt[] = {"127.0.0.1:8080", "localhost:8080", "0.0.0.0:8080",
                                                  "[::ffff:127.0.0.1]:8080"};
                static const char *const sp[] = {"127.0.0.1", "0.0.0.0", "::ffff:127.0.0.1", "::ffff:0.0.0.0",
                                                 "::ffff:7f00:1", "::1"};
                int ti, si, holes = 0, is[4] = {0}, v6lo[4] = {0};
                for (ti = 0; ti < 4; ti++) {
                    npf_policy tp;
                    memset(&tp, 0, sizeof tp);
                    strcpy(f.target, tgt[ti]);
                    k = npf_res_rules(&tp, &f, 1);
                    for (si = 0; si < 6; si++) {
                        struct sockaddr_storage to;
                        int al, it;
                        npf_addr_ip(sp[si], 8080, &to);
                        al = npf_policy_allowed(&tp, (struct sockaddr *)&to);
                        it = npf_res_target_is(&f, (struct sockaddr *)&to);
                        if (k < 0 || (al && !it))
                            holes++, printf("     (target %s: %s allowed and not the target)\n", tgt[ti], sp[si]);
                        is[ti] += it && si < 5;
                        v6lo[ti] += it && si == 5;
                        npf_addr_ip(sp[si], 8081, &to);
                        holes += npf_res_target_is(&f, (struct sockaddr *)&to);     /* (another port: never) */
                    }
                }
                CHECK(!holes, "a capability resource: no address its rule allows that is not its target (%d)", holes);
                CHECK(is[0] == 5 && v6lo[0] == 1 && is[1] == 5 && v6lo[1] == 1,
                      "127.0.0.1 as 0.0.0.0 and v4-mapped is the target 127.0.0.1 (%d of 5), and ::1; localhost's too "
                      "(%d of 5)", is[0], is[1]);
                CHECK(is[2] == 5 && v6lo[2] == 1 && is[3] == 5 && v6lo[3] == 1,
                      "a target written 0.0.0.0 or v4-mapped is the loopback address reached (%d, %d of 5)", is[2], is[3]);
                {
                    /* what a net of lan lets through of the host itself
                     * (the preface's hole of 2026-12-04: ::1, 127.0.0.2 and
                     * [::] reached the service of 127.0.0.1:8080 without it) */
                    static const char *const lo[] = {"::1", "127.0.0.2", "127.255.255.254", "::ffff:127.0.0.2", "::"};
                    struct sockaddr_storage o;
                    npf_policy lp;
                    int li, miss = 0;
                    memset(&lp, 0, sizeof lp);
                    strcpy(f.target, "127.0.0.1:8080");
                    CHECK(npf_policy_add(&lp, "lan") == 0, "a net of lan");
                    for (li = 0; li < 5; li++) {
                        npf_addr_ip(lo[li], 8080, &o);
                        if (npf_policy_allowed(&lp, (struct sockaddr *)&o) && !npf_res_target_is(&f, (struct sockaddr *)&o))
                            miss++, printf("     (%s allowed by lan and not the target)\n", lo[li]);
                    }
                    CHECK(!miss, "every loopback address lan allows is the loopback target's service (%d not)", miss);
                    npf_addr_ip("::ffff:192.168.7.5", 8080, &o);
                    CHECK(!npf_res_target_is(&f, (struct sockaddr *)&o), "another address v4-mapped: not it");
                }
            }
            memset(&p, 0, sizeof p);
            strcpy(p.can, "read write"), strcpy(p.res, "cam"), strcpy(p.from, "member 5 Fay\x01");
            n = npf_preface_write(hd, sizeof hd, &p);
            for (k = 0; k < (int)n; k++)
                part = part && npf_preface_read(hd, (size_t)k, &q, &len) == 0;
            CHECK(n > 16 && npf_preface_write(hd, 20, &p) == 0 && part && npf_preface_read(hd, n + 9, &q, &len) == 1 && len == n
                      && strcmp(q.can, "read write") == 0 && strcmp(q.res, "cam") == 0 && strcmp(q.from, "member 5 Fay?") == 0
                      && npf_preface_can(&q, "write") && npf_preface_can(&q, "read") && !npf_preface_can(&q, "rea")
                      && !npf_preface_can(&q, "writ") && !npf_preface_can(&q, ""),
                  "the preface: written, not told before it is whole, read back (a control byte not kept), its capabilities whole words");
            p.can[0] = 0;
            n = npf_preface_write(hd, sizeof hd, &p);
            k = npf_preface_read(hd, n, &q, &len) == 1 && !npf_preface_can(&q, "write") && !q.can[0];
            hd[14] = 0xff;                      /* a length no header of ours has */
            k = k && npf_preface_read(hd, n, &q, &len) == -2;
            hd[14] = 0, hd[15] = 2;             /* a TLV cut off */
            k = k && npf_preface_read(hd, 18, &q, &len) == -2;
            hd[12] = 0x11;                      /* version 1 */
            CHECK(k && npf_preface_read(hd, n, &q, &len) == -2 && npf_preface_read((const uint8_t *)"GET / HTTP/1.1\r\n", 16, &q, &len) == -1
                      && npf_preface_read((const uint8_t *)"\r\n\r\n", 4, &q, &len) == 0
                      && npf_preface_read((const uint8_t *)"\r\nX", 3, &q, &len) == -1,
                  "the preface: none given is no capability; a broken one refused; a request is not one, told by its first bytes");
        }
        it[1] = (npf_scope_item){"desk", view, 1};
        CHECK(npf_scope_items(it, 2, &b, e, sizeof e) == 0 && npf_scope_check(b, rs, 3, e, sizeof e) < 0
                  && strstr(e, "twice"), "a resource twice: %s", e);
        free(b);
        it[1] = (npf_scope_item){"cam", NULL, 0};
        it[0].can = view, it[0].ncan = 1;
        CHECK(npf_scope_items(it, 2, &b, e, sizeof e) == 0 && npf_scope_check(b, rs, 3, e, sizeof e) == 0
                  && npf_scope_merge(&b, a) == 0 && b->n == 3 && b->g[0].ncan == 1,
              "joined: the names' union, desk's can view and view");
        a->g[1].ncan = -1;
        CHECK(npf_scope_merge(&b, a) == 0 && b->n == 3 && b->g[0].ncan == -1, "a can of all joined: all");
        strcpy(a->g[1].svc, "camera");
        CHECK(npf_scope_merge(&b, a) == 0 && b->n == 4 && !npf_scope_find(a, &rs[1]) && npf_scope_find(b, &rs[1]),
              "another service type by that name: another item, not that resource's");
        CHECK(npf_scope_within(a, b) && !npf_scope_within(b, a) && npf_scope_within(a, NULL) && !npf_scope_within(NULL, a)
                  && npf_scope_within(NULL, NULL), "within: a scope in what it was joined into, not the other way; every "
              "resource holds any scope and is in none");
        {
            int more;
            b->g[3].ncan = 0;               /* (a's second item, of every capability) */
            more = !npf_scope_within(a, b);
            a->g[1].ncan = b->g[3].ncan = 1;
            strcpy(a->g[1].can[0], "view"), strcpy(b->g[3].can[0], "control");
            more = more && !npf_scope_within(a, b);
            strcpy(b->g[3].can[1], "view"), b->g[3].ncan = 2;
            CHECK(more && npf_scope_within(a, b), "within: no capability more (every one is more than some, another one too)");
        }
        CHECK(npf_scope_merge(&b, NULL) == 0 && !b && npf_scope_merge(&b, a) == 0 && !b, "every resource joined: every one");
        free(a);
        CHECK(npf_scope_covers("web\ndesk view control\n", "desk view\n") && npf_scope_covers("a\n", "")
                  && !npf_scope_covers("web\n", "web\ndesk\n") && !npf_scope_covers("desk view\n", "desk view control\n")
                  && !npf_scope_covers("desk viewer\n", "desk view\n") && !npf_scope_covers("webs\n", "web\n"),
              "covers: every old name and capability among the new ones, whole words only");
    }
    return fails;
}
