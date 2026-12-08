/* UDP sockets, recovery and network-change monitoring. */
#define _GNU_SOURCE
#include "npf/sys.h"
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

#include "npf/node.h"
#include "npf/platform.h"

#include "node_internal.h"
#include "home.h"

static void udp_failed(npf_node *n, int fd, const char *why);
static void node_net_check(npf_node *n, const char *why, int reclaimed, int ping_ms);

/* ---- UDP ---- */

static void udp_cb(npf_loop *loop, int fd, unsigned ev, void *arg)
{
    npf_node *n = arg;
    int k;
    (void)loop;
    /* a bounded batch: the loop is level-triggered, the rest is read on the
     * next turn after the timers (a flood does not starve them) */
    for (k = 0; k < 256; k++) {
        uint8_t buf[2048];
        struct sockaddr_storage from;
        socklen_t fl = sizeof from;
        ssize_t r = recvfrom(fd, buf, sizeof buf, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        if (r < 0) {
            int se = 0;
            socklen_t sl = sizeof se;
            if (!npf_sock_again() && npf_sock_broken())
                udp_failed(n, fd, npf_sock_strerror());
            else if ((ev & NPF_EV_ERROR) && getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&se, &sl) == 0
                     && npf_sock_broken_code(se))
                udp_failed(n, fd, npf_sock_strerror_code(se));
            break;
        }
        node_udp_input(n, fd, buf, (size_t)r, &from);
    }
}

/* a main socket of family fam bound to port (0: any; IPv6: v6 only), on the
 * loop: the fd and its port in *bound, or -1 */
static int udp_open(npf_node *n, int fam, uint16_t port, uint16_t *bound)
{
    struct sockaddr_storage a;
    socklen_t al = sizeof a;
    int fd = npf_udp_socket(fam, 0, !n->cfg.secure), one = 1, sz = 4 << 20;
    if (fd < 0)
        return -1;
    if (fam == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&one, sizeof one);
    npf_addr_set(&a, fam, (const uint8_t[16]){0}, port);    /* every address */
    /* AnLiu bursts at its pacing rate; a small receive buffer drops whole
     * flights while the loop is busy. The kernel caps this at rmem_max. */
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, (const char *)&sz, sizeof sz);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, (const char *)&sz, sizeof sz);
    if (bind(fd, (struct sockaddr *)&a, npf_addr_len(&a)) < 0
        || getsockname(fd, (struct sockaddr *)&a, &al) < 0 || npf_loop_add(n->loop, fd, NPF_EV_READ, udp_cb, n) < 0) {
        npf_sock_close(fd);
        return -1;
    }
    *bound = npf_addr_port(&a);
    return fd;
}

/* npf_net_route; tests: NPF_TEST_ROUTE_FILE's first line ("-" when there
 * is no file): a VPN coming and going without one */
static void node_route(const npf_node *n, char *out, size_t sz)
{
    FILE *f;
    if (!n->th.route_file) {
        npf_net_route(out, sz);
        return;
    }
    snprintf(out, sz, "-");
    if ((f = fopen(n->th.route_file, "r")) != NULL) {
        if (fgets(out, (int)sz, f))
            out[strcspn(out, "\r\n")] = 0;
        fclose(f);
    }
}

int node_udp_open(npf_node *n)
{
    if ((n->udp_fd = udp_open(n, AF_INET, (uint16_t)n->cfg.udp_port, &n->udp_port)) < 0)
        return -1;
    /* the IPv6 main socket (nat-traversal.md 7.1 S0; direct peers at IPv6
     * addresses): the IPv4 port when it is free; none when the host has no
     * IPv6 (not an error) */
    if ((n->udp6_fd = udp_open(n, AF_INET6, n->udp_port, &n->udp6_port)) < 0)
        n->udp6_fd = udp_open(n, AF_INET6, 0, &n->udp6_port);
    n->udp_route[0] = 0;
    if (!n->cfg.secure)
        node_route(n, n->udp_route, sizeof n->udp_route);
    return 0;
}

void node_udp_close(npf_node *n)
{
    if (n->udp_fd >= 0) {
        node_home_udp_closed(n);
        npf_loop_del(n->loop, n->udp_fd);
        npf_sock_close(n->udp_fd);
    }
    if (n->udp6_fd >= 0) {
        npf_loop_del(n->loop, n->udp6_fd);
        npf_sock_close(n->udp6_fd);
    }
    n->udp_fd = n->udp6_fd = -1;
}

/* ---- UDP on demand (cfg.udp_on_demand: hosted clients) ---- */

/* a new main socket (another port): the address the last probe found is not
 * this socket's, unless the operator says it is public and that probe agreed */
static void udp_new_port(npf_node *n)
{
    node_touch(n);
    if (n->cfg.udp_public && n->nat_valid && n->nat_udp && n->nat_kept_port) {
        n->srflx.sin_port = htons(n->udp_port);
        n->pred_port = 0;
        node_nat_regather(n);
        npf_log("udp: open (port %u), public as configured", n->udp_port);
    } else {
        /* the NAT measured before (a full probe): this socket's mapping only */
        n->nat_quick = n->nat_udp && n->nat.allocation != NPF_ALLOC_UNKNOWN;
        n->nat_valid = 0;
        npf_log("udp: open (port %u), %s", n->udp_port,
                n->nat_quick ? "its mapping to be measured (the NAT's port allocation is known)"
                             : "its NAT profile to be measured");
    }
}

int npf_node_udp_open(npf_node *n)
{
    if (!n->cfg.udp_on_demand || n->udp_fd >= 0)
        return 0;
    if (node_udp_open(n) < 0) {
        npf_loge("udp: cannot open the socket: %s", npf_sock_strerror());
        return -1;
    }
    udp_new_port(n);
    return 0;
}

int npf_node_udp_ready(npf_node *n)
{
    if (!n->cfg.udp_on_demand)
        return 1;
    if (n->udp_fd < 0 && npf_node_udp_open(n) < 0)
        return 1;                       /* none: the session goes without (the WS relay) */
    if (n->nat_valid)
        return 1;
    if (!n->probe)
        node_nat_refresh(n);
    if (!n->probe)
        return 1;                       /* no probe servers: as without one (local tests) */
    n->udp_waiters = 1;
    return 0;
}

void node_udp_close_idle(npf_node *n)
{
    if (n->udp_fd < 0 || n->udp_waiters)
        return;                             /* sessions wait for its profile: they need it */
    npf_natprobe_cancel(n->probe);
    n->probe = NULL;
    node_udp_close(n);
    npf_log("udp: closed until a session needs it");
}

/* ---- the network watch ----
 * libnpf mends its connections by itself when the process was suspended (an
 * iOS app in the background, a laptop's sleep) or the network changed (Wi-Fi
 * to mobile data): the application does nothing. A timer tick that comes
 * late tells a suspension (npf_mono_ms counts sleep); the interfaces'
 * addresses tell another network. Either way the signaling connection is
 * pinged at once (dropped when it does not answer), the NAT measured again,
 * the direct paths checked both ways, and the peers waiting to reconnect try
 * now. A main socket that failed (iOS reclaims a suspended app's sockets) is
 * reopened; the calls on it end and their peers reconnect (those on the WS
 * relay are on none and stay). */

#define WATCH_TICK_MS    2000
#define WATCH_LATE_MS    10000          /* a tick this late: the process was suspended */
#define NETCHECK_MS      8000           /* the signaling must answer a check's ping this soon */
#define NETCHECK_UDP_MS  3000           /* ... over UDP */
#define UDP_REOPEN_RETRY_MS 5000

/* a digest of the interfaces' addresses: IPv4, and the /64 prefix of global
 * IPv6 ones (temporary addresses change within it every day); in any order */
static uint32_t addrs_digest(void)
{
    npf_ifaddr a[32];
    int k, cnt = npf_if_list(a, 32);
    uint32_t sum = 0, nused = 0;
    for (k = 0; k < cnt; k++) {
        uint32_t h = 2166136261u;
        int i, len;
        if (a[k].loopback)
            continue;
        if (a[k].family == AF_INET6) {
            if ((a[k].addr[0] & 0xe0) != 0x20)  /* 2000::/3 only */
                continue;
            len = 8;
        } else {
            len = 4;
        }
        h = (h ^ (uint32_t)a[k].family) * 16777619u;
        for (i = 0; i < len; i++)
            h = (h ^ a[k].addr[i]) * 16777619u;
        sum += h;
        nused++;
    }
    return (sum ^ (nused * 2654435761u)) | 1;   /* never 0 ("not yet") */
}

/* the zero-length datagram to the discard port of the loopback: a socket
 * that has failed says so (an unconnected UDP socket hears no ICMP) */
static int udp_alive(int fd, int family)
{
    struct sockaddr_storage to;
    npf_addr_parse(family == AF_INET6 ? "[::1]:9" : "127.0.0.1:9", &to);
    if (sendto(fd, "", 0, 0, (struct sockaddr *)&to, npf_addr_len(&to)) >= 0)
        return 1;
    return npf_sock_again() || !npf_sock_broken();
}

/* a main socket that failed (udp_alive), the IPv4 one first; -1 none */
static int udp_dead(const npf_node *n)
{
    return n->udp_fd >= 0 && !udp_alive(n->udp_fd, AF_INET)      ? n->udp_fd
           : n->udp6_fd >= 0 && !udp_alive(n->udp6_fd, AF_INET6) ? n->udp6_fd
                                                                  : -1;
}

static void udp_reopen_cb(npf_loop *loop, void *arg)
{
    npf_node *n = arg;
    int old4 = n->udp_fd, old6 = n->udp6_fd, waiters = n->udp_waiters;
    uint16_t was = n->udp_port;
    (void)loop;
    n->t_udp_reopen = NULL;
    npf_natprobe_cancel(n->probe);
    n->probe = NULL;
    if (old4 >= 0)
        npf_node_calls_lost_fd(n, old4, "udp_socket_failed");
    if (old6 >= 0)
        npf_node_calls_lost_fd(n, old6, "udp_socket_failed");
    node_udp_close(n);
    n->udp_waiters = 0;
    if (n->cfg.udp_on_demand) {             /* the next session opens them */
        if (!waiters) {
            npf_log("udp: closed until a session needs it");
            return;
        }
        /* sessions waited for the profile: open and measure again now, they
         * start when it is there (they were left waiting for good) */
        if (npf_node_udp_ready(n) && n->on_udp_ready)
            n->on_udp_ready(n, n->hook_arg);
        return;
    }
    if (node_udp_open(n) < 0) {
        npf_loge("udp: cannot open the socket again: %s; trying again in %d s", npf_sock_strerror(),
                 UDP_REOPEN_RETRY_MS / 1000);
        n->t_udp_reopen = npf_timer_add(n->loop, UDP_REOPEN_RETRY_MS, udp_reopen_cb, n);
        return;
    }
    udp_new_port(n);
    if (n->udp_port != was && !n->cfg.offline)
        node_portmap_restart(n);
    node_net_check(n, "the UDP socket was reopened", n->udp_lost, NETCHECK_MS);
    n->udp_lost = 0;
}

/* a main socket failed: out of the loop now (no busy loop on its error),
 * reopened right after this callback */
static void udp_failed(npf_node *n, int fd, const char *why)
{
    npf_loop_del(n->loop, fd);
    n->udp_lost = 1;                        /* the system took it back, maybe the others too */
    if (n->t_udp_reopen)
        return;
    npf_logw("udp: the %s socket failed (%s), reopening", fd == n->udp6_fd ? "IPv6" : "IPv4", why);
    n->t_udp_reopen = npf_timer_add(n->loop, 0, udp_reopen_cb, n);
}

void npf_node_set_secure(npf_node *n, int on)
{
    if (n->cfg.secure == (on != 0))
        return;
    n->cfg.secure = on != 0;
    npf_log("connect_mode %s: %s", on ? "secure" : "p2p",
            on ? "relays only, no address to the peers, a VPN kept" : "direct paths first, around a VPN");
    /* the sessions open again under it; p2p: reported after the full
     * measurement (nat_settled), not the secure one meanwhile */
    if (npf_node_udp_reset(n, "connect_mode changed") < 0 || on)
        npf_node_report_nat(n);
}

int npf_node_udp_reset(npf_node *n, const char *why)
{
    if (n->t_udp_reopen)
        return n->cfg.udp_on_demand ? -1 : 0;
    if (n->udp_fd < 0 && n->udp6_fd < 0)
        return -1;
    npf_log("udp: opening the sockets again (%s)", why);
    if (n->udp_fd >= 0)
        npf_loop_del(n->loop, n->udp_fd);
    if (n->udp6_fd >= 0)
        npf_loop_del(n->loop, n->udp6_fd);
    n->t_udp_reopen = npf_timer_add(n->loop, 0, udp_reopen_cb, n);
    return n->cfg.udp_on_demand ? -1 : 0;
}

static void netcheck_cb(npf_loop *loop, void *arg)
{
    npf_node *n = arg;
    (void)loop;
    n->t_netcheck = NULL;
    if (node_sig(n) && n->online && npf_sig_last_rx(node_sig(n)) < n->netcheck_ms) {
        n->backoff_ms = 0;
        if (n->netcheck_path) {
            n->sc.udp_bad = 1;                 /* the WebSocket at once */
            node_touch(n);
            npf_log("signaling: no answer over udp either, using ws; udp again in 10 min");
        }
        node_nat_unheard(n);
        node_sig_abort(n, n->netcheck_path ? "no answer over udp" : "no answer after a network change");
        node_reconnect_now(n);              /* not after the reconnect's second (sig_gone: the timer is gone here) */
    }
}

/* a call's UDP path (direct, the UDP relay) silent while relied on: the
 * node's UDP may be cut, signaling over UDP with it, and the call's request
 * for the WS relay would wait for the signaling watchdog (35 s at most) and
 * a reconnect. A ping that must be answered as after a network change, else
 * the WebSocket at once (the calls send again at its login: node_calls_relogin) */
void node_sig_udp_check(npf_node *n)
{
    if (!node_sig(n) || !n->online || npf_sig_via(node_sig(n))[0] != 'u' || n->t_netcheck)
        return;
    npf_log("signaling: a call's udp path went silent: pinging the server over udp (%d s)", NETCHECK_UDP_MS / 1000);
    n->netcheck_ms = npf_mono_ms();
    n->netcheck_path = 1;
    n->nat_told = 0;
    npf_sig_ping(node_sig(n));
    n->t_netcheck = npf_timer_add(n->loop, NETCHECK_UDP_MS, netcheck_cb, n);
}

/* the way around a VPN is chosen when a socket opens (npf_udp_socket): a
 * VPN up after the main sockets (Clash switched on, the node running)
 * takes them into it, its proxy perhaps carrying no UDP, with no error
 * ever; a VPN gone, or another interface under it, leaves them bound where
 * they should not be. Opened again when the way changed: 1 (reclaimed:
 * the check it replaces was a suspension's: the reopen's says so too) */
static int udp_route_moved(npf_node *n, int reclaimed)
{
    char r[sizeof n->udp_route];
    if (!n->udp_route[0] || n->t_udp_reopen || (n->udp_fd < 0 && n->udp6_fd < 0))
        return 0;
    node_route(n, r, sizeof r);
    if (!r[0] || strcmp(r, n->udp_route) == 0)
        return 0;
    npf_log("udp: the sockets went %s, now %s is the way", strcmp(n->udp_route, "-") == 0 ? "the default route" : n->udp_route,
            strcmp(r, "-") == 0 ? "the default route" : r);
    n->udp_lost |= reclaimed;
    npf_node_udp_reset(n, "the way around a VPN changed");
    return 1;
}

/* reclaimed: the system may have taken this process's sockets back (it was
 * suspended, or a main socket failed): the listeners are made again too;
 * ping_ms: how soon the signaling must answer over the WebSocket; 0: its
 * connection is on the route the system left and is made again at once */
static void node_net_check(npf_node *n, const char *why, int reclaimed, int ping_ms)
{
    int fd;
    npf_log("network: %s: checking the connections", why);
    n->net_ms = npf_mono_ms();
    if (!n->t_udp_reopen && (fd = udp_dead(n)) >= 0) {
        udp_failed(n, fd, npf_sock_strerror());
        return;                             /* the reopen checks again */
    }
    if (udp_route_moved(n, reclaimed))
        return;                             /* (a VPN came or went) the reopen checks again */
    n->sc.udp_bad = 0;                         /* UDP signaling may work here (signaling-udp.md 5.3) */
    node_touch(n);
    if (!n->cfg.offline && !n->dormant) {
        if (node_sig(n) && n->online) {
            /* UDP: the server learns the new address from the ping; the
             * session is likely gone when it does not answer in 3 s */
            int udp = npf_sig_via(node_sig(n))[0] == 'u';
            n->netcheck_ms = npf_mono_ms();
            n->netcheck_path = 0;
            n->nat_told = 0;                /* (node_nat_unheard: what the calls report from here on) */
            npf_timer_stop(n->loop, &n->t_netcheck);
            if (udp || ping_ms) {
                npf_sig_ping(node_sig(n));
                n->t_netcheck = npf_timer_add(n->loop, udp ? NETCHECK_UDP_MS : ping_ms, netcheck_cb, n);
            } else {
                n->backoff_ms = 0;
                node_sig_abort(n, "the default route changed");
                node_reconnect_now(n);
            }
            if (n->udp_fd >= 0) {           /* the mapping (perhaps a new NAT) */
                n->nat_quick = n->nat_udp && n->nat.allocation != NPF_ALLOC_UNKNOWN;
                node_nat_refresh(n);
            }
        } else {
            node_reconnect_now(n);
        }
    }
    npf_node_check_paths(n, why);
    node_home_net_change(n);                /* the spare follows a new address at once */
    node_rs_net_change(n);                  /* the relays' round trips: of the network before */
    if (!n->repunch_on_nat)                 /* the mapping before: nat_settled compares */
        n->srflx_was = n->nat_valid && n->nat_udp ? n->srflx : (struct sockaddr_in){0};
    n->repunch_on_nat = 1;                  /* with the new NAT's candidates (nat.c) */
    node_portmap_net_change(n);             /* another router: its mapping */
    if (n->hooks.on_net_change)
        n->hooks.on_net_change(n, why, reclaimed, n->hook_arg);
}

static void watch_cb(npf_loop *loop, void *arg)
{
    npf_node *n = arg;
    int64_t now = npf_mono_ms(), late = now - n->watch_ms - WATCH_TICK_MS;
    uint32_t d = addrs_digest(), src = npf_net_src(!n->cfg.secure);
    char why[64];
    int dead, first = n->watch_addrs == 0, addrs = d != n->watch_addrs, way = src && src != n->watch_src;
    n->t_watch = npf_timer_add(loop, WATCH_TICK_MS, watch_cb, n);
    n->watch_ms = now;
    n->watch_addrs = d;
    if (src)                                /* no way out now: the one before, until there is one */
        n->watch_src = src;
#ifndef _WIN32
    {   /* tests: NPF_TEST_UDP_FAIL=FILE: when FILE appears, the IPv4 socket
         * fails as a reclaimed one does (every call on it: ENOTSOCK) */
        const char *f = n->th.udp_fail;
        int z;
        if (f && n->udp_fd >= 0 && remove(f) == 0 && (z = open("/dev/null", O_RDONLY)) >= 0) {
            npf_logw("test: the UDP socket fails now");
            dup2(z, n->udp_fd);
            close(z);
        }
        /* tests: NPF_TEST_WS_FILE=FILE: while FILE exists the node has no
         * UDP (its profile says so, its sessions move to the WS relay); when
         * it goes, UDP works again (the sessions go back, udp_back) */
        if ((f = n->th.ws_file) != NULL && (z = access(f, F_OK) == 0) != n->th.no_udp) {
            n->th.no_udp = z;
            npf_logw("test: UDP %s", z ? "gone" : "back");
            npf_node_report_nat(n);         /* as a probe's new profile would */
            if (!z) {
                n->udp_back_ms = npf_mono_ms();
                n->sc.udp_bad = 0;
                node_touch(n);
            }
            npf_node_calls_decide(n);
            if (z && node_sig(n) && n->online && npf_sig_via(node_sig(n))[0] == 'u') {
                /* signaling on UDP: on the WebSocket within 1-2 s (signaling-udp.md 11.4) */
                node_sig_abort(n, "test: no UDP");
                node_reconnect_now(n);
            }
        }
    }
#endif
#ifndef _WIN32
    {   /* tests: NPF_TEST_SIG_OFF=FILE: while FILE exists the node has no
         * signaling (the connection dropped, none made); when it goes, one
         * at once: offline as a phone in the background, or a network gone */
        const char *f = n->th.sig_off_file;
        int z;
        if (f && (z = access(f, F_OK) == 0) != n->sig_off) {
            n->sig_off = z;
            npf_logw("test: signaling %s", z ? "off" : "back");
            if (!z)
                node_reconnect_now(n);
            else if (node_sig(n))
                node_sig_abort(n, "test: signaling off");
        }
    }
#endif
    /* a failed socket may never wake the loop (epoll forgets a descriptor
     * that is gone): asked every tick, one empty datagram each */
    if (!n->t_udp_reopen && (dead = udp_dead(n)) >= 0) {   /* the error of the one that failed */
        udp_failed(n, dead, npf_sock_strerror());
        return;                             /* the reopen checks the connections */
    }
    /* a VPN up or down: every 10 s (its route may come after its address;
     * at an address change node_net_check looks at once) */
    if (++n->watch_n % 5 == 0 && udp_route_moved(n, 0))
        return;                             /* the reopen checks the connections */
    if (late >= WATCH_LATE_MS) {
        snprintf(why, sizeof why, "suspended for %lld s", (long long)(late / 1000));
        node_net_check(n, why, 1, NETCHECK_MS);
    } else if (!first && (addrs || way)) {
        /* the default route on another interface with every address as it
         * was: a phone leaves a weak Wi-Fi for mobile data while the Wi-Fi
         * stays connected (2026-12-08: nothing measured the carrier's NAT,
         * the session 22 s on the relay, until the Wi-Fi was back). The
         * signaling's TCP connection stays on the route before, and that
         * one is going: made again on the new one, whatever it still
         * answers - a ping answered in 1.5 s, then nothing for the 21 s
         * until the Wi-Fi was torn down; the profile of the carrier's NAT
         * waited in it, the session 27 s on the relay (2026-12-09) */
        n->net_moved = 1;                   /* (nat_settled: the calls' direct paths go) */
        node_net_check(n, addrs ? "the addresses changed" : "the default route changed", 0, addrs ? NETCHECK_MS : 0);
    }
}

/* the system said the network may have changed (an app's callback): looked
 * at now, not at the next tick; nothing happens when nothing changed */
void npf_node_net_look(npf_node *n)
{
    if (!n->t_watch)
        return;
    npf_timer_stop(n->loop, &n->t_watch);
    watch_cb(n->loop, n);
}

void node_watch_start(npf_node *n)
{
    if (n->cfg.udp_on_demand)
        return;                             /* hosted clients: servers, many instances */
    n->watch_ms = npf_mono_ms();
    n->watch_addrs = addrs_digest();
    n->watch_src = npf_net_src(!n->cfg.secure);
    n->t_watch = npf_timer_add(n->loop, WATCH_TICK_MS, watch_cb, n);
}
