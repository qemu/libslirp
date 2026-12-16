/* SPDX-License-Identifier: BSD-3-Clause */
/*
 * Tests for slirp_add_hostxfwd_bound(): host forwardings requested with port 0
 * must report the address the host socket was really bound to, and that
 * address must be usable to remove the forwarding again. No packets are
 * exchanged, so the callbacks below are stubs.
 */
#include "slirp.h"

static void register_poll_socket(slirp_os_socket fd, void *opaque)
{
}

static void unregister_poll_socket(slirp_os_socket fd, void *opaque)
{
}

static int64_t clock_get_ns(void *opaque)
{
    return 0;
}

static void *timer_new_opaque(SlirpTimerId id, void *cb_opaque, void *opaque)
{
    return g_new0(int, 1);
}

static void timer_free(void *timer, void *opaque)
{
    g_free(timer);
}

static void timer_mod(void *timer, int64_t expire_time, void *opaque)
{
}

static SlirpCb callbacks = {
    .clock_get_ns = clock_get_ns,
    .timer_free = timer_free,
    .timer_mod = timer_mod,
    .timer_new_opaque = timer_new_opaque,
    .register_poll_socket = register_poll_socket,
    .unregister_poll_socket = unregister_poll_socket,
};

static Slirp *new_slirp(void)
{
    SlirpConfig cfg = {
        .version = SLIRP_CONFIG_VERSION_MAX,
        .in_enabled = true,
        .vnetwork.s_addr = htonl(0x0a000200),
        .vnetmask.s_addr = htonl(0xffffff00),
        .vhost.s_addr = htonl(0x0a000202),
        .vdhcp_start.s_addr = htonl(0x0a00020f),
        .vnameserver.s_addr = htonl(0x0a000203),
        .in6_enabled = true,
        .vprefix_len = 64,
        .vhost6 = { { { 0xfe, 0xc0, [15] = 2 } } },
        .vnameserver6 = { { { 0xfe, 0xc0, [15] = 3 } } },
    };

    inet_pton(AF_INET6, "fec0::", &cfg.vprefix_addr6);
    return slirp_new(&cfg, &callbacks, NULL);
}

/*
 * IPv4 TCP/UDP: bind 127.0.0.1:0, check the returned address carries the port
 * picked by the host, and that only that address removes the forwarding.
 */
static void test_inet(Slirp *s, int flags)
{
    struct sockaddr_in haddr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    struct sockaddr_in gaddr = {
        .sin_family = AF_INET,
        .sin_port = htons(22),
    };
    struct sockaddr_in bound;
    socklen_t boundlen = sizeof(bound);

    g_assert_cmpint(
        slirp_add_hostxfwd_bound(s, (struct sockaddr *)&haddr, sizeof(haddr),
                                 (struct sockaddr *)&gaddr, sizeof(gaddr),
                                 flags, (struct sockaddr *)&bound, &boundlen),
        ==, 0);
    g_assert_cmpuint(boundlen, ==, sizeof(bound));
    g_assert_cmpint(bound.sin_family, ==, AF_INET);
    g_assert_cmphex(bound.sin_addr.s_addr, ==, htonl(INADDR_LOOPBACK));
    g_assert_cmpuint(bound.sin_port, !=, 0);

    /* The requested address with port 0 does not match the forwarding */
    g_assert_cmpint(slirp_remove_hostxfwd(s, (struct sockaddr *)&haddr,
                                          sizeof(haddr), flags),
                    ==, -1);
    g_assert_cmpint(
        slirp_remove_hostxfwd(s, (struct sockaddr *)&bound, boundlen, flags),
        ==, 0);
    g_assert_cmpint(
        slirp_remove_hostxfwd(s, (struct sockaddr *)&bound, boundlen, flags),
        ==, -1);
}

/* Same as test_inet() for [::1]:0. IPv6 loopback is required. */
static void test_inet6(Slirp *s, int flags)
{
    struct sockaddr_in6 haddr = {
        .sin6_family = AF_INET6,
        .sin6_addr = IN6ADDR_LOOPBACK_INIT,
    };
    struct sockaddr_in6 gaddr = {
        .sin6_family = AF_INET6,
        .sin6_port = htons(22),
    };
    struct sockaddr_in6 bound;
    socklen_t boundlen = sizeof(bound);

    g_assert_cmpint(
        slirp_add_hostxfwd_bound(s, (struct sockaddr *)&haddr, sizeof(haddr),
                                 (struct sockaddr *)&gaddr, sizeof(gaddr),
                                 flags | SLIRP_HOSTFWD_V6ONLY,
                                 (struct sockaddr *)&bound, &boundlen),
        ==, 0);
    g_assert_cmpuint(boundlen, ==, sizeof(bound));
    g_assert_cmpint(bound.sin6_family, ==, AF_INET6);
    g_assert_true(IN6_IS_ADDR_LOOPBACK(&bound.sin6_addr));
    g_assert_cmpuint(bound.sin6_port, !=, 0);
    g_assert_cmpint(
        slirp_remove_hostxfwd(s, (struct sockaddr *)&bound, boundlen, flags),
        ==, 0);
}

/*
 * Optional output argument and conflicts: a NULL bound is accepted, and
 * forwarding to the port already taken by another forwarding fails.
 */
static void test_busy(Slirp *s)
{
    struct sockaddr_in haddr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    struct sockaddr_in gaddr = {
        .sin_family = AF_INET,
        .sin_port = htons(22),
    };
    struct sockaddr_in bound, bound2;
    socklen_t boundlen = sizeof(bound), boundlen2 = sizeof(bound2);

    /* bound may be NULL; this forwarding is released by slirp_cleanup() */
    g_assert_cmpint(slirp_add_hostxfwd_bound(s, (struct sockaddr *)&haddr,
                                             sizeof(haddr),
                                             (struct sockaddr *)&gaddr,
                                             sizeof(gaddr), 0, NULL, NULL),
                    ==, 0);

    g_assert_cmpint(
        slirp_add_hostxfwd_bound(s, (struct sockaddr *)&haddr, sizeof(haddr),
                                 (struct sockaddr *)&gaddr, sizeof(gaddr), 0,
                                 (struct sockaddr *)&bound, &boundlen),
        ==, 0);

    /* The port picked for the second forwarding is now in use */
    g_assert_cmpint(
        slirp_add_hostxfwd_bound(s, (struct sockaddr *)&bound, boundlen,
                                 (struct sockaddr *)&gaddr, sizeof(gaddr), 0,
                                 (struct sockaddr *)&bound2, &boundlen2),
        ==, -1);
    g_assert_cmpint(
        slirp_remove_hostxfwd(s, (struct sockaddr *)&bound, boundlen, 0), ==,
        0);
}

#ifndef _WIN32
/* AF_UNIX: the returned address is the socket path, usable for removal. */
static void test_unix(Slirp *s)
{
    struct sockaddr_un haddr = { .sun_family = AF_UNIX };
    struct sockaddr_in gaddr = {
        .sin_family = AF_INET,
        .sin_port = htons(22),
    };
    struct sockaddr_un bound;
    socklen_t boundlen = sizeof(bound);
    char *dir = g_dir_make_tmp("hostfwdtest-XXXXXX", NULL);
    char *path;

    g_assert_nonnull(dir);
    path = g_build_filename(dir, "sock", NULL);
    g_assert_cmpuint(strlen(path), <, sizeof(haddr.sun_path));
    strcpy(haddr.sun_path, path);

    g_assert_cmpint(
        slirp_add_hostxfwd_bound(s, (struct sockaddr *)&haddr, sizeof(haddr),
                                 (struct sockaddr *)&gaddr, sizeof(gaddr), 0,
                                 (struct sockaddr *)&bound, &boundlen),
        ==, 0);
    g_assert_cmpint(bound.sun_family, ==, AF_UNIX);
    g_assert_cmpstr(bound.sun_path, ==, path);
    g_assert_cmpint(
        slirp_remove_hostxfwd(s, (struct sockaddr *)&bound, boundlen, 0), ==,
        0);

    unlink(path);
    rmdir(dir);
    g_free(path);
    g_free(dir);
}
#endif

/* Run a test function on a fresh Slirp so cases cannot affect each other. */
static void run_case(gconstpointer data)
{
    void (*fn)(Slirp *) = (void (*)(Slirp *))data;
    Slirp *s = new_slirp();

    g_assert_nonnull(s);
    fn(s);
    slirp_cleanup(s);
}

static void test_inet_tcp(Slirp *s) { test_inet(s, 0); }
static void test_inet_udp(Slirp *s) { test_inet(s, SLIRP_HOSTFWD_UDP); }
static void test_inet6_tcp(Slirp *s) { test_inet6(s, 0); }
static void test_inet6_udp(Slirp *s) { test_inet6(s, SLIRP_HOSTFWD_UDP); }

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_data_func("/hostfwd/inet/tcp", test_inet_tcp, run_case);
    g_test_add_data_func("/hostfwd/inet/udp", test_inet_udp, run_case);
    g_test_add_data_func("/hostfwd/inet6/tcp", test_inet6_tcp, run_case);
    g_test_add_data_func("/hostfwd/inet6/udp", test_inet6_udp, run_case);
    g_test_add_data_func("/hostfwd/busy", test_busy, run_case);
#ifndef _WIN32
    g_test_add_data_func("/hostfwd/unix", test_unix, run_case);
#endif
    return g_test_run();
}
