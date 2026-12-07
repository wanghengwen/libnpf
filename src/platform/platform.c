#ifndef _WIN32
#define _DEFAULT_SOURCE
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#include "npf/platform.h"

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>

void npf_random(void *buf, size_t len)
{
    if (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        fprintf(stderr, "BCryptGenRandom failed\n");
        abort();
    }
}

void npf_sleep_ms(int ms)
{
    Sleep((DWORD)ms);
}

long npf_fd_limit(long want)
{
    (void)want;
    return 16384;                   /* sockets are handles: no small per-process limit */
}

int64_t npf_mono_ms(void)
{
    LARGE_INTEGER freq, c;
    QueryPerformanceFrequency(&freq);       /* fixed at boot; no cache shared between threads */
    QueryPerformanceCounter(&c);           /* counts sleep and hibernation */
    /* whole seconds, then the rest: no overflow, no precision lost (freq: 10 MHz, or the TSC's) */
    return (int64_t)(c.QuadPart / freq.QuadPart * 1000 + c.QuadPart % freq.QuadPart * 1000 / freq.QuadPart);
}

int64_t npf_unix_ms(void)
{
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimePreciseAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return (int64_t)(u.QuadPart / 10000) - 11644473600000LL;   /* 1601 -> 1970 */
}

#else

#include <sys/resource.h>

#if defined(__APPLE__) || defined(__ANDROID__)
void npf_random(void *buf, size_t len)
{
    arc4random_buf(buf, len);       /* kernel CSPRNG, never fails (Android: getrandom only from API 28) */
}
#else
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>

/* kernels before 3.17 have no getrandom (ENOSYS: NAS models still on 3.10),
 * a seccomp filter may refuse it (EPERM): /dev/urandom then */
static void urandom(unsigned char *p, size_t len)
{
    int fd;
    do
        fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        perror("/dev/urandom");
        abort();
    }
    while (len > 0) {
        ssize_t n = read(fd, p, len);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            perror("/dev/urandom");
            abort();
        }
        p += n;
        len -= (size_t)n;
    }
    close(fd);
}

void npf_random(void *buf, size_t len)
{
    unsigned char *p = buf;
    while (len > 0) {
        ssize_t n = getrandom(p, len, 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ENOSYS || errno == EPERM) {
                urandom(p, len);
                return;
            }
            perror("getrandom");
            abort();
        }
        p += n;
        len -= (size_t)n;
    }
}
#endif

void npf_sleep_ms(int ms)
{
    struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

long npf_fd_limit(long want)
{
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) < 0)
        return 1024;
    if (rl.rlim_cur != RLIM_INFINITY && (long)rl.rlim_cur < want) {
        rlim_t to = rl.rlim_max == RLIM_INFINITY || (long)rl.rlim_max > want ? (rlim_t)want : rl.rlim_max;
        /* macOS refuses (EINVAL) more than kern.maxfilesperproc even under
         * an unlimited hard limit: less then, not the default 256 */
        while (to > rl.rlim_cur) {
            struct rlimit nl = {to, rl.rlim_max};
            if (setrlimit(RLIMIT_NOFILE, &nl) == 0) {
                rl.rlim_cur = to;
                break;
            }
            to /= 2;
        }
    }
    return rl.rlim_cur == RLIM_INFINITY ? want : (long)rl.rlim_cur;
}

/* -1: no such clock here */
static int64_t clock_ms(clockid_t id)
{
    struct timespec ts;
    if (clock_gettime(id, &ts) != 0)
        return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Linux and Android: CLOCK_MONOTONIC stops while the system sleeps. On it a
 * phone woken after an hour took its session for one heard from a moment
 * ago and kept it two minutes more, the peer long gone (measured: no path
 * but the relay it asked for in vain, until the app was started again) */
int64_t npf_mono_ms(void)
{
#if defined(CLOCK_BOOTTIME)
    int64_t t = clock_ms(CLOCK_BOOTTIME);
    if (t >= 0)
        return t;
#endif
    return clock_ms(CLOCK_MONOTONIC);   /* macOS / iOS: it counts sleep */
}

int64_t npf_unix_ms(void)
{
    return clock_ms(CLOCK_REALTIME);
}
#endif

/* ---- times for people (npf/platform.h) ---- */

static void time_put(char out[20], int ok, unsigned y, unsigned mo, unsigned d, unsigned h, unsigned mi, unsigned s)
{
    if (ok && y >= 1970 && y <= 9999)
        snprintf(out, 20, "%04u-%02u-%02u %02u:%02u:%02u", y, mo % 100, d % 100, h % 100, mi % 100, s % 100);
    else
        snprintf(out, 20, "\?\?\?\?-\?\?-\?\? \?\?:\?\?:\?\?");
}

static int time_ok(int y, int mo, int d, int h, int mi)
{
    return y >= 1970 && y <= 9999 && mo >= 1 && mo <= 12 && d >= 1 && d <= 31 && h >= 0 && h <= 23 && mi >= 0 && mi <= 59;
}

/* The calendar by Howard Hinnant's days_from_civil and civil_from_days: the
 * years begin in March, 146097 days in 400 of them; 719468 days from
 * 0000-03-01 to 1970-01-01. */
void npf_utc_text(int64_t s, char out[20])
{
    int ok = s >= 0 && s < 253402300800LL;          /* year 10000 */
    unsigned days = ok ? (unsigned)(s / 86400) + 719468 : 0, rem = ok ? (unsigned)(s % 86400) : 0;
    unsigned era = days / 146097, doe = days % 146097;
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
    unsigned mo = mp < 10 ? mp + 3 : mp - 9;
    time_put(out, ok, era * 400 + yoe + (mo <= 2), mo, doy - (153 * mp + 2) / 5 + 1, rem / 3600, rem / 60 % 60, rem % 60);
}

int64_t npf_utc_of(int y, int mo, int d, int h, int mi)
{
    unsigned yy, yoe, doy;
    if (!time_ok(y, mo, d, h, mi))
        return -1;
    yy = (unsigned)y - (mo <= 2);
    yoe = yy % 400;
    doy = (153 * (unsigned)(mo > 2 ? mo - 3 : mo + 9) + 2) / 5 + (unsigned)d - 1;
    return ((int64_t)(yy / 400 * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719468) * 86400 + h * 3600 + mi * 60;
}

#ifdef NPF_NO_LOCAL_TIME
const char *npf_time_text(int64_t s, char out[20])
{
    npf_utc_text(s, out);
    return "Z";
}

int64_t npf_time_of(int y, int mo, int d, int h, int mi) { return npf_utc_of(y, mo, d, h, mi); }
#else
const char *npf_time_text(int64_t s, char out[20])
{
    time_t t = (time_t)s;
    struct tm tm = {0};
#ifdef _WIN32
    int ok = localtime_s(&tm, &t) == 0;
#else
    int ok = localtime_r(&t, &tm) != NULL;
#endif
    time_put(out, ok && tm.tm_year >= 70, (unsigned)tm.tm_year + 1900, (unsigned)tm.tm_mon + 1, (unsigned)tm.tm_mday,
             (unsigned)tm.tm_hour, (unsigned)tm.tm_min, (unsigned)tm.tm_sec);
    return "";
}

int64_t npf_time_of(int y, int mo, int d, int h, int mi)
{
    struct tm tm = {0};
    time_t t;
    if (!time_ok(y, mo, d, h, mi))
        return -1;
    tm.tm_year = y - 1900;
    tm.tm_mon = mo - 1;
    tm.tm_mday = d;
    tm.tm_hour = h;
    tm.tm_min = mi;
    tm.tm_isdst = -1;
    t = mktime(&tm);
    return t == (time_t)-1 ? -1 : (int64_t)t;
}
#endif
