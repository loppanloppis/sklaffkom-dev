/* hostname.c */

/*
 *   SklaffKOM, a simple conference system for UNIX.
 *
 *   Copyright (C) 1993-1994  Torbj|rn B}}th, Peter Forsberg, Peter Lindberg,
 *                            Odd Petersson, Carl Sundbom
 *
 *   Program dedicated to the memory of Staffan Bergstr|m.
 *
 *   For questions about this program, mail sklaff@sklaffkom.se
 *
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2, or (at your option)
 *   any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 675 Mass Ave, Cambridge, MA 02139, USA.
 */

#include "sklaff.h"
#include "ext_globals.h"
#include <stdlib.h>
#if defined(SOLARIS) || defined(FREEBSD)
#include <utmpx.h>
#else
#include <utmp.h>
#endif
#include <fcntl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>

#define KOM_MAX_HOST 256
#define HOST_LOOKUP_TIMEOUT 1

/*
 * Look up a numeric IPv4 or IPv6 address.  Keep an existing hostname on
 * Linux; FreeBSD also supports the historical canonical-name lookup.
 */
static int
lookup_hostname(const char *host, char *name, size_t size)
{
    struct in_addr addr4;
    struct in6_addr addr6;
    struct hostent *hp;

    if (inet_pton(AF_INET, host, &addr4) == 1)
        hp = gethostbyaddr(&addr4, sizeof(addr4), AF_INET);
    else if (inet_pton(AF_INET6, host, &addr6) == 1)
        hp = gethostbyaddr(&addr6, sizeof(addr6), AF_INET6);
#ifdef FREEBSD
    else
        hp = gethostbyname(host);
#else
    else
        return 0;
#endif

    if (!hp || !hp->h_name)
        return 0;
    strlcpy(name, hp->h_name, size);
    return 1;
}

/* DNS must not hold up an interactive login.  Resolve in a short-lived
 * child so the parent's signal handlers and any existing alarm stay intact. */
static void
lookup_hostname_bounded(const char *host, char *name, size_t size)
{
    char resolved[KOM_MAX_HOST + 1];
    struct pollfd pfd;
    sigset_t mask, oldmask;
    int fds[2];
    pid_t pid, waited;
    ssize_t n;

    if (pipe(fds) == -1)
        return;

    /* Do not let the child run SklaffKOM's inherited signal handlers. */
    sigfillset(&mask);
    if (sigprocmask(SIG_BLOCK, &mask, &oldmask) == -1) {
        close(fds[0]);
        close(fds[1]);
        return;
    }

    pid = fork();
    if (pid == 0) {
        close(fds[0]);
        sig_reset();
        sigemptyset(&mask);
        if (sigprocmask(SIG_SETMASK, &mask, NULL) == -1)
            _exit(1);

        /* Bound the child's lifetime even if its parent logs out. */
        alarm(HOST_LOOKUP_TIMEOUT);
        if (lookup_hostname(host, resolved, sizeof(resolved))) {
            size_t len = strlen(resolved) + 1;

            if (write(fds[1], resolved, len) != (ssize_t)len)
                _exit(1);
        }
        _exit(0);
    }

    sigprocmask(SIG_SETMASK, &oldmask, NULL);
    close(fds[1]);
    if (pid == -1) {
        close(fds[0]);
        return;
    }

    pfd.fd = fds[0];
    pfd.events = POLLIN;
    if (poll(&pfd, 1, HOST_LOOKUP_TIMEOUT * 1000) > 0 &&
        (pfd.revents & POLLIN)) {
        n = read(fds[0], resolved, sizeof(resolved));
        if (n > 0 && resolved[n - 1] == '\0')
            strlcpy(name, resolved, size);
    }
    close(fds[0]);

    /* Reap the child, killing it first if it is still running. */
    do {
        waited = waitpid(pid, NULL, WNOHANG);
    } while (waited == -1 && errno == EINTR);

    if (waited == 0) {
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) == -1 && errno == EINTR)
            ;
    }
}

/* The login code may request the same hostname more than once. */
static void
resolve_hostname(char *host, size_t size)
{
    static char last_addr[KOM_MAX_HOST + 1];
    static char last_name[KOM_MAX_HOST + 1];

    if (!*host)
        return;
    if (strcmp(host, last_addr) != 0) {
        strlcpy(last_addr, host, sizeof(last_addr));
        strlcpy(last_name, host, sizeof(last_name));

#if defined(MODEM_POOL) && defined(MODEM_GROUP) && defined(INET_GROUP)
        /* Keep the legacy modem/inet access check's blocking semantics. */
        if (getgid() == MODEM_GROUP || getgid() == INET_GROUP)
            lookup_hostname(last_addr, last_name, sizeof(last_name));
        else
#endif
            lookup_hostname_bounded(last_addr, last_name, sizeof(last_name));
    }
    strlcpy(host, last_name, size);
}

/*
 * get_hostname - gets hostname for tty or tty if local
 * ret: pointer to hostname string or NULL
 */

#ifdef FREEBSD

char *
get_hostname(void)
{
    static char myhost[KOM_MAX_HOST + 1];
    struct utmpx ul, *u;
    char *tty;

    strcpy(myhost, "N/A");
    tty = ttyname(STDIN_FILENO);
    if (tty == NULL)
        return myhost;
    memset(&ul, 0, sizeof(ul));
    strlcpy(ul.ut_line, tty + strlen("/dev/"), sizeof(ul.ut_line));
    u = getutxline(&ul);
    if (u == NULL)
        return myhost;
    snprintf(myhost, sizeof(myhost), "%.*s",
        (int)sizeof(u->ut_host), u->ut_host);
    resolve_hostname(myhost, sizeof(myhost));

    return myhost;
}

#else
char *
get_hostname(void)
{
#if defined(SOLARIS)
    struct utmpx ut;
#else
    struct utmp ut;
#endif
    int uf;
    static char my_host[256 + 1];
    char uhost[UT_HOSTSIZE + 1];
    LINE tmp;
    char *ptr;

    ptr = ttyname(0);
    if (!ptr) {
        strcpy(my_host, "N/A");
        return my_host;
    }
    /* New code for Ubuntu 24.04 compatibility */
/*  strlcpy(tmp, ptr, sizeof(my_host)); */
    strlcpy(tmp, ptr, sizeof(tmp));

    ptr = strchr(tmp + 1, '/');
    ptr++;
    uf = open(UTMP_REC, O_RDONLY);
    while (read(uf, &ut, sizeof(ut)) == sizeof(ut)) {
        if (!strncmp(ptr, ut.ut_line, UT_LINESIZE)) {
            if (strstr(ptr, "pt") || strstr(ptr, "yp")) {
                strncpy(uhost, ut.ut_host, UT_HOSTSIZE);
                uhost[UT_HOSTSIZE] = 0;
                strlcpy(my_host, uhost, sizeof(my_host));
                resolve_hostname(my_host, sizeof(my_host));
            } else {
                strncpy(my_host, ut.ut_line, UT_LINESIZE);
                my_host[UT_LINESIZE] = 0;
            }
            close(uf);
            return my_host;
        }
    }
    close(uf);
    strcpy(my_host, ptr);
    return my_host;
}

#endif
