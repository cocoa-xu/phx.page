/*
 * Single-threaded non-blocking poll() relay:
 *   TCP 127.0.0.1:<tcp_port> <-> AF_VSOCK(VMADDR_CID_HOST=2, port=<vsock_port>)
 *
 * Usage: llm-vsock-relay [tcp_port [vsock_port]]
 * Defaults: tcp_port=4099, vsock_port=4099 (or tcp_port if only one arg given).
 *
 * Opens a fresh AF_VSOCK connection per TCP client so it survives VM
 * snapshot/restore cleanly. Zero heap allocations; static bounded pool.
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <linux/vm_sockets.h>

#define MAX_CONNS           64
#define BUF_SIZE            16384
#define LISTEN_PORT         4099
#define VSOCK_PORT          4099
#define CONNECT_TIMEOUT_MS  30000
#define IDLE_TIMEOUT_MS     90000
#define HALFOPEN_TIMEOUT_MS 30000
#define EMFILE_PAUSE_MS     100
#define POLL_ERR_BACKOFF_MS 50
#define POLL_ERR_MAX_CONSEC 20

enum { ROLE_LISTEN = 0, ROLE_TCP = 1, ROLE_VSOCK = 2 };

typedef struct {
    size_t head;
    size_t len;
} Ring;

typedef struct {
    bool in_use;
    int tcp_fd;
    int vsock_fd;
    bool vsock_connecting;
    bool tcp_eof;
    bool vsock_eof;
    bool tcp_wr_closed;
    bool vsock_wr_closed;
    bool vsock_reset;
    int64_t connect_start_ms;
    int64_t last_activity_ms;
    Ring t2v;
    Ring v2t;
} Conn;

typedef struct {
    int conn_idx;
    uint8_t role;
} PollTag;

/* Kept separate from Conn metadata so unused buffer pages stay untouched in BSS. */
static Conn conns[MAX_CONNS];
static uint8_t t2v_buf[MAX_CONNS][BUF_SIZE];
static uint8_t v2t_buf[MAX_CONNS][BUF_SIZE];
static int active_conns = 0;

static int64_t now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static void update_timeout(int *poll_timeout, int64_t remaining_ms) {
    if (remaining_ms < 1) remaining_ms = 1;
    if (remaining_ms > INT_MAX) remaining_ms = INT_MAX;
    int r = (int)remaining_ms;
    if (*poll_timeout < 0 || r < *poll_timeout) {
        *poll_timeout = r;
    }
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    return 0;
}

static void close_tcp_rst(int fd) {
    if (fd < 0) return;
    struct linger lg;
    lg.l_onoff = 1;
    lg.l_linger = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof(lg));
    close(fd);
}

static void close_conn(Conn *c) {
    if (!c->in_use) return;
    if (c->tcp_fd >= 0) {
        if (c->vsock_reset) {
            close_tcp_rst(c->tcp_fd);
        } else {
            close(c->tcp_fd);
        }
    }
    if (c->vsock_fd >= 0) close(c->vsock_fd);
    memset(c, 0, sizeof(*c));
    c->tcp_fd = -1;
    c->vsock_fd = -1;
    if (active_conns > 0) active_conns--;
}

static void mark_vsock_reset(Conn *c, int64_t now) {
    c->vsock_reset = true;
    c->vsock_eof = true;
    c->vsock_wr_closed = true;
    c->t2v.head = 0;
    c->t2v.len = 0;
    c->last_activity_ms = now;
    if (c->vsock_fd >= 0) {
        close(c->vsock_fd);
        c->vsock_fd = -1;
    }
}

static void maybe_half_close_and_reap(Conn *c) {
    if (!c->in_use || c->vsock_connecting) return;

    /* On vsock reset/error, drain any already-buffered response bytes then RST tcp_fd. */
    if (c->vsock_reset) {
        if (c->v2t.len == 0 || c->tcp_wr_closed) {
            close_conn(c);
        }
        return;
    }

    if (c->tcp_eof && c->t2v.len == 0 && !c->vsock_wr_closed) {
        if (c->vsock_fd >= 0) (void)shutdown(c->vsock_fd, SHUT_WR);
        c->vsock_wr_closed = true;
    }
    if (c->vsock_eof && c->v2t.len == 0 && !c->tcp_wr_closed) {
        if (c->tcp_fd >= 0) (void)shutdown(c->tcp_fd, SHUT_WR);
        c->tcp_wr_closed = true;
    }
    if (c->tcp_wr_closed && c->vsock_wr_closed) {
        close_conn(c);
    }
}

/*
 * Returns:
 *   > 0 : bytes read into ring
 *     0 : EAGAIN / EWOULDBLOCK (or ring full)
 *    -1 : clean peer EOF (recv == 0)
 *    -2 : fatal socket read error (e.g. ECONNRESET)
 */
static int ring_recv(int fd, uint8_t *buf, Ring *r) {
    if (r->len >= BUF_SIZE) return 0;
    size_t write_off = (r->head + r->len) % BUF_SIZE;
    size_t free_space = BUF_SIZE - r->len;
    size_t to_end = BUF_SIZE - write_off;
    size_t chunk = free_space < to_end ? free_space : to_end;

    ssize_t n;
    do {
        n = recv(fd, buf + write_off, chunk, 0);
    } while (n < 0 && errno == EINTR);

    if (n > 0) {
        r->len += (size_t)n;
        return (int)n;
    }
    if (n == 0) return -1;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
    return -2;
}

/*
 * Returns:
 *   > 0 : bytes sent from ring
 *     0 : EAGAIN / EWOULDBLOCK (or ring empty)
 *    -1 : fatal socket write error (errno preserved)
 */
static int ring_send(int fd, const uint8_t *buf, Ring *r) {
    if (r->len == 0) return 0;
    size_t to_end = BUF_SIZE - r->head;
    size_t chunk = r->len < to_end ? r->len : to_end;

    ssize_t n;
    do {
        n = send(fd, buf + r->head, chunk, MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);

    if (n > 0) {
        r->head = (r->head + (size_t)n) % BUF_SIZE;
        r->len -= (size_t)n;
        if (r->len == 0) r->head = 0;
        return (int)n;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    return -1;
}

static int find_free_slot(void) {
    for (int i = 0; i < MAX_CONNS; i++) {
        if (!conns[i].in_use) return i;
    }
    return -1;
}

static void accept_clients(int listen_fd, uint16_t vsock_port, int64_t now, int64_t *accept_pause_until_ms) {
    while (active_conns < MAX_CONNS) {
        int client_fd;
        do {
            client_fd = accept(listen_fd, NULL, NULL);
        } while (client_fd < 0 && errno == EINTR);

        if (client_fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return;
            if (errno == ECONNABORTED || errno == EPROTO) continue;
            if (errno == EMFILE || errno == ENFILE) {
                *accept_pause_until_ms = now + EMFILE_PAUSE_MS;
                return;
            }
            return;
        }

        int idx = find_free_slot();
        if (idx < 0) {
            close(client_fd);
            return;
        }

        if (set_nonblocking(client_fd) < 0) {
            close(client_fd);
            continue;
        }
        int one = 1;
        (void)setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

        int vsock_fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (vsock_fd < 0) {
            int saved_errno = errno;
            close_tcp_rst(client_fd);
            if (saved_errno == EMFILE || saved_errno == ENFILE) {
                *accept_pause_until_ms = now + EMFILE_PAUSE_MS;
                return;
            }
            continue;
        }
        if (set_nonblocking(vsock_fd) < 0) {
            close(vsock_fd);
            close_tcp_rst(client_fd);
            continue;
        }

        struct sockaddr_vm vm_addr;
        memset(&vm_addr, 0, sizeof(vm_addr));
        vm_addr.svm_family = AF_VSOCK;
        vm_addr.svm_cid = VMADDR_CID_HOST;
        vm_addr.svm_port = (unsigned int)vsock_port;

        bool connecting = false;
        int rc = connect(vsock_fd, (const struct sockaddr *)&vm_addr, sizeof(vm_addr));
        if (rc < 0) {
            if (errno == EINPROGRESS || errno == EALREADY || errno == EWOULDBLOCK || errno == EINTR) {
                connecting = true;
            } else {
                close(vsock_fd);
                close_tcp_rst(client_fd);
                continue;
            }
        }

        Conn *c = &conns[idx];
        memset(c, 0, sizeof(*c));
        c->in_use = true;
        c->tcp_fd = client_fd;
        c->vsock_fd = vsock_fd;
        c->vsock_connecting = connecting;
        c->connect_start_ms = now;
        c->last_activity_ms = now;
        active_conns++;
    }
}

static bool parse_port(const char *arg, uint16_t *out) {
    if (arg == NULL || arg[0] < '0' || arg[0] > '9') return false;
    errno = 0;
    char *end = NULL;
    long val = strtol(arg, &end, 10);
    if (errno != 0 || end == arg || *end != '\0') return false;
    if (val < 1024 || val > 65535) return false;
    *out = (uint16_t)val;
    return true;
}

static int create_listener(uint16_t listen_port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (set_nonblocking(fd) < 0) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(listen_port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 128) < 0) {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        return -1;
    }
    return fd;
}

int main(int argc, char **argv) {
    uint16_t listen_port = LISTEN_PORT;
    uint16_t vsock_port = VSOCK_PORT;
    const char *prog = (argc > 0 && argv[0] != NULL && argv[0][0] != '\0')
        ? argv[0]
        : "llm-vsock-relay";

    if (argc > 3) {
        fprintf(stderr, "Usage: %s [tcp_port [vsock_port]] (ports 1024..65535)\n", prog);
        return 2;
    }
    if (argc >= 2) {
        if (!parse_port(argv[1], &listen_port)) {
            fprintf(stderr, "Usage: %s [tcp_port [vsock_port]] (ports 1024..65535)\n", prog);
            return 2;
        }
        vsock_port = listen_port;
    }
    if (argc >= 3) {
        if (!parse_port(argv[2], &vsock_port)) {
            fprintf(stderr, "Usage: %s [tcp_port [vsock_port]] (ports 1024..65535)\n", prog);
            return 2;
        }
    }

    signal(SIGPIPE, SIG_IGN);

    for (int i = 0; i < MAX_CONNS; i++) {
        conns[i].tcp_fd = -1;
        conns[i].vsock_fd = -1;
    }

    int listen_fd = create_listener(listen_port);
    if (listen_fd < 0) {
        fprintf(stderr, "llm-vsock-relay: bind/listen 127.0.0.1:%u: %s\n",
                (unsigned)listen_port, strerror(errno));
        return 1;
    }

    struct pollfd pfds[1 + MAX_CONNS * 2];
    PollTag tags[1 + MAX_CONNS * 2];
    int64_t accept_pause_until_ms = 0;
    int consecutive_poll_errs = 0;
    int exit_code = 0;

    for (;;) {
        int64_t now = now_ms();
        int poll_timeout = -1;

        if (accept_pause_until_ms > 0) {
            if (now >= accept_pause_until_ms) {
                accept_pause_until_ms = 0;
            } else {
                update_timeout(&poll_timeout, accept_pause_until_ms - now);
            }
        }

        nfds_t nfds = 0;

        for (int i = 0; i < MAX_CONNS; i++) {
            Conn *c = &conns[i];
            if (!c->in_use) continue;

            if (c->vsock_connecting) {
                int64_t elapsed = now - c->connect_start_ms;
                if (elapsed >= CONNECT_TIMEOUT_MS) {
                    c->vsock_reset = true;
                    close_conn(c);
                    continue;
                }
                update_timeout(&poll_timeout, CONNECT_TIMEOUT_MS - elapsed);
            } else if (c->vsock_reset ||
                       (c->tcp_wr_closed && !c->tcp_eof) ||
                       (c->tcp_eof && !c->vsock_eof) ||
                       (c->vsock_eof && !c->tcp_eof)) {
                int64_t idle = now - c->last_activity_ms;
                if (idle >= HALFOPEN_TIMEOUT_MS) {
                    close_conn(c);
                    continue;
                }
                update_timeout(&poll_timeout, HALFOPEN_TIMEOUT_MS - idle);
            } else {
                int64_t idle = now - c->last_activity_ms;
                if (idle >= IDLE_TIMEOUT_MS) {
                    close_conn(c);
                    continue;
                }
                update_timeout(&poll_timeout, IDLE_TIMEOUT_MS - idle);
            }

            /*
             * Keep tcp_fd in pfds (even with events == 0 when tcp_eof && v2t.len == 0
             * or while vsock_connecting) so kernel POLLERR | POLLHUP are delivered
             * immediately on client abort/RST. Omit only when tcp_wr_closed and we
             * cannot read (tcp_eof or t2v full) to avoid spinning on SHUTDOWN_MASK POLLHUP.
             */
            if (c->tcp_fd >= 0 && !(c->tcp_wr_closed && (c->tcp_eof || c->t2v.len >= BUF_SIZE))) {
                short tcp_ev = 0;
                if (!c->vsock_reset && !c->tcp_eof && c->t2v.len < BUF_SIZE) tcp_ev |= POLLIN;
                if (!c->vsock_connecting && c->v2t.len > 0 && !c->tcp_wr_closed) tcp_ev |= POLLOUT;
                pfds[nfds].fd = c->tcp_fd;
                pfds[nfds].events = tcp_ev;
                pfds[nfds].revents = 0;
                tags[nfds].conn_idx = i;
                tags[nfds].role = ROLE_TCP;
                nfds++;
            }

            if (c->vsock_fd >= 0 && !c->vsock_reset) {
                short vs_ev = 0;
                if (c->vsock_connecting) {
                    vs_ev = POLLOUT;
                } else {
                    if (!c->vsock_eof && c->v2t.len < BUF_SIZE) vs_ev |= POLLIN;
                    if (c->t2v.len > 0 && !c->vsock_wr_closed) vs_ev |= POLLOUT;
                }
                if (vs_ev != 0) {
                    pfds[nfds].fd = c->vsock_fd;
                    pfds[nfds].events = vs_ev;
                    pfds[nfds].revents = 0;
                    tags[nfds].conn_idx = i;
                    tags[nfds].role = ROLE_VSOCK;
                    nfds++;
                }
            }
        }

        /* Add listener AFTER reaping idle/timed-out conns so freed slots accept immediately. */
        if (active_conns < MAX_CONNS && accept_pause_until_ms == 0) {
            pfds[nfds].fd = listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            tags[nfds].conn_idx = -1;
            tags[nfds].role = ROLE_LISTEN;
            nfds++;
        }

        int ready = poll(pfds, nfds, poll_timeout);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("llm-vsock-relay: poll");
            consecutive_poll_errs++;
            if (consecutive_poll_errs >= POLL_ERR_MAX_CONSEC) {
                fprintf(stderr, "llm-vsock-relay: %d consecutive poll errors, exiting\n",
                        consecutive_poll_errs);
                exit_code = 1;
                break;
            }
            struct timespec ts;
            ts.tv_sec = 0;
            ts.tv_nsec = POLL_ERR_BACKOFF_MS * 1000000L;
            (void)nanosleep(&ts, NULL);
            continue;
        }
        consecutive_poll_errs = 0;
        if (ready == 0) continue;

        now = now_ms();

        for (nfds_t i = 0; i < nfds; i++) {
            short rev = pfds[i].revents;
            if (rev == 0) continue;

            if (tags[i].role == ROLE_LISTEN) {
                if (rev & (POLLERR | POLLNVAL)) {
                    fprintf(stderr, "llm-vsock-relay: listener error (revents=0x%x), exiting\n",
                            (unsigned)rev);
                    exit_code = 1;
                    goto shutdown_relay;
                }
                if (rev & POLLIN) accept_clients(listen_fd, vsock_port, now, &accept_pause_until_ms);
                continue;
            }

            int idx = tags[i].conn_idx;
            if (idx < 0 || idx >= MAX_CONNS) continue;
            Conn *c = &conns[idx];
            if (!c->in_use) continue;

            if (rev & POLLNVAL) {
                close_conn(c);
                continue;
            }

            if (tags[i].role == ROLE_VSOCK && c->vsock_connecting) {
                if (rev & (POLLOUT | POLLERR | POLLHUP)) {
                    int so_err = 0;
                    socklen_t err_len = sizeof(so_err);
                    if ((rev & POLLERR) ||
                        ((rev & POLLHUP) && !(rev & POLLOUT)) ||
                        getsockopt(c->vsock_fd, SOL_SOCKET, SO_ERROR, &so_err, &err_len) < 0 ||
                        so_err != 0) {
                        c->vsock_reset = true;
                        close_conn(c);
                        continue;
                    }
                    c->vsock_connecting = false;
                    c->last_activity_ms = now;
                    maybe_half_close_and_reap(c);
                }
                continue;
            }

            if (tags[i].role == ROLE_TCP) {
                if (rev & POLLERR) {
                    close_conn(c);
                    continue;
                }
                if (!c->vsock_reset && (rev & (POLLIN | POLLHUP)) && !c->tcp_eof && c->t2v.len < BUF_SIZE) {
                    int r = ring_recv(c->tcp_fd, t2v_buf[idx], &c->t2v);
                    if (r > 0) {
                        c->last_activity_ms = now;
                    } else if (r == -1) {
                        c->tcp_eof = true;
                        c->last_activity_ms = now;
                    } else if (r == -2) {
                        close_conn(c);
                        continue;
                    }
                }
                if (rev & POLLHUP) {
                    /*
                     * On Linux TCP, clean peer SHUT_WR produces POLLIN|POLLRDHUP (not POLLHUP).
                     * POLLHUP fires on TCP_CLOSE (RST/abort) or SHUTDOWN_MASK. Close immediately
                     * unless we already shut down tcp write and still have buffered t2v bytes.
                     */
                    if (!c->tcp_wr_closed || (c->tcp_eof && c->t2v.len == 0)) {
                        close_conn(c);
                        continue;
                    }
                }
                if ((rev & POLLOUT) && !c->vsock_connecting && c->v2t.len > 0 && !c->tcp_wr_closed) {
                    int w = ring_send(c->tcp_fd, v2t_buf[idx], &c->v2t);
                    if (w > 0) {
                        c->last_activity_ms = now;
                    } else if (w < 0) {
                        close_conn(c);
                        continue;
                    }
                }
                maybe_half_close_and_reap(c);
            } else if (tags[i].role == ROLE_VSOCK) {
                bool err_flag = (rev & POLLERR) != 0;
                if ((rev & (POLLIN | POLLHUP | POLLERR)) && !c->vsock_eof && c->v2t.len < BUF_SIZE) {
                    int r = ring_recv(c->vsock_fd, v2t_buf[idx], &c->v2t);
                    if (r > 0) {
                        c->last_activity_ms = now;
                    } else if (r == -1) {
                        c->vsock_eof = true;
                        c->last_activity_ms = now;
                    } else if (r == -2) {
                        err_flag = true;
                    }
                }
                if (err_flag) {
                    mark_vsock_reset(c, now);
                    maybe_half_close_and_reap(c);
                    continue;
                }
                if ((rev & (POLLOUT | POLLHUP)) && c->t2v.len > 0 && !c->vsock_wr_closed) {
                    int w = ring_send(c->vsock_fd, t2v_buf[idx], &c->t2v);
                    if (w > 0) {
                        c->last_activity_ms = now;
                    } else if (w < 0) {
                        if (errno == ECONNRESET) {
                            mark_vsock_reset(c, now);
                            maybe_half_close_and_reap(c);
                            continue;
                        }
                        c->t2v.head = 0;
                        c->t2v.len = 0;
                        c->vsock_wr_closed = true;
                        c->tcp_eof = true;
                        c->last_activity_ms = now;
                    }
                }
                maybe_half_close_and_reap(c);
            }
        }
    }

shutdown_relay:
    for (int i = 0; i < MAX_CONNS; i++) {
        if (conns[i].in_use) close_conn(&conns[i]);
    }
    close(listen_fd);
    return exit_code;
}
