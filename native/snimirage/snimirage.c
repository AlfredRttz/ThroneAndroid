/*
 * Standalone unprivileged SniMirage SOCKS5 TCP/TLS proxy for ThroneForAndroid.
 * Completely independent from AlfredCore. Uses Linux zero-copy sendfile() + mmap()
 * page-swap with a low IP_TTL decoy ClientHello (experimental SNI DPI evasion).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static char g_fake_sni[256] = "www.google.com";
static int g_decoy_ttl = 6;
static char g_work_dir[512] = "/tmp";
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static int read_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

static int write_all(int fd, const uint8_t *buf, size_t n) {
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(fd, buf + sent, n - sent, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

static int is_tls_client_hello(const uint8_t *buf, size_t len) {
    return len >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01;
}

static size_t build_decoy_hello(const char *sni, uint8_t *out, size_t target_len) {
    size_t slen = strlen(sni);
    if (slen > 240) slen = 240;

    size_t sni_list_len = 1 + 2 + slen;
    size_t sni_ext_len = 2 + sni_list_len;
    size_t ext_len = 4 + sni_ext_len;
    size_t min_body = 2 + 32 + 1 + 4 + 2 + 2 + ext_len;
    size_t min_total = 5 + 4 + min_body;
    if (target_len < min_total || target_len > 16384) return 0;

    size_t pad_len = 0;
    int add_pad_ext = 0;
    if (target_len >= min_total + 4) {
        add_pad_ext = 1;
        pad_len = target_len - (min_total + 4);
        ext_len += 4 + pad_len;
    }
    size_t hs_len = 2 + 32 + 1 + 4 + 2 + 2 + ext_len;
    size_t rec_len = 4 + hs_len;

    memset(out, 0, target_len);
    size_t p = 0;
    out[p++] = 0x16; /* Handshake */
    out[p++] = 0x03;
    out[p++] = 0x01; /* TLS 1.0 record layer */
    out[p++] = (uint8_t)((rec_len >> 8) & 0xFF);
    out[p++] = (uint8_t)(rec_len & 0xFF);

    out[p++] = 0x01; /* ClientHello */
    out[p++] = (uint8_t)((hs_len >> 16) & 0xFF);
    out[p++] = (uint8_t)((hs_len >> 8) & 0xFF);
    out[p++] = (uint8_t)(hs_len & 0xFF);

    out[p++] = 0x03;
    out[p++] = 0x03; /* TLS 1.2 legacy version */
    memset(out + p, 0x42, 32);
    p += 32;
    out[p++] = 0x00; /* session_id len */
    out[p++] = 0x00;
    out[p++] = 0x02; /* cipher suites len */
    out[p++] = 0x13;
    out[p++] = 0x01; /* TLS_AES_128_GCM_SHA256 */
    out[p++] = 0x01;
    out[p++] = 0x00; /* null compression */

    out[p++] = (uint8_t)((ext_len >> 8) & 0xFF);
    out[p++] = (uint8_t)(ext_len & 0xFF);

    /* server_name extension */
    out[p++] = 0x00;
    out[p++] = 0x00;
    out[p++] = (uint8_t)((sni_ext_len >> 8) & 0xFF);
    out[p++] = (uint8_t)(sni_ext_len & 0xFF);
    out[p++] = (uint8_t)((sni_list_len >> 8) & 0xFF);
    out[p++] = (uint8_t)(sni_list_len & 0xFF);
    out[p++] = 0x00; /* host_name */
    out[p++] = (uint8_t)((slen >> 8) & 0xFF);
    out[p++] = (uint8_t)(slen & 0xFF);
    memcpy(out + p, sni, slen);
    p += slen;

    if (add_pad_ext) {
        out[p++] = 0x00;
        out[p++] = 0x15; /* padding extension */
        out[p++] = (uint8_t)((pad_len >> 8) & 0xFF);
        out[p++] = (uint8_t)(pad_len & 0xFF);
        p += pad_len;
    }
    return p;
}

static int send_mirage_hello(int sock_fd, const uint8_t *real, size_t len) {
    if (!is_tls_client_hello(real, len) || g_fake_sni[0] == '\0') {
        return write_all(sock_fd, real, len);
    }
    uint8_t *decoy = (uint8_t *)malloc(len);
    if (!decoy) return write_all(sock_fd, real, len);

    if (build_decoy_hello(g_fake_sni, decoy, len) != len) {
        free(decoy);
        return write_all(sock_fd, real, len);
    }

    char tmpl[600];
    snprintf(tmpl, sizeof(tmpl), "%s/.snim-XXXXXX", g_work_dir);
    int ffd = mkstemp(tmpl);
    if (ffd < 0) {
        free(decoy);
        return write_all(sock_fd, real, len);
    }
    unlink(tmpl);

    if (write_all(ffd, decoy, len) != 0) {
        close(ffd);
        free(decoy);
        return write_all(sock_fd, real, len);
    }
    free(decoy);

    void *mapped = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, ffd, 0);
    if (mapped == MAP_FAILED) {
        close(ffd);
        return write_all(sock_fd, real, len);
    }

    int orig_ttl = 64;
    socklen_t ttl_len = sizeof(orig_ttl);
    getsockopt(sock_fd, IPPROTO_IP, IP_TTL, &orig_ttl, &ttl_len);
    int low_ttl = g_decoy_ttl;
    if (setsockopt(sock_fd, IPPROTO_IP, IP_TTL, &low_ttl, sizeof(low_ttl)) != 0) {
        munmap(mapped, len);
        close(ffd);
        return write_all(sock_fd, real, len);
    }

    off_t off = 0;
    ssize_t sent = sendfile(sock_fd, ffd, &off, len);
    if (sent == (ssize_t)len) {
        usleep(12000);
        setsockopt(sock_fd, IPPROTO_IP, IP_TTL, &orig_ttl, sizeof(orig_ttl));
        memcpy(mapped, real, len);
        munmap(mapped, len);
        close(ffd);
        return 0;
    }

    setsockopt(sock_fd, IPPROTO_IP, IP_TTL, &orig_ttl, sizeof(orig_ttl));
    munmap(mapped, len);
    close(ffd);
    return write_all(sock_fd, real, len);
}

static int connect_host(const char *host, const char *port) {
    struct addrinfo hints;
    struct addrinfo *res = NULL, *it = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) return -1;

    int fd = -1;
    for (it = res; it; it = it->ai_next) {
        fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static void relay_bidi(int a, int b) {
    struct pollfd pfd[2];
    uint8_t buf[16384];
    int a_open = 1, b_open = 1;

    while (a_open && b_open && !g_stop) {
        pfd[0].fd = a;
        pfd[0].events = POLLIN;
        pfd[1].fd = b;
        pfd[1].events = POLLIN;
        int rc = poll(pfd, 2, 30000);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;
        if (pfd[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = recv(a, buf, sizeof(buf), 0);
            if (n <= 0 || write_all(b, buf, (size_t)n) != 0) {
                a_open = 0;
            }
        }
        if (pfd[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            ssize_t n = recv(b, buf, sizeof(buf), 0);
            if (n <= 0 || write_all(a, buf, (size_t)n) != 0) {
                b_open = 0;
            }
        }
    }
}

static void *handle_client(void *arg) {
    int cfd = *(int *)arg;
    free(arg);

    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    uint8_t hdr[2];
    if (read_exact(cfd, hdr, 2) != 0 || hdr[0] != 0x05) goto done;
    uint8_t methods[256];
    if (hdr[1] > 0 && read_exact(cfd, methods, hdr[1]) != 0) goto done;
    const uint8_t ok_auth[2] = {0x05, 0x00};
    if (write_all(cfd, ok_auth, 2) != 0) goto done;

    uint8_t req[4];
    if (read_exact(cfd, req, 4) != 0 || req[0] != 0x05 || req[1] != 0x01) {
        const uint8_t err_cmd[10] = {0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        write_all(cfd, err_cmd, 10);
        goto done;
    }

    char host[256];
    uint16_t port = 0;
    uint8_t pbuf[2];
    if (req[3] == 0x01) {
        uint8_t ip4[4];
        if (read_exact(cfd, ip4, 4) != 0 || read_exact(cfd, pbuf, 2) != 0) goto done;
        inet_ntop(AF_INET, ip4, host, sizeof(host));
        port = (uint16_t)((pbuf[0] << 8) | pbuf[1]);
    } else if (req[3] == 0x03) {
        uint8_t dlen = 0;
        if (read_exact(cfd, &dlen, 1) != 0) goto done;
        if (dlen > 0 && read_exact(cfd, (uint8_t *)host, dlen) != 0) goto done;
        host[dlen] = '\0';
        if (read_exact(cfd, pbuf, 2) != 0) goto done;
        port = (uint16_t)((pbuf[0] << 8) | pbuf[1]);
    } else if (req[3] == 0x04) {
        uint8_t ip6[16];
        if (read_exact(cfd, ip6, 16) != 0 || read_exact(cfd, pbuf, 2) != 0) goto done;
        inet_ntop(AF_INET6, ip6, host, sizeof(host));
        port = (uint16_t)((pbuf[0] << 8) | pbuf[1]);
    } else {
        goto done;
    }

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", port);
    int ufd = connect_host(host, port_str);
    if (ufd < 0) {
        const uint8_t err_conn[10] = {0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
        write_all(cfd, err_conn, 10);
        goto done;
    }

    const uint8_t ok_rep[10] = {0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    if (write_all(cfd, ok_rep, 10) != 0) {
        close(ufd);
        goto done;
    }

    struct pollfd first_pfd = { .fd = cfd, .events = POLLIN };
    if (poll(&first_pfd, 1, 5000) > 0 && (first_pfd.revents & POLLIN)) {
        uint8_t first[4096];
        ssize_t fn = recv(cfd, first, sizeof(first), 0);
        if (fn <= 0) {
            close(ufd);
            goto done;
        }
        if (send_mirage_hello(ufd, first, (size_t)fn) != 0) {
            close(ufd);
            goto done;
        }
    }

    relay_bidi(cfd, ufd);
    close(ufd);
done:
    close(cfd);
    return NULL;
}

int main(int argc, char **argv) {
    int port = 10820;
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "--port") == 0) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--sni") == 0) {
            strncpy(g_fake_sni, argv[++i], sizeof(g_fake_sni) - 1);
            g_fake_sni[sizeof(g_fake_sni) - 1] = '\0';
        } else if (strcmp(argv[i], "--ttl") == 0) {
            g_decoy_ttl = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--work-dir") == 0) {
            strncpy(g_work_dir, argv[++i], sizeof(g_work_dir) - 1);
            g_work_dir[sizeof(g_work_dir) - 1] = '\0';
        }
    }
    if (port < 1024 || port > 65535) port = 10820;
    if (g_decoy_ttl < 1 || g_decoy_ttl > 32) g_decoy_ttl = 6;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGPIPE, SIG_IGN);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(lfd);
        return 1;
    }
    if (listen(lfd, 64) != 0) {
        perror("listen");
        close(lfd);
        return 1;
    }

    fprintf(stderr, "[snimirage] listening on 127.0.0.1:%d (decoy_sni=%s, ttl=%d)\n",
            port, g_fake_sni, g_decoy_ttl);
    fflush(stderr);

    while (!g_stop) {
        struct pollfd pfd = { .fd = lfd, .events = POLLIN };
        int rc = poll(&pfd, 1, 500);
        if (rc <= 0) continue;
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) continue;
        int *arg = (int *)malloc(sizeof(int));
        if (!arg) {
            close(cfd);
            continue;
        }
        *arg = cfd;
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, handle_client, arg) != 0) {
            free(arg);
            close(cfd);
        }
        pthread_attr_destroy(&attr);
    }

    close(lfd);
    fprintf(stderr, "[snimirage] stopped\n");
    return 0;
}
