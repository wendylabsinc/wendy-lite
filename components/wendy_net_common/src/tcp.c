#include "wendy_net_tcp.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

bool wn_tcp_prepare(int fd)
{
    int yes = 1;
    if (fd < 0 || fd >= FD_SETSIZE || fcntl(fd, F_SETFL, O_NONBLOCK) < 0 ||
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof yes))
        return false;
#ifdef SO_NOSIGPIPE
    if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof yes))
        return false;
#endif
    return true;
}
int wn_tcp_connect(const char *host, unsigned port, bool *connecting)
{
    if (!host || !connecting || !port || port > 65535) return -1;
    char service[6];
    snprintf(service, sizeof service, "%u", port);
    struct addrinfo hints = {.ai_family = AF_UNSPEC,
                             .ai_socktype = SOCK_STREAM,
                             .ai_flags = AI_NUMERICHOST},
                    *address = NULL;
    if (getaddrinfo(host, service, &hints, &address))
        return -1;
    int fd = socket(address->ai_family, SOCK_STREAM, 0);
    if (fd < 0) {
        freeaddrinfo(address);
        return -1;
    }
    if (!wn_tcp_prepare(fd)) {
        close(fd);
        freeaddrinfo(address);
        return -1;
    }
    int r = connect(fd, address->ai_addr, address->ai_addrlen);
    freeaddrinfo(address);
    if (r && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    *connecting = r != 0;
    return fd;
}
int wn_tcp_connected(int fd)
{
    if (fd < 0 || fd >= FD_SETSIZE) return -1;
    fd_set wr;
    FD_ZERO(&wr);
    FD_SET(fd, &wr);
    struct timeval zero = {0};
    int r = select(fd + 1, NULL, &wr, NULL, &zero);
    if (r <= 0)
        return r;
    int error = 0;
    socklen_t size = sizeof error;
    return getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error ? -1 : 1;
}

static bool would_block(void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

ssize_t wn_tcp_read(int fd, void *data, size_t size)
{
    ssize_t n = recv(fd, data, size, MSG_DONTWAIT);
    return n >= 0 ? n : would_block() ? WN_TCP_AGAIN : -1;
}

ssize_t wn_tcp_write(int fd, const void *data, size_t size)
{
    int flags = MSG_DONTWAIT;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    ssize_t n = send(fd, data, size, flags);
    return n > 0 ? n : n < 0 && would_block() ? WN_TCP_AGAIN : -1;
}

int wn_tcp_shutdown_write(int fd)
{
    return shutdown(fd, SHUT_WR);
}
