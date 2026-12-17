#include "wendy_net_tcp.h"
#include <arpa/inet.h>
#include <assert.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    bool connecting;
    assert(wn_tcp_connect("localhost", 80, &connecting) == -1);
    assert(wn_tcp_connect("127.0.0.1", 65536, &connecting) == -1);
    assert(wn_tcp_connected(-1) == -1);

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    struct sockaddr_in address = {.sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(bind(listener, (struct sockaddr *)&address, sizeof address) == 0);
    socklen_t size = sizeof address;
    assert(getsockname(listener, (struct sockaddr *)&address, &size) == 0);
    assert(listen(listener, 1) == 0);
    int client = wn_tcp_connect("127.0.0.1", ntohs(address.sin_port), &connecting);
    assert(client >= 0);
    int server = accept(listener, NULL, NULL);
    assert(server >= 0);
    assert(wn_tcp_connected(client) == 1);
    assert(fcntl(client, F_GETFL) & O_NONBLOCK);
    assert(wn_tcp_prepare(server));
    char buffer[4096] = {0};
    assert(wn_tcp_read(client, buffer, sizeof buffer) == WN_TCP_AGAIN);

    /* A stalled consumer must apply backpressure without losing accepted data. */
    int small = 4096;
    assert(setsockopt(client, SOL_SOCKET, SO_SNDBUF, &small, sizeof small) == 0);
    memset(buffer, 'x', sizeof buffer);
    size_t sent = 0;
    for (;;) {
        ssize_t n = wn_tcp_write(client, buffer, sizeof buffer);
        if (n == WN_TCP_AGAIN) break;
        assert(n > 0);
        sent += (size_t)n;
        assert(sent < 16 * 1024 * 1024);
    }
    assert(sent > 0);
    assert(wn_tcp_shutdown_write(client) == 0);
    size_t received = 0;
    for (;;) {
        ssize_t n = wn_tcp_read(server, buffer, sizeof buffer);
        if (n == WN_TCP_AGAIN) { usleep(1000); continue; }
        assert(n >= 0);
        if (!n) break;
        for (ssize_t i = 0; i < n; ++i) assert(buffer[i] == 'x');
        received += (size_t)n;
    }
    assert(received == sent);
    assert(wn_tcp_write(server, "ok", 2) == 2);
    assert(wn_tcp_shutdown_write(server) == 0);
    size_t reply = 0;
    for (;;) {
        ssize_t n = wn_tcp_read(client, buffer + reply, sizeof buffer - reply);
        if (n == WN_TCP_AGAIN) { usleep(1000); continue; }
        assert(n >= 0);
        if (!n) break;
        reply += (size_t)n;
        assert(reply <= 2);
    }
    assert(reply == 2 && memcmp(buffer, "ok", 2) == 0);
    close(client);
    close(server);
    close(listener);
    return 0;
}
