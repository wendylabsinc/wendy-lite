#include "wendy_app_forward.h"
#include "wendy_com_app_forward.h"
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint8_t b[WCOM_APP_BODY];
static unsigned call(int owner, unsigned op, unsigned id)
{
    b[0] = op; b[1] = id;
    assert(wcom_app_exchange(owner, b, 2) >= 3);
    return b[2];
}
static unsigned open_flow(int owner, unsigned id, uint16_t port)
{
    b[0] = 1; b[1] = id; b[2] = port >> 8; b[3] = port;
    assert(wcom_app_exchange(owner, b, 4) == 3);
    return b[2];
}
int main(void)
{
    assert(!wendy_app_forward_register(0));
    assert(!wendy_app_forward_register(5054));
    assert(!wendy_app_forward_register(43022));
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    assert(!bind(listener, (struct sockaddr *)&addr, sizeof addr));
    assert(!listen(listener, 8));
    socklen_t len = sizeof addr;
    assert(!getsockname(listener, (struct sockaddr *)&addr, &len));
    uint16_t port = ntohs(addr.sin_port);
    assert(open_flow(1, 0, port) == 3); /* not opted in */
    assert(wendy_app_forward_register(port));
    assert(wendy_app_forward_register(port));
    int peers[WCOM_APP_FLOWS];
    for (unsigned i = 0; i < WCOM_APP_FLOWS; ++i) {
        unsigned status = open_flow(1, i, port);
        assert(status <= 1);
        peers[i] = accept(listener, NULL, NULL); assert(peers[i] >= 0);
        for (unsigned attempt = 0; status == 1 && attempt < 100; ++attempt) {
            usleep(1000); status = call(1, 2, i);
        }
        assert(!status);
    }
    assert(open_flow(2, 0, port) == 4); /* global bounded admission */
    assert(open_flow(1, 0, port) == 4); /* cannot replace live flow */
    assert(call(2, 3, 0) == 6); /* other operator cannot read */
    assert(call(2, 6, 0) == 0); /* or close another link's flow */
    assert(call(1, 3, 0) == 1); /* slow application never blocks dispatcher */

    b[0] = 4; b[1] = 0; memcpy(b + 2, "GET / HTTP/1.0\r\n\r\n", 18);
    assert(wcom_app_exchange(1, b, 20) == 5 && b[2] == 0 && b[4] == 18);
    char request[32]; assert(recv(peers[0], request, sizeof request, 0) == 18);
    assert(!memcmp(request, "GET / HTTP/1.0\r\n\r\n", 18));
    assert(call(1, 5, 0) == 0); /* half-close still permits response */
    assert(recv(peers[0], request, sizeof request, 0) == 0);
    assert(send(peers[0], "HTTP/1.0 200 OK\r\n\r\nthermal", 26, 0) == 26);
    assert(!shutdown(peers[0], SHUT_WR));
    unsigned status = 1;
    for (unsigned attempt = 0; status == 1 && attempt < 100; ++attempt) {
        usleep(1000); status = call(1, 3, 0);
    }
    assert(!status && !memcmp(b + 3, "HTTP/1.0 200 OK\r\n\r\nthermal", 26));
    assert(call(1, 3, 0) == 2);
    assert(!call(1, 6, 0));
    assert(!call(1, 6, 0));
    assert(!call(1, 2, 1)); /* another flow survived close */
    wendy_app_forward_unregister(port);
    assert(call(1, 2, 1) == 6);
    assert(open_flow(1, 0, port) == 3);
    assert(wendy_app_forward_register(port));
    assert(open_flow(1, 0, port) <= 1);
    wcom_app_disconnect(1);
    assert(call(1, 2, 0) == 6);
    for (unsigned i = 0; i < WCOM_APP_FLOWS; ++i) close(peers[i]);
    close(listener);
    /* A registered but stopped listener returns failure, not success. */
    status = open_flow(1, 0, port);
    for (unsigned attempt = 0; status == 1 && attempt < 100; ++attempt) {
        usleep(1000); status = call(1, 2, 0);
    }
    assert(status == 5);
    for (size_t size = 0; size < 2; ++size) {
        memset(b, 255, sizeof b); assert(wcom_app_exchange(1, b, size) == 3 && b[2] == 6);
    }
}
