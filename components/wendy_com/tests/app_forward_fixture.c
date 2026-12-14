/* Host integration endpoint: runs the production socket forwarding engine.
 * stdin/stdout carry WendyCom category-2 frames; this is not a TLS simulator.
 * Pass the loopback HTTP fixture port as the sole argument. */
#include "wendy_app_forward.h"
#include "wendy_com_app_forward.h"
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    /* Closing the client can race an outstanding reply. Treat pipe teardown
     * like a disconnected transport, rather than dying before flow cleanup. */
    signal(SIGPIPE, SIG_IGN);
    if (argc != 2) return 2;
    long port = strtol(argv[1], NULL, 10);
    if (port < 1 || port > 65535 || !wendy_app_forward_register((uint16_t)port)) return 2;
    uint8_t header[8], body[WCOM_APP_BODY];
    while (fread(header, 1, 8, stdin) == 8) {
        size_t size = ((unsigned)header[6] << 8) | header[7];
        if (header[0] != 0xa5 || header[1] != 2 || header[2] != 2 || header[3] ||
            size > sizeof body || fread(body, 1, size, stdin) != size) return 3;
        size = wcom_app_exchange(1, body, size);
        header[6] = size >> 8; header[7] = size;
        if (fwrite(header, 1, 8, stdout) != 8 || fwrite(body, 1, size, stdout) != size || fflush(stdout)) {
            if (errno == EPIPE) break;
            wcom_app_disconnect(1);
            return 4;
        }
    }
    wcom_app_disconnect(1);
    return 0;
}
