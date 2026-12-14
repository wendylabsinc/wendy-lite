#include "wendy_app_forward.h"
#include "wendy_com_app_forward.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

enum { PROBE, OPEN, READY, READ, WRITE, SHUTDOWN, CLOSE };
enum { OK, AGAIN, EOF_REACHED, DENIED, BUSY, FAILED, INVALID };
struct flow { bool used, connecting; int link, fd; uint8_t id; uint16_t port; };
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static uint16_t ports[4];
static struct flow flows[WCOM_APP_FLOWS];

static void release(struct flow *f)
{
    close(f->fd);
    memset(f, 0, sizeof *f);
}

bool wendy_app_forward_register(uint16_t port)
{
    /* WendyCom and native mesh ingress are never application services. */
    if (!port || port == 5054 || port == 43022)
        return false;
    bool result = false;
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < 4; ++i)
        if (ports[i] == port) { result = true; goto done; }
    for (unsigned i = 0; i < 4; ++i)
        if (!ports[i]) { ports[i] = port; result = true; break; }
done:
    pthread_mutex_unlock(&lock);
    return result;
}

void wendy_app_forward_unregister(uint16_t port)
{
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < 4; ++i)
        if (ports[i] == port) ports[i] = 0;
    for (unsigned i = 0; i < WCOM_APP_FLOWS; ++i)
        if (flows[i].used && flows[i].port == port) release(&flows[i]);
    pthread_mutex_unlock(&lock);
}

void wcom_app_disconnect(int link_id)
{
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < WCOM_APP_FLOWS; ++i)
        if (flows[i].used && flows[i].link == link_id) release(&flows[i]);
    pthread_mutex_unlock(&lock);
}

static int ready(struct flow *f)
{
    if (!f->connecting) return OK;
    fd_set writing;
    FD_ZERO(&writing);
    FD_SET(f->fd, &writing);
    struct timeval now = {0};
    int result = select(f->fd + 1, NULL, &writing, NULL, &now);
    if (!result) return AGAIN;
    int error = 0;
    socklen_t size = sizeof error;
    if (result < 0 || getsockopt(f->fd, SOL_SOCKET, SO_ERROR, &error, &size) || error)
        return FAILED;
    f->connecting = false;
    return OK;
}

static bool would_block(void) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }

size_t wcom_app_exchange(int link_id, uint8_t *b, size_t size)
{
    /* Short/malformed requests never index absent fields. */
    if (size < 2) { b[0] = PROBE; b[1] = 0; b[2] = INVALID; return 3; }
    unsigned op = b[0], id = b[1];
    unsigned port = size == 4 ? ((unsigned)b[2] << 8) | b[3] : 0;
    int status = INVALID;
    size_t result = 3;
    pthread_mutex_lock(&lock);
    struct flow *f = NULL, *unused = NULL;
    for (unsigned i = 0; i < WCOM_APP_FLOWS; ++i) {
        if (!flows[i].used) unused = &flows[i];
        else if (flows[i].link == link_id && flows[i].id == id) f = &flows[i];
    }
    if (op == PROBE && size == 3 && !id && b[2] == 1) {
        status = OK; b[3] = 1; result = 4;
    } else if (op == OPEN && size == 4 && id < WCOM_APP_FLOWS) {
        bool allowed = false;
        for (unsigned i = 0; i < 4; ++i) allowed |= ports[i] && ports[i] == port;
        status = DENIED;
        if (!allowed) goto done;
        status = BUSY;
        if (f || !unused) goto done;
        status = FAILED;
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) goto done;
        if (fd >= FD_SETSIZE || fcntl(fd, F_SETFL, O_NONBLOCK) < 0) { close(fd); goto done; }
#ifdef SO_NOSIGPIPE
        int no_sigpipe = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &no_sigpipe, sizeof no_sigpipe);
#endif
        struct sockaddr_in address = {.sin_family = AF_INET, .sin_port = htons(port),
                                     .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        int connected = connect(fd, (struct sockaddr *)&address, sizeof address);
        if (connected && errno != EINPROGRESS) { close(fd); goto done; }
        *unused = (struct flow){.used = true, .connecting = connected != 0,
                                .link = link_id, .fd = fd, .id = id, .port = port};
        status = connected ? AGAIN : OK;
    } else if (op == CLOSE && size == 2) {
        if (f) release(f);
        status = OK;
    } else if (f) {
        if (!((op == READY || op == READ || op == SHUTDOWN) && size == 2) &&
            !(op == WRITE && size > 2 && size <= WCOM_APP_CHUNK + 2)) goto done;
        status = ready(f);
        if (status == FAILED) { release(f); goto done; }
        if (status != OK) goto done;
        if (op == READ) {
            ssize_t n = recv(f->fd, b + 3, WCOM_APP_CHUNK, 0);
            if (n > 0) result += n;
            else status = !n ? EOF_REACHED : would_block() ? AGAIN : FAILED;
        } else if (op == WRITE) {
#ifdef MSG_NOSIGNAL
            const int flags = MSG_NOSIGNAL;
#else
            const int flags = 0;
#endif
            ssize_t n = send(f->fd, b + 2, size - 2, flags);
            if (n > 0) { b[3] = n >> 8; b[4] = n; result = 5; }
            else status = n < 0 && would_block() ? AGAIN : FAILED;
        } else if (op == SHUTDOWN) {
            status = shutdown(f->fd, SHUT_WR) ? FAILED : OK;
        }
        if (status == FAILED) release(f);
    }
done:
    b[2] = status;
    pthread_mutex_unlock(&lock);
    return result;
}
