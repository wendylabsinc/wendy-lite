#include "sdkconfig.h"
#if CONFIG_WENDY_NET_USB
#include "wendy_com_usb_mesh.h"
#include <pthread.h>
#include <string.h>

enum { OPEN = 1, ACCEPT, BUSY, EXCHANGE, CLOSE, CLOSED, UNSUPPORTED };

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    void (*wake)(void);
    int link;
    bool available, held, rx_credit, unacknowledged;
    size_t rx_offset, rx_end, tx_size;
    uint8_t rx[WCOM_USB_CHUNK], tx[WCOM_USB_CHUNK];
} pipe_state;

static void notify(void)
{
    if (pipe_state.wake)
        pipe_state.wake();
}

static void disconnect(void)
{
    pipe_state.link = 0;
    pipe_state.rx_offset = pipe_state.rx_end = pipe_state.tx_size = 0;
    pipe_state.unacknowledged = false;
    notify();
}

void wcom_usb_disconnect(int link)
{
    pthread_mutex_lock(&lock);
    if (link == pipe_state.link)
        disconnect();
    pthread_mutex_unlock(&lock);
}

void wcom_usb_admission(bool available, void (*wake)(void))
{
    pthread_mutex_lock(&lock);
    pipe_state.available = available;
    pipe_state.wake = wake;
    if (pipe_state.link && (!wake || (!available && !pipe_state.held)))
        disconnect();
    pthread_mutex_unlock(&lock);
}

bool wcom_usb_take(void)
{
    pthread_mutex_lock(&lock);
    bool take = pipe_state.link && !pipe_state.held;
    if (take)
        pipe_state.held = true;
    pthread_mutex_unlock(&lock);
    return take;
}

void wcom_usb_release(void)
{
    pthread_mutex_lock(&lock);
    disconnect();
    pipe_state.held = false;
    pthread_mutex_unlock(&lock);
}

bool wcom_usb_drained(void)
{
    pthread_mutex_lock(&lock);
    bool drained = !pipe_state.tx_size && !pipe_state.unacknowledged;
    pthread_mutex_unlock(&lock);
    return drained;
}

size_t wcom_usb_exchange(int link, uint8_t *body, size_t size)
{
    size_t reply = 1;
    pthread_mutex_lock(&lock);
    if (size == 2 && body[0] == OPEN) {
        if (body[1] != 1)
            body[0] = UNSUPPORTED;
        else if (!pipe_state.available || pipe_state.link || pipe_state.held)
            body[0] = BUSY;
        else {
            pipe_state.link = link;
            pipe_state.rx_credit = true;
            body[0] = ACCEPT;
            body[1] = 1;
            reply = 2;
            notify();
        }
    } else if (pipe_state.link != link) {
        body[0] = CLOSED;
    } else if (size >= 2 && size <= WCOM_USB_BODY && body[0] == EXCHANGE &&
               body[1] <= 1 && (size == 2 || pipe_state.rx_credit)) {
        bool credit = body[1];
        bool progress = pipe_state.unacknowledged || size > 2;
        pipe_state.unacknowledged = false;
        if (size > 2) {
            pipe_state.rx_end = size - 2;
            memcpy(pipe_state.rx, body + 2, pipe_state.rx_end);
        }
        pipe_state.rx_credit = pipe_state.rx_end == 0;
        body[1] = pipe_state.rx_credit;
        reply = 2;
        if (credit && pipe_state.tx_size) {
            memcpy(body + 2, pipe_state.tx, pipe_state.tx_size);
            reply += pipe_state.tx_size;
            pipe_state.tx_size = 0;
            pipe_state.unacknowledged = true;
            progress = true;
        }
        if (progress)
            notify();
    } else {
        disconnect();
        body[0] = CLOSED;
    }
    pthread_mutex_unlock(&lock);
    return reply;
}

ssize_t wcom_usb_read(void *context, void *data, size_t size)
{
    (void)context;
    pthread_mutex_lock(&lock);
    ssize_t result = pipe_state.link ? -2 : -1;
    size_t count = pipe_state.rx_end - pipe_state.rx_offset;
    if (count) {
        if (count > size)
            count = size;
        memcpy(data, pipe_state.rx + pipe_state.rx_offset, count);
        pipe_state.rx_offset += count;
        if (pipe_state.rx_offset == pipe_state.rx_end)
            pipe_state.rx_offset = pipe_state.rx_end = 0;
        result = count;
    }
    pthread_mutex_unlock(&lock);
    return result;
}

ssize_t wcom_usb_write(void *context, const void *data, size_t size)
{
    (void)context;
    pthread_mutex_lock(&lock);
    ssize_t result = pipe_state.link ? -3 : -1;
    size_t space = WCOM_USB_CHUNK - pipe_state.tx_size;
    if (pipe_state.link && space) {
        if (size > space)
            size = space;
        memcpy(pipe_state.tx + pipe_state.tx_size, data, size);
        pipe_state.tx_size += size;
        result = size;
    }
    pthread_mutex_unlock(&lock);
    return result;
}
#endif
