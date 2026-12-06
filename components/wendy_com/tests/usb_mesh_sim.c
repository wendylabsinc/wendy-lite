/* Cross-repository host fixture. stdin is a PTY master, fd 3 is the actor's
 * encrypted stream socket. The caller drives the real Go serial client and
 * TLS endpoints. Only the USJ driver, RTOS and peer actor are substituted. */
#include "wendy_com_link.h"
#include "wendy_com_cmd.h"
#include "wendy_com_stdio.h"
#include "wendy_com_usb_mesh.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>

static void wake(void) {}

static size_t expected, written;
static bool log_pending;
static wcom_stdio_data_handler_t log_ready;
static void *log_context;

void wcom_stdio_set_blocking(bool blocking) {}
void wcom_stdio_set_data_handler(wcom_stdio_data_handler_t handler, void *ctx)
{
    log_ready = handler;
    log_context = ctx;
}

size_t wcom_stdio_read(void *buf, size_t size, bool *gap)
{
    static const char line[] = "USB upload chunk received\n";
    *gap = false;
    if (!log_pending)
        return 0;
    assert(size >= sizeof line - 1);
    memcpy(buf, line, sizeof line - 1);
    log_pending = false;
    return sizeof line - 1;
}

static WendyComResult upload_begin(size_t size, WendyComAppType type)
{
    expected = size;
    written = 0;
    return WendyComResult_WENDY_COM_RESULT_OK;
}

static WendyComResult upload_chunk(size_t offset, const uint8_t *data, size_t size)
{
    assert(offset == written && size && size <= expected - written);
    for (size_t i = 0; i < size; i++)
        assert(data[i] == (uint8_t)(offset + i));
    written += size;
    log_pending = true;
    if (log_ready)
        log_ready(log_context);
    return WendyComResult_WENDY_COM_RESULT_OK;
}

static WendyComResult upload_end(void)
{
    assert(written == expected);
    return WendyComResult_WENDY_COM_RESULT_OK;
}


static ssize_t read_split(void *buf, size_t size)
{
    return read(0, buf, size > 11 ? 11 : size);
}

static ssize_t write_split(const void *buf, size_t size)
{
    ssize_t n = write(0, buf, size > 17 ? 17 : size);
    return n < 0 && errno == EAGAIN ? WENDY_COM_UART_ERR_WANT_WRITE : n;
}

static const char *device_id;

static void get_identity(const char **id, const char **name, const char **display,
                         const char **enrolled)
{
    *enrolled = device_id;
}

int usb_mesh_sim(void (*step)(int), const char *device)
{
    static const struct wcom_app_delegate app = {
        .on_app_push_begin = upload_begin, .on_app_push_data = upload_chunk,
        .on_app_push_end = upload_end, .on_get_device_identity = get_identity,
    };
    device_id = device;
    wcom_cmd_set_app_delegate(&app);
    uint8_t byte;
    bool escaped = false;
    while (read(0, &byte, 1) == 1) {
        if (byte == WENDY_COM_UART_ESC) {
            escaped = true;
        } else if (escaped) {
            if (byte == 'm')
                break;
            escaped = false;
        } else if (write(0, &byte, 1) != 1) {
            return 1;
        }
    }
    wendy_com_uart_t uart;
    wendy_com_uart_init(&uart, 0);
    uart.read_bytes = read_split;
    uart.write_bytes = write_split;
    int id = wcom_add_uart_link(&uart, NULL);
    assert(id > 0);
    wcom_usb_admission(true, wake);
    uint8_t to_tls[WCOM_USB_CHUNK], from_tls[WCOM_USB_CHUNK];
    size_t to_len = 0, from_len = 0;
    bool held = false;
    assert(fcntl(3, F_SETFL, O_NONBLOCK) == 0);
    while (wcom_link_get_permission(id) != WCOM_LINK_PERMISSION_NONE) {
        step(id);
        if (!held)
            held = wcom_usb_take();
        if (held) {
            if (!to_len) {
                ssize_t n = wcom_usb_read(NULL, to_tls, sizeof to_tls);
                if (n == -1)
                    break;
                if (n > 0)
                    to_len = n;
            }
            if (to_len) {
                ssize_t n = write(3, to_tls, to_len);
                if (n > 0) {
                    to_len -= n;
                    memmove(to_tls, to_tls + n, to_len);
                }
            }
            if (!from_len) {
                ssize_t n = read(3, from_tls, sizeof from_tls);
                if (!n)
                    break;
                if (n > 0)
                    from_len = n;
            }
            if (from_len) {
                ssize_t n = wcom_usb_write(NULL, from_tls, from_len);
                if (n > 0) {
                    from_len -= n;
                    memmove(from_tls, from_tls + n, from_len);
                }
            }
        }
        struct pollfd ready = {.fd = 0, .events = POLLIN};
        (void)poll(&ready, 1, 1);
    }
    if (held)
        wcom_usb_release();
    wcom_remove_link(id);
    return 0;
}
