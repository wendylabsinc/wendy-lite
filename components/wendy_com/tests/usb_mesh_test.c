#include "wendy_com_usb_mesh.h"
#include <assert.h>
#include <string.h>

static void wake(void) {}

static void open_expect(int link, unsigned version, unsigned response)
{
    uint8_t frame[WCOM_USB_BODY] = {1, version};
    size_t size = wcom_usb_exchange(link, frame, 2);
    assert(size == (response == 2 ? 2 : 1) && frame[0] == response);
}

int main(void)
{
    uint8_t frame[WCOM_USB_BODY], data[WCOM_USB_CHUNK];
    open_expect(1, 1, 3);
    wcom_usb_admission(true, wake);
    open_expect(1, 2, 7);
    open_expect(1, 1, 2);
    open_expect(2, 1, 3);
    assert(wcom_usb_take() && !wcom_usb_take());
    for (unsigned i = 0; i < sizeof data; ++i)
        data[i] = i;
    memcpy(frame + 2, data, sizeof data);
    frame[0] = 4;
    frame[1] = 0;
    assert(wcom_usb_exchange(1, frame, sizeof frame) == 2 && !frame[1]);
    assert(wcom_usb_write(NULL, data, sizeof data) == sizeof data);
    assert(wcom_usb_write(NULL, data, 1) == -3 && !wcom_usb_drained());
    assert(wcom_usb_read(NULL, frame, 13) == 13 && !memcmp(frame, data, 13));
    frame[0] = 4;
    frame[1] = 0;
    assert(wcom_usb_exchange(1, frame, 2) == 2 && !frame[1]);
    assert(wcom_usb_read(NULL, frame, sizeof frame) == sizeof data - 13);
    assert(!memcmp(frame, data + 13, sizeof data - 13));
    assert(wcom_usb_read(NULL, frame, 1) == -2);
    frame[0] = 4;
    frame[1] = 1;
    assert(wcom_usb_exchange(1, frame, 2) == sizeof frame && frame[1]);
    assert(!memcmp(data, frame + 2, sizeof data) && !wcom_usb_drained());
    assert(wcom_usb_exchange(1, frame, 2) == 2 && wcom_usb_drained());

    // A sender exceeding its last credit loses the stream.
    frame[2] = 42;
    assert(wcom_usb_exchange(1, frame, 3) == 2 && !frame[1]);
    // Consuming the first chunk alone does not advertise fresh credit.
    assert(wcom_usb_read(NULL, data, 1) == 1);
    assert(wcom_usb_exchange(1, frame, 3) == 1 && frame[0] == 6);
    assert(wcom_usb_read(NULL, data, 1) == -1);
    open_expect(2, 1, 3);
    wcom_usb_release();
    open_expect(2, 1, 2);
    wcom_usb_disconnect(1);
    assert(wcom_usb_take());
    wcom_usb_disconnect(2);
    assert(wcom_usb_write(NULL, data, 1) == -1);
    wcom_usb_release();
    open_expect(3, 1, 2);
    wcom_usb_admission(false, NULL);
    assert(!wcom_usb_take());
    open_expect(3, 1, 3);
}
