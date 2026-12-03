#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

enum {
    WCOM_USB_CATEGORY = 1,
    WCOM_USB_CHUNK = 1024,
    WCOM_USB_BODY = 2 + WCOM_USB_CHUNK,
};

/* WendyCom owner. Request and reply share a WCOM_USB_BODY-sized buffer. */
size_t wcom_usb_exchange(int link_id, uint8_t *body, size_t size);
void wcom_usb_disconnect(int link_id);

/* Mesh actor. Only one owner may hold the mailbox, including during teardown. */
void wcom_usb_admission(bool available, void (*wake)(void));
bool wcom_usb_take(void);
void wcom_usb_release(void);
bool wcom_usb_drained(void);
ssize_t wcom_usb_read(void *context, void *data, size_t size);
ssize_t wcom_usb_write(void *context, const void *data, size_t size);
