#pragma once

/* Keeps ROM printf (ets_printf) off the USB Serial/JTAG peripheral. */

#ifdef __cplusplus
extern "C" {
#endif

/* Pins ROM printf output to UART0. Call before anything claims USB Serial/JTAG. */
void wendy_usj_rom_print_usb_disable(void);

/* On ESP32-S3, logs the previous and current ROM print state.
 * Call once the log channel is up. Temporary diagnostic, safe to delete. */
void wendy_usj_rom_print_report(void);

#ifdef __cplusplus
}
#endif
