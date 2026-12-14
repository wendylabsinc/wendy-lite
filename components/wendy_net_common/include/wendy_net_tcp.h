#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

/* Shared socket backend for Wendy Net app streams and WendyCom app forwards.
 * It performs no authentication or port admission: callers must authorize the
 * destination first. All operations are nonblocking; connect accepts numeric
 * addresses only, so it cannot start a blocking DNS lookup. */
enum { WN_TCP_AGAIN = -2 };

bool wn_tcp_prepare(int fd);
/* Returns an owned fd or -1. A pending connect requires wn_tcp_connected. */
int wn_tcp_connect(const char *host, unsigned port, bool *connecting);
/* 1: connected, 0: still pending, -1: failed. */
int wn_tcp_connected(int fd);
/* Read returns bytes, 0 for EOF, WN_TCP_AGAIN, or -1 for a hard error.
 * Write returns accepted bytes, WN_TCP_AGAIN, or -1; retain any remainder. */
ssize_t wn_tcp_read(int fd, void *data, size_t size);
ssize_t wn_tcp_write(int fd, const void *data, size_t size);
int wn_tcp_shutdown_write(int fd);
