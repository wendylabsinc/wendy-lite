// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "leadership.pb.h"
#include <string.h>

/* Protobuf strings are length-delimited and may contain NUL. Decode the raw
 * bytes so a longer name can never confirm an unrelated C string prefix. */
typedef wendy_mesh_roles_v1_ConfirmRoleRequest_role_t wcom_role_bytes;
typedef char wcom_role_name[sizeof(((wcom_role_bytes *)0)->bytes) + 1];

static inline bool wcom_read_role(const wcom_role_bytes *field, wcom_role_name name)
{
    if (!field->size || field->size > sizeof field->bytes ||
        memchr(field->bytes, 0, field->size))
        return false;
    memcpy(name, field->bytes, field->size);
    name[field->size] = 0;
    return true;
}
