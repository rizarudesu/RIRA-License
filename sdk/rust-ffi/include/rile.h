// SPDX-License-Identifier: MIT
#ifndef RILE_H
#define RILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RileClient RileClient;
// Required, nonblank UTF-8, no trailing NUL. Borrowed only during each call.
typedef struct {
    const uint8_t *data;
    size_t len;
} RileStr;

// Only zero means success. Treat every nonzero value as failure.
enum {
    RILE_OK = 0, RILE_ERROR = 1, RILE_INVALID_ARGUMENT = 2,
    RILE_BUFFER_TOO_SMALL = 3, RILE_TRANSPORT = 4, RILE_API = 5,
    RILE_INVALID_RESPONSE = 6, RILE_DENIED = 7, RILE_UNBOUND = 8,
    RILE_NO_ENTITLEMENT = 9, RILE_CONFLICT = 10, RILE_FORBIDDEN = 11,
    RILE_NO_TOKEN = 12, RILE_TOKEN_CAPACITY = 256
};

typedef struct {
    int32_t activations_used;
    int32_t activations_max; // 0 = unlimited
    char expires_at[64]; // NUL-terminated RFC3339; empty if absent
} RileLicenseInfo;

// HTTPS base URL, workspace ID, product ID and pinned Ed25519 key.
// Returns NULL on failure. Serialize all calls on a handle, including free.
RileClient *rile_new(RileStr url, RileStr workspace, RileStr product, RileStr public_key);
void rile_free(RileClient *client); // Free once; NULL is a no-op.

// Blocking. Supply separate writable out[capacity] and written, not overlapping
// any inputs. Capacity must be >= RILE_TOKEN_CAPACITY before activation.
// On success persist exactly *written bytes (no NUL); failure sets *written = 0.
int rile_activate(RileClient *client, RileStr license, RileStr fingerprint,
                  uint8_t *out, size_t capacity, size_t *written);
// Blocking. Only RILE_OK grants the exact entitlement. All errors deny.
int rile_check(RileClient *client, RileStr license, RileStr fingerprint,
               RileStr token, RileStr entitlement);

// Blocking, signed validation. Output is zeroed on failure; only use on RILE_OK.
// out must be writable, aligned and disjoint from all inputs.
int rile_info(RileClient *client, RileStr license, RileStr fingerprint,
              RileStr token, RileLicenseInfo *out);
// Blocking. Remove the local token only after RILE_OK.
int rile_deactivate(RileClient *client, RileStr license, RileStr fingerprint,
                    RileStr token);

#ifdef __cplusplus
}
#endif
#endif
