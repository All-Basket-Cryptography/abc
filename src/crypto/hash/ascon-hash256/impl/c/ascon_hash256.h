#ifndef ABC_ASCON_HASH256_H
#define ABC_ASCON_HASH256_H

#include "../../../../../internal/providers/sponge/c/sponge.h"

/* Returns the 32-byte digest of the message. */
static inline int abc_ascon_hash256_digest(abc_sponge_input message, uint8_t output[32]) {
    return abc_sponge_ascon_hash(message, output);
}

#endif
