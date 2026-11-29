#ifndef ABC_INTEROP_H
#define ABC_INTEROP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const unsigned char *data;
    size_t len;
} abc_interop_input;

typedef struct {
    unsigned char *data;
    size_t len;
} abc_interop_output;

typedef enum {
    ABC_INTEROP_OK = 0,
    ABC_INTEROP_INVALID = 1,
    ABC_INTEROP_PROVIDER_ERROR = 2
} abc_interop_status;

/* Use zero requested size for fixed-width digests and MACs. A malformed
 * profile or requested size returns SIZE_MAX. An HKDF result may be empty. */
size_t abc_interop_size(int profile, size_t requested);
size_t abc_interop_capacity(int profile, abc_interop_input key, abc_interop_input input,
    abc_interop_input context, uint64_t factor, size_t requested);

/* Output capacity must equal abc_interop_size(profile, size). Every failure
 * leaves the caller's output unchanged. A null pointer is valid at size zero. */
abc_interop_status abc_interop_run(int profile, abc_interop_input key,
    abc_interop_input input, abc_interop_input context, uint64_t factor,
    size_t size, abc_interop_output output);

const char *abc_interop_provider(void);

#ifdef __cplusplus
}
#endif
#endif
