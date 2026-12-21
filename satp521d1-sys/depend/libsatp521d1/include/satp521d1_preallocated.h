#ifndef SATP521D1_PREALLOCATED_H
#define SATP521D1_PREALLOCATED_H

#include "satp521d1.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The module provided by this header file is intended for settings in which it
 * is not possible or desirable to rely on dynamic memory allocation. It
 * provides functions for creating, cloning, and destroying satp521d1 context
 * objects in a contiguous fixed-size block of memory provided by the caller.
 *
 * Context objects created by functions in this module can be used like context
 * objects created by functions in satp521d1.h, except they must be destroyed
 * using satp521d1_context_preallocated_destroy instead of
 * satp521d1_context_destroy.
 *
 * It is guaranteed that functions in this module will not call malloc or its
 * friends realloc, calloc, and free.
 */

/** Determine the memory size of a satp521d1 context object to be created in
 *  caller-provided memory.
 *
 *  Returns: the required size of the caller-provided memory block.
 *  In:      flags: which parts of the context to initialize.
 */
SATP521D1_API size_t satp521d1_context_preallocated_size(
    unsigned int flags
) SATP521D1_WARN_UNUSED_RESULT;

/** Create a satp521d1 context object in caller-provided memory.
 *
 *  The caller must provide a pointer to a rewritable contiguous block of
 *  memory of size at least satp521d1_context_preallocated_size(flags) bytes,
 *  suitably aligned to hold an object of any type.
 *
 *  The block of memory is exclusively owned by the created context object
 *  during the lifetime of this context object, which begins with the call to
 *  this function and ends when a call to satp521d1_context_preallocated_destroy
 *  returns. During the lifetime of the context object, the caller is obligated
 *  not to access this block of memory, i.e., the caller may not read or write
 *  the memory, e.g., by copying the memory contents to a different location or
 *  trying to create a second context object in the memory.
 *
 *  Returns: pointer to newly created context object.
 *  In:      prealloc: pointer to a rewritable contiguous block of memory of
 *                     size at least satp521d1_context_preallocated_size(flags)
 *                     bytes, as detailed above.
 *           flags:    which parts of the context to initialize.
 */
SATP521D1_API satp521d1_context *satp521d1_context_preallocated_create(
    void *prealloc,
    unsigned int flags
) SATP521D1_ARG_NONNULL(1) SATP521D1_WARN_UNUSED_RESULT;

/** Determine the memory size of a satp521d1 context object to be copied into
 *  caller-provided memory.
 *
 *  Returns: the required size of the caller-provided memory block.
 *  In:      ctx: pointer to a context to copy (not satp521d1_context_static).
 */
SATP521D1_API size_t satp521d1_context_preallocated_clone_size(
    const satp521d1_context *ctx
) SATP521D1_ARG_NONNULL(1) SATP521D1_WARN_UNUSED_RESULT;

/** Copy a satp521d1 context object into caller-provided memory.
 *
 *  The block of memory is exclusively owned by the created context object
 *  during the lifetime of this context object; see
 *  satp521d1_context_preallocated_create for details.
 *
 *  Cloning satp521d1_context_static is not possible, and should not be emulated
 *  by the caller (e.g., using memcpy). Create a new context instead.
 *
 *  Returns: pointer to a newly created context object.
 *  Args:    ctx:      pointer to a context to copy (not
 *  satp521d1_context_static).
 *  In:      prealloc: pointer to a rewritable contiguous block of memory of
 *                     size at least
 * satp521d1_context_preallocated_clone_size(ctx)
 *                     bytes, suitably aligned to hold an object of any type.
 */
SATP521D1_API satp521d1_context *satp521d1_context_preallocated_clone(
    const satp521d1_context *ctx,
    void *prealloc
) SATP521D1_ARG_NONNULL(1) SATP521D1_ARG_NONNULL(2) SATP521D1_WARN_UNUSED_RESULT;

/** Destroy a satp521d1 context object that has been created in caller-provided
 *  memory.
 *
 *  The context pointer may not be used afterwards.
 *
 *  The context to destroy must have been created using
 *  satp521d1_context_preallocated_create or
 *  satp521d1_context_preallocated_clone.
 *  Passing a context created with satp521d1_context_create or
 *  satp521d1_context_clone
 *  results in undefined behavior; use satp521d1_context_destroy instead.
 *
 *  If required, it is the responsibility of the caller to deallocate the block
 *  of memory properly after this function returns, e.g., by calling free on
 *  the preallocated pointer given to satp521d1_context_preallocated_create or
 *  satp521d1_context_preallocated_clone.
 *
 *  Args: ctx: pointer to a context to destroy, constructed using
 *             satp521d1_context_preallocated_create or
 *             satp521d1_context_preallocated_clone (not
 * satp521d1_context_static).
 */
SATP521D1_API void satp521d1_context_preallocated_destroy(
    satp521d1_context *ctx
) SATP521D1_ARG_NONNULL(1);

#ifdef __cplusplus
}
#endif

#endif /* SATP521D1_PREALLOCATED_H */
