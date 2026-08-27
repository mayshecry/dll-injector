#ifndef INJECTOR_H
#define INJECTOR_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum injector_error {
    INJECTOR_OK = 0,
    INJECTOR_ERR_INVALID_ARG,
    INJECTOR_ERR_NO_MEMORY,
    INJECTOR_ERR_PROCESS_OPEN,
    INJECTOR_ERR_MEMORY_ALLOC,
    INJECTOR_ERR_MEMORY_WRITE,
    INJECTOR_ERR_SYMBOL_RESOLVE,
    INJECTOR_ERR_LIBRARY_LOAD,
    INJECTOR_ERR_LIBRARY_UNLOAD,
    INJECTOR_ERR_EXECUTE,
    INJECTOR_ERR_TIME_OUT,
    INJECTOR_ERR_SUSPEND,
    INJECTOR_ERR_NOT_ATTACHED,
    INJECTOR_ERR_PLATFORM,
    INJECTOR_ERR_COUNT
} injector_error_t;

typedef struct injector_t injector_t;

typedef enum injector_flag {
    INJECTOR_FLAG_NONE = 0,
    INJECTOR_FLAG_RESUME_ON_DETACH = 1u << 0
} injector_flag_t;

typedef struct injector_options {
    long timeout_ms;
    unsigned int flags;
} injector_options_t;

injector_t* injector_init(const injector_options_t* options);
void injector_free(injector_t* injector);

injector_error_t injector_attach(injector_t* injector, unsigned long process_id);
injector_error_t injector_detach(injector_t* injector);
injector_error_t injector_load_library(injector_t* injector, const char* library_path, void** out_handle);
injector_error_t injector_unload_library(injector_t* injector, void* handle);
injector_error_t injector_inject(unsigned long process_id, const char* library_path, void** out_handle, const injector_options_t* options);

unsigned long injector_pid(const injector_t* injector);
const char* injector_error_string(injector_error_t error);

#ifdef __cplusplus
}
#endif

#endif
