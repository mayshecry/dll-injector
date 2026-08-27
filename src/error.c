#include "injector/injector.h"

const char* injector_error_string(injector_error_t error) {
    static const char* const table[INJECTOR_ERR_COUNT] = {
        "ok",
        "invalid argument",
        "out of memory",
        "failed to open or attach to process",
        "failed to allocate memory in target",
        "failed to write memory in target",
        "failed to resolve symbol",
        "failed to load library",
        "failed to unload library",
        "failed to execute code in target",
        "operation timed out",
        "failed to suspend process",
        "not attached to any process",
        "feature not supported on this platform"
    };
    if (error < 0 || error >= INJECTOR_ERR_COUNT) {
        return "unknown error";
    }
    return table[error];
}