#include "injector/injector.h"
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char** argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <process_id> </path/to/library>\n", argv[0]);
        return 2;
    }
    unsigned long pid = (unsigned long)strtoul(argv[1], NULL, 0);
    const char* library_path = argv[2];

    injector_options_t options;
    options.timeout_ms = 5000;
    options.flags = INJECTOR_FLAG_NONE;

    void* handle = NULL;
    injector_error_t error = injector_inject(pid, library_path, &handle, &options);
    if (error != INJECTOR_OK) {
        fprintf(stderr, "injection failed: %s\n", injector_error_string(error));
        return 1;
    }
    printf("injected (one-shot), module handle = %p\n", handle);

    injector_t* injector = injector_init(&options);
    if (!injector) {
        return 1;
    }
    error = injector_attach(injector, pid);
    if (error != INJECTOR_OK) {
        fprintf(stderr, "attach failed: %s\n", injector_error_string(error));
        return 1;
    }
    void* handle2 = NULL;
    error = injector_load_library(injector, library_path, &handle2);
    printf("load via object api: %s handle=%p\n", injector_error_string(error), handle2);
    if (error == INJECTOR_OK) {
        error = injector_unload_library(injector, handle2);
        printf("unload: %s\n", injector_error_string(error));
    }
    injector_free(injector);
    return error == INJECTOR_OK ? 0 : 1;
}