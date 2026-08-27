#include "injector/injector.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

struct injector_t {
    HANDLE process;
    DWORD pid;
    DWORD timeout;
    int attached;
};

injector_t* injector_init(const injector_options_t* options) {
    injector_t* injector = (injector_t*)malloc(sizeof(injector_t));
    if (!injector) {
        return NULL;
    }
    memset(injector, 0, sizeof(injector_t));
    injector->timeout = options ? (options->timeout_ms > 0 ? options->timeout_ms : INFINITE) : INFINITE;
    return injector;
}

void injector_free(injector_t* injector) {
    if (!injector) {
        return;
    }
    if (injector->attached) {
        injector_detach(injector);
    }
    free(injector);
}

unsigned long injector_pid(const injector_t* injector) {
    if (!injector || !injector->attached) {
        return 0;
    }
    return (unsigned long)GetProcessId(injector->process);
}

injector_error_t injector_attach(injector_t* injector, unsigned long process_id) {
    if (!injector || process_id == 0) {
        return INJECTOR_ERR_INVALID_ARG;
    }
    if (injector->attached) {
        return INJECTOR_OK;
    }
    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                     PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                                 FALSE, (DWORD)process_id);
    if (!process) {
        return INJECTOR_ERR_PROCESS_OPEN;
    }
    injector->process = process;
    injector->attached = 1;
    return INJECTOR_OK;
}

injector_error_t injector_detach(injector_t* injector) {
    if (!injector) {
        return INJECTOR_ERR_INVALID_ARG;
    }
    if (injector->attached) {
        CloseHandle(injector->process);
        injector->process = NULL;
        injector->attached = 0;
    }
    return INJECTOR_OK;
}

static FARPROC module_proc(const char* module, const char* proc) {
    HMODULE handle = GetModuleHandleA(module);
    return handle ? GetProcAddress(handle, proc) : NULL;
}

static injector_error_t execute_thread(injector_t* injector, LPVOID routine, LPVOID parameter,
                                       void** p_result) {
    HANDLE thread = CreateRemoteThread(injector->process, NULL, 0,
                                       (LPTHREAD_START_ROUTINE)routine, parameter, 0, NULL);
    if (!thread) {
        return INJECTOR_ERR_EXECUTE;
    }
    DWORD wait = WaitForSingleObject(thread, injector->timeout);
    if (wait == WAIT_TIMEOUT) {
        TerminateThread(thread, 0);
        CloseHandle(thread);
        return INJECTOR_ERR_TIME_OUT;
    }
    if (wait == WAIT_FAILED) {
        CloseHandle(thread);
        return INJECTOR_ERR_EXECUTE;
    }
    DWORD exit_code = 0;
    if (p_result) {
        if (!GetExitCodeThread(thread, &exit_code)) {
            CloseHandle(thread);
            return INJECTOR_ERR_EXECUTE;
        }
        *p_result = (void*)(uintptr_t)exit_code;
    }
    CloseHandle(thread);
    return INJECTOR_OK;
}

injector_error_t injector_load_library(injector_t* injector, const char* library_path, void** out_handle) {
    if (!injector || !library_path) {
        return INJECTOR_ERR_INVALID_ARG;
    }
    if (!injector->attached) {
        return INJECTOR_ERR_NOT_ATTACHED;
    }

    size_t length = strlen(library_path) + 1;
    size_t rounded = (length + sizeof(size_t) - 1u) & ~(sizeof(size_t) - 1u);
    LPVOID remote = VirtualAllocEx(injector->process, NULL, rounded, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        return INJECTOR_ERR_MEMORY_ALLOC;
    }
    if (!WriteProcessMemory(injector->process, remote, library_path, length, NULL)) {
        VirtualFreeEx(injector->process, remote, 0, MEM_RELEASE);
        return INJECTOR_ERR_MEMORY_WRITE;
    }

    FARPROC load_library = module_proc("kernel32.dll", "LoadLibraryA");
    if (!load_library) {
        VirtualFreeEx(injector->process, remote, 0, MEM_RELEASE);
        return INJECTOR_ERR_SYMBOL_RESOLVE;
    }

    void* result = NULL;
    injector_error_t error = execute_thread(injector, load_library, remote, &result);
    VirtualFreeEx(injector->process, remote, 0, MEM_RELEASE);
    if (error != INJECTOR_OK) {
        return error;
    }
    if (!result) {
        return INJECTOR_ERR_LIBRARY_LOAD;
    }
    if (out_handle) {
        *out_handle = result;
    }
    return INJECTOR_OK;
}

injector_error_t injector_unload_library(injector_t* injector, void* handle) {
    if (!injector || !handle) {
        return INJECTOR_ERR_INVALID_ARG;
    }
    if (!injector->attached) {
        return INJECTOR_ERR_NOT_ATTACHED;
    }
    FARPROC free_library = module_proc("kernel32.dll", "FreeLibrary");
    if (!free_library) {
        return INJECTOR_ERR_SYMBOL_RESOLVE;
    }
    injector_error_t error = execute_thread(injector, free_library, handle, NULL);
    return error == INJECTOR_OK ? INJECTOR_OK : INJECTOR_ERR_LIBRARY_UNLOAD;
}

injector_error_t injector_inject(unsigned long process_id, const char* library_path, void** out_handle,
                                 const injector_options_t* options) {
    injector_options_t default_options;
    default_options.timeout_ms = 5000;
    if (!options) {
        options = &default_options;
    }

    injector_t* injector = injector_init(options);
    if (!injector) {
        return INJECTOR_ERR_NO_MEMORY;
    }

    injector_error_t error = injector_attach(injector, process_id);
    if (error == INJECTOR_OK) {
        error = injector_load_library(injector, library_path, out_handle);
    }
    injector_free(injector);
    return error;
}
