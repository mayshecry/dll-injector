# dll-injector

A small, dependency-free DLL / shared-library injector for **x64 Windows** and **x64
Linux**, written in C. It exposes a compact C API so it can be dropped into almost
any project and linked as a static library.

## Features

- Load and unload a library in another process.
- Two usage styles: one-shot `injector_inject()` or an object API for repeated use.
- Detailed error reporting via `injector_error_string()`.
- Configurable per-call timeout.
- No dependencies beyond the platform runtime and C standard library.

## Platform technique

- **Windows**: `CreateRemoteThread` + `LoadLibraryA` / `FreeLibrary` in the target,
  with a path buffer written via `VirtualAllocEx` / `WriteProcessMemory`.
- **Linux**: `ptrace` attach, resolve `dlopen` / `dlclose` from the target's mapped
  libc, allocate a private RWX workspace through the raw `mmap` syscall executed in
  the target, then run short trampolines that call `dlopen`/`dlclose` and store the
  result. The target's own loader maps the library.

## Building

With CMake:

```sh
cmake -S . -B build -DINJECTOR_BUILD_TESTS=ON
cmake --build build
```

With make:

```sh
make
make example    # build examples/example_inject
make test       # build and run the unit test
```

Both build systems select the platform source automatically and produce
`libinjector.a` (or `injector.lib`).

Add the library to your own project by compiling `src/error.c` plus the matching
platform file and exposing `include/` (i.e. `include/injector/injector.h`).

## API

```c
injector_t *injector_init(const injector_options_t *options);
void        injector_free(injector_t *injector);

injector_error_t injector_attach(injector_t *injector, unsigned long process_id);
injector_error_t injector_detach(injector_t *injector);
injector_error_t injector_load_library(injector_t *injector,
                                       const char *library_path, void **out_handle);
injector_error_t injector_unload_library(injector_t *injector, void *handle);
injector_error_t injector_inject(unsigned long process_id,
                                 const char *library_path, void **out_handle,
                                 const injector_options_t *options);

unsigned long injector_pid(const injector_t *injector);
const char   *injector_error_string(injector_error_t error);
```

`injector_options_t` holds `timeout_ms` (per remote call) and `flags`
(see `injector_flag_t`).

### One-shot example

```c
void *handle = NULL;
injector_error_t err = injector_inject(1234, "/home/user/plugin.so", &handle, NULL);
if (err != INJECTOR_OK) {
    fprintf(stderr, "%s\n", injector_error_string(err));
}
```

### Object-based example

```c
injector_t *inj = injector_init(NULL);          /* default options */
injector_attach(inj, 1234);

void *handle = NULL;
injector_load_library(inj, "/home/user/plugin.so", &handle);
/* ... use the injected library ... */
injector_unload_library(inj, handle);

injector_free(inj);                             /* detaches automatically */
```

## Security notes

- On Linux a process may only be attached to if permitted by ptrace restrictions
  (Yama `ptrace_scope`, ownership, `CAP_SYS_PTRACE`). A parent can always trace a
  child it spawned.
- On Windows the process must be openable with the required VM and thread access;
  this may require the same integrity level or elevated rights.
- Injection into untrusted processes runs arbitrary code; use only on systems and
  processes you control.