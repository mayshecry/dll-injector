#if defined(__x86_64__) && defined(__linux__)

#include "injector/injector.h"

#define _GNU_SOURCE
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <sys/types.h>
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <elf.h>

#define PROLOGUE_LEN 8u
#define MMAP_STUB_SIZE (57u + PROLOGUE_LEN)
#define DLOPEN_TRAMP_SIZE (46u + PROLOGUE_LEN)
#define DLCLOSE_TRAMP_SIZE (23u + PROLOGUE_LEN)
#define WORKSPACE_SIZE 0x5000ul
#define WORKSPACE_OFF_PATH 0x200ul
#define WORKSPACE_OFF_DLCLOSE 0x100ul
#define WORKSPACE_OFF_HANDLE 0x300ul

struct injector_t {
    pid_t pid;
    struct user_regs_struct regs;
    unsigned long workspace;
    unsigned long dlopen_addr;
    unsigned long dlclose_addr;
    long timeout;
    int attached;
};

static void poke_word(pid_t pid, unsigned long addr, unsigned long value) {
    ptrace(PTRACE_POKEDATA, pid, (void*)addr, (void*)value);
}

static unsigned long peek_word(pid_t pid, unsigned long addr) {
    errno = 0;
    return (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void*)addr, 0);
}

#define word_size sizeof(unsigned long)

static void write_mem(pid_t pid, unsigned long addr, const unsigned char* buf, size_t len) {
    size_t i = 0;
    while (i < len) {
        unsigned long word = 0;
        size_t chunk = len - i;
        if (chunk > word_size) {
            chunk = word_size;
        }
        memcpy(&word, buf + i, chunk);
        poke_word(pid, addr + i, word);
        i += chunk;
    }
}

static void read_mem(pid_t pid, unsigned long addr, unsigned char* buf, size_t len) {
    size_t i = 0;
    while (i < len) {
        unsigned long word = peek_word(pid, addr + i);
        size_t chunk = len - i;
        if (chunk > word_size) {
            chunk = word_size;
        }
        memcpy(buf + i, &word, chunk);
        i += chunk;
    }
}

static void put64(unsigned char* buf, size_t pos, unsigned long value) {
    memcpy(buf + pos, &value, 8);
}

static void put_prologue(unsigned char* code) {
    code[0] = 0x48; code[1] = 0x83; code[2] = 0xE4; code[3] = 0xF0;
    code[4] = 0x48; code[5] = 0x83; code[6] = 0xEC; code[7] = 0x40;
}

static void build_mmap_stub(unsigned char* code, unsigned long slot_addr) {
    memset(code, 0, MMAP_STUB_SIZE);
    put_prologue(code);
    code[8] = 0x48; code[9] = 0x31; code[10] = 0xFF;
    code[11] = 0x48; code[12] = 0xBE; put64(code, 13, WORKSPACE_SIZE);
    code[21] = 0xBA; code[22] = 0x07; code[23] = 0x00; code[24] = 0x00; code[25] = 0x00;
    code[26] = 0x41; code[27] = 0xBA; code[28] = 0x22; code[29] = 0x00; code[30] = 0x00; code[31] = 0x00;
    code[32] = 0x41; code[33] = 0xB8; code[34] = 0xFF; code[35] = 0xFF; code[36] = 0xFF; code[37] = 0xFF;
    code[38] = 0x45; code[39] = 0x31; code[40] = 0xC9;
    code[41] = 0xB8; code[42] = 0x09; code[43] = 0x00; code[44] = 0x00; code[45] = 0x00;
    code[46] = 0x0F; code[47] = 0x05;
    code[48] = 0x48; code[49] = 0x89; code[50] = 0xC3;
    code[51] = 0x48; code[52] = 0xB8; put64(code, 53, slot_addr);
    code[61] = 0x48; code[62] = 0x89; code[63] = 0x18;
    code[64] = 0xCC;
}


static void build_dlopen_tramp(unsigned char* code, unsigned long dlopen_addr,
                               unsigned long path_addr, unsigned long slot_addr) {
    memset(code, 0, DLOPEN_TRAMP_SIZE);
    put_prologue(code);
    code[8] = 0x48; code[9] = 0xB8; put64(code, 10, dlopen_addr);
    code[18] = 0x48; code[19] = 0xBF; put64(code, 20, path_addr);
    code[28] = 0xBE; code[29] = 0x01; code[30] = 0x00; code[31] = 0x00; code[32] = 0x00;
    code[33] = 0x31; code[34] = 0xD2;
    code[35] = 0xFF; code[36] = 0xD0;
    code[37] = 0x48; code[38] = 0x89; code[39] = 0xC3;
    code[40] = 0x48; code[41] = 0xB8; put64(code, 42, slot_addr);
    code[50] = 0x48; code[51] = 0x89; code[52] = 0x18;
    code[53] = 0xCC;
}


static void build_dlclose_tramp(unsigned char* code, unsigned long handle,
                                unsigned long dlclose_addr, size_t cap) {
    if (cap < DLCLOSE_TRAMP_SIZE) {
        return;
    }
    memset(code, 0, cap);
    put_prologue(code);
    code[8] = 0x48; code[9] = 0xBF; put64(code, 10, handle);
    code[18] = 0x48; code[19] = 0xB8; put64(code, 20, dlclose_addr);
    code[28] = 0xFF; code[29] = 0xD0;
    code[30] = 0xCC;
}

injector_t* injector_init(const injector_options_t* options) {
    injector_t* injector = (injector_t*)malloc(sizeof(injector_t));
    if (!injector) {
        return NULL;
    }
    memset(injector, 0, sizeof(injector_t));
    injector->timeout = options ? (options->timeout_ms > 0 ? options->timeout_ms : 5000) : 5000;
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
    return (unsigned long)injector->pid;
}

injector_error_t injector_attach(injector_t* injector, unsigned long process_id) {
    if (!injector || process_id == 0) {
        return INJECTOR_ERR_INVALID_ARG;
    }
    if (injector->attached) {
        return INJECTOR_OK;
    }
    pid_t pid = (pid_t)process_id;
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) == -1) {
        return INJECTOR_ERR_PROCESS_OPEN;
    }
    int status = 0;
    if (waitpid(pid, &status, __WALL | WUNTRACED) < 0 || !WIFSTOPPED(status)) {
        ptrace(PTRACE_DETACH, pid, 0, 0);
        return INJECTOR_ERR_PROCESS_OPEN;
    }
    if (ptrace(PTRACE_GETREGS, pid, 0, &injector->regs) == -1) {
        ptrace(PTRACE_DETACH, pid, 0, 0);
        return INJECTOR_ERR_PROCESS_OPEN;
    }
    injector->pid = pid;
    injector->attached = 1;
    return INJECTOR_OK;
}

injector_error_t injector_detach(injector_t* injector) {
    if (!injector) {
        return INJECTOR_ERR_INVALID_ARG;
    }
    if (injector->attached) {
        ptrace(PTRACE_SETREGS, injector->pid, 0, &injector->regs);
        ptrace(PTRACE_DETACH, injector->pid, 0, 0);
        injector->attached = 0;
    }
    return INJECTOR_OK;
}

static injector_error_t linux_run(injector_t* injector, unsigned long rip) {
    struct user_regs_struct cursor = injector->regs;
    cursor.rip = rip;
    if (ptrace(PTRACE_SETREGS, injector->pid, 0, &cursor) == -1) {
        return INJECTOR_ERR_EXECUTE;
    }
    if (ptrace(PTRACE_CONT, injector->pid, 0, 0) == -1) {
        return INJECTOR_ERR_EXECUTE;
    }
    int status = 0;
    if (waitpid(injector->pid, &status, __WALL) < 0) {
        return INJECTOR_ERR_EXECUTE;
    }
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP) {
        return INJECTOR_ERR_EXECUTE;
    }
    return INJECTOR_OK;
}

static unsigned long elf_symbol_value(int fd, const char* name) {
    Elf64_Ehdr ehdr;
    if (pread(fd, &ehdr, sizeof(ehdr), 0) != sizeof(ehdr)) {
        return 0;
    }
    size_t shdrs_bytes = (size_t)ehdr.e_shnum * (size_t)ehdr.e_shentsize;
    Elf64_Shdr* shdrs = (Elf64_Shdr*)malloc(shdrs_bytes);
    if (!shdrs) {
        return 0;
    }
    if (pread(fd, shdrs, shdrs_bytes, (off_t)ehdr.e_shoff) != (ssize_t)shdrs_bytes) {
        free(shdrs);
        return 0;
    }
    int dynsym = -1, dynstr = -1;
    for (int i = 0; i < ehdr.e_shnum; i++) {
        if (shdrs[i].sh_type == SHT_DYNSYM) {
            dynsym = i;
        } else if (shdrs[i].sh_type == SHT_STRTAB && shdrs[i].sh_name != 0 && dynsym >= 0 && dynstr < 0) {
            dynstr = i;
        }
    }
    if (dynsym < 0 || dynstr < 0) {
        free(shdrs);
        return 0;
    }
    Elf64_Shdr* sym = &shdrs[dynsym];
    Elf64_Shdr* str = &shdrs[dynstr];
    char* strtab = (char*)malloc(str->sh_size);
    if (!strtab) {
        free(shdrs);
        return 0;
    }
    if (pread(fd, strtab, str->sh_size, (off_t)str->sh_offset) != (ssize_t)str->sh_size) {
        free(strtab);
        free(shdrs);
        return 0;
    }
    size_t n_syms = sym->sh_size / sym->sh_entsize;
    unsigned long result = 0;
    for (size_t i = 0; i < n_syms; i++) {
        Elf64_Sym entry;
        if (pread(fd, &entry, sizeof(entry), (off_t)sym->sh_offset + (off_t)(i * sym->sh_entsize)) != sizeof(entry)) {
            break;
        }
        if (strcmp(strtab + entry.st_name, name) == 0) {
            result = entry.st_value;
            break;
        }
    }
    free(strtab);
    free(shdrs);
    return result;
}

static int resolve_symbol(pid_t pid, const char* name, unsigned long* out) {
    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", (int)pid);
    FILE* fp = fopen(maps_path, "r");
    if (!fp) {
        return -1;
    }
    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        char perms[8] = {0};
        unsigned long start = 0, end = 0, offset = 0;
        char namebuf[512] = {0};
        if (sscanf(line, "%lx-%lx %7s %lx %*s %*s %511[^\n]", &start, &end, perms, &offset, namebuf) != 5) {
            continue;
        }
        (void)end;
        if (strlen(namebuf) == 0 || namebuf[0] == '[' || access(namebuf, R_OK) != 0) {
            continue;
        }
        int fd = open(namebuf, O_RDONLY);
        if (fd < 0) {
            continue;
        }
        unsigned long value = elf_symbol_value(fd, name);
        close(fd);
        if (value) {
            *out = start - offset + value;
            fclose(fp);
            return 0;
        }
    }
    fclose(fp);
    return -1;
}

typedef struct {
    unsigned long start;
    unsigned long end;
    int writable;
    int executable;
    int has_path;
    int is_heap;
} region_t;

static int parse_maps(pid_t pid, region_t* regions, int capacity) {
    char map_path[64];
    snprintf(map_path, sizeof(map_path), "/proc/%d/maps", (int)pid);
    FILE* fp = fopen(map_path, "r");
    if (!fp) {
        return -1;
    }
    char line[1024];
    int count = 0;
    while (fgets(line, sizeof(line), fp) && count < capacity) {
        char perms[8] = {0};
        unsigned long start = 0, end = 0;
        char namebuf[512] = {0};
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %511[^\n]", &start, &end, perms, namebuf) < 3) {
            continue;
        }
        region_t* r = &regions[count];
        r->start = start;
        r->end = end;
        r->writable = perms[1] == 'w';
        r->executable = perms[2] == 'x';
        r->has_path = strlen(namebuf) > 0 && namebuf[0] != '[';
        r->is_heap = strcmp(namebuf, "[heap]") == 0;
        count++;
    }
    fclose(fp);
    return count;
}

static injector_error_t linux_ensure_workspace(injector_t* injector) {
    if (injector->workspace) {
        return INJECTOR_OK;
    }
    if (resolve_symbol(injector->pid, "dlopen", &injector->dlopen_addr) != 0 ||
        resolve_symbol(injector->pid, "dlclose", &injector->dlclose_addr) != 0) {
        return INJECTOR_ERR_SYMBOL_RESOLVE;
    }

    region_t regions[512];
    int region_count = parse_maps(injector->pid, regions, 512);
    if (region_count < 0) {
        return INJECTOR_ERR_PROCESS_OPEN;
    }
    unsigned long rx_base = 0;
    int rx_size = 0;
    unsigned long rw_slot = 0;
    for (int i = 0; i < region_count; i++) {
        if (regions[i].executable && !regions[i].writable) {
            int size = (int)(regions[i].end - regions[i].start);
            if (size > rx_size) {
                rx_size = size;
                rx_base = regions[i].start + 0x40;
            }
        }
        if (regions[i].writable && !regions[i].executable) {
            if (regions[i].is_heap) {
                rw_slot = regions[i].end - 16;
                break;
            }
            if (!rw_slot) {
                rw_slot = regions[i].end - 16;
            }
        }
    }
    if (!rx_base || !rw_slot) {
        return INJECTOR_ERR_MEMORY_ALLOC;
    }

    unsigned char stub[MMAP_STUB_SIZE];
    unsigned char saved[MMAP_STUB_SIZE];
    build_mmap_stub(stub, rw_slot);
    read_mem(injector->pid, rx_base, saved, MMAP_STUB_SIZE);
    write_mem(injector->pid, rx_base, stub, MMAP_STUB_SIZE);
    injector_error_t error = linux_run(injector, rx_base);
    unsigned long workspace = peek_word(injector->pid, rw_slot);
    write_mem(injector->pid, rx_base, saved, MMAP_STUB_SIZE);
    if (error != INJECTOR_OK || !workspace) {
        return error != INJECTOR_OK ? error : INJECTOR_ERR_MEMORY_ALLOC;
    }
    injector->workspace = workspace;
    return INJECTOR_OK;
}

injector_error_t injector_load_library(injector_t* injector, const char* library_path, void** out_handle) {
    if (!injector || !library_path) {
        return INJECTOR_ERR_INVALID_ARG;
    }
    if (!injector->attached) {
        return INJECTOR_ERR_NOT_ATTACHED;
    }
    injector_error_t error = linux_ensure_workspace(injector);
    if (error != INJECTOR_OK) {
        return error;
    }

    unsigned char tramp[DLOPEN_TRAMP_SIZE];
    build_dlopen_tramp(tramp, injector->dlopen_addr,
                       injector->workspace + WORKSPACE_OFF_PATH,
                       injector->workspace + WORKSPACE_OFF_HANDLE);
    write_mem(injector->pid, injector->workspace, tramp, DLOPEN_TRAMP_SIZE);
    write_mem(injector->pid, injector->workspace + WORKSPACE_OFF_PATH,
              (const unsigned char*)library_path, strlen(library_path) + 1);

    error = linux_run(injector, injector->workspace + 0);
    if (error != INJECTOR_OK) {
        return INJECTOR_ERR_EXECUTE;
    }
    unsigned long handle = peek_word(injector->pid, injector->workspace + WORKSPACE_OFF_HANDLE);
    if (!handle) {
        return INJECTOR_ERR_LIBRARY_LOAD;
    }
    if (out_handle) {
        *out_handle = (void*)handle;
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
    if (!injector->workspace || !injector->dlclose_addr) {
        return INJECTOR_ERR_LIBRARY_UNLOAD;
    }
    unsigned char tramp[DLCLOSE_TRAMP_SIZE];
    build_dlclose_tramp(tramp, (unsigned long)handle, injector->dlclose_addr, DLCLOSE_TRAMP_SIZE);
    write_mem(injector->pid, injector->workspace + WORKSPACE_OFF_DLCLOSE, tramp, DLCLOSE_TRAMP_SIZE);
    injector_error_t error = linux_run(injector, injector->workspace + WORKSPACE_OFF_DLCLOSE);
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

#endif
