#include "injector/injector.h"
#include <stdio.h>

static int checks = 0;

static void expect(int condition, const char* name) {
    checks++;
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", name);
    } else {
        printf("ok: %s\n", name);
    }
}

int main(void) {
    expect(injector_error_string(INJECTOR_OK) != NULL, "error string exists");
    expect(injector_inject(0, "/tmp/nonexistent.so", NULL, NULL) == INJECTOR_ERR_INVALID_ARG,
           "zero pid rejected");
    expect(injector_error_string(INJECTOR_ERR_PROCESS_OPEN) != NULL, "proc open string exists");
    printf("%d checks completed\n", checks);
    return 0;
}