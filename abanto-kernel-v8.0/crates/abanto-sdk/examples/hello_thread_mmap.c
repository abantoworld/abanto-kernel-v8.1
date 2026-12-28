/**
 * @file hello_thread_mmap.c
 * @brief Freestanding C Quickstart: `abanto_mmap` / `malloc` / `abanto_thread_spawn` / `futex`
 *
 * Demonstrates building a Ring-3 `.aep` (`AEP8` v2) application using the
 * dynamic memory and shared-CR3 multi-threading hooks in `abanto_sdk.h`.
 *
 * Build & Pack Instructions:
 *   clang --target=x86_64-unknown-none-elf -ffreestanding \
 *         -fno-stack-protector -mno-red-zone -O2 \
 *         -Icrates/abanto-sdk/include \
 *         -c crates/abanto-sdk/examples/hello_thread_mmap.c -o build/hello_thread_mmap.o
 *   ld.lld -T crates/sample-videoplayer-app/app-aep.ld \
 *          build/hello_thread_mmap.o target/x86_64-unknown-none/release/libabanto_sdk.a \
 *          -o build/hello_thread_mmap.elf
 *   cargo xtask pack-aep-pqc build/hello_thread_mmap.elf build/hello_thread_mmap.aep 0 1
 */

#include "abanto_sdk.h"

#define WORKER_STACK_BYTES ((size_t)4096)

typedef struct WorkerState {
    volatile uint32_t done_flag;
    uint32_t          computed_value;
    uint8_t          *shared_buf;
    size_t            shared_len;
} WorkerState;

static WorkerState g_worker_state;

static void worker_entry(void *arg) {
    WorkerState *st = (WorkerState *)arg;
    if (st != NULL) {
        if (st->shared_buf != NULL && st->shared_len >= 4) {
            st->shared_buf[0] = 'A';
            st->shared_buf[1] = 'B';
            st->shared_buf[2] = 'N';
            st->shared_buf[3] = 'T';
        }
        st->computed_value = 42u;
        __atomic_store_n(&st->done_flag, 1u, __ATOMIC_RELEASE);
        (void)abanto_futex_wake((const uint32_t *)&st->done_flag, 1u);
    }
    (void)abanto_syscall4_raw(ABANTO_SYS_EXIT_DOMAIN, 0, 0, 0, 0);
}

int64_t app_main(AbantoAppContext *ctx) {
    if (ctx == NULL || ctx->abi_magic != ABANTO_ABI_MAGIC) {
        return ABANTO_ERR_INVALID_HEADER;
    }
    int32_t rc = abanto_sdk_bind_app_context(ctx);
    if (rc < 0) {
        return rc;
    }

    /* 1. Allocate a shared buffer using the C-friendly malloc/free shim (backed by SYS_MMAP). */
    uint8_t *heap_buf = (uint8_t *)malloc(128u);
    if (heap_buf == NULL) {
        return ABANTO_ERR_IO;
    }

    /* 2. Map a dedicated 4 KiB stack page for the worker thread via abanto_mmap. */
    uint8_t *worker_stack = (uint8_t *)abanto_mmap(
        NULL,
        WORKER_STACK_BYTES,
        ABANTO_PROT_READ | ABANTO_PROT_WRITE,
        ABANTO_MAP_PRIVATE | ABANTO_MAP_ANONYMOUS
    );
    if (worker_stack == NULL) {
        free(heap_buf);
        return ABANTO_ERR_IO;
    }

    g_worker_state.done_flag = 0u;
    g_worker_state.computed_value = 0u;
    g_worker_state.shared_buf = heap_buf;
    g_worker_state.shared_len = 128u;

    /* 3. Spawn worker thread sharing our CR3 address space (top of stack grows downward). */
    void *stack_top = (void *)(worker_stack + WORKER_STACK_BYTES);
    intptr_t tid = abanto_thread_spawn(worker_entry, stack_top, &g_worker_state);
    if (tid > 0) {
        while (__atomic_load_n(&g_worker_state.done_flag, __ATOMIC_ACQUIRE) == 0u) {
            (void)abanto_futex_wait((const uint32_t *)&g_worker_state.done_flag, 0u, 100u);
        }
    }

    /* 4. Release mapped worker stack and malloc'd buffer cleanly. */
    (void)abanto_munmap(worker_stack, WORKER_STACK_BYTES);
    free(heap_buf);

    return (tid > 0 && g_worker_state.computed_value == 42u) ? 0 : ABANTO_ERR_IO;
}

int64_t app_close(AbantoAppContext *ctx) {
    (void)ctx;
    return 0;
}
