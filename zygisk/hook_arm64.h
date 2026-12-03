// hook_arm64.h - 极简 inline hook（只针对序言可整体搬移的函数）
#pragma once
#include <cstdint>
#include <cstring>
#include <sys/mman.h>
#include <unistd.h>

/*
 * 把 target 前 16 字节换成:  ldr x16, #8 ; br x16 ; .quad hook
 * 原 16 字节搬到 trampoline（末尾接跳回 target+16），返回 trampoline。
 *
 * 前提：前 4 条指令里不能有 PC 相对的 adr/adrp/cbz/tbz/ldr-literal。
 * 目标函数（vkGetInstanceProcAddr）的序言是 bti/b/paciasp/sub sp —— 全是位置无关，
 * 其中那条 b 的相对偏移在 trampoline 里刚好指向同一位置，可原样复制。
 */
static inline void *arm64_inline_hook(void *target, void *hook)
{
    if (!target || !hook) return nullptr;

    uint8_t *t = (uint8_t *)target;
    uint8_t saved[16];
    memcpy(saved, t, sizeof(saved));

    // trampoline: 原 16 字节 + 跳回 target+16
    uint8_t *tr = (uint8_t *)mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tr == MAP_FAILED) return nullptr;
    memcpy(tr, saved, 16);
    uint32_t jmp[4];
    jmp[0] = 0x58000050;                  // ldr x16, #8
    jmp[1] = 0xD61F0200;                  // br x16
    *(void **)&jmp[2] = (void *)(t + 16); // 回到原函数后半段
    memcpy(tr + 16, jmp, 16);
    mprotect(tr, 4096, PROT_READ | PROT_EXEC);
    __builtin___clear_cache((char *)tr, (char *)tr + 32);

    // 改写目标
    uintptr_t page = (uintptr_t)t & ~(uintptr_t)(getpagesize() - 1);
    if (mprotect((void *)page, getpagesize() * 2,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
        return nullptr;

    uint32_t patch[4];
    patch[0] = 0x58000050;
    patch[1] = 0xD61F0200;
    *(void **)&patch[2] = hook;
    memcpy(t, patch, 16);
    __builtin___clear_cache((char *)t, (char *)t + 16);
    mprotect((void *)page, getpagesize() * 2, PROT_READ | PROT_EXEC);
    return tr;
}
