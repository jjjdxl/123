// gpu_strings.h - 驱动只读页里的 GPU 名称表伪造（零驻留）
//
// 原理：
//   libgsl.so 里存放着固定 16 字节的 GPU 营销名表：
//       "Adreno (TM) 830\0" "Adreno (TM) 840\0" ...
//   驱动返回 GL_RENDERER / Vulkan deviceName 时读的就是这些常量。
//
//   所以只要在进程内把 "Adreno (TM) 840" 换成 "Maleoon 910"（长度更短，补零），
//   就能改掉驱动对外报告的名字——**不需要 hook 任何函数**。
//   改完后模块本身可以卸载，零驻留。
//
// 注意：只替换指定的那一条，其余表项保持不变；整页复制后只改目标字节。
#pragma once

#include <android/log.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

#define GPULOG(...) __android_log_print(ANDROID_LOG_INFO, "GpuSpoofZygisk", __VA_ARGS__)

/* 在指定库的只读映射里，把 old_str 替换成 new_str（new 必须不更长） */
static bool patch_lib_string(const char *lib_part, const char *old_str, const char *new_str)
{
    const size_t old_len = strlen(old_str);
    const size_t new_len = strlen(new_str);
    if (new_len > old_len) {
        GPULOG("GPU: new string longer than old (%zu > %zu)", new_len, old_len);
        return false;
    }

    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return false;

    char line[512];
    uintptr_t found_addr = 0;
    uintptr_t region_start = 0, region_end = 0;
    bool found = false;

    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, lib_part)) continue;
        if (!strstr(line, "r--p")) continue;   /* 只需要只读数据段 */
        unsigned long s = 0, e = 0;
        if (sscanf(line, "%lx-%lx", &s, &e) != 2) continue;
        if (e <= s) continue;

        const uint8_t *p = (const uint8_t *)s;
        const size_t len = e - s;
        for (size_t i = 0; i + old_len <= len; i++) {
            if (memcmp(p + i, old_str, old_len) == 0) {
                found_addr = s + i;
                region_start = s;
                region_end = e;
                found = true;
                break;
            }
        }
        if (found) break;
    }
    fclose(f);

    if (!found) {
        GPULOG("GPU: '%s' not found in %s", old_str, lib_part);
        return false;
    }

    /* 覆盖目标所在的整页 */
    const uintptr_t page = 4096;
    uintptr_t pg_start = found_addr & ~(page - 1);
    size_t len = page;
    if (pg_start + len > region_end) len = region_end - pg_start;
    if (pg_start < region_start) pg_start = region_start;

    void *buf = malloc(len);
    if (!buf) return false;
    memcpy(buf, (void *)pg_start, len);

    void *m = mmap((void *)pg_start, len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (m == MAP_FAILED) {
        free(buf);
        GPULOG("GPU: mmap failed for page @0x%lx", (unsigned long)pg_start);
        return false;
    }
    memcpy(m, buf, len);
    free(buf);

    /* 就地改写字符串（其余字节保持原样） */
    char *dst = (char *)(uintptr_t)found_addr;
    memset(dst, 0, old_len);
    memcpy(dst, new_str, new_len);

    mprotect((void *)pg_start, len, PROT_READ);

    GPULOG("GPU: '%s' -> '%s' in %s @0x%lx", old_str, new_str, lib_part,
           (unsigned long)found_addr);
    return true;
}
