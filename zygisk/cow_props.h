// cow_props.h - 进程内属性区 COW 伪造（借鉴 device_faker 的原地 COW remap 思路）
//
// 原理：
//   1. /dev/__properties__/<ctx> 是共享只读映射，bionic 在其上维护 prop_area
//   2. 我们在同一地址用 MAP_FIXED 换成匿名私有页（先复制内容），地址不变
//      → bionic 缓存的 prop_info* 仍然有效，但读到的是我们的副本
//   3. 就地改 prop_info 的 value 并推进 serial
//   4. mprotect 回只读，maps 里看起来和原生一致（只是少了 s 标志）
//
// 只处理"已存在的键"，不插入新键（我们的目标属性在真机上都存在）。
#pragma once

#include <android/log.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <set>
#include <sys/prctl.h>

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif

/* 给匿名映射起系统风格的名字，避免 [anon] 裸露 */
static void name_anon_region(uintptr_t start, size_t len)
{
    prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, (unsigned long)start,
          (unsigned long)len, "libc_malloc");
}

#define COWLOG(...) __android_log_print(ANDROID_LOG_INFO, "GpuSpoofZygisk", __VA_ARGS__)

/* bionic: PROP_VALUE_MAX = 92 */
static constexpr size_t PROP_VALUE_MAX_LEN = 92;

/* prop_info 的最小视图（真实布局：serial(4) + value[92] + name[]） */
struct PropInfoLite {
    uint32_t serial;
    char value[PROP_VALUE_MAX_LEN];
};

using FnSystemPropertyFind = const void *(*)(const char *);
using FnSystemPropertyGet = int (*)(const char *, char *);

struct AreaRange {
    uintptr_t start;
    uintptr_t end;
};

/* 从 /proc/self/maps 找出包含 addr 的映射 */
static bool find_mapping_of(uintptr_t addr, AreaRange *out)
{
    FILE *f = fopen("/proc/self/maps", "re");
    if (!f) return false;
    char line[512];
    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        unsigned long s = 0, e = 0;
        if (sscanf(line, "%lx-%lx", &s, &e) != 2) continue;
        if (addr >= s && addr < e) {
            if (!strstr(line, "/dev/__properties__/")) {
                /* 不是属性区，拒绝改动（防止误改代码页） */
                break;
            }
            out->start = s;
            out->end = e;
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

/* 原地 COW：把 [start,end) 换成匿名私有副本，内容保持一致 */
static bool cow_replace_range(AreaRange r)
{
    size_t len = r.end - r.start;
    if (len == 0 || len > 8u * 1024 * 1024) return false;

    void *buf = malloc(len);
    if (!buf) return false;
    memcpy(buf, (void *)r.start, len);

    void *p = mmap((void *)r.start, len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (p == MAP_FAILED) {
        free(buf);
        return false;
    }
    memcpy(p, buf, len);
    free(buf);
    name_anon_region(r.start, len);
    return true;
}

/* 就地改一个属性值（长度必须 < PROP_VALUE_MAX_LEN） */
static bool patch_prop_value(const void *prop_ptr, const char *value)
{
    if (!prop_ptr || !value) return false;
    size_t n = strlen(value);
    if (n >= PROP_VALUE_MAX_LEN) return false;

    PropInfoLite *pi = (PropInfoLite *)(uintptr_t)prop_ptr;
    uint32_t old = __atomic_load_n(&pi->serial, __ATOMIC_ACQUIRE);
    uint32_t ver = (old >> 1) + 1;

    /* dirty 置位 → 写值 → 清除 dirty（与 bionic 的 seqlock 约定一致） */
    __atomic_store_n(&pi->serial, (ver << 1) | 1u, __ATOMIC_RELEASE);
    memset(pi->value, 0, PROP_VALUE_MAX_LEN);
    memcpy(pi->value, value, n);
    __atomic_store_n(&pi->serial, ver << 1, __ATOMIC_RELEASE);
    return true;
}

/*
 * 对一组 key=value 做进程内属性伪造。
 * 返回成功 patch 的个数。
 */
static int cow_spoof_props(const std::vector<std::pair<std::string, std::string>> &kv)
{
    FnSystemPropertyFind find_fn =
        (FnSystemPropertyFind)dlsym(RTLD_DEFAULT, "__system_property_find");
    FnSystemPropertyGet get_fn =
        (FnSystemPropertyGet)dlsym(RTLD_DEFAULT, "__system_property_get");
    if (!find_fn) {
        COWLOG("COW: __system_property_find not found");
        return 0;
    }

    /* 先收集所有目标属性所在的区间，按区间去重（每个区只需 COW 一次） */
    struct Hit {
        const void *pi;
        std::string key;
        std::string val;
    };
    std::vector<Hit> hits;
    std::set<uintptr_t> area_starts;

    for (auto &p : kv) {
        const void *pi = find_fn(p.first.c_str());
        if (!pi) continue;
        AreaRange r{};
        if (!find_mapping_of((uintptr_t)pi, &r)) continue;
        area_starts.insert(r.start);
        hits.push_back({pi, p.first, p.second});
    }
    if (hits.empty()) {
        COWLOG("COW: no target props found in this process");
        return 0;
    }

    /* 逐区间做 COW */
    std::vector<AreaRange> patched_areas;
    for (uintptr_t s : area_starts) {
        AreaRange r{};
        if (!find_mapping_of(s, &r)) continue;
        if (!cow_replace_range(r)) {
            COWLOG("COW: failed to clone area @0x%lx", (unsigned long)r.start);
            continue;
        }
        patched_areas.push_back(r);
    }

    /* 在副本上改值 */
    int ok = 0;
    for (auto &h : hits) {
        if (patch_prop_value(h.pi, h.val.c_str())) ok++;
    }

    /* 恢复只读 */
    for (auto &r : patched_areas)
        mprotect((void *)r.start, r.end - r.start, PROT_READ);

    /* 回读校验 */
    if (get_fn) {
        char buf[PROP_VALUE_MAX_LEN] = {0};
        for (auto &p : kv) {
            buf[0] = 0;
            get_fn(p.first.c_str(), buf);
            if (p.first == kv.front().first)
                COWLOG("COW: verify %s = [%s] (want [%s])", p.first.c_str(), buf, p.second.c_str());
        }
    }
    COWLOG("COW: patched %d props in %zu areas", ok, patched_areas.size());
    return ok;
}
