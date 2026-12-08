// prop_probe.h - 只读探测：记录游戏进程查询了哪些系统属性
//
// 用途：确认游戏（及其 SDK）是否真的读取华为专属属性
//      （ro.build.version.emui / ro.build.hw_emui_api_level / ro.hw.country ...）
//
// 注意：这是**诊断用**代码，会 install 一个 inline hook，
//       所以必须配合 zero_residency=0 使用（模块要留在进程里）。
//       探测完就关掉。
#pragma once

#include <android/log.h>
#include <dlfcn.h>
#include <cstdint>
#include <cstring>

#include "hook_arm64.h"

#define PROBELOG(...) __android_log_print(ANDROID_LOG_INFO, "GpuSpoofProbe", __VA_ARGS__)

using FnPropGet = int (*)(const char *, char *);

static FnPropGet g_orig_prop_get = nullptr;

/* 已记录过的 key，避免刷屏 */
static char g_seen[128][72];
static int g_seen_cnt = 0;

/* 关注的关键字：厂商特征属性 + 身份属性 */
static bool probe_interesting(const char *name)
{
    static const char *kw[] = {
        "emui", "huawei", "hw_", "ro.hw.", "kirin", "hisilicon",
        "honor", "magic", "opporom", "miui", "vivo", "nubia", "freeme",
        "fingerprint", "brand", "model", "manufacturer", "device",
        "hardware", "soc", "board", "product.name", "build.display",
        "ro.build.version", "ro.build.characteristics", "ro.crypto.type",
        "adb", "debuggable", "secure", "test-keys", "tags",
    };
    for (const char *k : kw) {
        if (strstr(name, k)) return true;
    }
    return false;
}

static bool probe_seen(const char *name)
{
    for (int i = 0; i < g_seen_cnt; i++) {
        if (strcmp(g_seen[i], name) == 0) return true;
    }
    if (g_seen_cnt < 128) {
        strncpy(g_seen[g_seen_cnt], name, 71);
        g_seen[g_seen_cnt][71] = 0;
        g_seen_cnt++;
    }
    return false;
}

static int probe_prop_get(const char *name, char *value)
{
    int r = g_orig_prop_get ? g_orig_prop_get(name, value) : -1;
    if (name && probe_interesting(name) && !probe_seen(name)) {
        PROBELOG("%s = [%s]", name, value ? value : "");
    }
    return r;
}

/* 安装探针；返回是否成功 */
static bool install_prop_probe()
{
    void *target = dlsym(RTLD_DEFAULT, "__system_property_get");
    if (!target) {
        PROBELOG("probe: __system_property_get not found");
        return false;
    }
    void *tramp = arm64_inline_hook(target, (void *)probe_prop_get);
    if (!tramp) {
        PROBELOG("probe: inline hook failed");
        return false;
    }
    g_orig_prop_get = (FnPropGet)tramp;
    PROBELOG("probe: installed on __system_property_get (%p)", target);
    return true;
}
