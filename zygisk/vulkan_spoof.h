// vulkan_spoof.h - Vulkan 设备属性伪装
#pragma once
#include <jni.h>
#include <dlfcn.h>
#include <cstring>
#include <cstdint>
#include <android/log.h>
#include "hook_arm64.h"

#define VKLOG(...) __android_log_print(ANDROID_LOG_INFO, "GpuSpoofZygisk", __VA_ARGS__)

// 只用到这几个字段，避免拉 vulkan 头文件
struct VkPhysicalDevicePropertiesLite {
    uint32_t apiVersion;
    uint32_t driverVersion;
    uint32_t vendorID;
    uint32_t deviceID;
    uint32_t deviceType;
    char deviceName[256];
    uint8_t pipelineCacheUUID[16];
    // 后面还有 limits/sparseProperties，不用碰
};

using PFN_vkGetInstanceProcAddr = void *(*)(void *instance, const char *name);
using PFN_vkGetPhysicalDeviceProperties =
    void (*)(void *physicalDevice, VkPhysicalDevicePropertiesLite *props);

static PFN_vkGetInstanceProcAddr g_orig_gipa = nullptr;
static PFN_vkGetPhysicalDeviceProperties g_orig_gpdp = nullptr;
static void *g_gipa_trampoline = nullptr;
static bool g_vk_hooked = false;

// 假属性
static void apply_fake_props(VkPhysicalDevicePropertiesLite *p)
{
    if (!p) return;
    memset(p->deviceName, 0, sizeof(p->deviceName));
    strncpy(p->deviceName, "Maleoon 910", sizeof(p->deviceName) - 1);
    // vendorID 保持原样更安全（不同驱动对它有分支）
}

static void my_vkGetPhysicalDeviceProperties(void *pd, VkPhysicalDevicePropertiesLite *props)
{
    if (g_orig_gpdp) g_orig_gpdp(pd, props);
    apply_fake_props(props);
    VKLOG("vkGetPhysicalDeviceProperties -> %s", props ? props->deviceName : "?");
}

static void *my_vkGetInstanceProcAddr(void *instance, const char *name)
{
    if (name) {
        if (!strcmp(name, "vkGetPhysicalDeviceProperties")) {
            VKLOG("gipa(%s) -> our wrapper", name);
            return (void *)my_vkGetPhysicalDeviceProperties;
        }
    }
    return g_orig_gipa ? g_orig_gipa(instance, name) : nullptr;
}

// 在 libvulkan 加载后调用
static void vulkan_spoof_init()
{
    if (g_vk_hooked) return;

    void *h = dlopen("libvulkan.so", RTLD_NOW | RTLD_NOLOAD);
    if (!h) h = dlopen("libvulkan.so", RTLD_NOW);
    if (!h) {
        VKLOG("libvulkan not loadable");
        return;
    }

    void *gipa = dlsym(h, "vkGetInstanceProcAddr");
    if (!gipa) {
        VKLOG("vkGetInstanceProcAddr not found");
        return;
    }

    g_orig_gipa = (PFN_vkGetInstanceProcAddr)gipa;
    if (!g_orig_gpdp) {
        void *gpdp = g_orig_gipa(nullptr, "vkGetPhysicalDeviceProperties");
        if (gpdp) g_orig_gpdp = (PFN_vkGetPhysicalDeviceProperties)gpdp;
    }

    void *tr = arm64_inline_hook(gipa, (void *)my_vkGetInstanceProcAddr);
    if (!tr) {
        VKLOG("inline hook failed on vkGetInstanceProcAddr");
        return;
    }
    g_gipa_trampoline = tr;
    g_orig_gipa = (PFN_vkGetInstanceProcAddr)tr;
    g_vk_hooked = true;
    VKLOG("hooked vkGetInstanceProcAddr (trampoline=%p)", tr);
}
