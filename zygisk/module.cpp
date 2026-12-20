// gpu_spoof_zygisk - 在目标进程内替换 GL/EGL 字符串
//
// 走的路径：UE4 的 processSystemInfo 是 Java，调 android.opengl.GLES20.glGetString
//          → JNI native → libGLESv2.so。这里用 Zygisk 的 hookJniNativeMethods
//          直接换掉 JNI 实现，比 PLT 早、比 inline hook 稳。
//
// 配置：/data/adb/modules/gpu_spoof_zygisk/spoof.conf（没读到就用内置默认值）
//   pkg=com.tencent.tmgp.dfm
//   vendor=Huawei
//   renderer=Maleoon 910
//   version=OpenGL ES 3.2
//   debug=1

#include <jni.h>
#include <android/log.h>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <unistd.h>
#include <fcntl.h>

#include "zygisk.hpp"
#include "config_gen.h"
#include "vulkan_spoof.h"
#include "cow_props.h"
#include "gpu_strings.h"
#include "prop_probe.h"

#define LOG_TAG "GpuSpoofZygisk"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

using zygisk::Api;
using zygisk::AppSpecializeArgs;

/* ---- GL / EGL 常量 ---- */
static constexpr jint GL_VENDOR = 0x1F00;
static constexpr jint GL_RENDERER = 0x1F01;
static constexpr jint GL_VERSION = 0x1F02;
static constexpr jint EGL_VENDOR = 0x3053;
static constexpr jint EGL_VERSION = 0x3054;
static constexpr jint EGL_EXTENSIONS = 0x3055;

struct Config {
    std::string pkg = CFG_PKG;
    /* 包前缀列表（逗号分隔） */
    std::string pkg_prefixes = CFG_PKG_PREFIXES;
    /* Build 字段（per-app 伪造） */
    std::string model = CFG_MODEL;
    std::string brand = CFG_BRAND;
    std::string manufacturer = CFG_MANUFACTURER;
    std::string device = CFG_DEVICE;
    std::string product = CFG_PRODUCT;
    std::string display = CFG_DISPLAY;
    std::string fingerprint = CFG_FINGERPRINT;
    std::string build_id = CFG_BUILD_ID;
    std::string incremental = CFG_INCREMENTAL;
    std::string flavor = CFG_FLAVOR;
    std::string description = CFG_DESCRIPTION;
    bool spoof_build = (CFG_SPOOF_BUILD != 0);
    bool cow_props = (CFG_COW_PROPS != 0);
    bool probe_props = (CFG_PROBE_PROPS != 0);
    bool zero_residency = (CFG_ZERO_RESIDENCY != 0);
    /* GPU 名字表伪造（数据层，零驻留） */
    bool gpu_strings = (CFG_GPU_STRINGS != 0);
    std::string gpu_old = CFG_GPU_OLD;
    std::string gpu_new = CFG_GPU_NEW;
    /* GL 字符串（默认关闭：A 方案 GPU 保持真实） */
    std::string vendor = CFG_GL_VENDOR;
    std::string renderer = CFG_GL_RENDERER;
    std::string version = CFG_GL_VERSION;
    bool gl_spoof = (CFG_GL_SPOOF != 0);
    bool debug = (CFG_DEBUG != 0);
    bool enabled = true;
};

static Config g_cfg;
static JavaVM *g_vm = nullptr;
static int g_dir_fd = -1;

/* 逐字段改写 android.os.Build 的静态字段（只影响本进程） */
static void spoof_build_fields(JNIEnv *env)
{
    if (!g_cfg.spoof_build) return;

    struct { const char *name; const std::string *val; } f[] = {
        {"MODEL",        &g_cfg.model},
        {"BRAND",        &g_cfg.brand},
        {"MANUFACTURER", &g_cfg.manufacturer},
        {"DEVICE",       &g_cfg.device},
        {"PRODUCT",      &g_cfg.product},
        {"DISPLAY",      &g_cfg.display},
        {"FINGERPRINT",  &g_cfg.fingerprint},

    };

    jclass c = env->FindClass("android/os/Build");
    if (!c) return;
    int ok = 0;
    for (auto &it : f) {
        jfieldID id = env->GetStaticFieldID(c, it.name, "Ljava/lang/String;");
        if (!id) continue;
        jstring v = env->NewStringUTF(it.val->c_str());
        env->SetStaticObjectField(c, id, v);
        env->DeleteLocalRef(v);
        ok++;
    }
    if (g_cfg.debug) LOGI("Build spoofed: %d fields (%s|%s|%s|id=%s|inc=%s)", ok, g_cfg.brand.c_str(), g_cfg.model.c_str(), g_cfg.fingerprint.c_str(), g_cfg.build_id.c_str(), g_cfg.incremental.c_str());
}


static std::string read_file(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return {};
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return {};
    buf[n] = '\0';
    return std::string(buf);
}

static void parse_config(const std::string &txt);

static void load_config(int module_dir_fd)
{
    char path[512];
    snprintf(path, sizeof(path), "/proc/self/fd/%d/spoof.conf", module_dir_fd);
    std::string txt = read_file(path);
    if (txt.empty()) {
        // 回退：直接路径（模块目录 0755，文件 0644）
        txt = read_file("/data/adb/modules/sys_dev_helper/spoof.conf");
        if (txt.empty()) txt = read_file("/data/adb/modules/gpu_spoof_zygisk/spoof.conf");
    }
    if (txt.empty()) {
        LOGI("no spoof.conf, using defaults");
        return;
    }
    parse_config(txt);
}
static void parse_config(const std::string &txt)
{
    size_t pos = 0;
    while (pos < txt.size()) {
        size_t eol = txt.find('\n', pos);
        if (eol == std::string::npos) eol = txt.size();
        std::string line = txt.substr(pos, eol - pos);
        pos = eol + 1;
        if (line.empty() || line[0] == '#') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = line.substr(0, eq);
        std::string v = line.substr(eq + 1);
        while (!v.empty() && (v.back() == '\r' || v.back() == ' ')) v.pop_back();
        if (k == "pkg") g_cfg.pkg = v;
        else if (k == "pkgs") g_cfg.pkg_prefixes = v;
        else if (k == "model") g_cfg.model = v;
        else if (k == "brand") g_cfg.brand = v;
        else if (k == "manufacturer") g_cfg.manufacturer = v;
        else if (k == "device") g_cfg.device = v;
        else if (k == "product") g_cfg.product = v;
        else if (k == "display") g_cfg.display = v;
        else if (k == "fingerprint") g_cfg.fingerprint = v;
        else if (k == "spoof_build") g_cfg.spoof_build = (v != "0");
        else if (k == "cow_props") g_cfg.cow_props = (v != "0");
        else if (k == "probe_props") g_cfg.probe_props = (v != "0");
        else if (k == "zero_residency") g_cfg.zero_residency = (v != "0");
        else if (k == "gpu_strings") g_cfg.gpu_strings = (v != "0");
        else if (k == "gpu_old") g_cfg.gpu_old = v;
        else if (k == "gpu_new") g_cfg.gpu_new = v;
        else if (k == "gl_spoof") g_cfg.gl_spoof = (v != "0");
        else if (k == "vendor") g_cfg.vendor = v;
        else if (k == "renderer") g_cfg.renderer = v;
        else if (k == "version") g_cfg.version = v;
        else if (k == "debug") g_cfg.debug = (v == "1");
        else if (k == "enabled") g_cfg.enabled = (v != "0");
    }
    LOGI("config: pkg=%s build=%s/%s gl_spoof=%d", g_cfg.pkg.c_str(),
         g_cfg.brand.c_str(), g_cfg.model.c_str(), (int)g_cfg.gl_spoof);
}

/* ---- 原始实现 ---- */
static jstring (*orig_gles_glGetString)(JNIEnv *, jclass, jint) = nullptr;
static jstring (*orig_egl_eglQueryString)(JNIEnv *, jclass, jobject, jint) = nullptr;
static jstring (*orig_gles10_glGetString)(JNIEnv *, jclass, jint) = nullptr;
static jstring (*orig_gles30_glGetString)(JNIEnv *, jclass, jint) = nullptr;

static jstring hook_glGetString(JNIEnv *env, jclass clazz, jint name)
{
    const char *fake = nullptr;
    if (name == GL_RENDERER) fake = g_cfg.renderer.c_str();
    else if (name == GL_VENDOR) fake = g_cfg.vendor.c_str();
    else if (name == GL_VERSION) fake = g_cfg.version.c_str();

    if (fake) {
        if (g_cfg.debug) LOGI("glGetString(0x%x) -> %s", name, fake);
        return env->NewStringUTF(fake);
    }
    if (orig_gles_glGetString) return orig_gles_glGetString(env, clazz, name);
    if (orig_gles30_glGetString) return orig_gles30_glGetString(env, clazz, name);
    if (orig_gles10_glGetString) return orig_gles10_glGetString(env, clazz, name);
    return nullptr;
}

static jstring hook_eglQueryString(JNIEnv *env, jclass clazz, jobject dpy, jint name)
{
    const char *fake = nullptr;
    if (name == EGL_VENDOR) fake = g_cfg.vendor.c_str();
    else if (name == EGL_VERSION) fake = g_cfg.version.c_str();

    if (fake) {
        if (g_cfg.debug) LOGI("eglQueryString(0x%x) -> %s", name, fake);
        return env->NewStringUTF(fake);
    }
    if (orig_egl_eglQueryString) return orig_egl_eglQueryString(env, clazz, dpy, name);
    return nullptr;
}

class GpuSpoofModule : public zygisk::ModuleBase {
public:
    void onLoad(Api *api, JNIEnv *env) override
    {
        LOGI("onLoad called (api v4), api=%p env=%p", api, env);
        this->api = api;
        g_dir_fd = api->getModuleDir();
        LOGI("module dir fd = %d", g_dir_fd);
        env->GetJavaVM(&g_vm);
        LOGI("onLoad done");
    }

    void preAppSpecialize(AppSpecializeArgs *args) override
    {
        cfg_loaded = true;  /* 配置全部编译期固定，不再读盘 */
        if (!args->nice_name) return;
        const char *name = nullptr;
        JNIEnv *env = nullptr;
        if (g_vm && g_vm->GetEnv((void **)&env, JNI_VERSION_1_6) == JNI_OK && env)
            name = env->GetStringUTFChars(args->nice_name, nullptr);

        /* 前缀匹配：主进程和 :sub 子进程都要覆盖 */
        bool hit = false;
        if (name) {
            /* 逗号分隔的前缀列表：主进程及其 :sub 子进程都命中 */
            const std::string &list = g_cfg.pkg_prefixes;
            size_t pos = 0;
            while (pos <= list.size()) {
                size_t comma = list.find(',', pos);
                if (comma == std::string::npos) comma = list.size();
                size_t len = comma - pos;
                while (len > 0 && (list[pos] == ' ' || list[pos] == '\t')) { pos++; len--; }
                while (len > 0 && (list[pos + len - 1] == ' ' || list[pos + len - 1] == '\t')) len--;
                if (len > 0 && strncmp(name, list.c_str() + pos, len) == 0) { hit = true; break; }
                if (comma == list.size()) break;
                pos = comma + 1;
            }
        }
        if (hit) LOGI("hit target: %s", name);
        if (name) env->ReleaseStringUTFChars(args->nice_name, name);

        if (!hit) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        target = true;
    }

    void postAppSpecialize(const AppSpecializeArgs *) override
    {
        if (!target) return;

        JNIEnv *env = nullptr;
        if (!g_vm || g_vm->GetEnv((void **)&env, JNI_VERSION_1_6) != JNI_OK || !env) {
            LOGE("no JNIEnv in postAppSpecialize");
            return;
        }

        spoof_build_fields(env);

        /* 进程内属性 COW：让 __system_property_get 也返回伪装值 */
        {
            std::vector<std::pair<std::string, std::string>> kv = {
                {"ro.product.model",        g_cfg.model},
                {"ro.product.brand",        g_cfg.brand},
                {"ro.product.manufacturer", g_cfg.manufacturer},
                {"ro.product.device",       g_cfg.device},
                {"ro.product.name",         g_cfg.product},
                {"ro.product.vendor.model",        g_cfg.model},
                {"ro.product.vendor.brand",        g_cfg.brand},
                {"ro.product.vendor.manufacturer", g_cfg.manufacturer},
                {"ro.product.vendor.device",       g_cfg.device},
                {"ro.product.vendor.name",         g_cfg.product},
                {"ro.product.odm.model",        g_cfg.model},
                {"ro.product.odm.brand",        g_cfg.brand},
                {"ro.product.odm.manufacturer", g_cfg.manufacturer},
                {"ro.product.odm.device",       g_cfg.device},
                {"ro.product.odm.name",         g_cfg.product},
                {"ro.build.display.id",     g_cfg.display},
                {"ro.build.fingerprint",    g_cfg.fingerprint},
                {"ro.build.product",        g_cfg.device},
                /* system / product 分区（原为 oplus/ossi） */
                {"ro.product.system.model",        g_cfg.model},
                {"ro.product.system.brand",        g_cfg.brand},
                {"ro.product.system.manufacturer", g_cfg.manufacturer},
                {"ro.product.system.device",       g_cfg.device},
                {"ro.product.system.name",         g_cfg.product},
                {"ro.product.product.model",        g_cfg.model},
                {"ro.product.product.brand",        g_cfg.brand},
                {"ro.product.product.manufacturer", g_cfg.manufacturer},
                {"ro.product.product.device",       g_cfg.device},
                {"ro.product.product.name",         g_cfg.product},
                /* 构建描述（原为 qssi-user 高通标记） */
                {"ro.build.flavor",               g_cfg.flavor},
                {"ro.build.description",          g_cfg.description},
                /* 各分区 fingerprint（原为 OnePlus / oplus） */
                {"ro.bootimage.build.fingerprint", g_cfg.fingerprint},
                {"ro.vendor.build.fingerprint",    g_cfg.fingerprint},
                {"ro.system.build.fingerprint",    g_cfg.fingerprint},
                {"ro.odm.build.fingerprint",       g_cfg.fingerprint},
                {"ro.product.build.fingerprint",   g_cfg.fingerprint},
            };
            if (g_cfg.cow_props) cow_spoof_props(kv);
        }

        if (g_cfg.probe_props) install_prop_probe();

        /* GPU 名字表：改驱动只读页里的常量（纯数据，改完可卸载） */
        if (g_cfg.gpu_strings) {
            patch_lib_string("libgsl.so", g_cfg.gpu_old.c_str(), g_cfg.gpu_new.c_str());
            patch_lib_string("libGLESv2_adreno.so", "Qualcomm Technolgies", "Huawei");
        }


        if (!g_cfg.gl_spoof) {
            LOGI("hook done (GL spoof disabled)");
            /* 零驻留：回调返回后 Zygisk 卸载本模块（探测模式下必须关闭） */
            if (g_cfg.zero_residency) api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }

        JNINativeMethod m1[] = {
            {(char *)"glGetString", (char *)"(I)Ljava/lang/String;", (void *)hook_glGetString},
        };
        api->hookJniNativeMethods(env, "android/opengl/GLES20", m1, 1);
        if (m1[0].fnPtr) {
            orig_gles_glGetString = reinterpret_cast<jstring (*)(JNIEnv *, jclass, jint)>(m1[0].fnPtr);
            LOGI("hooked GLES20.glGetString");
        } else {
            LOGE("GLES20.glGetString not found");
        }

        JNINativeMethod m2[] = {
            {(char *)"eglQueryString", (char *)"(Landroid/opengl/EGLDisplay;I)Ljava/lang/String;",
             (void *)hook_eglQueryString},
        };
        api->hookJniNativeMethods(env, "android/opengl/EGL14", m2, 1);
        if (m2[0].fnPtr) {
            orig_egl_eglQueryString =
                reinterpret_cast<jstring (*)(JNIEnv *, jclass, jobject, jint)>(m2[0].fnPtr);
            LOGI("hooked EGL14.eglQueryString");
        } else {
            LOGE("EGL14.eglQueryString not found");
        }

        JNINativeMethod m3[] = {
            {(char *)"glGetString", (char *)"(I)Ljava/lang/String;", (void *)hook_glGetString},
        };
        api->hookJniNativeMethods(env, "android/opengl/GLES10", m3, 1);
        if (m3[0].fnPtr) {
            orig_gles10_glGetString =
                reinterpret_cast<jstring (*)(JNIEnv *, jclass, jint)>(m3[0].fnPtr);
            LOGI("hooked GLES10.glGetString");
        }

        JNINativeMethod m4[] = {
            {(char *)"glGetString", (char *)"(I)Ljava/lang/String;", (void *)hook_glGetString},
        };
        api->hookJniNativeMethods(env, "android/opengl/GLES30", m4, 1);
        if (m4[0].fnPtr) {
            orig_gles30_glGetString =
                reinterpret_cast<jstring (*)(JNIEnv *, jclass, jint)>(m4[0].fnPtr);
            LOGI("hooked GLES30.glGetString");
        }

        vulkan_spoof_init();

        LOGI("hook done (renderer=%s)", g_cfg.renderer.c_str());
        /* 零驻留 */
        if (g_cfg.zero_residency) api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

private:
    Api *api = nullptr;
    bool target = false;
    bool cfg_loaded = false;
};

REGISTER_ZYGISK_MODULE(GpuSpoofModule)
