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
    std::string pkg = "com.tencent.tmgp.dfm";
    std::string vendor = "Huawei";
    std::string renderer = "Maleoon 910";
    std::string version = "OpenGL ES 3.2";
    bool debug = true;
    bool enabled = true;
};

static Config g_cfg;
static JavaVM *g_vm = nullptr;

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

static void load_config(int module_dir_fd)
{
    char path[512];
    snprintf(path, sizeof(path), "/proc/self/fd/%d/spoof.conf", module_dir_fd);
    std::string txt = read_file(path);
    if (txt.empty()) {
        // 退路：直接路径（模块目录通常是 world-readable）
        txt = read_file("/data/adb/modules/gpu_spoof_zygisk/spoof.conf");
    }
    if (txt.empty()) {
        LOGI("no spoof.conf, using defaults");
        return;
    }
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
        else if (k == "vendor") g_cfg.vendor = v;
        else if (k == "renderer") g_cfg.renderer = v;
        else if (k == "version") g_cfg.version = v;
        else if (k == "debug") g_cfg.debug = (v == "1");
        else if (k == "enabled") g_cfg.enabled = (v != "0");
    }
    LOGI("config: pkg=%s vendor=%s renderer=%s", g_cfg.pkg.c_str(),
         g_cfg.vendor.c_str(), g_cfg.renderer.c_str());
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
        env->GetJavaVM(&g_vm);
        int fd = api->getModuleDir();
        if (fd >= 0) load_config(fd);
        LOGI("onLoad done (pkg=%s debug=%d)", g_cfg.pkg.c_str(), (int)g_cfg.debug);
    }

    void preAppSpecialize(AppSpecializeArgs *args) override
    {
        if (!args->nice_name) return;
        const char *name = nullptr;
        JNIEnv *env = nullptr;
        if (g_vm && g_vm->GetEnv((void **)&env, JNI_VERSION_1_6) == JNI_OK && env)
            name = env->GetStringUTFChars(args->nice_name, nullptr);

        LOGI("preAppSpecialize: nice_name=[%s] target=[%s]", name ? name : "(null)", g_cfg.pkg.c_str());
        /* 前缀匹配：主进程和 :sub 子进程都要覆盖 */
        bool hit = name && strncmp(name, g_cfg.pkg.c_str(), g_cfg.pkg.size()) == 0;
        if (name) env->ReleaseStringUTFChars(args->nice_name, name);

        if (!hit) {
            api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            return;
        }
        LOGI("hit target process, will hook after specialize");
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

        LOGI("hook done (renderer=%s)", g_cfg.renderer.c_str());
    }

private:
    Api *api = nullptr;
    bool target = false;
};

REGISTER_ZYGISK_MODULE(GpuSpoofModule)
