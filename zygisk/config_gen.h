// config_gen.h - 编译期配置（app 进程读不到 /data/adb，配置直接编进模块）
//
// 修改这里的值 → 重新编译 → 部署。比运行时读 spoof.conf 可靠。
#pragma once

/* 目标进程（前缀匹配） */
#define CFG_PKG              "com.tencent.tmgp.dfm"

/* 目标进程前缀（逗号分隔：腾讯游戏） */
#define CFG_PKG_PREFIXES    "com.tencent.tmgp.,com.tencent.mf.uam,com.tencent.lolm,com.tencent.jkchess,com.tencent.KiHan,com.tencent.ig"

/* Build 字段 */
#define CFG_SPOOF_BUILD      1
#define CFG_MODEL            "ALN-AL00"
#define CFG_BRAND            "HUAWEI"
#define CFG_MANUFACTURER     "HUAWEI"
#define CFG_DEVICE           "ALN"
#define CFG_PRODUCT          "ALN-AL00"
#define CFG_DISPLAY          "ALN-AL00 4.2.0.168(C00E100R3P3)"
#define CFG_FINGERPRINT      "HUAWEI/ALN-AL00/ALN:16/HUAWEIALN-AL00/4.2.0.168C00:user/release-keys"
#define CFG_BUILD_ID         "HUAWEIALN-AL00"
#define CFG_INCREMENTAL      "4.2.0.168C00"
#define CFG_FLAVOR           "ALN-AL00-user"
#define CFG_DESCRIPTION      "ALN-AL00-user 16 HUAWEIALN-AL00 4.2.0.168C00 release-keys"

/* 进程内属性 COW */
#define CFG_COW_PROPS        1

/* 属性读取探针（诊断用，会驻留） */
#define CFG_PROBE_PROPS      0

/* 零驻留（回调后卸载模块） */
#define CFG_ZERO_RESIDENCY   1

/* GPU 名字表（数据层，默认关闭） */
#define CFG_GPU_STRINGS      0
#define CFG_GPU_OLD          "Adreno (TM) 840"
#define CFG_GPU_NEW          "Maleoon 910"

/* GL/EGL 字符串（需要驻留 hook，默认关闭） */
#define CFG_GL_SPOOF         0
#define CFG_GL_VENDOR        "Huawei"
#define CFG_GL_RENDERER      "Maleoon 910"
#define CFG_GL_VERSION       "OpenGL ES 3.2"

/* 日志 */
#define CFG_DEBUG            1
