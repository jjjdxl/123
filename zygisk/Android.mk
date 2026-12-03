LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE    := gpu_spoof_zygisk
LOCAL_SRC_FILES := module.cpp
LOCAL_CPPFLAGS  := -std=c++17 -fno-exceptions -fno-rtti -Wall -Wno-unused-parameter
LOCAL_LDLIBS    := -llog
LOCAL_LDFLAGS   := -Wl,--hash-style=both
include $(BUILD_SHARED_LIBRARY)
