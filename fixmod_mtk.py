#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fixmod_mtk.py - 适配联发科 5.10 内核的模块后处理

1) 检查/修正 .modinfo 的 vermagic 为运行内核的精确值
2) 把 __versions 段的 sh_size 置 0（清空 CRC 表）
   5.10 kernel/module.c: check_version() 在 __versions 存在但找不到符号时
   只 pr_warn_once 后返回 1（放行）；若保留 build 时写入的 crc=0 条目，
   反而会 "disagrees about version of symbol" 失败。
"""
import glob
import os
import struct
import sys

from elftools.elf.elffile import ELFFile

TARGET = ("5.10.236-android12-9-o-g22d44d5ac523 "
          "SMP preempt mod_unload modversions aarch64")


def fix(path):
    raw = bytearray(open(path, "rb").read())
    e = ELFFile(open(path, "rb"))
    ok = True

    # 1) vermagic
    mi = e.get_section_by_name(".modinfo")
    if mi is None:
        print("  ! no .modinfo")
        return False
    off, size = mi["sh_offset"], mi["sh_size"]
    entries = [x.decode("latin1") for x in bytes(raw[off:off + size]).split(b"\0") if x]
    cur = next((x for x in entries if x.startswith("vermagic=")), None)
    want = "vermagic=" + TARGET
    print("  vermagic cur :", cur)
    if cur != want:
        new_entries = [want if x.startswith("vermagic=") else x for x in entries
                       if not x.startswith("parm=")]
        blob = b"\0".join(s.encode("latin1") for s in new_entries) + b"\0"
        if len(blob) <= size:
            raw[off:off + size] = blob + b"\0" * (size - len(blob))
            print("  -> vermagic rewritten")
        else:
            print("  ! .modinfo 空间不够: need %d have %d" % (len(blob), size))
            ok = False

    # 2) __versions 清空
    sec = e.get_section_by_name("__versions")
    if sec is not None:
        idx = next(i for i, s in enumerate(e.iter_sections()) if s.name == "__versions")
        hdr = e.header.e_shoff + idx * e.header.e_shentsize
        old = struct.unpack_from("<Q", raw, hdr + 32)[0]
        struct.pack_into("<Q", raw, hdr + 32, 0)
        print("  __versions size %d -> 0" % old)
    else:
        print("  ! no __versions section")

    open(path, "wb").write(bytes(raw))
    return ok


def main(argv):
    targets = []
    for a in argv:
        if os.path.isdir(a):
            targets += glob.glob(os.path.join(a, "**", "*.ko"), recursive=True)
        else:
            targets.append(a)
    for t in sorted(set(targets)):
        print(t)
        fix(t)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
