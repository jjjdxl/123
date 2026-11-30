#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fixmod.py - 让模块能在这台内核上加载的两个后处理

1) .modinfo 的 vermagic 追加 "modversions"
   （内核要求 vermagic 里的标志位一致；zip 无 git 元数据时编不出来）
2) 造一个 SHF_ALLOC、size=0 的 __versions 段
   （check_modstruct_version() 必须找到这个段，否则静默返回 -ENOEXEC）
   手法：把内核自己生成的 .codetag.alloc_tags（ALLOC 且 size=0）改名成 __versions

用法: python3 fixmod.py <dir-or-ko> [...]
"""
import glob
import os
import struct
import sys

from elftools.elf.elffile import ELFFile

VERMAGIC_TAIL = "SMP preempt mod_unload modversions aarch64"
SHORT_VERMAGIC = "vermagic=6.12.58 SMP preempt mod_unload modversions aarch64"


def fix(path):
    e = ELFFile(open(path, "rb"))
    raw = bytearray(open(path, "rb").read())
    shoff, shent, shnum = e.header.e_shoff, e.header.e_shentsize, e.header.e_shnum
    shstr = e.get_section(e.header.e_shstrndx)
    stroff = shstr["sh_offset"]

    def hdr(i):
        return shoff + i * shent

    def name_of(i):
        o = struct.unpack_from("<I", raw, hdr(i))[0]
        end = raw.index(b"\0", stroff + o)
        return bytes(raw[stroff + o:end]).decode()

    # 1) vermagic
    mi = e.get_section_by_name(".modinfo")
    off, size = mi["sh_offset"], mi["sh_size"]
    entries = [x.decode() for x in bytes(raw[off:off + size]).split(b"\0") if x]
    def build(vm):
        out = [vm if x.startswith("vermagic=") else x for x in entries
               if not x.startswith("parm=")]
        return b"\0".join(s.encode() for s in out) + b"\0"

    blob = None
    for x in entries:
        if x.startswith("vermagic="):
            head = x.split(" ")[0]                    # vermagic=6.12.58-...
            for cand in (head + " " + VERMAGIC_TAIL,  # 完整
                         SHORT_VERMAGIC):              # 空间不够时用短的
                b = build(cand)
                if len(b) <= size:
                    blob = b
                    break
            break
    if blob is None:
        blob = build(SHORT_VERMAGIC)
    if len(blob) > size:
        print(f"  ! {os.path.basename(path)}: .modinfo 实在放不下，跳过 vermagic")
    else:
        raw[off:off + size] = blob + b"\0" * (size - len(blob))

    # 2) 空 __versions
    if e.get_section_by_name("__versions") is None:
        done = False
        for i in range(1, shnum):
            n = name_of(i)
            if not n or len(n) < 10:
                continue
            h = hdr(i)
            flags = struct.unpack_from("<Q", raw, h + 8)[0]
            sz = struct.unpack_from("<Q", raw, h + 32)[0]
            if (flags & 0x2) and sz == 0:       # SHF_ALLOC + 空段
                o = struct.unpack_from("<I", raw, h)[0]
                raw[stroff + o:stroff + o + len(n)] = b"__versions" + b"\0" * (len(n) - 10)
                done = True
                break
        if not done:
            print(f"  ! {os.path.basename(path)}: 找不到可改名的空 ALLOC 段")
            return False

    open(path, "wb").write(bytes(raw))
    e2 = ELFFile(open(path, "rb"))
    v = e2.get_section_by_name("__versions")
    vm = [x.decode() for x in e2.get_section_by_name(".modinfo").data().split(b"\0")
          if x.startswith(b"vermagic")]
    print(f"  ok {os.path.basename(path)}: __versions(size={v['sh_size']}) "
          f"vermagic=[{vm[0].split(' ')[-4] if vm else '?'}]")
    return changed or True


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
