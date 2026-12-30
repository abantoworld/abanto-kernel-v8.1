#!/usr/bin/env python3
import os
import re
import sys

pat = re.compile(r"\b(?:extern\s+crate\s+alloc|use\s+alloc::|alloc::|std::)\b")
hits = []
root = os.path.join("crates")
if not os.path.exists(root):
    # Try parent or current dir
    if os.path.exists("abanto-kernel-v8.0/crates"):
        root = os.path.join("abanto-kernel-v8.0", "crates")

for dp, dirs, fns in os.walk(root):
    dirs[:] = [d for d in dirs if d not in ("abanto-forge", "xtask", "target")]
    for fn in sorted(fns):
        if not fn.endswith(".rs"):
            continue
        fp = os.path.join(dp, fn)
        in_block = False
        with open(fp, "r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, 1):
                s = line
                if in_block:
                    if "*/" in s:
                        s = s.split("*/", 1)[1]
                        in_block = False
                    else:
                        continue
                while "/*" in s:
                    pre, rest = s.split("/*", 1)
                    if "*/" in rest:
                        s = pre + rest.split("*/", 1)[1]
                    else:
                        s = pre
                        in_block = True
                        break
                code = s.split("//", 1)[0]
                if pat.search(code):
                    hits.append(f"{fp}:{lineno}: {code.strip()}")
if hits:
    print("ERROR: Forbidden alloc or std:: usage detected under crates/:")
    for h in hits:
        print("  " + h)
    sys.exit(1)
print("OK: Zero alloc / std:: usage verified across crates/.")
sys.exit(0)
