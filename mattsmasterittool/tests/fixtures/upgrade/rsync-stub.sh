#!/bin/bash
# Minimal rsync -a --delete --exclude stand-in for hosts without rsync.
excludes=()
delete=0
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    -a|-v|-q|--archive) shift ;;
    --delete) delete=1; shift ;;
    --exclude) excludes+=("$2"); shift 2 ;;
    --exclude=*) excludes+=("${1#--exclude=}"); shift ;;
    *) args+=("$1"); shift ;;
  esac
done
src="${args[0]}"; dst="${args[1]}"
src="${src%/}"; dst="${dst%/}"
mkdir -p "$dst"
python3 - "$src" "$dst" "$delete" "${excludes[@]}" <<'PY'
import os, sys, shutil
src, dst = sys.argv[1], sys.argv[2]
delete = sys.argv[3] == "1"
ex = set(sys.argv[4:]) | {"__pycache__"}
def ignore(dir, names):
    return [n for n in names if n in ex]
if delete and os.path.isdir(dst):
    for name in os.listdir(dst):
        p = os.path.join(dst, name)
        if os.path.isdir(p) and not os.path.islink(p): shutil.rmtree(p)
        else:
            try: os.remove(p)
            except IsADirectoryError: shutil.rmtree(p)
if os.path.isdir(src):
    for name in os.listdir(src):
        if name in ex: continue
        s, d = os.path.join(src, name), os.path.join(dst, name)
        if os.path.isdir(s) and not os.path.islink(s):
            shutil.copytree(s, d, dirs_exist_ok=True, ignore=ignore)
        else:
            shutil.copy2(s, d)
else:
    shutil.copy2(src, dst)
PY
