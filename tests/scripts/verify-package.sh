#!/usr/bin/env bash
# Start the executable that will actually be distributed, in an empty identity home.
set -euo pipefail
shopt -s nullglob

format=${1:?specify deb, rpm or brew}
host=$(rustc -vV | sed -n 's/^host: //p')
dir="${CARGO_TARGET_DIR:-target}/$host/release/$format"
case "$format" in
    deb)  files=("$dir"/pishoo_*.deb) ;;
    rpm)  files=("$dir"/pishoo-[0-9]*.rpm) ;;
    brew) files=("$dir"/pishoo_*-"$host".tar.gz) ;;
    *) echo "Unexpected format: $format" >&2; exit 1 ;;
esac
if [[ ${#files[@]} != 1 ]]; then
    echo "Expected one host archive in $dir, found ${#files[@]}" >&2
    exit 1
fi

root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
bin="$root/usr/bin/pishoo"
case "$format" in
    deb)  dpkg-deb --extract "${files[0]}" "$root" ;;
    rpm)  rpm2cpio "${files[0]}" | (cd "$root" && cpio -idm --quiet './usr/bin/pishoo') ;;
    brew) tar -xzf "${files[0]}" -C "$root"; bin="$root/pishoo" ;;
esac
test -x "$bin"
mkdir "$root/home"
DHTTP_HOME="$root/home" DHTTP_NIC_NAMES='' python3 - "$bin" <<'PY'
import os
from pathlib import Path
import subprocess
import sys

binary = sys.argv[1]
print(subprocess.check_output([binary, "--version"], text=True).strip(), flush=True)
home = Path(os.environ["DHTTP_HOME"])
with subprocess.Popen([binary], cwd=home) as process:
    try:
        code = process.wait(timeout=4)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            code = process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            raise SystemExit("Packaged host did not stop after SIGTERM")
        if code != 0 or not (home / ".system/database").is_file():
            raise SystemExit(f"Packaged host did not initialize or stop cleanly (exit {code})")
    else:
        error = home / "log/error.log"
        if error.is_file():
            print(error.read_text()[-1500:], file=sys.stderr)
        raise SystemExit(f"Packaged host exited during startup (exit {code})")
print("Packaged host initialized with an empty identity home and stopped cleanly")
PY
