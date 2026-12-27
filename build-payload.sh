#!/usr/bin/env bash
set -euo pipefail

readonly upstream=https://github.com/NousResearch/hermes-agent.git
readonly revision=a6a705983d77be85fa50121eb5f7768f4f6c321d
readonly python_version=3.14.9
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
if [[ $# != 1 || $(uname -s) != Linux || $(uname -m) != x86_64 || $EUID == 0 ]]; then
    printf 'Usage as a regular user on Linux x86-64: %s NEW_OUTPUT_DIRECTORY\n' "$0" >&2
    exit 1
fi
command -v uv >/dev/null
umask 022
mkdir -- "$1"
output=$(cd -- "$1" && pwd -P)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
payload="$output/payload"
mkdir -p "$payload"/{host,bin,libexec,venv/lib/python3.14/site-packages}

git init --quiet "$work/host"
git -C "$work/host" fetch --quiet --depth=1 "$upstream" "$revision"
git -C "$work/host" archive FETCH_HEAD | tar -xf - --directory "$payload/host"
(cd "$payload/host" && git apply --check "$source_dir/hermes-host.patch" &&
    git apply "$source_dir/hermes-host.patch" &&
    git apply "$source_dir/managed-default.patch")
cp -R -- "$source_dir/ph_code_mode" "$payload/host/plugins/"
touch "$payload/host/.phcm-managed-release"

export UV_PYTHON_INSTALL_DIR="$work/python"
uv --no-config python install --no-bin "$python_version"
python=$(uv --no-config python find --managed-python "$python_version")
python_root=$(dirname -- "$(dirname -- "$(readlink -f -- "$python")")")
mv -- "$python_root" "$payload/python"
python="$payload/python/bin/python3.14"
uv --no-config pip install --python "$python" --no-deps --only-binary :all: \
    --default-index https://pypi.org/simple \
    --target "$payload/venv/lib/python3.14/site-packages" \
    -r "$source_dir/runtime-requirements.txt"
# The launcher imports packages directly. Wheel console scripts contain build paths.
rm -rf -- "$payload/venv/lib/python3.14/site-packages/bin"
rm -f -- "$payload/venv/lib/python3.14/site-packages/.lock"
printf 'include-system-site-packages = false\nrelocatable = true\nhermes-pm-built = true\n' > "$payload/venv/pyvenv.cfg"
install -m 0644 -- "$source_dir/hermes-launch.py" "$payload/libexec/hermes"

cat > "$payload/bin/hermes" <<'LAUNCHER'
#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
exec "$root/python/bin/python3.14" -I -S "$root/libexec/hermes" "$@"
LAUNCHER
chmod 0755 "$payload/bin/hermes"
printf '%s\n' '{"repo":"host","venv":"venv","store":"python","runtime":{"commands":{"hermes":"bin/hermes"}}}' > "$payload/manifest.json"

"$python" -I -B - "$payload" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

payload = Path(sys.argv[1])
rows = []
for path in sorted(payload.rglob('*')):
    metadata = path.lstat()
    mode = stat.S_IMODE(metadata.st_mode)
    row = {'mode': format(mode, '04o'), 'path': path.relative_to(payload).as_posix()}
    if path.is_symlink():
        if not path.resolve(strict=True).is_relative_to(payload):
            raise SystemExit(f'Link escapes the payload: {row["path"]}')
        row.update(kind='link', target=os.readlink(path))
    elif path.is_dir():
        row.update(kind='directory')
    elif path.is_file():
        with path.open('rb') as file:
            row.update(kind='file', sha256=hashlib.file_digest(file, 'sha256').hexdigest())
    else:
        raise SystemExit(f'Unexpected file type: {row["path"]}')
    if row['kind'] != 'link' and mode & 0o022:
        raise SystemExit(f'Insecure permissions: {row["path"]}')
    rows.append(row)
manifest = payload.parent / 'integrity.json'
manifest.write_text(json.dumps(rows, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
with manifest.open('rb') as file:
    print(f'Manifest SHA-256: {hashlib.file_digest(file, "sha256").hexdigest()}')
PY
