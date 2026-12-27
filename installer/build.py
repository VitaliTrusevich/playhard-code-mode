"""Build the small source-only zipapp. No profile, local caches or compiled payload."""
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FILES = ('installer/__main__.py', 'installer/service.py', 'installer/profile.py',
         'installer/probe.py', 'installer/fetch_uv.py', 'build-payload.sh',
         'runtime-requirements.txt', 'phcm-install.py', 'hermes-launch.py',
         'hermes-host.patch', 'managed-default.patch', 'LICENSE.hermes-agent',
         'ph_code_mode/__init__.py', 'ph_code_mode/bridge.py', 'ph_code_mode/contracts.py',
         'ph_code_mode/core.py', 'ph_code_mode/discovery.py', 'ph_code_mode/journal.py',
         'ph_code_mode/plugin.yaml', 'ph_code_mode/policy.json', 'ph_code_mode/worker.py')

if __name__ == '__main__':
    with zipfile.ZipFile(sys.argv[1], 'w') as archive:
        for name in FILES:
            info = zipfile.ZipInfo(name.removeprefix('installer/'))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, (ROOT / name).read_bytes(), compress_type=zipfile.ZIP_DEFLATED,
                             compresslevel=9)
