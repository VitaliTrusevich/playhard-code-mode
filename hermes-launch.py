import os
from pathlib import Path
import runpy
import stat
import sys

root = Path(__file__).resolve().parent.parent
host = root / 'host'
marker = (host / '.phcm-managed-release').lstat()
if (marker.st_uid != 0 or marker.st_mode & 0o022 or not stat.S_ISREG(marker.st_mode)):
    raise SystemExit('Managed release marker is not protected')
os.environ['HERMES_INSTALL_STATE_DIR'] = str(root / 'sealed-install-state')
os.environ.pop('PYTHONHOME', None)
os.environ.pop('PYTHONPATH', None)
os.environ.pop('VIRTUAL_ENV', None)
sys.path.insert(0, str(host))
import hermes_bootstrap

if sys.argv[1:2] == ['--verify-sealed-runtime']:
    import json
    import httpx
    from pm.environments import payload_venv

    venv = root / 'venv'
    assert payload_venv(host) == venv
    assert Path(sys.executable).resolve().is_relative_to(root / 'python')
    assert Path(httpx.__file__).resolve().is_relative_to(venv)
    print(json.dumps({'sealed_python': True, 'sealed_dependencies': True, 'managed_release_marker': True}))
elif sys.argv[1:2] == ['--run-module']:
    if len(sys.argv) < 3:
        raise SystemExit('--run-module needs a module')
    module = sys.argv.pop(2)
    del sys.argv[1]
    runpy.run_module(module, run_name='__main__', alter_sys=True)
else:
    runpy.run_module('hermes_cli.main', run_name='__main__', alter_sys=True)
