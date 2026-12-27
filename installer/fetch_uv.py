"""Fetch only the pinned build tool into the temporary, unprivileged builder."""
import hashlib
import io
from pathlib import Path
import urllib.request
import zipfile

URL = ('https://files.pythonhosted.org/packages/3a/ad/3c2a81d66d1839063662e5b6c0002ec31f8ee987dbc5295747627ca6160a/'
       'uv-0.13.5-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl')
SHA = 'fa8d26e08e34c29c0c4e820cf3181757086d547240b4f4d31ff1d8bd810ca946'
with urllib.request.urlopen(URL, timeout=80) as response:
    data = response.read(64 * 1024 * 1024)
if hashlib.sha256(data).hexdigest() != SHA:
    raise SystemExit('uv checksum failed')
with zipfile.ZipFile(io.BytesIO(data)) as wheel:
    name, = [name for name in wheel.namelist() if name.endswith('/scripts/uv')]
    Path('uv').write_bytes(wheel.read(name))
    Path('uv').chmod(0o755)
