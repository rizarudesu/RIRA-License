"""Build the Android SDK archive with cargo-ndk and Python 3.9+."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
from zipfile import ZipFile, ZIP_DEFLATED

root = Path(__file__).resolve().parent
os.chdir(root)
targets = {'arm64-v8a': 'aarch64-linux-android', 'x86_64': 'x86_64-linux-android'}
env = os.environ.copy()
# Keep local checkout and registry paths out of distributed panic messages.
flags = f'--remap-path-prefix={Path.home()}=/build --remap-path-prefix={root.parent.parent}=/sdk'
env['RUSTFLAGS'] = flags
env['CFLAGS'] = f'-ffile-prefix-map={Path.home()}=/build'
subprocess.run(['cargo', 'ndk', '-t', 'arm64-v8a', '-t', 'x86_64', '--platform', '23',
                'build', '--release', '--locked'], check=True, env=env)
metadata = json.loads(subprocess.check_output(['cargo', 'metadata', '--format-version', '1',
                       '--locked', '--filter-platform', 'aarch64-linux-android']))
target = Path(metadata['target_directory'])
version = next(p['version'] for p in metadata['packages'] if p['name'] == 'riralicense-ffi')
archive = target / f'rile-android-v{version}.zip'
rust_docs = Path(subprocess.check_output(['rustc', '--print', 'sysroot'], text=True).strip()) / 'share/doc/rust'
# Cargo registry files may use Unix epoch timestamps, older than the ZIP format.
partial = archive.with_suffix('.zip.part')
with ZipFile(partial, 'w', ZIP_DEFLATED, strict_timestamps=False) as out:
    for name in ['README.md', 'include/rile.h', 'Cargo.lock']:
        out.write(name)
    out.write('../LICENSE', 'LICENSE')
    for abi, triple in targets.items():
        lib = target / triple / 'release/librile.a'
        if os.fsencode(str(Path.home()) + '/') in lib.read_bytes():
            raise RuntimeError(f'Local path in {abi} library')
        out.write(lib, f'{abi}/librile.a')
    out.write(rust_docs / 'COPYRIGHT-library.html', 'licenses/rust/COPYRIGHT-library.html')
    for file in (rust_docs / 'licenses').glob('*.txt'):
        out.write(file, f'licenses/rust/licenses/{file.name}')
    for package in metadata['packages']:
        if not package['source']:
            continue
        folder = Path(package['manifest_path']).parent
        notices = list(folder.glob('LICENSE*')) + list(folder.glob('NOTICE*'))
        if package['name'] == 'aws-lc-sys':
            notices.append(folder / 'aws-lc/LICENSE')
        if not notices:
            raise RuntimeError(f"Missing license for {package['name']}")
        for file in notices:
            out.write(file, f"licenses/{package['name']}-{package['version']}/{file.relative_to(folder)}")
partial.replace(archive)
digest = hashlib.sha256(archive.read_bytes()).hexdigest()
archive.with_suffix('.zip.sha256').write_text(f'{digest}  {archive.name}\n')
print(archive, digest)
