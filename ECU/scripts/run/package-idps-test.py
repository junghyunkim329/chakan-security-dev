"""Build a relocatable SIL test image from trusted build outputs, before deployment."""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[3]


def package(output):
    with tempfile.TemporaryDirectory() as temp:
        image = Path(temp)/'image'
        image.mkdir()
        binaries = ['vehicle_gateway', 'vehicle_state_consumer', 'ecu_engine', 'ecu_steering',
                    'ecu_brake', 'test_can_receive', 'test_can_receive_fixture', 'test_idps_adapter']
        files = [f'build/{name}' for name in binaries] + [
            'IDPS/build/canidpsd', 'build/generated/idps-observe-policy.json',
            'ECU/scripts/run/idps-can-test.sh', 'ECU/src/common/include/sil/pdu_codec.h']
        for directory in ['ECU/tests/integration', 'ECU/tests/unit', 'ECU/src/gateway',
                          'IDPS/src', 'config', 'tools/sil_can']:
            files.extend(str(p.relative_to(ROOT)) for p in (ROOT/directory).rglob('*')
                         if p.is_file() and p.suffix in {'.py','.cpp','.hpp','.c','.h','.json','.yaml'})
        for name in files:
            dest = image/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT/name, dest)
            dest.chmod(0o755 if '/build/' in name or name.startswith('build/') and name.count('/')==1 else 0o644)
        subprocess.run(['python3','-I',ROOT/'ECU/tools/security/stage_vsomeip_runtime.py',
                        ROOT/'third_party/vsomeip/lib', ROOT/'third_party/boost-root/usr/lib/x86_64-linux-gnu',
                        image/'lib'], check=True)
        # Eliminate build-host library search paths, including those embedded in dlopen modules.
        executables = [image/'build'/name for name in binaries] + [image/'IDPS/build/canidpsd']
        for path in executables + list((image/'lib').iterdir()):
            subprocess.run(['cmake','-P','/dev/stdin'], input=f'file(RPATH_REMOVE FILE "{path}")\n',
                           text=True, check=True)
            path.chmod(0o755)
        commit = subprocess.check_output(['git','-C',ROOT,'rev-parse','HEAD'], text=True)
        (image/'deployment-commit').write_text(commit)
        for directory in [image, *(p for p in image.rglob('*') if p.is_dir())]:
            directory.chmod(0o755)
        with tarfile.open(output,'x:gz') as archive:
            archive.add(image, arcname='.')
    print(hashlib.sha256(output.read_bytes()).hexdigest(), output)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output',type=Path)
    package(parser.parse_args().output)
