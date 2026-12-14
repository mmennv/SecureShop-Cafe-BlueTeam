"""Run the full local suite and require passing evidence for all 46 topics."""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scan-dir', type=Path, default=ROOT / 'evidence/final-quality-gate',
                        help='Directory that supplies the recorded passive ZAP baseline')
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'evidence/reproduced-pairs')
    options = parser.parse_args()
    with TemporaryDirectory() as directory:
        reports = Path(directory)
        scan = subprocess.run(['sh', str(ROOT / 'scripts/scan_static.sh'), str(reports / 'static')],
                              cwd=ROOT, check=False)
        passive = options.scan_dir.resolve() / 'zap'
        if passive.is_dir():
            shutil.copytree(passive, reports / 'zap')
        shutil.copytree(reports, options.output_dir, dirs_exist_ok=True)
        run = subprocess.run([
            sys.executable, str(ROOT / 'scripts/record_topic_evidence.py'),
            '--scan-dir', str(reports), '--output-dir', str(options.output_dir.resolve()), '--require-pairs',
        ], cwd=ROOT, check=False)
    return scan.returncode or run.returncode


if __name__ == '__main__':
    raise SystemExit(main())
