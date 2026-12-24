#!/usr/bin/env python3
"""Run the panel's tests, each in its own empty temporary folder.

    pip install -r requirements.txt
    python tests/run.py            # all tests
    python tests/run.py github     # only files whose name contains "github"

Needs git and OpenSSH (ssh, ssh-keygen) on the PATH. Nothing outside the temporary folders is touched;
the fake Oxidized, LibreNMS, Docker, SSH, SMTP and webhook servers listen on 127.0.0.1 only."""
import glob, os, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
want = sys.argv[1:]
files = [f for f in sorted(glob.glob(os.path.join(HERE, "test_*.py")))
         if not want or any(w in os.path.basename(f) for w in want)]
failed = []
for f in files:
    name = os.path.basename(f)
    with tempfile.TemporaryDirectory(prefix="oxpanel-test-") as tmp:
        env = {**os.environ, "S": tmp, "P": ROOT, "PYTHONDONTWRITEBYTECODE": "1",
               "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}
        t = time.time()
        r = subprocess.run([sys.executable, f], env=env, cwd=tmp, capture_output=True, text=True, timeout=600)
        ok = r.returncode == 0
        print(f"{'PASS' if ok else 'FAIL'}  {name}  ({time.time() - t:.0f}s)")
        if not ok:
            failed.append(name)
            print("\n".join((r.stdout + r.stderr).strip().splitlines()[-30:]), "\n")
print(f"\n{len(files) - len(failed)} of {len(files)} test files passed")
sys.exit(1 if failed or not files else 0)
