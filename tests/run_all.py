#!/usr/bin/env python3
"""Run all modular Aegean domain test suites sequentially."""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SUITES = ["test_core.py", "test_net.py", "test_trace.py", "test_sec.py"]


def main():
    if os.geteuid() != 0:
        os.execvp("sudo", ["sudo", sys.executable] + sys.argv)

    for suite in SUITES:
        print(f"\n==================== Running {suite} ====================")
        subprocess.run([sys.executable, os.path.join(HERE, suite)], check=True)

    print("\nALL AEGEAN DOMAIN TEST SUITES PASSED!")


if __name__ == "__main__":
    main()
