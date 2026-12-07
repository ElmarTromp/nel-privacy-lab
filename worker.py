"""One trial, in its own network namespace.
"""

import argparse
import sys
from pathlib import Path

import main
import trial


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", required=True, help="the one target of this trial")
    parser.add_argument("--run-dir", required=True, help="the run this trial belongs to")
    parser.add_argument("--entry-out", required=True, help="where to write this trial's batch.json entry")
    parser.add_argument("--dir-out", required=True, help="where to note the trial folder, for the parent on a crash")
    parser.add_argument("--chromium", required=True)
    parser.add_argument("--probe", required=True, choices=list(trial.PROBE_SEQUENCES))
    parser.add_argument("--command", required=True, choices=("policy", "run"))
    return parser


def run() -> int:
    args = build_parser().parse_args()
    entry = main.run_one(args.url, Path(args.run_dir), args, Path(args.dir_out))
    trial.write_json(Path(args.entry_out), entry)
    return 0


if __name__ == "__main__":
    sys.exit(run())
