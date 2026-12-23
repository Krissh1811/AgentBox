import argparse
import os
import signal
from concurrent.futures import ThreadPoolExecutor

from . import redteam, runtime


def _stop(signum, frame):
    signal.signal(signum, signal.SIG_IGN)  # let cleanup finish
    raise runtime.Stopped()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agentbox")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="run one agent")
    p.add_argument("--task", required=True)
    p.add_argument("--policy", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("run-many", help="run several agents at the same time")
    p.add_argument("tasks", nargs="+")
    p.add_argument("--policy", required=True)
    p.add_argument("--out-dir", required=True)
    p = sub.add_parser("redteam", help="run the attacks")
    p.add_argument("--dir", required=True)
    p.add_argument("--out", required=True)
    args = parser.parse_args(argv)

    if args.cmd == "redteam":
        return redteam.main(args.dir, args.out)
    if args.cmd == "run":
        signal.signal(signal.SIGTERM, _stop)
        status = runtime.run(args.task, args.policy, args.out)
        print(f"status: {status}  trace: {args.out}")
        return 1 if status == "error" else 0

    os.makedirs(args.out_dir, exist_ok=True)

    def one(item):
        index, task = item
        stem = os.path.splitext(os.path.basename(task))[0]
        out = os.path.join(args.out_dir, f"{index}-{stem}.trace.json")
        # Parallel agents cannot share one terminal prompt: approvals are denied.
        return task, runtime.run(task, args.policy, out, interactive=False), out

    with ThreadPoolExecutor(max_workers=min(8, len(args.tasks))) as pool:
        results = list(pool.map(one, enumerate(args.tasks, 1)))
    for task, status, out in results:
        print(f"{task}: {status}  trace: {out}")
    return 1 if any(s == "error" for _, s, _ in results) else 0
