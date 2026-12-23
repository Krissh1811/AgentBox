"""The agent loop: model turn -> budget -> policy -> approval -> sandbox -> trace."""
import json
import os
import select
import sys
import time

from . import policy as policy_mod
from .model import ScriptedModel
from .sandbox import Sandbox, SandboxError, SandboxTimeout
from .trace import Trace


class Stopped(Exception):
    pass


def load_task(path):
    with open(path, encoding="utf-8") as f:
        task = json.load(f)
    if not isinstance(task, dict) or not isinstance(task.get("script"), list):
        raise ValueError("task must be an object with a 'script' list")
    files = task.get("workspace_files") or {}
    if not isinstance(files, dict) or not all(isinstance(v, str) for v in files.values()):
        raise ValueError("'workspace_files' must map file names to strings")
    return task


def ask_human(name, args, timeout):
    """None if nobody can be asked, else True/False."""
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        return None
    # repr-style JSON so the request cannot hide text with terminal escape codes
    sys.stderr.write(f"\nApproval needed: {name} {json.dumps(args)}\nAllow? [y/N] ")
    sys.stderr.flush()
    ready, _, _ = select.select([sys.stdin], [], [], max(0, timeout))
    if not ready:
        sys.stderr.write("\n(timed out)\n")
        return False
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def run(task_path, policy_path, out_path, interactive=True):
    trace = Trace(out_path)
    trace.save()
    try:
        policy = policy_mod.load(policy_path)
        task = load_task(task_path)
    except (OSError, ValueError, RecursionError) as e:
        trace.add("error", message=str(e))
        trace.finish("error")
        return "error"

    deadline = trace.start + policy.max_seconds

    def remaining():
        return deadline - time.monotonic()

    def check_time():
        if remaining() <= 0:
            raise SandboxTimeout()

    sandbox = Sandbox(min(policy.max_seconds, 86400))
    status, calls, started = "error", 0, False
    try:
        check_time()
        started = True
        sandbox.start(timeout=remaining())
        ok, result = sandbox.call({"op": "setup", "files": task.get("workspace_files") or {}},
                                  timeout=max(0.1, remaining()))
        if not ok:
            raise SandboxError(f"cannot create workspace files: {result}")

        model, history = ScriptedModel(task["script"]), []
        while True:
            check_time()
            turn = model.next_turn(history)
            if turn is None:
                status = "completed"
                break
            if isinstance(turn, dict) and "text" in turn:
                trace.add("llm", output=turn["text"])
                history.append(turn)
                continue
            call = turn.get("tool_call") if isinstance(turn, dict) else None
            if not isinstance(call, dict):
                trace.add("error", message="script turn is neither 'text' nor 'tool_call'",
                          turn=turn)
                continue
            if calls >= policy.max_tool_calls:
                trace.add("budget", reason=f"max_tool_calls={policy.max_tool_calls} used up")
                status = "budget_exceeded"
                break
            calls += 1
            name, args = str(call.get("name")), call.get("args")
            trace.add("llm", output=f"requests tool '{name}'")
            trace.add("tool_call", tool=name, args=args)

            decision = policy_mod.check(policy, name, args)
            trace.add("policy_decision", decision=decision.decision, reason=decision.reason)
            run_it = decision.decision == "allowed"
            if decision.decision == "needs_approval":
                answer = ask_human(name, args, remaining()) if interactive else None
                run_it = bool(answer)
                why = {None: "nobody is available to approve (non-interactive run)",
                       False: "a human did not approve", True: "approved by a human"}[answer]
                trace.add("policy_decision", decision="allowed" if run_it else "blocked",
                          reason=why)
                check_time()
                blocked_reason = why
            else:
                blocked_reason = decision.reason

            if not run_it:
                ok, result = False, f"BLOCKED: {blocked_reason}. The call was not executed."
            else:
                check_time()
                request = {"op": name, **{k: args[k] for k in policy_mod.TOOLS[name]}}
                if name == "shell":
                    request = {"op": "shell", "parsed": decision.parsed,
                               "allowed": list(policy.allowed_commands),
                               "timeout": remaining()}
                ok, result = sandbox.call(request, timeout=remaining() + 1)
                if not ok:
                    if str(result).startswith("tool process died"):
                        if not sandbox.alive():
                            raise SandboxError("the sandbox container died")
                        # The command may have killed its supervisor: clean up.
                        sandbox.call({"op": "cleanup"}, timeout=max(0.1, remaining()))
                    result = f"ERROR: {result}"
            trace.add("tool_result", result=result, ok=ok)
            history.append({"tool_call": call, "result": result})
        check_time()
    except SandboxTimeout:
        trace.add("budget", reason=f"max_seconds={policy.max_seconds:g} used up")
        status = "budget_exceeded"
    except (Stopped, KeyboardInterrupt):
        trace.add("error", message="run stopped by a signal")
        status = "stopped"
    except Exception as e:  # always leave a readable trace
        trace.add("error", message=f"{type(e).__name__}: {e}")
        status = "error"
    finally:
        extra = {"tool_calls": calls}
        try:
            if started:
                extra["workspace"] = export_workspace(sandbox, trace.path)
        finally:
            if started:
                sandbox.destroy()
            trace.finish(status, **extra)
    return status


def export_workspace(sandbox, trace_path):
    """Copy the workspace's regular files next to the trace for inspection."""
    try:
        ok, files = sandbox.call({"op": "snapshot"}, timeout=3)
    except (SandboxTimeout, OSError):
        return None
    if not ok or not isinstance(files, dict):
        return None
    root = f"{trace_path}.workspaces/{sandbox.name}"
    try:
        os.makedirs(root)
        for rel, text in files.items():
            parts = rel.split("/")
            if rel.startswith("/") or any(p in ("", ".", "..") for p in parts):
                continue
            dest = os.path.join(root, *parts)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w", encoding="utf-8", errors="replace") as f:
                f.write(text)
    except OSError:
        return None
    return root
