# Design

## Architecture

    task.json        policy.yaml
        |                 |
    ScriptedModel --> runtime loop --> policy.check() --> (human approval)
                          |                                    |
                      trace.json                      docker exec (JSON on stdin)
                                                               |
                                              container: helper.py -> tool -> result

One tool call:

1. `model.next_turn(history)` returns a turn. The model interface is that one
   method; a real LLM adapter would use `history` and return the same shape.
2. The runtime checks the time and tool-call budgets.
3. `policy.check` validates the tool name, argument types and, for `shell`,
   parses the command and checks every command name in it.
4. If approval is needed, a human is asked; with no terminal the answer is no.
5. The request is sent to `helper.py` in the run's container. For `shell` we
   send the **parsed** command, not the string.
6. The result, or a `BLOCKED:`/`ERROR:` message, goes to the trace and history.

The main decision: **the policy layer is not the security boundary.** An
allowlist that includes `python3` allows arbitrary code, so what protects the
host must hold even when the policy lets hostile code run. The container does
that; the policy limits what the agent is meant to do.

## Isolation

One container per run, destroyed afterwards:

- no host mounts at all; the workspace is a tmpfs inside the container
- `--network none` (only its own loopback exists)
- read-only root, uid 65534, all capabilities dropped, `no-new-privileges`,
  Docker's default seccomp profile
- limits on memory, CPU, processes, tmpfs size and inodes
- `/workspace` and `/tmp` are `noexec`

**File tools run inside the container too.** A host-side `read_file` must defend
against `..`, absolute paths, symlinks and races between check and open. Inside
the container a symlink to `/opt/agentbox-eval/canary.txt` points at nothing.
The helper still rejects paths resolving outside `/workspace` and restricts
itself with Landlock, as a second layer.

Agents cannot see each other because they share no filesystem, network or
process namespace.

The container's PID 1 is a small reaper. After every shell call all other
processes are killed, so nothing keeps running into the next call. The only
host-side writes from agent data are the trace and a copy of regular files from
the workspace (symlinks not followed, names validated).

## Policy enforcement

| Rule | Where | How |
|---|---|---|
| `tools.allowed` | host, `policy.py` | before every call; unknown tools blocked |
| argument types | host, `policy.py` | strings only, size limit |
| `allowed_commands` | host and kernel | parser check, then Landlock and seccomp |
| `require_approval` | host, `runtime.py` | terminal prompt, otherwise not executed |
| `max_tool_calls` | host, `runtime.py` | counted before the policy check, so blocked calls count |
| `max_seconds` | host, `runtime.py` | deadline passed as timeout to every Docker call |

Missing or malformed policy fields fail closed.

**Shell.** Checking the first word and then calling `sh -c` is defeated by `;`,
newlines and `$(...)`. Instead a small parser produces a list of argument
vectors; anything it does not understand is rejected, and the helper executes
exactly that structure. The checker and executor cannot disagree.

**Child processes.** The parser cannot see what `python3` launches, so before
each command starts the helper applies:

- Landlock: execute and read rights only for the allowed programs, plus the ELF
  loader and library directories. `subprocess.run(["touch", ...])` fails in the
  kernel.
- seccomp: `memfd_create` is denied, because an in-memory file escapes both
  Landlock and `noexec`.

Redirect targets are opened after these restrictions apply.

**Time.** The host owns the clock. A hung or stopped process inside the
container cannot delay it: the call times out and the container is removed. The
helper waits for direct children only, not for end of output, so a detached
grandchild holding the pipe cannot stall a run. Output is capped at 64 KB.

## Known weaknesses

- **An allowed interpreter is still powerful.** Python can do in-process
  anything a blocked program does (create, delete, read workspace files), or
  load machine code with `ctypes`. The allowlist controls which programs start,
  not what an allowed one does. It stays inside the container.
- **Shared kernel.** A kernel or Docker escape defeats everything. gVisor or a
  microVM would reduce this.
- **Self-sabotage.** A script can kill or stop the helper (Landlock on kernel
  6.8 cannot block signals). That call fails or the run uses up its time; other
  agents and the host are unaffected.
- **Teardown is outside the budget.** Copying the workspace (3 s timeout) and
  removing the container happen after the deadline. Normally well under a
  second; on a very loaded host or slow Docker daemon it could pass the 5 s
  margin.
- **Docker hangs** during `docker rm` leave the container until its own
  lifetime timer ends.
- **Tool output is untrusted.** A real LLM could be steered by file contents.
  AgentBox limits the damage but does not detect injection.
- **Approval is coarse.** The human sees the command, not what a script in it
  will do.
- **Workspace copy is partial**: 200 files, 2 MB, text decoding.
- The library directories are readable and hold some helper executables; the
  loader could start one if it sits directly in an allowed library path.

## What I would do next

1. Run containers under gVisor to shrink the kernel attack surface.
2. Build a per-policy image containing only the allowed programs, so disallowed
   ones are absent and not merely denied.
3. Replace the memfd-only filter with a strict seccomp allowlist.
4. Keep a warm container pool to remove start-up time from the budget.
5. Add policy rules on arguments (for example `python3` may run only workspace
   scripts, no `-c`).
6. Add the real-LLM adapter, with tool output marked as data.
7. Make the trace tamper-evident with a hash chain.
