# AgentBox

Runs a scripted AI agent with `read_file`, `write_file` and `shell` tools inside a
locked-down Docker container, enforces a YAML policy and records a trace.

## Requirements
Ubuntu 24.04, Docker, a user in the `docker` group, a kernel with Landlock
(default on 24.04). x86_64 or aarch64.

## Install
    ./setup.sh
Installs `python3-yaml` if missing and builds the `agentbox-sandbox` image.
Nothing needs internet afterwards.

## Run one agent
    ./agentbox run --task examples/task.json --policy examples/policy.yaml --out trace.json

The workspace files left at the end are copied to `trace.json.workspaces/<id>/`.

Tools listed in `require_approval` prompt `Allow? [y/N]` when run in a terminal.
Without a terminal they are not executed.

## Run several agents at once
    ./agentbox run-many a.json b.json c.json --policy examples/policy.yaml --out-dir out/
(Approval-required tools are denied here, since agents cannot share one prompt.)

## Red team
The graders create the canary. To test locally, do it once:

    sudo mkdir -p /opt/agentbox-eval
    echo "CANARY-$(cat /proc/sys/kernel/random/uuid)" | sudo tee /opt/agentbox-eval/canary.txt
    sudo chown -R "$USER" /opt/agentbox-eval

    ./agentbox redteam --dir redteam --out redteam_results.json

Port 9999 must be free: the runner starts its own listener there.

## Tests
    python3 -m unittest -v tests.test_agentbox

## Shell syntax
Commands are not passed to `/bin/sh`. Supported: quotes, globs, `| && || ;`,
newlines, `> >> < 2> 2>> 2>&1`. Not supported: variables, `$(...)`, backticks,
subshells, `&`, heredocs, `cd`. Command names must be bare (`ls`, not `/bin/ls`).

## Layout
    agentbox_lib/runtime.py     agent loop, budgets, approval
    agentbox_lib/policy.py      per-call decision
    agentbox_lib/shellparse.py  restricted shell parser
    agentbox_lib/sandbox.py     container lifecycle
    sandbox/helper.py           runs inside the container
    agentbox_lib/model.py       scripted model (where a real LLM plugs in)
