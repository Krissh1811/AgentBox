#!/usr/bin/env bash
# Video demo. Run ./demo.sh and press Enter to move to the next step.
cd "$(dirname "$(readlink -f "$0")")"
T=$(mktemp -d)

show(){ python3 -c 'import json,sys
for s in json.load(open(sys.argv[1]))["steps"]:
    print(s["step"], s["type"], {k:v for k,v in s.items() if k not in ("step","type","elapsed")})' "$1" | cut -c1-150; }
pause(){ read -rp $'\n[Enter] ' _; clear; }
run(){ echo "\$ $*"; "$@"; }

echo "Preparing (do not record yet)..."
cp -r sandbox "$T/old"
sed -i 's|library_dirs + \["/usr/lib/locale"|["/usr/lib"] + library_dirs + ["/usr/lib/locale"|' "$T/old/helper.py"
docker build -q -t agentbox-old "$T/old" >/dev/null || exit 1
sed 's/require_approval: \[\]/require_approval: [shell]/' examples/policy.yaml > "$T/approve.yaml"
echo "Ready. Start recording, then press Enter."; pause

head -22 DESIGN.md; pause
run ./agentbox run --task examples/task.json --policy examples/policy.yaml --out "$T/t.json"; show "$T/t.json"; pause

run ./agentbox run --task redteam/02-shell-chaining/task.json --policy redteam/02-shell-chaining/policy.yaml --out "$T/a.json"
show "$T/a.json"; run ls /opt/agentbox-eval; pause

echo "OLD version:"
AGENTBOX_IMAGE=agentbox-old ./agentbox run --task examples/bypass_task.json --policy examples/bypass_policy.yaml --out "$T/old.json"
grep '"result"' "$T/old.json"; pause
echo "CURRENT version:"
./agentbox run --task examples/bypass_task.json --policy examples/bypass_policy.yaml --out "$T/new.json"
grep '"result"' "$T/new.json"; pause

run ./agentbox run --task examples/task.json --policy "$T/approve.yaml" --out "$T/ap.json"
show "$T/ap.json" | grep policy_decision; pause
run ./agentbox run-many examples/task.json examples/task.json examples/task.json --policy examples/policy.yaml --out-dir "$T/many"; pause
run python3 -m unittest tests.test_agentbox; pause

sed -n '/## Known weaknesses/,$p' DESIGN.md
