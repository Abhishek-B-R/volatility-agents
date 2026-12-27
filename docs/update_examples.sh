#!/bin/sh
# Run the plugins on the sample image again and rewrite docs/example.
set -eu
cd "$(dirname "$0")/.."
vol="${VOL:-.venv/bin/vol}"
out=docs/example
temporary=$(mktemp -d)
trap 'rm -rf "$temporary"' EXIT

show() {
    name=$1
    hidden=$2
    shift 2
    "$vol" -q -r pretty --hide-columns $hidden -p plugins -s sample/out/symbols \
        -f sample/out/agent.raw "$@" > "$temporary/$name"
    grep '|' "$temporary/$name" | sed 's/ *$//' > "$out/$name.txt"
}

show procs "ppid evidence" linux.agent_procs &
show calls "conversation outcome seen" linux.agent_messages --width 70 &
show messages "" linux.agent_messages --view messages &
show secrets "" linux.agent_secrets &
show held "" linux.agent_secrets --by-value &
wait
show timeline "" -o "$temporary" linux.agent_timeline --report --width 150
mv "$temporary/agent_report.json" "$out/agent_report.json"
