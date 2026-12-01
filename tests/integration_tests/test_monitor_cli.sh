#!/usr/bin/env bash

set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
fixture=$(mktemp -d)
trap 'rm -rf -- "$fixture"' EXIT
mkdir -p -- "$fixture/checkout/bin"
cli=$fixture/checkout/bin/monitor
cp -- "$root/bin/monitor" "$cli"

fail() { printf 'CLI test: %s\n' "$*" >&2; exit 1; }

expect_status() {
    local expected=$1 code=0
    shift
    "$cli" "$@" >"$fixture/out" 2>"$fixture/err" || code=$?
    if [[ $code != "$expected" ]]; then
        cat "$fixture/out" "$fixture/err" >&2
        fail "expected status $expected from $*, got $code"
    fi
}

mkdir -- "$fixture/tools"
export MOCK_STATE=$fixture
export MONITOR_DAEMON="$fixture/mock daemon"
export MONITOR_EVENTS_LOG="$fixture/events log.jsonl"
export MONITOR_ALERTS_LOG="$fixture/alerts log.jsonl"
printf '%s\n' '{"event_id":1}' >"$MONITOR_EVENTS_LOG"
printf '%s\n' '{"alert_id":"fixture:1"}' >"$MONITOR_ALERTS_LOG"
object="$fixture/object \$UNEXPANDED.bpf.o"
touch -- "$object"

cat >"$MONITOR_DAEMON" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$MOCK_STATE/daemon.args"
exit "${MOCK_DAEMON_EXIT:-0}"
EOF

cat >"$fixture/tools/systemd-run" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
unit= description= type= expand= kill_mode=
while [[ $1 != -- ]]; do
    case $1 in
        --unit=*) unit=${1#*=} ;;
        --description=*) description=${1#*=} ;;
        --service-type=*) type=${1#*=} ;;
        --expand-environment=*) expand=${1#*=} ;;
        --property=KillMode=*) kill_mode=${1##*=} ;;
    esac
    shift
done
shift
[[ -n $unit && $unit == "${description%%:*}.service" && $type == exec && $expand == no && $kill_mode == control-group ]]
[[ ! -e $MOCK_STATE/unit ]] || exit 1
"$@"
printf 'Id=%s\nDescription=%s\nTransient=yes\nType=%s\nLoadState=loaded\nActiveState=active\nMainPID=4242\n' \
    "$unit" "$description" "$type" >"$MOCK_STATE/unit"
EOF

cat >"$fixture/tools/systemctl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ $1 == --user || $1 == --system ]]
[[ $2 == --no-ask-password ]]
case $3 in
    show)
        [[ ! -e $MOCK_STATE/no-manager ]] || exit 1
        if [[ -f $MOCK_STATE/unit ]]; then
            cat -- "$MOCK_STATE/unit"
        else
            printf 'LoadState=not-found\n'
        fi ;;
    stop)
        [[ $4 == -- && $(head -n 1 "$MOCK_STATE/unit") == "Id=$5" ]]
        printf '%s\n' "$5" >>"$MOCK_STATE/stopped"
        rm -- "$MOCK_STATE/unit" ;;
    *) exit 90 ;;
esac
EOF

cat >"$fixture/tools/tail" <<'EOF'
#!/usr/bin/env bash
[[ $# == 5 && $1 == -n && $2 == 10 && $3 == -F && $4 == -- ]] || exit 90
cat -- "$5"
EOF
cat >"$fixture/tools/nft" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$MOCK_STATE/nft.calls"
case "$*" in
    '-a list table inet runtime_monitor_restrict') cat "$MOCK_STATE/nft.description" ;;
    '-j -a list table inet runtime_monitor_restrict') cat "$MOCK_STATE/nft.json" ;;
    '-j list tables') printf '%s\n' '{"nftables":[{"metainfo":{}}]}' ;;
    '-f -') cat >"$MOCK_STATE/nft.batch" ;;
    'delete rule inet runtime_monitor_restrict output handle 17'|'delete table inet handle 1')
        printf '%s\n' "$*" >>"$MOCK_STATE/nft.mutations" ;;
    *) exit 90 ;;
esac
EOF
chmod +x -- "$MONITOR_DAEMON" "$fixture/tools/"*
export PATH="$fixture/tools:$PATH"

expect_status 0 help
grep -q 'start --background' "$fixture/out"
expect_status 2 unknown
expect_status 2 start --scope invalid
expect_status 2 start --pid 4294967296
expect_status 2 start --pid 0000
expect_status 2 start --object
expect_status 1 start --object "$fixture/absent"
expect_status 2 start --background --check-object
expect_status 0 start --scope all --object "$object" --pid 0042 --verbose --process-context --check-object
printf '%s\n' --scope all --object "$object" --pid 42 --verbose --process-context --check-object >"$fixture/expected"
cmp -- "$fixture/expected" "$fixture/daemon.args"
expect_status 0 start --scope all --log-dir "$fixture" --demo-root "$fixture"
printf '%s\n' --scope all --log-dir "$fixture" --demo-root "$fixture" >"$fixture/expected"
cmp -- "$fixture/expected" "$fixture/daemon.args"
expect_status 0 start --rules-dir "$root/rules"
printf '%s\n' --rules-dir "$root/rules" >"$fixture/expected"
cmp -- "$fixture/expected" "$fixture/daemon.args"
expect_status 1 start --log-dir "$fixture/missing"
config_file="$fixture/detector config.yaml"
printf '%s\n' 'detector: {}' >"$config_file"
expect_status 0 start --config "$config_file" --check-object
printf '%s\n' --config "$config_file" --check-object >"$fixture/expected"
cmp -- "$fixture/expected" "$fixture/daemon.args"
expect_status 1 start --config "$fixture/missing"
expect_status 2 start --config
expect_status 2 start --dashboard-port 8766
expect_status 2 start --dashboard --dashboard-port 0
expect_status 2 start --dashboard --check-object
expect_status 2 start --dashboard --log-dir "$fixture" --demo-root "$fixture"
expect_status 2 start --dashboard
if (( EUID != 0 )); then
    expect_status 1 start --dashboard --log-dir "$fixture"
    grep -q 'run dashboard startup with sudo' "$fixture/err"
fi
(
    exec {checkout_lock}<"$fixture/checkout"
    flock --nonblock "$checkout_lock"
    expect_status 1 start
    grep -q 'already running' "$fixture/err"
    expect_status 1 start --background
)
export MOCK_DAEMON_EXIT=27
expect_status 27 start
unset MOCK_DAEMON_EXIT

alert_id=0000000000000001:1
for action in quarantine release terminate; do
    expect_status 2 "$action" --alert "$alert_id"
    expect_status 0 "$action" --alert "$alert_id" --approve --log-dir "$fixture/with space"
    printf '%s\n' containment "$action" --log-dir "$fixture/with space" --alert "$alert_id" --approve >"$fixture/expected"
    cmp -- "$fixture/expected" "$fixture/daemon.args"
done
expect_status 2 containment status --alert "$alert_id" --approve
expect_status 0 containment status --alert "$alert_id" --log-dir "$fixture"
printf '%s\n' containment status --log-dir "$fixture" --alert "$alert_id" >"$fixture/expected"
cmp -- "$fixture/expected" "$fixture/daemon.args"

expect_status 0 events
cmp -- "$MONITOR_EVENTS_LOG" "$fixture/out"
printf '%s\n' '{"run_id":7,"event_id":8,"event_type":"NETWORK_CONNECT","timestamp_monotonic_ns":99,"phase":"attempt","outcome":"unknown","process":{"tgid":44,"comm":"curl"},"payload":{"address_family":"IPv6","destination_address":"2001:db8::1","destination_port":443,"connection_phase":"attempt","connection_outcome":"unknown"}}' >"$MONITOR_EVENTS_LOG"
expect_status 0 network --pid 44 --json
jq -e 'select(.pid == 44 and .destination_ip == "2001:db8::1" and .destination_port == 443 and .address_family == "IPv6" and .connection_outcome == "unknown")' "$fixture/out" >/dev/null
expect_status 0 network --pid 44
grep -q $'44\tcurl\tIPv6\t2001:db8::1\t443' "$fixture/out"
expect_status 0 network --pid 45 --json
[[ ! -s $fixture/out ]] || fail 'network PID filter returned a different process'
expect_status 0 network --pid 44 --destination 2001:0db8::1 --port 00443 --family IPv6 --json
jq -e '.destination_ip == "2001:db8::1"' "$fixture/out" >/dev/null
expect_status 0 network --family IPv4 --json
[[ ! -s $fixture/out ]] || fail 'network address-family filter returned a different family'
expect_status 2 network --port 65536
expect_status 2 network --pid invalid
expect_status 0 network restrict add --destination 192.0.2.1 --port 443 --protocol tcp
grep -q 'Plan only (no changes made)' "$fixture/out"
[[ ! -e $fixture/nft.calls ]] || fail 'restriction plan invoked nft'
expect_status 2 network restrict add --destination '192.0.2.1;flush ruleset'
expect_status 2 network restrict add --destination 192.0.2.256
expect_status 2 network restrict add --destination 2001:db8::1/129
expect_status 0 network restrict add --destination 2001:db8::1/64
grep -q 'ip6 daddr 2001:db8::/64' "$fixture/out"
expect_status 0 network restrict remove --handle 17
grep -q 'delete rule inet runtime_monitor_restrict output handle 17' "$fixture/out"
expect_status 2 network restrict remove --handle -5
if (( EUID != 0 )); then
    expect_status 1 network restrict remove --handle 17 --apply
fi
[[ ! -e $fixture/nft.calls ]] || fail 'unapproved control invoked nft'
printf '%s\n' 'table inet runtime_monitor_restrict { # handle 1' \
    '    comment "runtime-security-monitor"' '    # handle 17' '}' >"$fixture/nft.description"
cat >"$fixture/nft.json" <<'JSON'
{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"runtime_monitor_restrict","handle":1}},
 {"chain":{"family":"inet","table":"runtime_monitor_restrict","name":"output","type":"filter","hook":"output","prio":0,"policy":"accept"}},
 {"rule":{"family":"inet","table":"runtime_monitor_restrict","chain":"output","comment":"runtime-monitor-managed","handle":17}}]}
JSON
expect_status 0 network restrict list
grep -q '# handle 17' "$fixture/out"
sed -i 's/runtime-monitor-managed/foreign-rule/' "$fixture/nft.json"
expect_status 1 network restrict list
grep -q 'unexpected restriction table' "$fixture/err"

# Exercise approved operations only against the mock nft binary and fixture lock.
sed -e "s/(( EUID == 0 )) || die 'applying a restriction requires an administrator-run CLI'/true/" \
    -e 's|/run/runtime-monitor-network.lock|"$MOCK_STATE/network.lock"|' \
    "$cli" >"$fixture/checkout/bin/monitor-net-mock"
chmod +x -- "$fixture/checkout/bin/monitor-net-mock"
(
    cli=$fixture/checkout/bin/monitor-net-mock
    expect_status 0 network restrict add --destination 192.0.2.5 --port 443 --protocol tcp --apply
    grep -q '^create table inet runtime_monitor_restrict' "$fixture/nft.batch"
    grep -q 'daddr 192.0.2.5 tcp dport 443' "$fixture/nft.batch"
    expect_status 1 network restrict remove --handle 17 --apply
    [[ ! -e $fixture/nft.mutations ]] || fail 'modified an unexpected table'
    sed -i 's/foreign-rule/runtime-monitor-managed/' "$fixture/nft.json"
    expect_status 1 network restrict remove --handle 42 --apply
    grep -q 'no managed restriction' "$fixture/err"
    expect_status 0 network restrict remove --handle 17 --apply
    expect_status 0 network restrict clear --apply
    grep -Fxq 'delete rule inet runtime_monitor_restrict output handle 17' "$fixture/nft.mutations"
    grep -Fxq 'delete table inet handle 1' "$fixture/nft.mutations"
)
expect_status 0 network restrict clear
grep -q 'Planned removal only' "$fixture/out"
expect_status 0 alerts --follow
cmp -- "$MONITOR_ALERTS_LOG" "$fixture/out"
expect_status 0 events --file "$MONITOR_ALERTS_LOG"
cmp -- "$MONITOR_ALERTS_LOG" "$fixture/out"
expect_status 1 alerts --file "$fixture/missing"
grep -q 'cannot read JSONL log' "$fixture/err"

expect_status 3 status
grep -Fq -- "$MONITOR_EVENTS_LOG" "$fixture/out"
grep -Fq -- "$MONITOR_ALERTS_LOG" "$fixture/out"
expect_status 3 stop
[[ ! -e $fixture/stopped ]] || fail 'stop ran for a missing service'
expect_status 0 start --background --object "$object"
printf '%s\n' --object "$object" >"$fixture/expected"
cmp -- "$fixture/expected" "$fixture/daemon.args"
expect_status 0 status
grep -Fq '(active, PID 4242)' "$fixture/out"
expect_status 1 start --background

cp -- "$fixture/unit" "$fixture/valid-unit"
sed 's/^Transient=yes$/Transient=no/' "$fixture/valid-unit" >"$fixture/unit"
expect_status 1 stop
grep -q 'unrecognized service' "$fixture/err"
sed 's/^Description=.*/Description=foreign-service/' "$fixture/valid-unit" >"$fixture/unit"
expect_status 1 stop
[[ ! -e $fixture/stopped ]] || fail 'stop ran for a foreign service'
touch -- "$fixture/no-manager"
expect_status 1 stop
grep -q 'cannot query' "$fixture/err"
rm -- "$fixture/no-manager"
sed 's/^Type=exec$/Type=notify/' "$fixture/valid-unit" >"$fixture/unit"
expect_status 0 status
expect_status 0 stop
[[ $(wc -l <"$fixture/stopped") -eq 1 ]] || fail 'expected exactly one managed stop'
expect_status 3 status
mkdir -- "$fixture/custom log directory"
expect_status 0 start --background --log-dir "$fixture/custom log directory/"
expect_status 0 status --log-dir "$fixture/custom log directory"
grep -Fxq "Events log: $fixture/custom log directory/events.jsonl" "$fixture/out"
grep -Fxq "Alerts log: $fixture/custom log directory/alerts.jsonl" "$fixture/out"
expect_status 1 stop --log-dir "$fixture"
[[ -f $fixture/unit ]] || fail 'stop acted on a mismatching directory'
expect_status 0 stop --log-dir "$fixture/custom log directory"
expect_status 3 status
expect_status 2 sandbox run --demo checks --log-dir "$fixture"
expect_status 2 sandbox run --demo /tmp/unknown --approve
if (( EUID != 0 )); then
    expect_status 1 sandbox run --demo checks --log-dir "$fixture" --approve
fi
printf '%s\n' '{"status":"blocked"}' >"$fixture/sandbox.jsonl"
expect_status 0 sandbox status --log-dir "$fixture"
cmp -- "$fixture/sandbox.jsonl" "$fixture/out"
printf 'Monitor CLI fixtures passed.\n'
