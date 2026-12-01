# Legacy fixed-profile regression

Use the [final demo guide](DEMO_GUIDE.md) for the normal YAML detector, unified dashboard, correlation, and approved controls. This page preserves the older deterministic three-alert fixture.

The profile is opt-in. It matches exactly a successful image replacement for `exec-fixture`, an open attempt for `file-fixture`, and an IPv4 connect attempt to `127.0.0.1:4444`. The two paths are resolved under the selected demo directory. Each finding is labeled `LOW` with a fixed demo score. This profile is isolated from the general YAML rules unless `--rules-dir` is also passed, so the existing three-alert regression remains deterministic. The daemon's normal path loads YAML rules and evaluates events live.

Run these commands from the repository root on the Ubuntu laptop. The live steps need approval and BPF privileges. Port 4444 must be free on IPv4 loopback. The daemon captures system-wide records in all-event scope, so keep the logs in the private demo directory.

```bash
make test
bin/monitor start --check-object --scope all

demo=$(mktemp -d /tmp/monitor-demo.XXXXXX)
bash tests/integration_tests/prototype_demo.sh prepare "$demo"
sudo -v
sudo install -d -m 0700 "$demo/logs"
sudo bin/monitor start --background --scope all --log-dir "$demo/logs" --demo-root "$demo"
sudo bin/monitor status
```

Wait for `Collecting scope=all` in the service journal before generating the fixtures. The start and status commands print the unit name. Use `sudo journalctl --unit UNIT_NAME --no-pager -n 30` to check startup.

```bash
bash tests/integration_tests/prototype_demo.sh run "$demo"
sudo bin/monitor alerts --file "$demo/logs/alerts.jsonl"
sudo bin/monitor stop
sudo python3 tests/integration_tests/check_prototype_demo.py "$demo/logs"
```

The verifier expects `DEMO_EXEC`, `DEMO_FILE`, and `DEMO_CONNECT`, and joins each alert to its persisted event by run ID and event ID. File and connect alerts report attempts with unknown outcome. The workload reads a synthetic file and connects to a listener it bound locally. It exits with an error if the port is already in use.

For foreground operation, omit `--background`, run the fixture from another terminal using the same directory, and stop with Ctrl+C. `--log-dir` enables JSONL without the demo profile. The directory must exist, be owner-only, and belong to the daemon's effective user. The active event stream rotates at 16 MiB. Alerts have a separate 16 MiB cap and manual retention. [Logging policy](logging.md#rotation-and-retention)

The [final verification report](TEST_RESULTS.md) records current regression and native YAML results. Network syscall outcomes remain unknown because the existing hook observes syscall entry only.
