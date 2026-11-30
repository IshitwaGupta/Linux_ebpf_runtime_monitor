"""Validate opt-in tracker output against bounded live-smoke telemetry."""

import shlex
import sys
from pathlib import Path


def require(condition, message):
    if not condition:
        raise ValueError(message)


def records(lines):
    for line in lines:
        kind, *tokens = shlex.split(line)
        yield kind, dict(token.split("=", 1) for token in tokens)


def check(directory, scope):
    events = list(records((directory / f"{scope}.events").read_text().splitlines()))
    status = (directory / f"{scope}.status").read_text().splitlines()
    contexts = [fields for _, fields in records(line for line in status if line.startswith("Tracker "))]
    pid = (directory / f"{scope}.pid").read_text().strip()
    require(events and len(contexts) == len(events), "expected one history context per displayed event")

    last_id = 0
    generation = int(events[0][1]["start_ns"])
    require(generation > 0, "expected a nonzero workload start time")
    for (kind, event), context in zip(events, contexts):
        event_id = int(context["id"])
        require(event_id > last_id, "history IDs must increase in arrival order")
        last_id = event_id
        require(context["type"] == kind and context["time_ns"] == event["time_ns"],
                "history context did not match the event type and timestamp")
        require(context["pid"] == event["pid"] == pid and
                int(context["start_ns"]) == int(event["start_ns"]) == generation,
                "tracker and wire records did not share the workload PID and start time")
        require(context["status"] == "tracked", f"unexpected tracker status for {kind}")

    exits = [context for context in contexts if context["type"] == "PROCESS_EXIT"]
    require(exits and exits[-1]["lifecycle"] == "leader-exited", "missing tracker leader-exit transition")
    if scope == "process":
        edges = [
            (event, context)
            for (kind, event), context in zip(events, contexts)
            if kind == "PROCESS_FORK" and event.get("child_ppid") == pid
        ]
        require(edges, "missing real-parent fork record")
        for event, child in edges:
            require(child.get("child_status") == "tracked" and
                    child.get("child_pid") == event["child_pid"] and
                    child["child_pid"] != pid and
                    int(child["child_start_ns"]) == int(event["child_start_ns"]) > generation and
                    child.get("child_parent_pid") == pid and
                    int(child["child_parent_start_ns"]) == generation,
                    "missing stable tracker ancestry for forked child")
        require(any(context["type"] == "PROCESS_EXEC" and context.get("image") == "/usr/bin/true"
                    and context["lifecycle"] == "active" for context in contexts),
                "successful exec did not set the tracker image")
        require(exits[-1].get("image") == "/usr/bin/true",
                "leader-exit context did not retain the successful exec image")

    print(f"{scope} tracker assertions passed ({len(contexts)} retained history contexts).")


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[2] not in {"process", "all"}:
        sys.exit(f"Usage: {sys.argv[0]} EVIDENCE_DIRECTORY process|all")
    try:
        check(Path(sys.argv[1]), sys.argv[2])
    except (ValueError, KeyError, OSError) as error:
        sys.exit(f"{sys.argv[2]} tracker assertion failed: {error}")
