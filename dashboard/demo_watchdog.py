"""Own one ordinary-user academic workload and bound its lifetime across a stop."""

from contextlib import suppress
import os
import select
import signal
import subprocess
import sys


def run(path):
    if os.geteuid() == 0 or path != f"/run/runtime-monitor-academic-{os.geteuid()}/staged":
        return 2
    # The watchdog is outside the monitor service and holds an independent pidfd.
    with subprocess.Popen([path, "combined"], env={}, start_new_session=True) as child:
        with suppress(ProcessLookupError):
            fd = os.pidfd_open(child.pid)
            try:
                done = select.poll()
                done.register(fd, select.POLLIN)
                try:
                    if done.poll(175_000):
                        return child.wait()
                    print("Academic workload reached its lifetime limit.", file=sys.stderr)
                except KeyboardInterrupt:
                    pass
                finally:
                    if child.poll() is None:
                        with suppress(ProcessLookupError):
                            signal.pidfd_send_signal(fd, signal.SIGTERM)
                            signal.pidfd_send_signal(fd, signal.SIGCONT)
                        if not done.poll(2_000):
                            with suppress(ProcessLookupError):
                                signal.pidfd_send_signal(fd, signal.SIGKILL)
            finally:
                os.close(fd)
        return child.wait()


if __name__ == "__main__":
    def interrupted(_number, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGHUP, interrupted)
    status = run(sys.argv[1]) if len(sys.argv) == 2 else 2
    sys.exit(128 - status if status < 0 else status)
