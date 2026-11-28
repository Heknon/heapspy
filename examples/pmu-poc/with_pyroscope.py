"""Run workload.py with Pyroscope's Python SDK (pyroscope-io) configured."""
import os
import runpy
import sys

import pyroscope

pyroscope.configure(
    application_name="pmu-poc",
    server_address=os.environ.get("PYROSCOPE_URL", "http://localhost:4040"),
    sample_rate=int(os.environ.get("PYROSCOPE_RATE", "100")),
)
sys.argv = ["workload.py"] + sys.argv[1:]
runpy.run_path(os.path.join(os.path.dirname(__file__), "workload.py"), run_name="__main__")
