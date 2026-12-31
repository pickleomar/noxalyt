"""Optional batch-wide measurements. Never persist server labels or request bodies."""

from contextlib import contextmanager
from http.client import HTTPConnection, HTTPException
import math
import threading
import time

COUNTERS = {
    "request_queue_time_seconds_sum", "request_prefill_time_seconds_sum",
    "request_decode_time_seconds_sum", "request_inference_time_seconds_sum",
    "time_to_first_token_seconds_sum", "num_preemptions_total",
    "prompt_tokens_total", "generation_tokens_total", "prompt_tokens_cached_total",
    "prefix_cache_hits_total", "prefix_cache_queries_total",
    "iteration_tokens_total_count", "iteration_tokens_total_sum",
}
GAUGES = {"num_requests_running", "num_requests_waiting", "kv_cache_usage_perc"}


def parse_metrics(body):
    values = {}
    for line in body.splitlines():
        if not line.startswith("vllm:"):
            continue
        name = line[5:].split("{", 1)[0].split()[0]
        if name in COUNTERS or name in GAUGES:
            number = float(line.rsplit(None, 1)[1])
            if math.isfinite(number):
                values[name] = values.get(name, 0) + number
    return values


def scrape(port):
    if port is None:
        return {}
    conn = HTTPConnection("127.0.0.1", port, timeout=.5)
    try:
        conn.request("GET", "/metrics")
        response = conn.getresponse()
        if response.status == 200:
            return parse_metrics(response.read(2_000_000).decode())
    except (OSError, HTTPException, ValueError, IndexError):
        pass
    finally:
        conn.close()
    return {}


def gpu():
    try:
        import pynvml as nv
    except ImportError:
        return None
    try:
        nv.nvmlInit()
    except nv.NVMLError:
        return None

    def sample():
        try:
            device = nv.nvmlDeviceGetHandleByIndex(0)
        except nv.NVMLError:
            return {}
        result = {}
        for name, get in (
            ("used_mib", lambda: nv.nvmlDeviceGetMemoryInfo(device).used / 2**20),
            ("utilization_pct", lambda: nv.nvmlDeviceGetUtilizationRates(device).gpu),
            ("temperature_c", lambda: nv.nvmlDeviceGetTemperature(device, 0)),
            ("power_w", lambda: nv.nvmlDeviceGetPowerUsage(device) / 1000),
        ):
            try:
                result[name] = get()
            except nv.NVMLError:
                continue
        return result
    return sample, nv.nvmlShutdown


@contextmanager
def measure_batch(port=None):
    stop = threading.Event()
    device = gpu()
    sample, close = device or (dict, lambda: None)
    initial = scrape(port)
    baseline = sample()
    peaks = {}
    server = {}

    def collect(values, target):
        for name, value in values.items():
            target[name] = max(target.get(name, value), value)

    def monitor():
        while not stop.wait(.2):
            collect(sample(), peaks)
            collect({k: v for k, v in scrape(port).items() if k in GAUGES}, server)

    report = {"gpu0_before": baseline, "gpu0_sampled_peak": peaks, "server_sampled_peak": server}
    worker = threading.Thread(target=monitor, daemon=True)
    worker.start()
    start = time.monotonic()
    try:
        yield report
    finally:
        report["wall_s"] = time.monotonic() - start
        stop.set()
        worker.join()
        collect(sample(), peaks)
        close()
        after = scrape(port)
        report["server_delta"] = {k: after[k] - initial[k] for k in COUNTERS & initial.keys() & after.keys()
                                  if after[k] >= initial[k]}
