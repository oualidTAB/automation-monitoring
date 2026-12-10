import hashlib
import hmac
import logging
import os
import platform
import secrets
import socket
import time
from datetime import datetime, timezone

import psutil
import requests

SERVER_URL = os.environ.get("MONITOR_SERVER_URL", "https://192.168.50.59:8080/api/monitor")
API_TOKEN = os.environ.get("MONITOR_API_TOKEN", "supercooletoken")
INTERVAL_SECONDS = int(os.environ.get("MONITOR_INTERVAL", "30"))
CA_CERT = os.environ.get("MONITOR_CA_CERT", os.path.join(os.path.dirname(__file__), "server.crt"))
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger("linux-agent")


def collect_data():
    """Verzamelt CPU-, geheugen-, schijf-, netwerk- en procesinformatie."""
    memory = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    network = psutil.net_io_counters()
    uptime_seconds = max(0, int(time.time() - psutil.boot_time()))
    hours, remainder = divmod(uptime_seconds, 3600)
    days, hours = divmod(hours, 24)
    return {
        "hostname": socket.gethostname(), "os": f"{platform.system()} {platform.release()}",
        "cpu_percent": psutil.cpu_percent(interval=1), "cpu_count": psutil.cpu_count(logical=True),
        "memory_percent": memory.percent, "memory_total_mb": round(memory.total / 1048576, 2),
        "memory_used_mb": round(memory.used / 1048576, 2), "disk_percent": disk.percent,
        "disk_total_gb": round(disk.total / 1073741824, 2), "disk_used_gb": round(disk.used / 1073741824, 2),
        "disk_free_gb": round(disk.free / 1073741824, 2), "network_sent_mb": round(network.bytes_sent / 1048576, 2),
        "network_received_mb": round(network.bytes_recv / 1048576, 2), "process_count": len(psutil.pids()),
        "uptime": f"{days}d {hours}u {remainder // 60}m", "timestamp": datetime.now(timezone.utc).isoformat()
    }


def signed_headers(body):
    """Maakt de token-, tijdstempel-, nonce- en HMAC-headers voor een request."""
    timestamp = str(int(time.time()))
    nonce = secrets.token_hex(16)
    message = timestamp.encode() + b"." + nonce.encode() + b"." + body
    signature = hmac.new(API_TOKEN.encode(), message, hashlib.sha256).hexdigest()
    return {"Content-Type": "application/json", "X-Monitor-Token": API_TOKEN,
            "X-Monitor-Timestamp": timestamp, "X-Monitor-Nonce": nonce, "X-Monitor-Signature": signature}


def main():
    """Verstuurt periodiek ondertekende metingen via HTTPS."""
    logger.info("Linux-agent gestart; server=%s", SERVER_URL)
    while True:
        try:
            import json
            body = json.dumps(collect_data(), separators=(",", ":")).encode()
            response = requests.post(SERVER_URL, data=body, headers=signed_headers(body), timeout=15, verify=CA_CERT)
            response.raise_for_status()
            logger.info("Meting verzonden: %s", response.status_code)
        except Exception:
            logger.exception("Meting verzenden mislukt")
        time.sleep(INTERVAL_SECONDS)


if __name__ == "__main__":
    main()
