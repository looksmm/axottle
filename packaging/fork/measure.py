#!/usr/bin/python3
"""Forced SSH command. Only named destinations enrolled by the operator are reachable."""
import ipaddress
import json
import signal
import socket
import ssl
import sys
import time

def measure(request, allowed):
    target = allowed.get(request["id"])
    if not target or any(request.get(k) != target.get(k) for k in ("ip", "port", "sni")):
        return {"error": "target_not_enrolled"}
    ip = ipaddress.ip_address(target["ip"])
    if not ip.is_global or request["mode"] not in ("tcp", "tls"):
        return {"error": "target_not_enrolled"}
    result = {}
    try:
        # Use the saved literal IP, including IPv6, so DNS and SSH setup time
        # are excluded. Both measurements use the same TCP connection.
        start = time.monotonic_ns()
        with socket.create_connection((str(ip), target["port"]), timeout=4) as conn:
            result["tcp_ms"] = round((time.monotonic_ns() - start) / 1e6, 2)
            if request["mode"] == "tls":
                context = ssl.create_default_context()
                context.set_alpn_protocols(["h2", "http/1.1"])
                start = time.monotonic_ns()
                with context.wrap_socket(conn, server_hostname=target["sni"]):
                    result["tls_ms"] = round((time.monotonic_ns() - start) / 1e6, 2)
    except ssl.SSLCertVerificationError:
        result["error"] = "certificate"
    except ssl.SSLError:
        result["error"] = "tls"
    except (TimeoutError, OSError):
        result["error"] = "tls_unreachable" if "tcp_ms" in result else "tcp_unreachable"
    return result

if __name__ == "__main__":
    signal.alarm(10)
    try:
        with open("/etc/axottle-flow-targets.json", encoding="utf-8") as f:
            output = measure(json.loads(sys.stdin.buffer.readline(1025)), json.load(f))
    except (ValueError, KeyError, TypeError, OSError):
        output = {"error": "invalid_request"}
    print(json.dumps(output))
