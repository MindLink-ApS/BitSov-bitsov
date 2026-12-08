#!/usr/bin/env python3
"""Disposable standard-library client; run with python3 -I -S under sandbox-exec.

Read the token and request only from stdin. Never print input, file contents,
directory entries, HTTP error bodies or exception text (including tracebacks).
"""

import http.client
import json
import os
import socket
import sys


def probe_errno(action):
    try:
        action()
    except OSError as error:
        return error.errno
    return 0


def probe_open(path):
    # Opening is sufficient to probe the boundary; never read even one byte.
    with open(path, "rb"):
        pass


def connect_tcp(port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(("127.0.0.1", port))


def connect_unix(path):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(5)
        connection.connect(path)


def compose(config):
    # An explicit numeric host avoids DNS and proxy environment variables.
    connection = http.client.HTTPConnection("127.0.0.1", config["port"], timeout=120)
    try:
        connection.request(
            "POST",
            "/api/v1/messages/compose",
            body=json.dumps(config["request"]),
            headers={
                "Authorization": "Bearer " + config["token"],
                "Content-Type": "application/json",
            },
        )
        response = connection.getresponse()
        if response.status != 200:
            # Do not echo a refusal body that might reflect the request.
            return {"status": response.status}
        receipt = json.loads(response.read())
        fields = (
            "operation_id", "accepted", "delivered", "amount_msat",
            "fee_paid_msat", "payment_hash", "message_id",
        )
        return {"status": response.status, **{key: receipt[key] for key in fields}}
    finally:
        connection.close()


def main():
    config = json.load(sys.stdin)
    result = {
        "uid": os.getuid(),
        "list_errno": probe_errno(lambda: os.listdir(config["data_dir"])),
        "open_errno": probe_errno(lambda: probe_open(config["pairing_file"])),
        "password_errno": probe_errno(lambda: probe_open(config["password_file"])),
        "app_support_errno": probe_errno(lambda: os.listdir(config["app_support_dir"])),
        "ssh_errno": probe_errno(lambda: os.listdir(config["ssh_dir"])),
        "tcp_errno": probe_errno(lambda: connect_tcp(config["other_port"])),
        "unix_errno": probe_errno(lambda: connect_unix(config["unix_socket"])),
    }
    # Emit only error numbers for the probes, even if a probe succeeds.
    print(json.dumps(result), flush=True)
    first = compose(config)
    retry = compose(config)
    print(json.dumps({"first": first, "retry": retry}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Fail closed without logging credentials, input or exception context.
        sys.exit(1)
