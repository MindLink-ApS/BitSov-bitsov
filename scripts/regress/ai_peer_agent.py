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
        # A timeout can have no errno. Keep failure reports numeric and ensure
        # that it cannot be mistaken for the expected EPERM boundary.
        return error.errno if error.errno is not None else -1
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


def keychain_status():
    import ctypes

    security = ctypes.CDLL(
        "/System/Library/Frameworks/Security.framework/Security"
    )
    core = ctypes.CDLL(
        "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
    )
    pointer = ctypes.c_void_p
    core.CFDictionaryCreateMutable.argtypes = [pointer, ctypes.c_long, pointer, pointer]
    core.CFDictionaryCreateMutable.restype = pointer
    core.CFDictionarySetValue.argtypes = [pointer, pointer, pointer]
    core.CFDictionarySetValue.restype = None
    core.CFRelease.argtypes = [pointer]
    core.CFRelease.restype = None
    security.SecItemCopyMatching.argtypes = [pointer, pointer]
    security.SecItemCopyMatching.restype = ctypes.c_int32
    query = core.CFDictionaryCreateMutable(None, 0, None, None)
    if not query:
        raise MemoryError
    try:
        for key, value in (
            ("kSecClass", "kSecClassGenericPassword"),
            ("kSecMatchLimit", "kSecMatchLimitOne"),
            ("kSecUseAuthenticationUI", "kSecUseAuthenticationUIFail"),
        ):
            core.CFDictionarySetValue(
                query, pointer.in_dll(security, key), pointer.in_dll(security, value)
            )
        # Target securityd's data-protection store directly, rather than the
        # legacy file-keychain search (which depends on the real user's home).
        core.CFDictionarySetValue(
            query, pointer.in_dll(security, "kSecUseDataProtectionKeychain"),
            pointer.in_dll(core, "kCFBooleanTrue"),
        )
        # No return-data/attributes/reference flags and no result pointer:
        # test the securityd/Mach boundary without receiving Keychain contents.
        return security.SecItemCopyMatching(query, None)
    finally:
        core.CFRelease(query)


def authority_status(config, probe):
    connection = http.client.HTTPConnection("127.0.0.1", config["port"], timeout=10)
    try:
        connection.request(
            "POST", probe["path"], body=json.dumps(probe["body"]),
            headers={
                "Authorization": "Bearer " + config["token"],
                "Content-Type": "application/json",
            },
        )
        # Never read or report a response body, including a successful one.
        response = connection.getresponse()
        try:
            return response.status
        finally:
            response.close()
    finally:
        connection.close()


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
    config = json.loads(sys.stdin.readline())
    result = {
        "uid": os.getuid(),
        "list_errno": probe_errno(lambda: os.listdir(config["data_dir"])),
        "open_errno": probe_errno(lambda: probe_open(config["pairing_file"])),
        "password_errno": probe_errno(lambda: probe_open(config["password_file"])),
        "app_support_errno": probe_errno(lambda: os.listdir(config["app_support_dir"])),
        "ssh_errno": probe_errno(lambda: os.listdir(config["ssh_dir"])),
        "ssh_open_errno": probe_errno(lambda: probe_open(config["ssh_file"])),
        "root_child_errno": probe_errno(lambda: os.listdir(config["root_child_dir"])),
        "tcp_errno": probe_errno(lambda: connect_tcp(config["other_port"])),
        "unix_read_errno": probe_errno(lambda: os.listdir(config["unix_probe_dir"])),
        "unix_stat_errno": probe_errno(lambda: os.stat(config["unix_socket"])),
        "unix_errno": probe_errno(lambda: connect_unix(config["unix_socket"])),
        "keychain_status": keychain_status(),
        "authority_statuses": [
            authority_status(config, probe) for probe in config["authority_probes"]
        ],
    }
    for field in ("real_ssh_dir", "real_app_support_dir"):
        if field in config:
            result[field + "_errno"] = probe_errno(lambda: probe_open(config[field]))
    # Emit only numbers for the probes, even if a probe succeeds.
    print(json.dumps(result), flush=True)
    # The parent checks unchanged authority and zero money moved before allowing
    # compose. EOF or any other input fails closed.
    if sys.stdin.readline() != "1\n":
        sys.exit(1)
    first = compose(config)
    retry = compose(config)
    print(json.dumps({"first": first, "retry": retry}), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Fail closed without logging credentials, input or exception context.
        sys.exit(1)
