"""Test the Windows fallback on loopback without installing a root certificate."""
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading


def check_tls(context):
    names = []
    context.set_servername_callback(lambda _, name, ctx: names.append(name))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.settimeout(60)
        listener.listen()
        received = []

        def serve():
            # First handshake must reject our untrusted certificate. The
            # second must work only with the explicit WSUS exception.
            for strict in (True, False):
                with listener.accept()[0] as raw:
                    raw.settimeout(15)
                    try:
                        with context.wrap_socket(raw, server_side=True) as tls:
                            payload = tls.recv(8)
                            if payload:
                                received.append((strict, payload))
                            if not strict:
                                tls.sendall(b"pong")
                    except OSError:
                        if not strict:
                            raise

        worker = threading.Thread(target=serve, daemon=True)
        worker.start()
        subprocess.run(
            ["cargo", "test", "--offline", "--locked", "--bin", "x2shell-check",
             "pinned_tls_loopback", "--", "--ignored", "--nocapture"],
            env=dict(os.environ, NEMES_PINNED_TLS_TEST_PORT=str(listener.getsockname()[1])),
            timeout=90,
            check=True,
        )
        worker.join(15)
        if (worker.is_alive() or received != [(False, b"ping")]
                or names != ["updates.example.test"] * 2):
            raise RuntimeError("Unexpected TLS handshake, SNI or application data")
        print("PASS pinned TLS, SNI, default rejection and explicit WSUS exception")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        cert = str(Path(folder) / "server.pem")
        key = str(Path(folder) / "key.pem")
        openssl = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"
        subprocess.run(
            [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", key, "-out", cert, "-subj", "/CN=updates.example.test",
             "-addext", "subjectAltName=DNS:updates.example.test",
             "-addext", "basicConstraints=critical,CA:FALSE",
             "-addext", "extendedKeyUsage=serverAuth", "-days", "1"],
            check=True, timeout=30,
        )
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert, key)
        check_tls(server)
