"""Exercise the built MASQUE service and echo client in separate Linux processes."""

import argparse
import contextlib
import queue
import re
import socket
import subprocess
import tempfile
import threading
from pathlib import Path


def certificates(directory):
    def openssl(*args):
        subprocess.run(
            ["openssl", *args], check=True, cwd=directory,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )

    new_key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    openssl(
        "req", "-x509", *new_key, "-subj", "/CN=localhost", "-days", "1",
        "-addext", "subjectAltName=DNS:localhost", "-addext", "basicConstraints=CA:FALSE",
        "-keyout", "server.key", "-out", "server.pem",
    )
    openssl(
        "req", "-x509", *new_key, "-subj", "/CN=Test client CA", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
        "-keyout", "ca.key", "-out", "ca.pem",
    )
    openssl(
        "req", *new_key, "-subj", "/CN=Test client",
        "-keyout", "client.key", "-out", "client.csr",
    )
    (directory / "client.ext").write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")
    openssl(
        "x509", "-req", "-in", "client.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-days", "1", "-extfile", "client.ext", "-out", "client.pem",
    )


def run_echo(sock):
    while True:
        try:
            data, peer = sock.recvfrom(65535)
            sock.sendto(data, peer)
        except OSError:
            return


@contextlib.contextmanager
def running_proxy(command, directory):
    with subprocess.Popen(
        command, cwd=directory, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    ) as process:
        ready = queue.Queue()
        output = []

        def collect_output():
            for line in process.stdout:
                output.append(line)
                match = re.search(r"listen=([^\s:]+):(\d+)", line)
                if match:
                    ready.put(int(match[2]))
            ready.put(None)

        threading.Thread(target=collect_output, daemon=True).start()
        try:
            try:
                port = ready.get(timeout=10)
            except queue.Empty as error:
                raise RuntimeError("proxy did not report readiness\n" + "".join(output)) from error
            if port is None:
                raise RuntimeError("proxy failed to start\n" + "".join(output))
            yield port
            process.terminate()
            if process.wait(timeout=5) != 0:
                raise RuntimeError("proxy failed to shut down cleanly\n" + "".join(output))
        finally:
            if process.poll() is None:
                process.kill()


def run(proxy, client, directory):
    certificates(directory)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as echo, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM,
    ) as denied:
        echo.bind(("127.0.0.1", 0))
        denied.bind(("127.0.0.1", 0))
        threading.Thread(target=run_echo, args=(echo,), daemon=True).start()
        target = echo.getsockname()[1]

        base = [proxy, "--cert", "server.pem", "--key", "server.key",
                "--allow", f"127.0.0.1:{target}"]
        unsecured = subprocess.run(
            [*base, "--listen", "0.0.0.0:0"], cwd=directory,
            capture_output=True, text=True, timeout=5,
        )
        if unsecured.returncode == 0 or "requires --client-ca" not in unsecured.stderr:
            raise RuntimeError(f"expected insecure listener rejection: {unsecured.stderr}")

        pacing = ["--datagram-bytes-per-second", "64500000", "--datagram-burst-bytes", "33024",
                  "--datagram-receive-queue", "64"]
        for mode, flags in (
            ("QUIC DATAGRAM", ["--listen", "127.0.0.1:0", "--quic-recv-buffer-bytes",
                               "1048576", "--quic-datagram-buffer-bytes", "262144", *pacing]),
            ("capsule fallback", ["--listen", "127.0.0.1:0", "--capsules-only"]),
            ("mTLS", ["--listen", "0.0.0.0:0", "--client-ca", "ca.pem"]),
        ):
            with running_proxy([*base, *flags], directory) as port:
                command = [
                    client, "--proxy", f"127.0.0.1:{port}", "--authority", f"localhost:{port}",
                    "--ca", "server.pem", "--target-host", "127.0.0.1",
                ]
                if mode == "QUIC DATAGRAM":
                    command.extend(["--quic-recv-buffer-bytes", "1048576", *pacing])
                if mode == "mTLS":
                    missing = subprocess.run(
                        [*command, "--target-port", str(target)], cwd=directory,
                        capture_output=True, text=True, timeout=12,
                    )
                    if missing.returncode == 0 or "certificate" not in missing.stderr.lower():
                        raise RuntimeError(f"expected client certificate rejection: {missing.stderr}")
                    command.extend(["--client-cert", "client.pem", "--client-key", "client.key"])

                reply = subprocess.run(
                    [*command, "--target-port", str(target)], cwd=directory,
                    check=True, capture_output=True, text=True, timeout=12,
                )
                if "Received UDP echo: hello" not in reply.stdout:
                    raise RuntimeError(reply.stdout)
                rejected = subprocess.run(
                    [*command, "--target-port", str(denied.getsockname()[1])], cwd=directory,
                    capture_output=True, text=True, timeout=12,
                )
                if rejected.returncode == 0 or "403" not in rejected.stderr:
                    raise RuntimeError(f"expected destination denial: {rejected.stderr}")
                print(f"{mode}: UDP echo, destination denial, and SIGTERM shutdown passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proxy", type=Path)
    parser.add_argument("echo_client", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="masque-smoke-") as directory:
        run(args.proxy.resolve(), args.echo_client.resolve(), Path(directory))


if __name__ == "__main__":
    main()
