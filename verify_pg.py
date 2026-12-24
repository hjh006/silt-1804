"""Run the HTTP acceptance suite against disposable, loopback-only processes."""

import argparse
import contextlib
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def ephemeral_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def main():
    if not __debug__:
        raise SystemExit("Use normal Python without -O")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pg-bin", type=Path, required=True)
    parser.add_argument("--valkey-bin", type=Path)
    args = parser.parse_args()
    pg_bin = args.pg_bin.resolve(strict=True)
    if subprocess.check_output([pg_bin / "postgres", "--version"]).split()[2].split(b".")[0] != b"16":
        raise SystemExit("Use PostgreSQL 16")
    os.umask(0o077)
    env = {k: os.environ[k] for k in ("PATH", "PYTHONPATH") if k in os.environ}
    env.update(LANG="C.UTF-8", PYTHONUTF8="1", TZ="UTC")
    with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as cleanup:
        d = Path(temp)
        pg = d / "data"
        from bootstrap import setup

        for name in ("dbsecret", "cachesecret", "owner", "state", "material"):
            (d / name).mkdir()
        setup(d, os.getuid())
        password = d / "dbsecret/password"
        owner = d / "owner/password"
        port = ephemeral_port()

        def run(exe, *cmd):
            status = subprocess.run(
                [pg_bin / exe, *cmd],
                check=False,
                env=env,
                cwd=d,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=50,
            )
            if status.returncode:
                raise SystemExit(
                    f"{exe} failed ({status.returncode}); use a non-root account and a writable temporary directory"
                )

        run(
            "initdb",
            "-U",
            "silt_owner",
            "--auth-local=reject",
            "--auth-host=scram-sha-256",
            "--pwfile",
            owner,
            "-E",
            "UTF8",
            "--no-locale",
            "-D",
            pg,
        )
        opts = (
            f"-c unix_socket_directories='' -c listen_addresses=127.0.0.1 -p {port} "
            "-c log_statement=none -c log_min_error_statement=panic"
        )
        run("pg_ctl", "-D", pg, "-o", opts, "-l", d / "server.log", "-w", "start")
        cleanup.callback(run, "pg_ctl", "-D", pg, "-m", "fast", "-w", "stop")
        from migrate import prepare

        def migrate():
            prepare(
                host="127.0.0.1", port=port, database="postgres", owner_file=owner, app_file=password
            )

        migrate()
        from shield.storage import Store

        owner_options = {
            "user": "silt_owner",
            "database": "postgres",
            "host": "127.0.0.1",
            "port": port,
            "password": owner.read_text().strip(),
        }
        try:
            rejected = Store(d / "owner-check", pg=owner_options)
        except RuntimeError as exc:
            assert str(exc) == "Application database role is overprivileged"
        else:
            rejected.close()
            raise AssertionError("owner role was accepted by the application")
        print("PASS database owner rejected at application startup", flush=True)
        env.update(SILT_TEST_PWFILE=str(password), SILT_TEST_PORT=str(port))
        if args.valkey_bin:
            cache_pass = d / "cachesecret/password"
            config = d / "valkey.conf"
            cache_port = ephemeral_port()
            config.write_text(
                f'bind 127.0.0.1\nprotected-mode yes\nport {cache_port}\nsave ""\n'
                f"appendonly no\nrequirepass {cache_pass.read_text()}\n"
            )

            def start_cache():
                server = subprocess.Popen(
                    [args.valkey_bin.resolve(strict=True), config],
                    cwd=d,
                    env=env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                cleanup.callback(server.wait, timeout=10)
                cleanup.callback(server.terminate)
                for _ in range(150):
                    if server.poll() is not None:
                        raise SystemExit("Valkey failed to start")
                    with socket.socket() as probe:
                        if probe.connect_ex(("127.0.0.1", cache_port)) == 0:
                            break
                    time.sleep(0.02)
                else:
                    raise SystemExit("Valkey not ready")
                return server

            server = start_cache()
            env.update(
                SILT_TEST_CACHE_PASSWORD_FILE=str(cache_pass), SILT_TEST_CACHE_PORT=str(cache_port)
            )
        result = subprocess.run(
            [sys.executable, "-B", "verify.py", "--pg"],
            check=False,
            env=env,
            cwd=Path(__file__).resolve().parent,
            timeout=180,
        )
        if result.returncode == 0 and args.valkey_bin:
            from shield.postgres import Postgres
            from tests.restart import check

            with contextlib.closing(Postgres(**owner_options)) as initial:
                initial.command("CREATE DATABASE privacy")

            def prepare_app():
                prepare(
                    host="127.0.0.1", port=port, database="privacy", owner_file=owner, app_file=password
                )

            prepare_app()

            def restart():
                server.terminate()
                server.wait(timeout=10)
                run("pg_ctl", "-D", pg, "-m", "fast", "-w", "stop")
                setup(d, os.getuid())
                run("pg_ctl", "-D", pg, "-o", opts, "-l", d / "server.log", "-w", "start")
                start_cache()
                prepare_app()

            check(d, port, cache_port, restart)
        return result.returncode


if __name__ == "__main__":
    sys.exit(main())
