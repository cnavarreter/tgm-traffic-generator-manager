"""Background jobs: run a command, stream its output to a log file.

The portal shows the log live by polling read_log() with an offset.
"""
import os
import subprocess
import threading
import time

from . import config, db

_lock = threading.Lock()
# Generator jobs (check/deploy) share a pool so "Deploy all" does not open 50 SSH sessions at once.
_generator_slots = threading.BoundedSemaphore(config.MAX_PARALLEL_GENERATOR_JOBS)


class JobBusy(Exception):
    """A job of the same kind is already queued or running."""

    def __init__(self, job_id: int):
        super().__init__(f"job {job_id} is already running")
        self.job_id = job_id


def start(kind: str, title: str, cmd: list[str], username: str | None, on_success=None,
          on_finish=None, env: dict | None = None, pooled: bool = False, stdin_data: str | None = None) -> int:
    """Start cmd in the background; only one job per kind at a time.

    on_success() runs after a zero exit code; on_finish(job_id, state) always runs last.
    pooled jobs wait for a free generator slot before starting.
    stdin_data is written to the command's standard input (e.g. a test spec too long for argv).
    """
    with _lock:
        with db.session() as conn:
            busy = conn.execute(
                "SELECT id FROM jobs WHERE kind=? AND state IN ('queued', 'running')", (kind,)
            ).fetchone()
            if busy:
                raise JobBusy(busy["id"])
            cur = conn.execute(
                "INSERT INTO jobs(kind, title, state, username, created, log_path) "
                "VALUES (?, ?, 'queued', ?, ?, '')",
                (kind, title, username, time.time()),
            )
            job_id = cur.lastrowid
            log_path = config.JOB_LOG_DIR / f"{job_id}.log"
            conn.execute("UPDATE jobs SET log_path=? WHERE id=?", (str(log_path), job_id))

    full_env = {**os.environ, **(env or {})}
    thread = threading.Thread(
        target=_run, args=(job_id, cmd, log_path, on_success, on_finish, full_env, pooled, stdin_data), daemon=True
    )
    thread.start()
    return job_id


def _run(job_id, cmd, log_path, on_success, on_finish, env, pooled, stdin_data=None) -> None:
    if pooled:
        _generator_slots.acquire()
    try:
        state = _execute(job_id, cmd, log_path, env, stdin_data)
    finally:
        if pooled:
            _generator_slots.release()
    if state == "succeeded" and on_success:
        on_success()
    if on_finish:
        on_finish(job_id, state)


def _execute(job_id, cmd, log_path, env, stdin_data=None) -> str:
    with db.session() as conn:
        conn.execute("UPDATE jobs SET state='running', started=? WHERE id=?", (time.time(), job_id))
    exit_code = -1
    with open(log_path, "w", buffering=1) as log:
        try:
            proc = subprocess.Popen(
                cmd, stdout=log, stderr=subprocess.STDOUT, text=True, env=env,
                stdin=subprocess.DEVNULL if stdin_data is None else subprocess.PIPE,
            )
            if stdin_data is not None:
                try:
                    proc.stdin.write(stdin_data)
                    proc.stdin.close()
                except BrokenPipeError:
                    pass
            exit_code = proc.wait()
        except OSError as exc:
            log.write(f"ERROR: could not start {cmd[0]}: {exc}\n")
    state = "succeeded" if exit_code == 0 else "failed"
    with db.session() as conn:
        conn.execute(
            "UPDATE jobs SET state=?, finished=?, exit_code=? WHERE id=?",
            (state, time.time(), exit_code, job_id),
        )
    return state


def get(job_id: int):
    with db.session() as conn:
        return conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()


def recent(limit: int = 10, kind: str | None = None):
    with db.session() as conn:
        if kind:
            return conn.execute(
                "SELECT * FROM jobs WHERE kind=? ORDER BY id DESC LIMIT ?", (kind, limit)
            ).fetchall()
        return conn.execute("SELECT * FROM jobs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()


def read_log(job_id: int, offset: int = 0) -> tuple[str, int]:
    job = get(job_id)
    if not job or not job["log_path"]:
        return "", offset
    try:
        with open(job["log_path"], "rb") as fh:
            fh.seek(offset)
            data = fh.read(256 * 1024)
    except FileNotFoundError:
        return "", offset
    return data.decode(errors="replace"), offset + len(data)
