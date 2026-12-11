"""Run against a disposable paired panel with a local, unencrypted backup profile.

Set AXOTTLE_TEST_BACKUP_URL, AXOTTLE_TEST_BACKUP_USER, AXOTTLE_TEST_BACKUP_PASSWORD,
AXOTTLE_TEST_BACKUP_PROFILE and AXOTTLE_TEST_BACKUP_PROJECT to select the fixture.
PostgreSQL tools use libpq settings or AXOTTLE_TEST_POSTGRES_CONTAINER and PGUSER.
"""
import gzip
import hashlib
import http.cookiejar
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import time
import unittest
from urllib.request import build_opener, HTTPCookieProcessor, Request


@unittest.skipUnless(os.getenv("AXOTTLE_TEST_BACKUP_URL"), "requires a disposable paired panel")
class BackupRestoreTest(unittest.TestCase):
    def test_api_archive_restores_project(self):
        base = os.environ["AXOTTLE_TEST_BACKUP_URL"].rstrip("/")
        project = os.environ["AXOTTLE_TEST_BACKUP_PROJECT"]
        profile = os.environ["AXOTTLE_TEST_BACKUP_PROFILE"]
        opener = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))

        def request(path, body=None):
            data = json.dumps(body).encode() if body is not None else None
            return opener.open(Request(base + "/api/v1/" + path, data=data, headers={
                "Content-Type": "application/json", "Origin": base, "X-Axottle-Project": project,
            }), timeout=180)

        def fetch(path, body=None):
            with request(path, body) as response:
                return json.load(response)

        fetch("auth/login", {"username": os.environ["AXOTTLE_TEST_BACKUP_USER"],
                             "password": os.environ["AXOTTLE_TEST_BACKUP_PASSWORD"]})
        project_name = next(p["name"] for p in fetch("projects")["projects"] if p["id"] == project)
        run_id = fetch("backups/runs", {"profile_id": profile})["id"]
        deadline = time.monotonic() + 180
        while True:
            run = next(r for r in fetch("backups/runs")["runs"] if r["id"] == run_id)
            if run["status"] in ("failed", "succeeded") or time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        self.assertEqual(run["status"], "succeeded", run.get("error_message"))
        scratch_db = "backup_restore_" + secrets.token_hex(8)
        prefix = []
        if container := os.getenv("AXOTTLE_TEST_POSTGRES_CONTAINER"):
            prefix = ["docker", "exec", "-i", "-e", "PGUSER=" + os.getenv("PGUSER", "postgres"), container]

        def pg(*args, **kwargs):
            return subprocess.run(prefix + list(args), check=True, **kwargs)

        with tempfile.TemporaryFile() as archive, tempfile.TemporaryFile() as dump:
            with request("backups/runs/" + run_id + "/download") as source:
                shutil.copyfileobj(source, archive)
            self.assertEqual(archive.tell(), run["size_bytes"])
            archive.seek(0)
            digest = hashlib.sha256()
            for chunk in iter(lambda: archive.read(1 << 20), b""):
                digest.update(chunk)
            self.assertEqual(digest.hexdigest(), run["sha256"])
            archive.seek(0)
            with gzip.GzipFile(fileobj=archive) as source:
                shutil.copyfileobj(source, dump)
            dump.seek(0)
            pg("createdb", "--template=template0", scratch_db)
            try:
                pg("pg_restore", "--single-transaction", "--exit-on-error", "--no-owner",
                   "--no-acl", "-d", scratch_db, stdin=dump)
                query = "SELECT name FROM projects WHERE id=:'project';"
                found = pg("psql", "-XAtq", "-v", "ON_ERROR_STOP=1", "-v", "project=" + project,
                           "-d", scratch_db, input=query, text=True, capture_output=True)
                self.assertEqual(found.stdout.rstrip("\n"), project_name)
            finally:
                pg("dropdb", scratch_db)


if __name__ == "__main__":
    unittest.main()
