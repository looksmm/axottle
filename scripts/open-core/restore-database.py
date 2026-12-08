#!/usr/bin/env python3
"""Restore a pg_dump archive into a new PostgreSQL database for the source Engine."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import sys

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    if not args.archive.is_file():
        parser.error("expected a PostgreSQL custom-format dump")
    # Use libpq PGHOST, PGPORT, PGUSER and .pgpass. Never reuse PGDATABASE as the destination.
    name = "axottle_source_" + secrets.token_hex(8)
    env = dict(os.environ, PGDATABASE=name)
    subprocess.run(["pg_restore", "--list", str(args.archive)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["createdb", "--template=template0", name], check=True)
    try:
        subprocess.run(["pg_restore", "--exit-on-error", "--single-transaction", "--no-owner", "--no-acl",
                        "--dbname", name, str(args.archive)], env=env, check=True)
        subprocess.run(["psql", "-Xq", "-v", "ON_ERROR_STOP=1"], input="""
            CREATE TABLE fork_restore_identity(
                database_oid oid PRIMARY KEY, name text NOT NULL, ready boolean NOT NULL DEFAULT false
            );
            INSERT INTO fork_restore_identity(database_oid,name)
              SELECT oid,datname FROM pg_database WHERE datname=current_database();
        """, env=env, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        print(f"Restore incomplete in {name}", file=sys.stderr)
        raise
    print(name)

if __name__ == "__main__":
    main()
