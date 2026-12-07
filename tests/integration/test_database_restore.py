import json
import os
import shutil
import sqlite3
import subprocess
import tempfile
import uuid
from pathlib import Path

import pytest
from django.contrib.auth import get_user_model
from django.db import connection
from psycopg import sql

from ciclosec.assets.models import Project, ProjectMetricSnapshot


@pytest.mark.django_db(transaction=True)
def test_metric_snapshot_restore_round_trip() -> None:
    user = get_user_model().objects.create_superuser(username="restore-metrics-admin")
    project = Project.objects.create(name="Restored metrics project")
    fingerprint = uuid.uuid4().hex + uuid.uuid4().hex
    ProjectMetricSnapshot.objects.create(
        project=project,
        captured_by=user,
        source_fingerprint=fingerprint,
        coverage={"enabled_assets": 1, "included_assets": 1, "complete": True},
        metrics={
            "components": {"occurrences": 3, "unique_components": 2},
            "vulnerabilities": {"total": 2, "affected_status": {"confirmed": 2}},
            "risk": {"assessments": 2, "levels": {"high": 2}, "mean_score": 72.0},
            "policy_violations": {"total": 1, "states": {"triggered": 1}},
        },
    )

    if connection.vendor != "postgresql":
        with tempfile.TemporaryDirectory(prefix="ciclosec-restore-") as directory:
            restored_path = Path(directory) / "restored.sqlite3"
            connection.ensure_connection()
            source_connection = connection.connection
            assert source_connection is not None
            backup_connection = sqlite3.connect(restored_path)
            try:
                source_connection.backup(backup_connection)
            finally:
                backup_connection.close()
            restored_connection = sqlite3.connect(restored_path)
            try:
                restored = restored_connection.execute(
                    f"SELECT metrics, coverage FROM {ProjectMetricSnapshot._meta.db_table} "
                    "WHERE source_fingerprint = ?",
                    [fingerprint],
                ).fetchone()
            finally:
                restored_connection.close()
            assert restored is not None
            restored_metrics = json.loads(restored[0])
            restored_coverage = json.loads(restored[1])
            assert restored_metrics["vulnerabilities"]["total"] == 2
            assert restored_coverage["complete"] is True
        return

    pg_dump = shutil.which("pg_dump")
    pg_restore = shutil.which("pg_restore")
    if pg_dump is None or pg_restore is None:
        pytest.skip("pg_dump and pg_restore are required for the physical restore round-trip.")

    settings_dict = connection.settings_dict
    params = connection.get_connection_params()
    restore_database = f"restore_{uuid.uuid4().hex[:16]}"
    admin_params = dict(params)
    admin_params["dbname"] = "postgres"
    admin_connection = connection.Database.connect(**admin_params)
    admin_connection.autocommit = True
    environment = os.environ.copy()
    environment["PGDATABASE"] = settings_dict["NAME"]
    if settings_dict.get("HOST"):
        environment["PGHOST"] = settings_dict["HOST"]
    if settings_dict.get("PORT"):
        environment["PGPORT"] = str(settings_dict["PORT"])
    if settings_dict.get("USER"):
        environment["PGUSER"] = settings_dict["USER"]
    if settings_dict.get("PASSWORD"):
        environment["PGPASSWORD"] = settings_dict["PASSWORD"]
    sslmode = settings_dict.get("OPTIONS", {}).get("sslmode")
    if sslmode:
        environment["PGSSLMODE"] = sslmode

    try:
        with admin_connection.cursor() as cursor:
            cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(restore_database)))
        with tempfile.TemporaryDirectory(prefix="ciclosec-restore-") as directory:
            dump_path = os.path.join(directory, "ciclosec.dump")
            subprocess.run(
                [
                    pg_dump,
                    "--format=custom",
                    "--no-owner",
                    "--no-privileges",
                    "--file",
                    dump_path,
                    "--dbname",
                    settings_dict["NAME"],
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
                env=environment,
            )
            subprocess.run(
                [
                    pg_restore,
                    "--exit-on-error",
                    "--no-owner",
                    "--no-privileges",
                    "--dbname",
                    restore_database,
                    dump_path,
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
                env=environment,
            )
        restored_params = dict(params)
        restored_params["dbname"] = restore_database
        restored_connection = connection.Database.connect(**restored_params)
        try:
            with restored_connection.cursor() as cursor:
                cursor.execute(
                    sql.SQL(
                        "SELECT metrics->'vulnerabilities'->>'total' FROM {} "
                        "WHERE source_fingerprint = %s"
                    ).format(sql.Identifier(ProjectMetricSnapshot._meta.db_table)),
                    [fingerprint],
                )
                restored = cursor.fetchone()
        finally:
            restored_connection.close()
        assert restored == ("2",)
    finally:
        with admin_connection.cursor() as cursor:
            cursor.execute(
                sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(
                    sql.Identifier(restore_database)
                )
            )
        admin_connection.close()
