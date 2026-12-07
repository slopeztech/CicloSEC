from django.db import migrations

TABLES = (
    "workflows_workflowrun",
    "workflows_workflowsteprun",
    "workflows_workflowreportartifact",
)


def install(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return
    for table in TABLES:
        quoted = schema_editor.quote_name(table)
        schema_editor.execute(
            f"CREATE TRIGGER ciclosec_live_changed AFTER INSERT OR UPDATE OR DELETE "
            f"ON {quoted} FOR EACH STATEMENT EXECUTE FUNCTION ciclosec_live_notify()"
        )


def uninstall(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return
    for table in TABLES:
        quoted = schema_editor.quote_name(table)
        schema_editor.execute(f"DROP TRIGGER IF EXISTS ciclosec_live_changed ON {quoted}")


class Migration(migrations.Migration):
    dependencies = [
        ("web", "0002_report_history_notifications"),
        ("workflows", "0007_workflowrun_ci_approval_and_more"),
    ]
    operations = [migrations.RunPython(install, uninstall)]
