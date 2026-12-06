from django.db import migrations


def install(apps, schema_editor):
    if schema_editor.connection.vendor == "postgresql":
        schema_editor.execute(
            "CREATE TRIGGER ciclosec_live_changed AFTER INSERT OR UPDATE OR DELETE "
            "ON scans_reporthistoryentry FOR EACH STATEMENT "
            "EXECUTE FUNCTION ciclosec_live_notify()"
        )


def uninstall(apps, schema_editor):
    if schema_editor.connection.vendor == "postgresql":
        schema_editor.execute(
            "DROP TRIGGER IF EXISTS ciclosec_live_changed ON scans_reporthistoryentry"
        )


class Migration(migrations.Migration):
    dependencies = [
        ("scans", "0006_reporthistoryentry"),
        ("web", "0001_live_notifications"),
    ]
    operations = [migrations.RunPython(install, uninstall)]
