from django.db import migrations

TABLES = (
    "assets_asset", "assets_repository", "assets_containerimage",
    "scans_scanrun", "scans_scanschedule",
    "findings_finding", "findings_riskassessment", "findings_findingdecision",
    "findings_findingdecisionevent", "inventory_sbomdocument", "inventory_component",
    "inventory_componentoccurrence", "inventory_componentdependency",
    "intelligence_vulnerability", "intelligence_vulnerabilityalias",
    "intelligence_vulnerabilitymerge", "intelligence_vulnerabilitymergemember",
    "intelligence_vulnerabilitymergereference",
    "intelligence_advisoryrecord", "intelligence_syncrun", "intelligence_intelligencesource",
    "intelligence_manualsyncrequest", "intelligence_manualsyncauditentry",
    "intelligence_providertaskattempt",
    "common_configurationstate", "common_beatobservation",
)


def install(apps, schema_editor):
    if schema_editor.connection.vendor != "postgresql":
        return
    schema_editor.execute("""
        CREATE FUNCTION ciclosec_live_notify() RETURNS trigger AS $$
        BEGIN
            PERFORM pg_notify('ciclosec_dashboard', '');
            RETURN NULL;
        END;
        $$ LANGUAGE plpgsql
    """)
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
    schema_editor.execute("DROP FUNCTION IF EXISTS ciclosec_live_notify()")


class Migration(migrations.Migration):
    initial = True
    dependencies = [
        ("assets", "0003_repository_source_revision"),
        ("common", "0002_beatobservation"),
        ("findings", "0003_findingdecision_findingdecisionevent"),
        ("intelligence", "0006_manual_sync_audit"),
        ("inventory", "0001_initial"),
        ("scans", "0005_reportauditentry_include_packages"),
    ]
    operations = [migrations.RunPython(install, uninstall)]
