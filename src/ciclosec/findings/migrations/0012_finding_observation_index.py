from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("findings", "0011_persistent_finding_reviews"),
    ]

    operations = [
        migrations.AddIndex(
            model_name="finding",
            index=models.Index(
                fields=["asset", "source", "kind", "fingerprint", "-scan_run", "-id"],
                name="finding_obs_latest_idx",
            ),
        ),
    ]
