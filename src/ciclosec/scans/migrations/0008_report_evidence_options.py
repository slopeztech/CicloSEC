from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("scans", "0007_portobservation")]

    operations = [
        migrations.AddField(
            model_name="reportauditentry",
            name="include_evidence",
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name="reporthistoryentry",
            name="include_evidence",
            field=models.BooleanField(default=False),
        ),
    ]
