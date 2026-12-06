from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("scans", "0004_reportauditentry")]

    operations = [
        migrations.AddField(
            model_name="reportauditentry",
            name="include_packages",
            field=models.BooleanField(default=False),
        ),
    ]
