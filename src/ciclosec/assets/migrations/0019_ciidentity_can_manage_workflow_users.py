from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("assets", "0018_ciidentity_can_create_workflow_users"),
    ]

    operations = [
        migrations.AddField(
            model_name="ciidentity",
            name="can_manage_workflow_users",
            field=models.BooleanField(default=False),
        ),
    ]
