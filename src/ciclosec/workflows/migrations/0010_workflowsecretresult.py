import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("workflows", "0009_workflowpolicyresult"),
    ]

    operations = [
        migrations.CreateModel(
            name="WorkflowSecretResult",
            fields=[
                (
                    "id",
                    models.BigAutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name="ID",
                    ),
                ),
                ("operation", models.CharField(max_length=16)),
                ("provider", models.CharField(max_length=32)),
                ("secret_name_sha256", models.CharField(max_length=64)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                (
                    "step",
                    models.OneToOneField(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name="secret_result",
                        to="workflows.workflowsteprun",
                    ),
                ),
            ],
        ),
    ]
