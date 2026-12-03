import uuid
from django.db import migrations, models


class Migration(migrations.Migration):
    initial = True
    dependencies = []
    operations = [
        migrations.CreateModel(
            name="Agent",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("name", models.CharField(max_length=128, unique=True)),
                ("public_key", models.CharField(max_length=64)),
                ("rate_limit_tier", models.CharField(choices=[("free", "free"), ("pro", "pro"), ("enterprise", "enterprise")], default="free", max_length=16)),
                ("status", models.CharField(choices=[("active", "active"), ("revoked", "revoked")], default="active", max_length=16)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
        ),
    ]
