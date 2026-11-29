from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [
        ("control_plane", "0005_snell"),
    ]

    operations = [
        migrations.RemoveField(
            model_name="account",
            name="is_portal_admin",
        ),
        migrations.RemoveField(
            model_name="account",
            name="portal_enabled",
        ),
        migrations.RemoveField(
            model_name="account",
            name="portal_password_hash",
        ),
    ]
