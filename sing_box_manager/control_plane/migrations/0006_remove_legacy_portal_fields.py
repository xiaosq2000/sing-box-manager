from django.db import migrations, models

import sing_box_manager.control_plane.models


def rotate_disabled_portal_counters(apps, schema_editor):
    Account = apps.get_model("control_plane", "Account")
    alias = schema_editor.connection.alias
    Account.objects.using(alias).filter(portal_enabled=False).update(
        subscription_counter=models.F("subscription_counter") + 1
    )


class Migration(migrations.Migration):
    dependencies = [
        ("control_plane", "0005_snell"),
    ]

    operations = [
        migrations.RunPython(
            rotate_disabled_portal_counters,
            migrations.RunPython.noop,
        ),
        migrations.AlterField(
            model_name="account",
            name="subscription_counter",
            field=models.PositiveBigIntegerField(
                default=sing_box_manager.control_plane.models.initial_subscription_counter
            ),
        ),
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
