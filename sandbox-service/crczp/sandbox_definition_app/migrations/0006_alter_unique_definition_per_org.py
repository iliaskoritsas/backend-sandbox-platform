from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('sandbox_definition_app', '0005_platformsettings'),
    ]

    operations = [
        migrations.RemoveConstraint(
            model_name='definition',
            name='unique_definition_per_org',
        ),
        migrations.AddConstraint(
            model_name='definition',
            constraint=models.UniqueConstraint(
                fields=['url', 'rev', 'organization', 'name'],
                name='unique_definition_per_org',
            ),
        ),
    ]
