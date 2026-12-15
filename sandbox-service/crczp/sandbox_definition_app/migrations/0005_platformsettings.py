from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('sandbox_definition_app', '0004_definition_organization'),
    ]

    operations = [
        migrations.CreateModel(
            name='PlatformSettings',
            fields=[
                (
                    'id',
                    models.AutoField(
                        auto_created=True,
                        primary_key=True,
                        serialize=False,
                        verbose_name='ID',
                    ),
                ),
                (
                    'managed_repo_url',
                    models.URLField(
                        blank=True,
                        default='',
                        help_text='GitHub repo URL for storing platform-managed topologies.',
                    ),
                ),
            ],
            options={
                'verbose_name_plural': 'platform settings',
            },
        ),
    ]
