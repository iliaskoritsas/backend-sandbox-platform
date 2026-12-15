from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('sandbox_definition_app', '0003_definition_created_by'),
    ]

    operations = [
        migrations.AddField(
            model_name='definition',
            name='organization',
            field=models.CharField(
                db_index=True,
                default='legacy',
                help_text='Organization ID from Keycloak org_id claim.',
                max_length=100,
            ),
        ),
        migrations.AddConstraint(
            model_name='definition',
            constraint=models.UniqueConstraint(
                fields=['url', 'rev', 'organization'],
                name='unique_definition_per_org',
            ),
        ),
    ]
