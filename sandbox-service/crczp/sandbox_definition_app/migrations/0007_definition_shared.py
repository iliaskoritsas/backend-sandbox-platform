"""Shared catalogue: a definition is either shared (no organization) or owned by one organization.

Existing rows keep their organization (including the 'legacy' fallback) and become shared=False.
"""

import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('sandbox_definition_app', '0006_alter_unique_definition_per_org'),
    ]

    operations = [
        migrations.AlterField(
            model_name='definition',
            name='organization',
            field=models.CharField(
                blank=True,
                db_index=True,
                default='legacy',
                help_text='Organization ID from Keycloak org_id claim. NULL for shared definitions.',
                max_length=100,
                null=True,
            ),
        ),
        migrations.AddField(
            model_name='definition',
            name='shared',
            field=models.BooleanField(
                db_index=True,
                default=False,
                help_text='Shared catalogue definition: visible to every organization, '
                'editable by admins only.',
            ),
        ),
        migrations.AddField(
            model_name='definition',
            name='copied_from',
            field=models.ForeignKey(
                blank=True,
                help_text='The definition this one was copied from, if any.',
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name='copies',
                to='sandbox_definition_app.definition',
            ),
        ),
        migrations.AddConstraint(
            model_name='definition',
            constraint=models.UniqueConstraint(
                condition=models.Q(shared=True),
                fields=('url', 'rev', 'name'),
                name='unique_shared_definition',
            ),
        ),
        migrations.AddConstraint(
            model_name='definition',
            constraint=models.CheckConstraint(
                condition=(
                    models.Q(shared=True, organization__isnull=True)
                    | models.Q(shared=False, organization__isnull=False)
                ),
                name='shared_xor_organization',
            ),
        ),
    ]
