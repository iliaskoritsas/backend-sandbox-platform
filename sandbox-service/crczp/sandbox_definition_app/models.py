"""Django models for the sandbox definition app."""

from typing import TYPE_CHECKING, override

from django.contrib.auth.models import User
from django.db import models

if TYPE_CHECKING:
    # RelatedManager exists only in django-stubs, so the reverse-accessor annotation is quoted.
    from django.db.models.fields.related_descriptors import RelatedManager

    # Importing at runtime would be circular (sandbox_instance_app.models imports this module).
    from crczp.sandbox_instance_app.models import Pool


class PlatformSettings(models.Model):
    """Singleton model for platform-wide settings."""

    managed_repo_url = models.URLField(
        blank=True,
        default='',
        help_text='GitHub repo URL for storing platform-managed topologies.',
    )

    class Meta:
        verbose_name_plural = 'platform settings'

    @classmethod
    def load(cls) -> 'PlatformSettings':
        obj, _ = cls.objects.get_or_create(pk=1)
        return obj

    def save(self, *args, **kwargs):
        self.pk = 1
        super().save(*args, **kwargs)

    @override
    def __str__(self) -> str:
        return 'PlatformSettings'


class Definition(models.Model):
    """Represents a sandbox definition consisting of a git URL and revision."""

    # Implicit primary key Django adds; a bare annotation is invisible to Django.
    id: int
    # Reverse relation of Pool.definition, likewise invisible to Django.
    pool_set: 'RelatedManager[Pool]'

    name = models.CharField(max_length=100, help_text='Name of the definition.')
    url = models.TextField(help_text='URL of the definition.')
    rev = models.TextField(default='master', help_text='Default revision.')
    created_by = models.ForeignKey(
        User,
        on_delete=models.PROTECT,
        null=True,
        help_text='The user that created this definition.',
    )
    organization = models.CharField(
        max_length=100,
        db_index=True,
        null=True,
        blank=True,
        default='legacy',
        help_text='Organization ID from Keycloak org_id claim. NULL for shared definitions.',
    )
    shared = models.BooleanField(
        default=False,
        db_index=True,
        help_text='Shared catalogue definition: visible to every organization, editable by admins only.',
    )
    copied_from = models.ForeignKey(
        'self',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='copies',
        help_text='The definition this one was copied from, if any.',
    )

    class Meta:  # pylint: disable=too-few-public-methods
        """Meta options for Definition."""

        ordering = ['id']
        constraints = [
            models.UniqueConstraint(
                fields=['url', 'rev', 'organization', 'name'],
                name='unique_definition_per_org',
            ),
            # NULLs are distinct in the constraint above, so shared rows need their own.
            models.UniqueConstraint(
                fields=['url', 'rev', 'name'],
                condition=models.Q(shared=True),
                name='unique_shared_definition',
            ),
            models.CheckConstraint(
                condition=(
                    models.Q(shared=True, organization__isnull=True)
                    | models.Q(shared=False, organization__isnull=False)
                ),
                name='shared_xor_organization',
            ),
        ]

    @staticmethod
    def owner_fields(org_id: str | None) -> dict:
        """Field values for a definition owned by ``org_id``; None means the shared catalogue."""
        return {'organization': org_id, 'shared': org_id is None}

    @override
    def __str__(self) -> str:
        return f'ID: {self.id}, NAME: {self.name}, URL: {self.url}, REV: {self.rev}'

    @classmethod
    def with_pool_count(cls) -> 'models.QuerySet[Definition]':
        """Definitions annotated with `pool_count`, the number of pools using each."""
        return cls.objects.annotate(pool_count=models.Count('pool'))
