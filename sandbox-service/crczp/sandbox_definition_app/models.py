"""Django models for the sandbox definition app."""

from typing import override

from django.contrib.auth.models import User
from django.db import models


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
        default='legacy',
        help_text='Organization ID from Keycloak org_id claim.',
    )

    class Meta:  # pylint: disable=too-few-public-methods
        """Meta options for Definition."""

        ordering = ['id']
        constraints = [
            models.UniqueConstraint(
                fields=['url', 'rev', 'organization', 'name'],
                name='unique_definition_per_org',
            ),
        ]

    @override
    def __str__(self) -> str:
        return f'ID: {self.id}, NAME: {self.name}, URL: {self.url}, REV: {self.rev}'
