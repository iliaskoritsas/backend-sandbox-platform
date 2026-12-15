"""
Serializer and validator definitions for database models.

Serializers are used to deserialize (parse) requests
and serialize database queries to responses.
Validators validate single fields or entire objects.

Swagger can utilise type hints to determine type, so use them in your own methods.
"""

from typing import Any

from drf_spectacular.utils import extend_schema_field
from rest_framework import serializers

from crczp.sandbox_common_lib.serializers import UserSerializer
from crczp.sandbox_definition_app import models


class DefinitionSerializer(serializers.ModelSerializer['models.Definition']):
    """Serializer for the Definition model."""

    created_by = serializers.SerializerMethodField()
    pool_count = serializers.SerializerMethodField()

    class Meta:  # pylint: disable=too-few-public-methods
        """Meta options for DefinitionSerializer."""

        model = models.Definition
        fields = (
            'id', 'name', 'url', 'rev', 'created_by', 'pool_count',
            'organization', 'shared', 'copied_from',
        )
        read_only_fields: tuple[str, ...] = (
            'id', 'name', 'created_by', 'pool_count', 'organization', 'shared', 'copied_from',
        )
        # Uniqueness depends on the owner (organization or shared catalogue), which is
        # never client input; it is checked where definitions are created.
        validators: list[Any] = []

    @extend_schema_field(field=UserSerializer())
    @staticmethod
    def get_created_by(obj: models.Definition) -> Any:
        """Return the serialized user who created this definition."""
        return UserSerializer(obj.created_by).data

    @extend_schema_field(field=serializers.IntegerField())
    @staticmethod
    def get_pool_count(obj: models.Definition) -> int:
        """Return the number of pools using the definition.

        Reads the `pool_count` queryset annotation when present, else counts the pools.
        """
        annotated: int | None = getattr(obj, 'pool_count', None)
        return obj.pool_set.count() if annotated is None else annotated


class DefinitionSerializerCreate(DefinitionSerializer):
    """The name needs to be a readable field, otherwise it is ignored."""

    class Meta(DefinitionSerializer.Meta):  # pylint: disable=too-few-public-methods
        """Meta options for DefinitionSerializerCreate."""

        read_only_fields: tuple[str, ...] = ('id', 'organization', 'shared', 'copied_from')


class DefinitionRevSerializer(serializers.Serializer[Any]):
    """Serializer for a definition rev (name)."""

    name = serializers.CharField()


class LocalVariableSerializer(serializers.Serializer[Any]):
    """Serializer for a local sandbox variable definition."""

    name = serializers.CharField()
    type = serializers.CharField()
    generated_value = serializers.CharField(read_only=True)
    min = serializers.CharField()
    max = serializers.CharField()
    length = serializers.IntegerField()
    prohibited = serializers.ListField()


class LocalSandboxVariablesSerializer(serializers.Serializer[Any]):
    """Serializer for local sandbox variable access credentials."""

    user_id = serializers.IntegerField()
    access_token = serializers.CharField()


class DefinitionRolesSerializer(serializers.Serializer[Any]):
    """Serializer for the role names a definition declares, at a revision."""

    rev = serializers.CharField(help_text='The revision asked for, or the default that was used.')
    rev_sha = serializers.CharField(help_text='The commit that revision resolved to.')
    roles = serializers.ListField(child=serializers.CharField())
