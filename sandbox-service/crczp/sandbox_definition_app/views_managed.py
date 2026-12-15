"""REST API views for platform-managed topology CRUD."""

from typing import Any

import structlog
from django.contrib.auth.models import User
from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import serializers as drf_serializers
from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from crczp.sandbox_common_lib import exceptions
from crczp.sandbox_common_lib.org_context import resolve_definition_owner
from crczp.sandbox_common_lib.org_scoping import SharedCatalogueScopedMixin
from crczp.sandbox_definition_app.lib.managed_definitions import (
    create_managed_definition,
    get_managed_topology_yaml,
    update_managed_topology_yaml,
)
from crczp.sandbox_definition_app.models import Definition
from crczp.sandbox_definition_app.serializers import DefinitionSerializer
from crczp.sandbox_uag.permissions import DesignerPermission, AdminPermission

LOG = structlog.get_logger()


class ExtraFileSerializer(drf_serializers.Serializer[Any]):
    """A single extra file to commit alongside the topology."""
    path = drf_serializers.CharField(max_length=500)
    content = drf_serializers.CharField()


class ManagedTopologyRequestSerializer(drf_serializers.Serializer[Any]):
    """Input for creating a managed topology."""
    name = drf_serializers.CharField(max_length=100)
    topology_yaml = drf_serializers.CharField()
    extra_files = ExtraFileSerializer(many=True, required=False, default=list)
    shared = drf_serializers.BooleanField(
        required=False, default=False,
        help_text='Admins only: put the topology in the shared catalogue.',
    )


class ManagedTopologyUpdateSerializer(drf_serializers.Serializer[Any]):
    """Input for updating a managed topology."""
    topology_yaml = drf_serializers.CharField()
    extra_files = ExtraFileSerializer(many=True, required=False, default=list)


@extend_schema(
    methods=['POST'],
    request=ManagedTopologyRequestSerializer,
    responses={
        201: OpenApiResponse(response=DefinitionSerializer, description='Managed definition created'),
        400: OpenApiResponse(description='Validation error'),
        403: OpenApiResponse(description='Forbidden'),
        422: OpenApiResponse(description='Topology validation failed'),
    },
)
class ManagedTopologyCreateView(APIView):
    """Create a platform-managed topology: validate, commit to git, create Definition."""

    permission_classes = [DesignerPermission | AdminPermission]

    def post(self, request: Request, *_args: Any, **_kwargs: Any) -> Response:
        serializer = ManagedTopologyRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        org_id = resolve_definition_owner(request, serializer.validated_data['shared'])
        name = serializer.validated_data['name']
        topology_yaml = serializer.validated_data['topology_yaml']
        created_by = request.user if isinstance(request.user, User) else None

        definition = create_managed_definition(
            name=name,
            topology_yaml=topology_yaml,
            org_id=org_id,
            created_by=created_by,
            extra_files=serializer.validated_data.get('extra_files', []),
        )
        return Response(DefinitionSerializer(definition).data, status=status.HTTP_201_CREATED)


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(description='Raw YAML content'),
        404: OpenApiResponse(description='Not found'),
    },
)
@extend_schema(
    methods=['PUT'],
    request=ManagedTopologyUpdateSerializer,
    responses={
        200: OpenApiResponse(response=DefinitionSerializer, description='Updated'),
        400: OpenApiResponse(description='Validation error'),
        422: OpenApiResponse(description='Topology validation failed'),
    },
)
class ManagedTopologyYamlView(SharedCatalogueScopedMixin, APIView):
    """Get or update the raw YAML of a platform-managed topology.

    Shared definitions are readable by every organization and writable by admins only.
    """

    queryset = Definition.objects.all()
    permission_classes = [DesignerPermission | AdminPermission]

    def get(self, request: Request, *_args: Any, **kwargs: Any) -> Response:
        definition = self.get_object_for_org(Definition, pk=kwargs['definition_id'])
        yaml_content = get_managed_topology_yaml(definition)
        return Response({'topology_yaml': yaml_content})

    def put(self, request: Request, *_args: Any, **kwargs: Any) -> Response:
        definition = self.get_object_for_org(Definition, pk=kwargs['definition_id'])
        serializer = ManagedTopologyUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        topology_yaml = serializer.validated_data['topology_yaml']
        updated = update_managed_topology_yaml(
            definition, topology_yaml,
            extra_files=serializer.validated_data.get('extra_files', []),
        )
        return Response(DefinitionSerializer(updated).data)
