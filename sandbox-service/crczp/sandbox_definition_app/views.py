"""REST API views for sandbox definition management."""

from typing import Any, override

import structlog
from django.conf import settings
from django.contrib.auth.models import User
from django.db.models import ProtectedError, Q
from drf_spectacular.utils import (
    OpenApiParameter,
    OpenApiRequest,
    OpenApiResponse,
    extend_schema,
)
from generator.var_generator import generate
from rest_framework import generics, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from crczp.cloud_commons import UNIVERSAL_ROLES
from crczp.sandbox_common_lib import exceptions, utils
from crczp.sandbox_common_lib.org_context import (
    get_org_id,
    is_platform_admin,
    resolve_definition_owner,
)
from crczp.sandbox_common_lib.org_scoping import OrgScopedMixin, SharedCatalogueScopedMixin
from crczp.sandbox_common_lib.pagination import SortableViewMixin
from crczp.sandbox_common_lib.swagger_typing import (
    DefinitionRequestSerializer,
    SandboxDefinitionSerializer,
)
from crczp.sandbox_definition_app import serializers
from crczp.sandbox_definition_app.lib import definitions
from crczp.sandbox_definition_app.lib.definition_providers import DefinitionProvider
from crczp.sandbox_definition_app.lib.managed_definitions import (
    copy_definition,
    delete_managed_definition,
)
from crczp.sandbox_definition_app.models import Definition
from crczp.sandbox_instance_app import serializers as instance_serializers
from crczp.sandbox_instance_app.lib import sandboxes
from crczp.sandbox_instance_app.lib.topology import Topology
from crczp.sandbox_uag.permissions import AdminPermission, DesignerPermission, OrganizerPermission

LOG = structlog.get_logger()

COMMON_RESPONSE_PATTERNS = {
    401: OpenApiResponse(description='Unauthorized'),
    403: OpenApiResponse(description='Forbidden'),
    404: OpenApiResponse(description='Not Found'),
    500: OpenApiResponse(description='Internal Server Error'),
}
REPOSITORY_RESPONSE_PATTERNS = {
    **COMMON_RESPONSE_PATTERNS,
    422: utils.ERROR_RESPONSES[422],
}


def _parse_bool(value: Any) -> bool:
    """Parse a boolean from JSON or form data ('true'/'1' strings included)."""
    if isinstance(value, str):
        return value.strip().lower() in ('1', 'true', 'yes')
    return bool(value)


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            description='List of Sandbox Definitions', response=SandboxDefinitionSerializer
        ),
        **{k: v for k, v in utils.ERROR_RESPONSES.items() if k in [401, 403, 500]},
    },
    parameters=[
        OpenApiParameter(
            'shared', bool, required=False,
            description='Only shared catalogue definitions (true) or only owned ones (false).',
        ),
    ],
)
class DefinitionListCreateView(
    SharedCatalogueScopedMixin, SortableViewMixin, generics.ListCreateAPIView[Definition]
):
    """
    get: Retrieve a list of sandbox definitions.
    """

    queryset = Definition.with_pool_count()
    serializer_class = serializers.DefinitionSerializer
    sortable_fields = ('id', 'name', 'url', 'rev', 'created_by_id')

    @override
    def get_queryset(self):
        queryset = super().get_queryset()
        shared = self.request.query_params.get('shared')
        if shared is not None:
            queryset = queryset.filter(shared=_parse_bool(shared))
        return queryset

    @extend_schema(
        request=OpenApiRequest(DefinitionRequestSerializer),
        responses={
            201: OpenApiResponse(response=SandboxDefinitionSerializer),
            **{k: v for k, v in utils.ERROR_RESPONSES.items() if k in [400, 401, 403, 422, 500]},
        },
    )
    @override
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """
        Create a new sandbox definition. Optional parameter *rev* defaults to master.
        Optional *shared* (admins only) puts it in the shared catalogue; an admin who
        belongs to no organization always creates shared definitions.
        """
        url: str = request.data.get('url') or ''
        rev = request.data.get('rev', 'master')
        created_by = request.user if isinstance(request.user, User) else None
        want_shared = _parse_bool(request.data.get('shared', False))
        org_id = resolve_definition_owner(request, want_shared)
        definition = definitions.create_definition(url, created_by, rev, organization=org_id)
        serializer = self.serializer_class(definition)
        return Response(serializer.data, status=status.HTTP_201_CREATED)


@extend_schema(
    methods=['GET'], responses={200: SandboxDefinitionSerializer, **COMMON_RESPONSE_PATTERNS}
)
@extend_schema(
    methods=['DELETE'],
    responses={
        status.HTTP_204_NO_CONTENT: OpenApiResponse(description='Definition deleted'),
        status.HTTP_409_CONFLICT: utils.ERROR_RESPONSES[status.HTTP_409_CONFLICT],
        **COMMON_RESPONSE_PATTERNS,
    },
)
class DefinitionDetailDeleteView(
    SharedCatalogueScopedMixin, generics.RetrieveDestroyAPIView[Definition]
):
    """
    get: Retrieve the definition.
    delete: Delete the definition.
    There can't exist a pool associated with this definition or delete fails.
    If the definition lives in the platform-managed repo, the git file is also removed.
    """

    queryset = Definition.with_pool_count()
    serializer_class = serializers.DefinitionSerializer
    lookup_url_kwarg = 'definition_id'

    @override
    def perform_destroy(self, instance: Definition) -> None:
        try:
            instance.delete()
        except ProtectedError as exc:
            pool_ids = sorted(pool.pk for pool in exc.protected_objects)
            raise exceptions.ConflictError(
                f'Cannot delete definition (ID="{instance.id}"): '
                f'{len(pool_ids)} pool(s) still use it (IDs: {", ".join(map(str, pool_ids))}). '
                'Delete those pools first.'
            ) from exc
        # Only after the row is gone: a refused delete must keep the definition's git branch.
        delete_managed_definition(instance)


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            description='List of Definition Refs',
            response=serializers.DefinitionRevSerializer(many=True),
        ),
        **REPOSITORY_RESPONSE_PATTERNS,
    },
)
class DefinitionRefsListView(
    SharedCatalogueScopedMixin, SortableViewMixin, generics.ListAPIView[Any]
):
    """
    get: Retrieve a list of definition refs (branches and tags).
    """

    queryset = Definition.objects.none()
    serializer_class = serializers.DefinitionRevSerializer
    sortable_fields = ('name',)
    sort_by_default_param = 'name'

    @override
    def list(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        def_id = self.kwargs.get('definition_id')
        definition = self.get_object_for_org(Definition, pk=def_id)
        provider: DefinitionProvider = definitions.get_def_provider(
            definition.url, settings.CRCZP_CONFIG
        )
        refs = self.get_serializer(provider.get_refs(), many=True).data
        page = self.paginate_queryset(refs)
        if page is not None:
            return self.get_paginated_response(page)
        return Response(refs)


@extend_schema(
    methods=['GET'],
    responses={
        200: instance_serializers.DefinitionTopologySerializer(),
        **REPOSITORY_RESPONSE_PATTERNS,
    },
)
class DefinitionTopologyView(SharedCatalogueScopedMixin, generics.RetrieveAPIView[Any]):
    """
    get: Retrieve topology visualisation data from TopologyDefinition

    Previews every entity of the definition regardless of role, each carrying the role
    names its own declaration names: there is no pool yet to resolve a requester's roles
    against.
    """

    queryset = Definition.objects.all()
    lookup_url_kwarg = 'definition_id'
    serializer_class = instance_serializers.DefinitionTopologySerializer

    @override
    def get_object(self) -> Any:
        definition = super().get_object()
        topology_definition = definitions.get_definition(
            definition.url, definition.rev, settings.CRCZP_CONFIG, definition_obj=definition
        )
        containers = definitions.get_containers(
            definition.url, definition.rev, settings.CRCZP_CONFIG
        )
        client = utils.get_terraform_client()
        return Topology(
            client.get_topology_instance(topology_definition, containers), UNIVERSAL_ROLES
        )


@extend_schema(
    methods=['POST'],
    responses={201: serializers.LocalVariableSerializer(many=True), **REPOSITORY_RESPONSE_PATTERNS},
)
class LocalSandboxVariablesView(OrgScopedMixin, generics.CreateAPIView[Any]):
    """View to generate and post variables for local sandboxes."""

    queryset = Definition.objects.all()
    lookup_url_kwarg = 'definition_id'
    serializer_class = serializers.LocalSandboxVariablesSerializer
    pagination_class = None

    @override
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Generate variables for local sandboxes, send it to answers-storage."""
        user_id = request.data.get('user_id')
        access_token = request.data.get('access_token')

        definition = self.get_object()
        variables = definitions.get_variables(definition.url, definition.rev, settings.CRCZP_CONFIG)
        # FIXME: user_id/access_token are read straight off request.data and are therefore
        # Optional, while generate() expects an int seed and post_answers() an int/str pair.
        # This view declares LocalSandboxVariablesSerializer (user_id=IntegerField,
        # access_token=CharField) as its serializer_class but never validates with it, so a
        # request missing user_id currently seeds the generator with None (non-deterministic
        # output) instead of being rejected with 400. Fixing that changes the response for
        # malformed requests, so it is left to a deliberate API change.
        generate(variables, user_id)  # ty: ignore[invalid-argument-type]
        sandboxes.post_answers(
            user_id,  # ty: ignore[invalid-argument-type]
            access_token,  # ty: ignore[invalid-argument-type]
            variables,
        )

        serialized_variables = serializers.LocalVariableSerializer(variables, many=True)
        return Response(serialized_variables.data)


@extend_schema(
    methods=['GET'],
    responses={200: OpenApiResponse(description='Variables List'), **COMMON_RESPONSE_PATTERNS},
)
class DefinitionVariablesView(SharedCatalogueScopedMixin, APIView):
    """View to retrieve APG variable names from a definition."""

    queryset = Definition.objects.none()

    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:  # pylint: disable=unused-argument
        """Retrieve APG variables from TopologyDefinition, empty list if variables.yml was not
        found."""
        definition = self.get_object_for_org(Definition, pk=kwargs.get('definition_id'))
        variable_names = []
        try:
            variables = definitions.get_variables(
                definition.url, definition.rev, settings.CRCZP_CONFIG
            )
            variable_names = [variable.name for variable in variables]
        except exceptions.GitError:
            pass
        return Response({'variables': variable_names})


@extend_schema(
    methods=['GET'],
    parameters=[
        OpenApiParameter(
            'rev',
            str,
            description="Revision to read. Defaults to the definition's stored revision.",
        )
    ],
    responses={
        200: OpenApiResponse(
            response=serializers.DefinitionRolesSerializer,
            description='The declared role names, with the revision that answered',
        ),
        **COMMON_RESPONSE_PATTERNS,
    },
)
class DefinitionRolesView(SharedCatalogueScopedMixin, APIView):
    """View to retrieve the role names a definition declares, at a revision."""

    queryset = Definition.objects.none()
    permission_classes = [DesignerPermission | OrganizerPermission | AdminPermission]

    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Return the definition's declared role names at the requested (or stored) revision."""
        definition = self.get_object_for_org(Definition, pk=kwargs.get('definition_id'))
        rev = request.query_params.get('rev') or definition.rev
        provider = definitions.get_def_provider(definition.url, settings.CRCZP_CONFIG)
        rev_sha = provider.get_rev_sha(rev)
        topology_definition = definitions.get_definition(
            definition.url, rev_sha, settings.CRCZP_CONFIG, definition_obj=definition
        )
        roles = sorted(topology_definition.get_declared_roles())
        return Response(
            serializers.DefinitionRolesSerializer({
                'rev': rev,
                'rev_sha': rev_sha,
                'roles': roles,
            }).data
        )


@extend_schema(
    methods=['POST'],
    request=None,
    responses={
        201: OpenApiResponse(response=SandboxDefinitionSerializer, description='The copy'),
        400: OpenApiResponse(
            description='A definition with this name already exists in the organization'
        ),
        **COMMON_RESPONSE_PATTERNS,
    },
)
class DefinitionCopyView(APIView):
    """
    post: Copy a shared catalogue definition into the caller's active organization.

    The copy is an independent definition owned by the organization: it can be run
    (pools, sandboxes) and, for managed definitions, edited there. It records the
    source in *copied_from*.
    """

    permission_classes = [DesignerPermission | OrganizerPermission | AdminPermission]

    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:  # pylint: disable=unused-argument
        """Copy the definition into the caller's active organization."""
        # Only shared definitions are offered for copying (admins may copy any); anything
        # else stays invisible outside its organization.
        scope = () if is_platform_admin(request) else (Q(shared=True),)
        source = utils.get_object_or_404(Definition, *scope, pk=kwargs.get('definition_id'))
        org_id = get_org_id(request)
        created_by = request.user if isinstance(request.user, User) else None
        definition = copy_definition(source, org_id=org_id, created_by=created_by)
        return Response(
            serializers.DefinitionSerializer(definition).data, status=status.HTTP_201_CREATED
        )
