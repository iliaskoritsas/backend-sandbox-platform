"""REST API views for sandbox instance management."""

import shlex
from typing import Any, override
from wsgiref.util import FileWrapper

import structlog
from django.conf import settings
from django.contrib.auth.models import User
from django.core.exceptions import ObjectDoesNotExist
from django.db import transaction
from django.db.models import Prefetch, QuerySet
from django.http import Http404, HttpResponse
from drf_spectacular.openapi import AutoSchema
from drf_spectacular.utils import (
    OpenApiParameter,
    OpenApiRequest,
    OpenApiResponse,
    extend_schema,
    extend_schema_view,
)
from rest_framework import generics, status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from crczp.sandbox_common_lib import exceptions, stage_outputs, utils
from crczp.sandbox_common_lib.netbird_client import get_client_management_url
from crczp.sandbox_common_lib.org_scoping import OrgScopedMixin
from crczp.sandbox_common_lib.pagination import SortableViewMixin
from crczp.sandbox_common_lib.swagger_typing import (
    PoolRequestSerializer,
    PoolResponseSerializer,
    SandboxDefinitionSerializer,
)
from crczp.sandbox_definition_app.lib import definitions
from crczp.sandbox_definition_app.models import Definition
from crczp.sandbox_definition_app.serializers import DefinitionSerializer
from crczp.sandbox_instance_app import serializers
from crczp.sandbox_instance_app.lib import (
    allocation_cancellation,
    netbird,
    nodes,
    pools,
    roles,
    sandboxes,
    stage_handlers,
)
from crczp.sandbox_instance_app.lib import requests as sandbox_requests
from crczp.sandbox_instance_app.models import (
    AllocationRequest,
    CleanupRequest,
    Pool,
    PoolLock,
    PoolRoleGrant,
    Sandbox,
    SandboxAllocationUnit,
    SandboxLock,
)
from crczp.sandbox_uag.permissions import (
    TRAINING_ACCESS_TOKEN_HEADER,
    AdminPermission,
    AllocationUnitOwnerPermission,
    DefaultModelPermission,
    OrganizerPermission,
    OwnCreatorSubQueryPermission,
    TrainingAccessTokenPermission,
    get_caller_sub,
)

LOG = structlog.get_logger()

COMMON_RESPONSE_PATTERNS = {
    401: OpenApiResponse(description='Unauthorized'),
    403: OpenApiResponse(description='Forbidden'),
    404: OpenApiResponse(description='Not Found'),
    500: OpenApiResponse(description='Internal Server Error'),
}

POOL_RESPONSES = {**COMMON_RESPONSE_PATTERNS, 400: OpenApiResponse(description='Bad Request')}
POOL_REPOSITORY_RESPONSES = {**POOL_RESPONSES, 422: utils.ERROR_RESPONSES[422]}
SANDBOX_RESPONSES = {**COMMON_RESPONSE_PATTERNS}
SANDBOX_REQUEST_SORTABLE_FIELDS = ('id', 'allocation_unit_id', 'created')


def error_responses(*status_codes: int) -> dict[int, OpenApiResponse]:
    """Error responses with their body for 401, 403, 500 and the given statuses."""
    documented = {401, 403, 500, *status_codes}
    return {
        code: response for code, response in utils.ERROR_RESPONSES.items() if code in documented
    }


class GetOnlyPaginationSchema(AutoSchema):
    """Schema of a list-create view whose POST answers a plain list, not a page.

    drf-spectacular wraps every list response of a view with a pagination_class in the page
    envelope, whatever the method.
    """

    @override
    def _get_paginator(self) -> Any:
        return super()._get_paginator() if self.method == 'GET' else None


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.PoolSerializer(many=True), description='List of Pools'
        ),
        **{k: v for k, v in utils.ERROR_RESPONSES.items() if k in [401, 403, 500]},
    },
)
class PoolListCreateView(OrgScopedMixin, SortableViewMixin, generics.ListCreateAPIView[Any]):
    """
    get: Get a list of pools.
    """

    # Annotated definitions in one query, rather than a fetch and a pool count per pool.
    queryset = Pool.objects.prefetch_related(
        Prefetch('definition', queryset=Definition.with_pool_count())
    )
    serializer_class = serializers.PoolSerializer
    org_field = 'definition__organization'
    sortable_fields = (
        'id',
        'definition_id',
        'created_by_id',
        'size',
        'max_size',
        'rev',
        'rev_sha',
        'comment',
        'visible',
        'send_emails',
    )

    @extend_schema(
        request=OpenApiRequest(PoolRequestSerializer),
        responses={
            201: OpenApiResponse(response=PoolResponseSerializer, description='Pool created'),
            **POOL_REPOSITORY_RESPONSES,
        },
    )
    @override
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Creates new pool.
        Also creates a new key-pair and certificate, which is then passed to terraform client.
        The key is then used as management key for this pool, which means that the management
         key-pair is the same for each sandbox in the pool.
        """
        from crczp.sandbox_definition_app.models import Definition

        definition_id = request.data.get('definition_id')
        if definition_id is not None:
            self.get_object_for_org(Definition, org_field='organization', pk=definition_id)

        created_by = request.user if isinstance(request.user, User) else None
        pool = pools.create_pool(request.data, created_by)
        serializer = self.serializer_class(pool)
        return Response(serializer.data, status=status.HTTP_201_CREATED)


@extend_schema(methods=['GET'], responses={200: PoolResponseSerializer, **POOL_RESPONSES})
class PoolDetailDeleteUpdateView(OrgScopedMixin, generics.RetrieveDestroyAPIView[Any]):
    """
    get: Retrieve a pool.
    """

    queryset = Pool.objects.all()
    serializer_class = serializers.PoolSerializer
    lookup_url_kwarg = 'pool_id'
    org_field = 'definition__organization'

    @extend_schema(
        parameters=[
            OpenApiParameter(
                name='force',
                type=bool,
                location=OpenApiParameter.QUERY,
                description='Force the deletion of sandboxes',
                required=False,
                default=False,
            ),
        ],
        responses={
            201: OpenApiResponse(
                response=serializers.PoolCleanupResultSerializer,
                description='Forced on a pool with sandboxes: Cleanup Requests created, and the '
                'pool is deleted once they finish',
            ),
            204: OpenApiResponse(description='Pool deleted'),
            **error_responses(400, 404),
        },
    )
    @override
    def delete(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """
        Delete pool. The pool must be empty.
        First delete all sandboxes in given Pool.
        """
        pool = self.get_object()
        force = request.GET.get('force', 'false') == 'true'

        pool_units = SandboxAllocationUnit.objects.filter(pool_id=pool.id)
        if force and pool_units.exists():
            skipped_unit_ids = sandbox_requests.create_cleanup_requests(
                pool_units, force, delete_pool=True
            )
            return Response(
                serializers.PoolCleanupResultSerializer({
                    'skipped_unit_ids': skipped_unit_ids
                }).data,
                status=status.HTTP_201_CREATED,
            )

        pools.delete_pool(pool)
        return Response(status=status.HTTP_204_NO_CONTENT)

    @extend_schema(
        request=serializers.PoolSerializer,
        responses={200: serializers.PoolSerializer, **POOL_RESPONSES},
    )
    def patch(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Partially update a pool."""
        pool = self.get_object()
        serializer = self.serializer_class(pool, data=request.data, partial=True)

        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


@extend_schema(methods=['GET'], responses={200: SandboxDefinitionSerializer, **SANDBOX_RESPONSES})
class PoolDefinitionView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """
    get: Retrieve the definition associated with a pool.
    """

    queryset = Pool.objects.all()
    lookup_url_kwarg = 'pool_id'
    serializer_class = DefinitionSerializer
    org_field = 'definition__organization'

    @override
    def get_object(self) -> Any:
        return super().get_object().definition


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.PoolLockSerializer(many=True), description='List of Pool Locks'
        ),
        **SANDBOX_RESPONSES,
    },
)
@extend_schema(
    methods=['POST'],
    request=OpenApiRequest(PoolRequestSerializer),
    responses={
        201: OpenApiResponse(response=PoolResponseSerializer, description='Pool created'),
        **POOL_RESPONSES,
    },
)
class PoolLockListCreateView(OrgScopedMixin, SortableViewMixin, generics.ListCreateAPIView[Any]):
    """
    get: List locks for given pool.
    """

    serializer_class = serializers.PoolLockSerializer
    sortable_fields = ('id', 'pool_id')
    org_field = 'pool__definition__organization'

    @override
    def get_queryset(self) -> QuerySet[Any, Any]:
        pool_id = self.kwargs.get('pool_id')
        self.get_object_for_org(Pool, org_field='definition__organization', pk=pool_id)
        return PoolLock.objects.filter(pool=pool_id)

    @override
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Lock given pool."""
        pool = self.get_object_for_org(Pool, org_field='definition__organization', pk=kwargs['pool_id'])
        training_access_token = request.data.get('training_access_token', None)
        lock = pools.lock_pool(pool, training_access_token)
        return Response(self.serializer_class(lock).data, status=status.HTTP_201_CREATED)


@extend_schema(
    methods=['GET'],
    responses={200: OpenApiResponse(response=serializers.PoolLockSerializer), **SANDBOX_RESPONSES},
)
@extend_schema(
    methods=['DELETE'],
    responses={204: OpenApiResponse(description='No Content'), **SANDBOX_RESPONSES},
)
class PoolLockDetailDeleteView(OrgScopedMixin, generics.RetrieveDestroyAPIView[Any]):
    """
    get: Retrieve details about given lock.
    delete: Delete given lock.
    """

    queryset = PoolLock.objects.all()
    lookup_url_kwarg = 'lock_id'
    serializer_class = serializers.PoolLockSerializer
    org_field = 'pool__definition__organization'


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.AllocationRequestSerializer(many=True),
            description='List of Allocation Requests',
        ),
        **SANDBOX_RESPONSES,
    },
)
class PoolAllocationRequestListView(OrgScopedMixin, SortableViewMixin, generics.ListAPIView[Any]):
    """
    get: List Allocation Request for this pool.
    """

    serializer_class = serializers.AllocationRequestSerializer
    sortable_fields = SANDBOX_REQUEST_SORTABLE_FIELDS
    org_field = 'allocation_unit__pool__definition__organization'

    @override
    def get_queryset(self) -> QuerySet[Any, Any]:
        pool_id = self.kwargs.get('pool_id')
        pool = self.get_object_for_org(Pool, org_field='definition__organization', pk=pool_id)
        return AllocationRequest.objects.filter(allocation_unit__in=pool.allocation_units.all())


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.CleanupRequestSerializer(many=True),
            description='List of Cleanup Requests',
        ),
        **SANDBOX_RESPONSES,
    },
)
@extend_schema(
    methods=['POST'],
    parameters=[
        OpenApiParameter(
            name='force',
            type=bool,
            location=OpenApiParameter.QUERY,
            description='Force the deletion of sandboxes',
            required=False,
        )
    ],
    request=None,
    responses={
        201: OpenApiResponse(
            response=serializers.PoolCleanupResultSerializer,
            description='Cleanup Requests created',
        ),
        **error_responses(400, 404),
    },
)
class PoolCleanupRequestsListCreateView(OrgScopedMixin, SortableViewMixin, generics.ListCreateAPIView[Any]):
    """
    get: List Cleanup Requests for this pool.
    """

    serializer_class = serializers.CleanupRequestSerializer
    sortable_fields = SANDBOX_REQUEST_SORTABLE_FIELDS
    org_field = 'allocation_unit__pool__definition__organization'

    @override
    def get_queryset(self) -> QuerySet[Any, Any]:
        pool_id = self.kwargs.get('pool_id')
        self.get_object_for_org(Pool, org_field='definition__organization', pk=pool_id)
        return CleanupRequest.objects.filter(allocation_unit__pool_id=pool_id)

    @override
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Deletes all sandboxes in the pool. With an optional parameter *force*,
        it forces the deletion."""
        pool_id = kwargs['pool_id']
        self.get_object_for_org(Pool, org_field='definition__organization', pk=pool_id)
        pool_units = SandboxAllocationUnit.objects.filter(pool_id=pool_id)
        force = request.GET.get('force', 'false') == 'true'
        skipped_unit_ids = sandbox_requests.create_cleanup_requests(pool_units, force)
        return Response(
            serializers.PoolCleanupResultSerializer({'skipped_unit_ids': skipped_unit_ids}).data,
            status=status.HTTP_201_CREATED,
        )


class PoolCleanupRequestUnlockedCreateView(OrgScopedMixin, APIView):
    """API view to create cleanup requests for unlocked sandboxes in a pool."""

    serializer_class = serializers.PoolCleanupRequestSerializer
    queryset = CleanupRequest.objects.none()
    org_field = 'allocation_unit__pool__definition__organization'

    @extend_schema(
        parameters=[
            OpenApiParameter(
                name='force',
                type=bool,
                location=OpenApiParameter.QUERY,
                description='Force the deletion of sandboxes',
                required=False,
            )
        ],
        request=None,
        responses={
            201: OpenApiResponse(
                response=serializers.PoolCleanupResultSerializer,
                description='Cleanup Requests created',
            ),
            **error_responses(400, 404),
        },
    )
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Deletes all unlocked sandboxes in a pool. With an optional parameter *force*, it forces
        the deletion. Sandboxes trainees allocated for themselves are in use although they are
        not locked, so they are left alone."""
        pool_id = kwargs['pool_id']
        self.get_object_for_org(Pool, org_field='definition__organization', pk=pool_id)
        all_pool_units = SandboxAllocationUnit.objects.filter(
            pool_id=pool_id, created_by_sub__isnull=True
        )
        pool_units = [
            unit
            for unit in all_pool_units
            if hasattr(unit, 'sandbox') and not hasattr(unit.sandbox, 'lock')
        ]
        force = request.GET.get('force', 'false') == 'true'
        skipped_unit_ids = sandbox_requests.create_cleanup_requests(pool_units, force)
        return Response(
            serializers.PoolCleanupResultSerializer({'skipped_unit_ids': skipped_unit_ids}).data,
            status=status.HTTP_201_CREATED,
        )


class PoolCleanupRequestFailedCreateView(OrgScopedMixin, APIView):
    """API view to create cleanup requests for failed sandboxes in a pool."""

    serializer_class = serializers.PoolCleanupRequestFailedSerializer
    queryset = CleanupRequest.objects.none()
    org_field = 'allocation_unit__pool__definition__organization'

    @extend_schema(
        parameters=[
            OpenApiParameter(
                name='force',
                type=bool,
                location=OpenApiParameter.QUERY,
                description='Force the deletion of sandboxes',
                required=False,
            )
        ],
        request=None,
        responses={
            201: OpenApiResponse(
                response=serializers.PoolCleanupResultSerializer,
                description='Cleanup Requests created',
            ),
            **error_responses(400, 404),
        },
    )
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Deletes all failed sandboxes in a pool. With an optional parameter *force*, it forces
        the deletion."""
        pool_id = kwargs['pool_id']
        self.get_object_for_org(Pool, org_field='definition__organization', pk=pool_id)
        all_pool_units = SandboxAllocationUnit.objects.filter(pool_id=pool_id)
        force = request.GET.get('force', 'false') == 'true'
        pool_units = [
            unit
            for unit in all_pool_units
            if unit.allocation_request.stages.filter(failed=True).count()
        ]
        skipped_unit_ids = sandbox_requests.create_cleanup_requests(pool_units, force)
        return Response(
            serializers.PoolCleanupResultSerializer({'skipped_unit_ids': skipped_unit_ids}).data,
            status=status.HTTP_201_CREATED,
        )


@extend_schema(
    request=None,
    responses={201: serializers.PoolCancelAllocationsResultSerializer, **error_responses(404)},
)
class PoolCancelAllocationsView(OrgScopedMixin, APIView):
    """
    post: Cancel all allocations of the pool. Queued units are removed, running builds are
    stopped and then cleaned up. Ready sandboxes and units being cleaned up are left alone.
    """

    permission_classes = [OrganizerPermission | AdminPermission]
    org_field = 'definition__organization'

    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Cancel the allocations; answer one result per affected unit."""
        pool = self.get_object_for_org(Pool, pk=kwargs['pool_id'])
        units = allocation_cancellation.cancel_pool_allocations(pool)
        return Response(
            serializers.PoolCancelAllocationsResultSerializer({'units': units}).data,
            status=status.HTTP_201_CREATED,
        )


@extend_schema(
    responses={
        200: OpenApiResponse(
            response=serializers.SandboxAllocationUnitSerializer(many=True),
            description='List of Sandbox Allocation Units',
        ),
        **SANDBOX_RESPONSES,
    }
)
class SandboxAllocationUnitListCreateView(OrgScopedMixin, SortableViewMixin, generics.ListCreateAPIView[Any]):
    """
    get: Get a list of Sandbox Allocation Units.
    """

    serializer_class = serializers.SandboxAllocationUnitSerializer
    sortable_fields = ('id', 'pool_id', 'created_by_id', 'comment')
    permission_classes = [DefaultModelPermission | TrainingAccessTokenPermission]
    trainee_self_service_methods = frozenset({'POST'})
    schema = GetOnlyPaginationSchema()
    org_field = 'pool__definition__organization'

    @override
    def get_queryset(self) -> QuerySet[Any, Any]:
        pool_id = self.kwargs['pool_id']
        self.get_object_for_org(Pool, org_field='definition__organization', pk=pool_id)
        return SandboxAllocationUnit.objects.filter(pool_id=pool_id)

    @extend_schema(
        parameters=[
            OpenApiParameter(
                name='count',
                type=int,
                location=OpenApiParameter.QUERY,
                description='Sandbox count parameter',
                required=False,
            ),
            OpenApiParameter(
                name=TRAINING_ACCESS_TOKEN_HEADER,
                type=str,
                location=OpenApiParameter.HEADER,
                description='Access token of the training that holds the pool. With it, the '
                'caller allocates one sandbox for themselves, which needs no organizer role; '
                'count must then be 1 or left out.',
                required=False,
            ),
        ],
        responses={
            status.HTTP_201_CREATED: OpenApiResponse(
                response=serializers.SandboxAllocationUnitSerializer(many=True),
                description='Created Sandbox Allocation Units',
            ),
            **POOL_REPOSITORY_RESPONSES,
            status.HTTP_403_FORBIDDEN: OpenApiResponse(
                response=utils.ErrorSerializer,
                description='Not allowed, or the training access token is not the one of the '
                'training holding the pool.',
            ),
            status.HTTP_409_CONFLICT: OpenApiResponse(
                response=utils.ErrorSerializer,
                description='The caller already has an active sandbox in the pool.',
            ),
        },
    )
    @override
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Create Sandbox Allocation Unit.
        For each Allocation Unit the Allocation Request is created in given pool.
        If count is not specified, builds *max_size - current size*.
        Query Parameters:
        - *count:* How many sandboxes to build. Optional (defaults to max_size - current size).
        Headers:
        - *X-Training-Access-Token:* Allocate one sandbox for the caller, e.g. a trainee of a
          training without pre-allocated sandboxes. The token must be the one of the training
          that holds the pool, and the caller may have one active sandbox in the pool.
        """
        pool = self.get_object_for_org(
            Pool, org_field='definition__organization', pk=kwargs['pool_id'],
        )
        count_param = request.GET.get('count')
        count: int | None = None
        if count_param is not None:
            try:
                count = int(count_param)
            except ValueError:
                raise exceptions.ValidationError(
                    f'Invalid parameter count: {count_param}'
                ) from None

        created_by = request.user if isinstance(request.user, User) else None
        training_access_token = request.headers.get(TRAINING_ACCESS_TOKEN_HEADER)
        if training_access_token is None:
            units = pools.create_sandboxes_in_pool(pool, created_by, count=count)
        else:
            units = self._allocate_for_caller(request, pool, count, training_access_token)
        return Response(
            self.serializer_class(units, many=True).data, status=status.HTTP_201_CREATED
        )

    @staticmethod
    def _allocate_for_caller(
        request: Request, pool: Pool, count: int | None, training_access_token: str
    ) -> list[SandboxAllocationUnit]:
        """Allocate one sandbox owned by the caller in a pool their training holds."""
        if count not in (None, 1):
            raise exceptions.ValidationError(
                'Allocating a sandbox for yourself builds exactly one; omit count or set it to 1.'
            )
        created_by_sub = get_caller_sub(request)
        if created_by_sub is None:
            raise exceptions.ValidationError(
                'Allocating a sandbox for yourself needs an authenticated caller.'
            )
        pools.validate_training_access_token(pool, training_access_token)
        assert isinstance(request.user, User)  # an authenticated caller has a sub
        units = pools.create_sandboxes_in_pool(
            pool, request.user, count=1, created_by_sub=created_by_sub
        )
        LOG.info('trainee_allocation_unit_created', pool_id=pool.id, unit_id=units[0].id)
        return units


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.SandboxAllocationUnitSerializer(),
            description='Retrieve a Sandbox Allocation Unit',
        ),
        **SANDBOX_RESPONSES,
    },
)
@extend_schema(
    methods=['PATCH'],
    request=serializers.SandboxAllocationUnitSerializer,
    responses={
        200: OpenApiResponse(
            response=serializers.SandboxAllocationUnitSerializer(),
            description='Updated Sandbox Allocation Unit',
        ),
        **POOL_RESPONSES,
    },
)
class SandboxAllocationUnitDetailUpdateView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """get: Retrieve a Sandbox Allocation Unit. A trainee may retrieve a unit they allocated."""

    serializer_class = serializers.SandboxAllocationUnitSerializer
    queryset = SandboxAllocationUnit.objects.all()
    lookup_url_kwarg = 'unit_id'
    permission_classes = [DefaultModelPermission | AllocationUnitOwnerPermission]
    trainee_self_service_methods = frozenset({'GET'})
    org_field = 'pool__definition__organization'

    def patch(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Partially update a sandbox allocation unit."""
        allocation_unit = self.get_object()
        serializer = self.serializer_class(allocation_unit, data=request.data, partial=True)
        if serializer.is_valid():
            serializer.save()
            return Response(serializer.data)
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


@extend_schema(
    parameters=[serializers.AllocationUnitByCreatorQuerySerializer],
    responses={
        200: OpenApiResponse(
            response=serializers.SandboxAllocationUnitSerializer(many=True),
            description='Allocation units the trainee allocated for themselves',
        ),
        **POOL_RESPONSES,
    },
)
class SandboxAllocationUnitByCreatorListView(OrgScopedMixin, generics.ListAPIView[Any]):
    """
    get: List the allocation units a trainee allocated for themselves, in all pools.
    A trainee may list only their own; the list is not paginated.
    """

    serializer_class = serializers.SandboxAllocationUnitSerializer
    queryset = SandboxAllocationUnit.objects.all()
    pagination_class = None
    permission_classes = [DefaultModelPermission | OwnCreatorSubQueryPermission]
    trainee_self_service_methods = frozenset({'GET'})
    org_field = 'pool__definition__organization'

    @override
    def list(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        query = serializers.AllocationUnitByCreatorQuerySerializer(data=request.query_params)
        query.is_valid(raise_exception=True)
        created_by_sub = query.validated_data['created_by_sub']
        units = self.get_queryset().filter(created_by_sub=created_by_sub)
        if created_by_sub == get_caller_sub(request):
            # The same sub from another identity provider is another person.
            units = units.filter(created_by=request.user)
        if query.validated_data.get('state') == 'ACTIVE':
            units = units.filter(SandboxAllocationUnit.is_active())
        units = units.select_related(
            'pool', 'created_by', 'allocation_request', 'cleanup_request', 'sandbox__lock'
        ).order_by('id')
        return Response(self.get_serializer(units, many=True).data)


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.AllocationRequestSerializer(),
            description='Retrieve Allocation Request',
        ),
        **SANDBOX_RESPONSES,
    },
)
class SandboxAllocationRequestView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """
    get: Retrieve a Sandbox Allocation Request for an Allocation Unit.
    Each Allocation Unit has exactly one Allocation Request.
    (There may occur a situation where it has none, then it returns 404.)
    """

    queryset = SandboxAllocationUnit.objects.all()
    lookup_url_kwarg = 'unit_id'
    serializer_class = serializers.AllocationRequestSerializer
    org_field = 'pool__definition__organization'

    @override
    def get_object(self) -> Any:
        unit = super().get_object()
        try:
            return unit.allocation_request
        except AttributeError:
            raise Http404(
                f'The allocation unit (ID={unit.id}) has no allocation request.'
            ) from None


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.AllocationRequestSerializer(),
            description='Retrieve Allocation Request',
        ),
        **SANDBOX_RESPONSES,
    },
)
class AllocationRequestDetailView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """get: Retrieve a Sandbox Allocation Request."""

    queryset = AllocationRequest.objects.all()
    serializer_class = serializers.AllocationRequestSerializer
    lookup_url_kwarg = 'request_id'
    org_field = 'allocation_unit__pool__definition__organization'


class AllocationRequestCancelView(OrgScopedMixin, generics.GenericAPIView[Any]):
    """API view to cancel an allocation request."""

    serializer_class = serializers.AllocationRequestSerializer
    queryset = AllocationRequest.objects.all()
    lookup_url_kwarg = 'request_id'
    org_field = 'allocation_unit__pool__definition__organization'

    @extend_schema(
        request=None,
        responses={
            status.HTTP_200_OK: serializers.StopPendingSerializer,
            **error_responses(400, 404),
        },
    )
    def patch(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """
        Cancel given Allocation Request and queue the cleanup of its unit.

        The cleanup is queued once every stage job is confirmed ended; a request whose stop
        stays pending answers stop_pending true and is cancelled again by a later call.
        """
        stop_pending = sandbox_requests.cancel_allocation_request_and_clean_up(self.get_object())
        return Response({'stop_pending': stop_pending})


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.CleanupRequestSerializer(), description='Retrieve Cleanup Request'
        ),
        **SANDBOX_RESPONSES,
    },
)
class SandboxCleanupRequestView(OrgScopedMixin, generics.RetrieveDestroyAPIView[Any], generics.CreateAPIView[Any]):  # pylint: disable=too-many-ancestors
    """API view to get, create, or delete a sandbox cleanup request.

    A trainee may get and create the cleanup request of a unit they allocated themselves.
    """

    queryset = SandboxAllocationUnit.objects.all()
    lookup_url_kwarg = 'unit_id'
    serializer_class = serializers.CleanupRequestSerializer
    permission_classes = [DefaultModelPermission | AllocationUnitOwnerPermission]
    trainee_self_service_methods = frozenset({'GET', 'POST'})
    org_field = 'pool__definition__organization'

    @override
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Retrieve a Sandbox Cleanup Request for an Allocation Unit.
        Each Allocation Unit has at most one Cleanup Request.
        If it has none, then it returns 404.
        """
        unit = self.get_object()
        try:
            request = unit.cleanup_request
        except AttributeError:
            raise Http404(f'The allocation unit (ID={unit.id}) has no cleanup request.') from None
        serializer = self.get_serializer(request)
        return Response(serializer.data)

    @extend_schema(
        parameters=[
            OpenApiParameter(
                name='force',
                type=bool,
                location=OpenApiParameter.QUERY,
                description='Force the deletion of the sandbox',
                required=False,
            )
        ],
        request=None,
        responses={
            201: OpenApiResponse(description='Cleanup Request created'),
            **error_responses(400, 404),
        },
    )
    @override
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Create cleanup request."""
        unit = self.get_object()
        if request.GET.get('force', 'false') == 'true':
            sandbox_requests.create_cleanup_request_force(unit, delete_pool=False)
        else:
            sandbox_requests.create_cleanup_request(unit)
        return Response(status=status.HTTP_201_CREATED)

    @extend_schema(
        responses={
            204: OpenApiResponse(description='Cleanup Request deleted'),
            **error_responses(400, 404),
        },
    )
    @override
    def delete(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Delete cleanup request. Must be finished or cancelled."""
        unit = self.get_object()
        sandbox_requests.delete_unit_cleanup_request(unit)
        return Response({}, status=status.HTTP_204_NO_CONTENT)


class SandboxAllocationStagesRestartView(OrgScopedMixin, generics.GenericAPIView[Any]):
    """API view to restart failed sandbox allocation stages."""

    serializer_class = serializers.SandboxAllocationUnitSerializer
    queryset = SandboxAllocationUnit.objects.all()
    lookup_url_kwarg = 'unit_id'
    org_field = 'pool__definition__organization'

    @extend_schema(
        responses={
            status.HTTP_201_CREATED: serializers.SandboxAllocationUnitSerializer,
            **POOL_RESPONSES,
        }
    )
    def patch(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """
        Restart all failed sandbox allocation stages.
        """
        allocation_unit = self.get_object()
        allocation_unit_updated = sandbox_requests.restart_allocation_stages(allocation_unit)

        serializer = self.serializer_class(allocation_unit_updated)
        return Response(serializer.data, status=status.HTTP_201_CREATED)


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.CleanupRequestSerializer, description='Retrieve Cleanup Request'
        ),
        **SANDBOX_RESPONSES,
    },
)
class CleanupRequestDetailView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """get: Retrieve a Sandbox Cleanup Request."""

    serializer_class = serializers.CleanupRequestSerializer
    queryset = CleanupRequest.objects.all()
    lookup_url_kwarg = 'request_id'
    org_field = 'allocation_unit__pool__definition__organization'


class CleanupRequestCancelView(OrgScopedMixin, generics.GenericAPIView[Any]):
    """API view to cancel a cleanup request."""

    serializer_class = serializers.CleanupRequestSerializer
    queryset = CleanupRequest.objects.all()
    lookup_url_kwarg = 'request_id'
    org_field = 'allocation_unit__pool__definition__organization'

    @extend_schema(
        request=None,
        responses={
            status.HTTP_200_OK: serializers.StopPendingSerializer,
            **error_responses(400, 404),
        },
    )
    def patch(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """
        Cancel given Cleanup Request.

        A request whose stop stays pending answers stop_pending true and is cancelled again by
        a later call.
        """
        stop_pending = sandbox_requests.cancel_cleanup_request(self.get_object())
        return Response({'stop_pending': stop_pending})


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.TerraformAllocationStageSerializer,
            description='Retrieve Terraform Allocation Stage',
        ),
        **error_responses(404),
    },
)
class TerraformAllocationStageDetailView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """
    get: Retrieve an `openstack` allocation stage.
    Null `status` and `status_reason` attributes mean, that stack does not have them;
    AKA it does not exist in OpenStack.
    A request whose stage is not created yet answers 404.
    """

    serializer_class = serializers.TerraformAllocationStageSerializer
    queryset = AllocationRequest.objects.all()
    lookup_url_kwarg = 'request_id'
    org_field = 'allocation_unit__pool__definition__organization'

    @override
    def get_object(self) -> Any:
        request = super().get_object()
        try:
            stage = request.stackallocationstage
        except ObjectDoesNotExist as exc:
            raise Http404('The allocation stage was not created yet.') from exc
        return stage_handlers.AllocationStackStageHandler(stage).stage


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.TerraformCleanupStageSerializer,
            description='Retrieve Terraform Cleanup Stage',
        ),
        **error_responses(404),
    },
)
class TerraformCleanupStageDetailView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """
    get: Retrieve an `openstack` Cleanup stage.
    A request whose stage is not created yet answers 404.
    """

    serializer_class = serializers.TerraformCleanupStageSerializer
    queryset = CleanupRequest.objects.all()
    lookup_url_kwarg = 'request_id'
    org_field = 'allocation_unit__pool__definition__organization'

    @override
    def get_object(self) -> Any:
        request = super().get_object()
        try:
            return request.stackcleanupstage
        except ObjectDoesNotExist as exc:
            raise Http404('The cleanup stage was not created yet.') from exc


class TerraformAllocationStageOutputListView(OrgScopedMixin, stage_outputs.StageOutputView):
    """get: Retrieve the output rows of a `Terraform` allocation stage."""

    queryset = AllocationRequest.objects.all()
    stage_attribute = 'stackallocationstage'
    outputs_attribute = 'terraform_outputs'
    org_field = 'allocation_unit__pool__definition__organization'

    def _get_stage(self, request_id: int) -> Any | None:
        sandbox_request = self.get_object_for_org(self.queryset.model, pk=request_id)
        return getattr(sandbox_request, self.stage_attribute, None)


class TerraformCleanupStageOutputListView(OrgScopedMixin, stage_outputs.StageOutputView):
    """get: Retrieve the output rows of a `Terraform` cleanup stage."""

    queryset = CleanupRequest.objects.all()
    stage_attribute = 'stackcleanupstage'
    outputs_attribute = 'terraform_outputs'
    org_field = 'allocation_unit__pool__definition__organization'

    def _get_stage(self, request_id: int) -> Any | None:
        sandbox_request = self.get_object_for_org(self.queryset.model, pk=request_id)
        return getattr(sandbox_request, self.stage_attribute, None)


#########################################
# POOLS OF SANDBOXES MANIPULATION VIEWS #
#########################################


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.SandboxSerializer(many=True), description='List of Sandboxes'
        ),
        **SANDBOX_RESPONSES,
    },
)
class PoolSandboxListView(OrgScopedMixin, SortableViewMixin, generics.ListAPIView[Any]):
    """API view to list all ready sandboxes in a pool."""

    serializer_class = serializers.SandboxSerializer
    permission_classes = [OrganizerPermission | AdminPermission]
    sortable_fields = ('id', 'allocation_unit_id', 'ready')
    org_field = 'allocation_unit__pool__definition__organization'

    @override
    def get_queryset(self) -> QuerySet[Any, Any]:
        pool_id = self.kwargs.get('pool_id')
        pool = self.get_object_for_org(Pool, org_field='definition__organization', pk=pool_id)
        return Sandbox.objects.filter(
            allocation_unit_id__in=pool.allocation_units.values_list('id', flat=True),
            ready=True,
        )


GET_AND_LOCK_RESPONSES = {
    status.HTTP_409_CONFLICT: OpenApiResponse(
        description='No free sandboxes; all sandboxes are locked.',
        response=utils.ErrorSerializer,
    ),
    **SANDBOX_RESPONSES,
}


class SandboxGetAndLockView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """API view to retrieve an unlocked sandbox from a pool and lock it."""

    serializer_class = serializers.SandboxSerializer
    queryset = Sandbox.objects.filter(ready=True)  # To allow trainee to access training run!
    lookup_url_kwarg = 'pool_id'
    org_field = 'allocation_unit__pool__definition__organization'

    @extend_schema(
        parameters=[
            OpenApiParameter(
                name=TRAINING_ACCESS_TOKEN_HEADER,
                type=str,
                location=OpenApiParameter.HEADER,
                description='Access token of the training that holds the pool.',
                required=True,
            ),
        ],
        responses=GET_AND_LOCK_RESPONSES,
    )
    @override
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """
        Get unlocked sandbox in given pool and lock it.
        Return 409 if all are locked, 403 if training access token invalid
        or 400 if there is no lock.
        """
        pool_id = self.kwargs.get('pool_id')
        pool = self.get_object_for_org(Pool, org_field='definition__organization', id=pool_id)
        pools.validate_training_access_token(pool, self._training_access_token(request))

        created_by = request.user if isinstance(request.user, User) else None
        sandbox = pools.get_unlocked_sandbox(pool, created_by)
        if not sandbox:
            return Response(
                {'detail': 'All sandboxes are already locked.'}, status=status.HTTP_409_CONFLICT
            )
        return Response(self.serializer_class(sandbox).data)

    def _training_access_token(self, request: Request) -> str | None:
        """Return the training access token the caller sent."""
        return request.headers.get(TRAINING_ACCESS_TOKEN_HEADER)


class SandboxGetAndLockByPathView(SandboxGetAndLockView):
    """The get-and-lock endpoint taking the training access token in the URL path.

    A token in the path ends up in access logs, so callers send it in the header instead.
    Kept until backend-training has switched to the header.
    """

    @extend_schema(
        operation_id='pools_sandboxes_get_and_lock_by_path_retrieve',
        deprecated=True,
        responses=GET_AND_LOCK_RESPONSES,
    )
    @override
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """
        Deprecated: use the endpoint without the token in the path, sending the token in the
        X-Training-Access-Token header.
        """
        return super().get(request, *args, **kwargs)

    @override
    def _training_access_token(self, request: Request) -> str | None:
        """Return the training access token from the URL path."""
        return self.kwargs.get('training_access_token')


#######################################
# SANDBOX MANIPULATION VIEWS #
#######################################


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(response=serializers.SandboxSerializer, description='Sandbox details'),
        **SANDBOX_RESPONSES,
    },
)
class SandboxDetailView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """get: Retrieve a sandbox."""

    serializer_class = serializers.SandboxSerializer
    lookup_url_kwarg = 'sandbox_uuid'
    queryset = Sandbox.objects.filter(ready=True)
    permission_classes = [OrganizerPermission | AdminPermission]
    org_field = 'allocation_unit__pool__definition__organization'


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.SandboxLockSerializer, description='Sandbox Lock details'
        ),
        **SANDBOX_RESPONSES,
    },
)
@extend_schema(
    methods=['POST'],
    responses={
        201: OpenApiResponse(
            response=serializers.SandboxLockSerializer, description='Sandbox Lock created'
        ),
        **SANDBOX_RESPONSES,
    },
)
class SandboxAllocationUnitLockRetrieveCreateDestroyView(
    OrgScopedMixin,
    generics.RetrieveDestroyAPIView[Any],
    generics.CreateAPIView[Any],  # pylint: disable=too-many-ancestors
):
    """
    post: Create locks for given sandbox allocation unit if its sandbox exists.
    delete: Destroy locks for given sandbox allocation unit if its sandbox exists.
        A trainee may unlock a unit they allocated."""

    queryset = SandboxAllocationUnit.objects.all()
    lookup_url_kwarg = 'unit_id'
    serializer_class = serializers.SandboxLockSerializer
    permission_classes = [DefaultModelPermission | AllocationUnitOwnerPermission]
    trainee_self_service_methods = frozenset({'DELETE'})
    org_field = 'pool__definition__organization'

    @override
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """get: Retrieve lock for given sandbox allocation unit if its sandbox exists."""
        allocation_unit = self.get_object()
        if not hasattr(allocation_unit, 'sandbox'):
            raise Http404(f'Sandbox allocation unit {allocation_unit.id} has no sandbox.')
        sandbox_id = allocation_unit.sandbox.id
        lock = SandboxLock.objects.get(sandbox=sandbox_id)
        return Response(self.get_serializer(lock).data)

    @override
    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Lock sandbox of given sandbox allocation unit if the sandbox exists."""
        allocation_unit = self.get_object()
        if not hasattr(allocation_unit, 'sandbox'):
            raise Http404(f'Sandbox allocation unit {allocation_unit.id} has no sandbox.')
        sandbox = allocation_unit.sandbox
        created_by = request.user if isinstance(request.user, User) else None
        lock = sandboxes.lock_sandbox(sandbox=sandbox, created_by=created_by)
        return Response(self.get_serializer(lock).data, status=status.HTTP_201_CREATED)

    @override
    def delete(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Delete lock of given sandbox allocation unit if it has sandbox.
        Unlocking a sandbox that is not locked succeeds too: a sandbox a trainee allocated
        for themselves is never locked, and its training releases it the same way."""
        allocation_unit = self.get_object()
        if not hasattr(allocation_unit, 'sandbox'):
            raise Http404(f'Sandbox allocation unit {allocation_unit.id} has no sandbox.')
        SandboxLock.objects.filter(sandbox=allocation_unit.sandbox.id).delete()
        return Response(status=status.HTTP_204_NO_CONTENT)


@extend_schema_view(get=extend_schema(operation_id='sandboxes_topology_retrieve'))
@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.TopologySerializer, description='Topology details'
        ),
        **SANDBOX_RESPONSES,
    },
)
class SandboxTopologyView(OrgScopedMixin, generics.RetrieveAPIView[Any]):
    """
    get: Get topology data for given sandbox.
    Hosts specified as hidden are filtered out, but the network is still visible.
    """

    queryset = Sandbox.objects.filter(ready=True)
    lookup_url_kwarg = 'sandbox_uuid'
    serializer_class = serializers.TopologySerializer
    org_field = 'allocation_unit__pool__definition__organization'

    @override
    def get_object(self) -> Any:
        sandbox = super().get_object()
        users_roles = roles.resolve_users_roles(self.request, sandbox.allocation_unit.pool)
        return sandboxes.get_sandbox_topology(sandbox, users_roles)


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(response=serializers.NodeSerializer, description='Node details'),
        **SANDBOX_RESPONSES,
    },
)
@extend_schema(
    methods=['PATCH'],
    request=serializers.NodeActionSerializer,
    responses={
        status.HTTP_200_OK: OpenApiResponse(description='Success, no content returned'),
        **SANDBOX_RESPONSES,
    },
)
class SandboxVMDetailView(OrgScopedMixin, generics.GenericAPIView[Any]):
    """API view to retrieve VM details and perform actions on a VM in a sandbox."""

    queryset = Sandbox.objects.filter(ready=True)
    lookup_url_kwarg = 'sandbox_uuid'
    serializer_class = serializers.NodeSerializer
    org_field = 'allocation_unit__pool__definition__organization'

    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Retrieve a VM info.
        Important Statuses:
        - ACTIVE (vm is active and running)
        - REBOOT (vm rebooting)
        - SUSPENDED (vm suspended)
        - ... https://developer.openstack.org/api-guide/compute/server_concepts.html#server-status
        """
        sandbox = self._get_sandbox_holding(kwargs['vm_name'])
        node = nodes.get_node(sandbox, kwargs['vm_name'])
        return Response(serializers.NodeSerializer(node).data)

    def patch(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Perform specified action on given VM.
        Available actions are:
        - suspend
        - resume
        - reboot
        """
        sandbox = self._get_sandbox_holding(kwargs['vm_name'])
        try:
            action = request.data['action']
        except KeyError:
            raise exceptions.ValidationError('No action specified!') from None
        nodes.node_action(sandbox, kwargs['vm_name'], action)
        return Response()

    def _get_sandbox_holding(self, vm_name: str) -> Sandbox:
        """Return the requested sandbox, raising Http404 when its topology has no such node."""
        sandbox = self.get_object()
        if sandboxes.get_topology_instance(sandbox).get_node(vm_name) is None:
            raise Http404(f"Sandbox {sandbox.id} has no node '{vm_name}'.")
        return sandbox


class SandboxVMConsoleView(OrgScopedMixin, APIView):
    """API view to get a console URL for a VM in a sandbox."""

    queryset = Sandbox.objects.none()
    org_field = 'allocation_unit__pool__definition__organization'

    @extend_schema(responses={200: OpenApiResponse(description='Console URL'), **SANDBOX_RESPONSES})
    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Get a console for given machine. It is active for 2 hours.
        But when the connection is active, it does not disconnect.
        """
        sandbox = self.get_object_for_org(Sandbox, pk=kwargs['sandbox_uuid'], ready=True)
        console_url = nodes.get_console_url(sandbox, kwargs['vm_name'])
        return (
            Response({'url': console_url})
            if console_url
            else Response(status=status.HTTP_202_ACCEPTED)
        )


@extend_schema(responses={200: OpenApiResponse(description='SSH Config File'), **SANDBOX_RESPONSES})
class SandboxUserSSHAccessView(OrgScopedMixin, APIView):
    """API view to generate SSH config and per-role keys for user access to a sandbox."""

    queryset = Sandbox.objects.none()
    org_field = 'allocation_unit__pool__definition__organization'

    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response | HttpResponse:
        """Return a zip with the SSH config and private keys for this sandbox.

        The zip always carries the sandbox's flat private key, plus one further
        private-key file per role the requesting user holds; each host entry in
        the config points at whichever of those keys that host's declared role
        admits, or the flat key when the host declares no role. A privileged
        requester (organizer/admin) receives every declared role's key.
        """
        sandbox = self.get_object_for_org(Sandbox, pk=kwargs['sandbox_uuid'], ready=True)
        users_roles = roles.resolve_users_roles(request, sandbox.allocation_unit.pool)
        in_memory_zip_file = sandboxes.get_user_ssh_access(sandbox, users_roles)
        response = HttpResponse(FileWrapper(in_memory_zip_file), content_type='application/zip')
        response['Content-Disposition'] = (
            f'attachment; filename=user-ssh-access-pool-{sandbox.allocation_unit.pool.id}'
            f'-sandbox-{sandbox.allocation_unit.id}.zip'
        )
        return response


@extend_schema(responses={200: OpenApiResponse(description='Man IP'), **SANDBOX_RESPONSES})
class SandboxManOutPortIPView(OrgScopedMixin, APIView):
    """API view to retrieve the MAN out-port IP address for a sandbox."""

    queryset = Sandbox.objects.none()
    org_field = 'allocation_unit__pool__definition__organization'

    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Retrieve a man out port ip address."""
        sandbox = self.get_object_for_org(Sandbox, pk=kwargs['sandbox_uuid'], ready=True)
        man_ip = sandboxes.get_topology_instance(sandbox).ip
        return Response({'ip': man_ip})


@extend_schema(responses={200: OpenApiResponse(description='SSH Config File'), **SANDBOX_RESPONSES})
class PoolManagementSSHAccessView(OrgScopedMixin, APIView):
    """API view to generate management SSH access config for a pool."""

    queryset = Pool.objects.none()
    org_field = 'definition__organization'

    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response | HttpResponse:
        """Generate SSH config for User access to this sandbox.
        Some values are user specific, the config contains placeholders for them."""
        pool = self.get_object_for_org(Pool, pk=kwargs['pool_id'])
        in_memory_zip_file = pools.get_management_ssh_access(pool)
        response = HttpResponse(FileWrapper(in_memory_zip_file), content_type='application/zip')
        response['Content-Disposition'] = 'attachment; filename=ssh-access.zip'
        return response


class SandboxConsolesView(OrgScopedMixin, APIView):
    """API view to retrieve SPICE console URLs for all nodes in a sandbox topology."""

    queryset = Sandbox.objects.none()
    org_field = 'allocation_unit__pool__definition__organization'

    @extend_schema(
        responses={200: OpenApiResponse(description='Console URLs'), **SANDBOX_RESPONSES},
        description='Console URLs',
    )
    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Retrieve spice console urls for all machines in the topology. Returns 202 if
        consoles are not ready yet."""
        sandbox = self.get_object_for_org(Sandbox, pk=kwargs['sandbox_uuid'], ready=True)
        topology_instance = sandboxes.get_topology_instance(sandbox)
        node_names = [host.name for host in topology_instance.get_hosts() if not host.hidden] + [
            router.name for router in topology_instance.get_routers()
        ]
        consoles = {}
        is_ready = True
        for name in node_names:
            console_url = nodes.get_console_url(sandbox, name)
            if not console_url:
                is_ready = False
            consoles[name] = console_url
        return Response(consoles) if is_ready else Response(status=status.HTTP_202_ACCEPTED)


@extend_schema(responses={200: OpenApiResponse(description='Variables List'), **SANDBOX_RESPONSES})
class PoolVariablesView(OrgScopedMixin, APIView):
    """API view to retrieve APG variable names from a pool's sandbox definition."""

    queryset = Pool.objects.none()
    org_field = 'definition__organization'

    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Retrieve APG variables from sandbox definition of this pool, empty list if variables.yml
        was not found."""
        pool = self.get_object_for_org(Pool, pk=kwargs['pool_id'])
        definition = pool.definition
        variable_names = []
        try:
            variables = definitions.get_variables(
                definition.url, definition.rev, settings.CRCZP_CONFIG
            )
            variable_names = [variable.name for variable in variables]
        except exceptions.GitError:
            pass
        return Response({'variables': variable_names})


def _grants_by_user(pool: Pool) -> dict[int, list[str]]:
    """Return a pool's role grants keyed by user id."""
    by_user: dict[int, list[str]] = {}
    for grant in PoolRoleGrant.objects.filter(pool=pool):
        by_user.setdefault(grant.user, []).append(grant.role)
    return by_user


def _get_pool_declared_roles(pool: Pool) -> set[str] | None:
    """Return the role names the pool's pinned definition revision declares.

    Returns None, logging a warning, if that revision cannot be read.
    """
    try:
        topology_definition = definitions.get_definition(
            pool.definition.url, pool.rev_sha, settings.CRCZP_CONFIG, definition_obj=pool.definition
        )
    except exceptions.GitError as ex:
        LOG.warning(
            "Failed to read pool's definition for role validation; skipping validation",
            pool_id=pool.id,
            exc_info=ex,
        )
        return None
    return topology_definition.get_declared_roles()


@extend_schema(
    methods=['GET'],
    responses={
        200: OpenApiResponse(
            response=serializers.PoolRoleGrantsSerializer, description='Grants held in the pool'
        ),
        **POOL_RESPONSES,
    },
)
@extend_schema(
    methods=['POST'],
    request=serializers.PoolRoleGrantsSerializer,
    responses={
        200: OpenApiResponse(
            response=serializers.PoolRoleGrantsSerializer,
            description="The pool's grants after the call",
        ),
        400: OpenApiResponse(description="A role name is not declared by the pool's definition"),
        **POOL_RESPONSES,
    },
)
class PoolRolesView(OrgScopedMixin, APIView):
    """
    get: Retrieve role grants held in a pool.
    post: Replace the roles of the users named in the body. A user absent from the body is
    untouched; an empty list removes that user's grants.
    """

    queryset = PoolRoleGrant.objects.all()
    org_field = 'pool__definition__organization'

    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Return the pool's role grants keyed by user id."""
        pool = self.get_object_for_org(Pool, org_field='definition__organization', pk=kwargs['pool_id'])
        return Response(serializers.PoolRoleGrantsSerializer(_grants_by_user(pool)).data)

    def post(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Replace the roles of the users named in the body."""
        pool = self.get_object_for_org(Pool, org_field='definition__organization', pk=kwargs['pool_id'])
        body = serializers.PoolRoleGrantsSerializer().to_internal_value(request.data)

        declared_roles = _get_pool_declared_roles(pool)
        if declared_roles is not None:
            undeclared = [
                {'user': user_id, 'role': role_name}
                for user_id, role_names in body.items()
                for role_name in role_names
                if role_name not in declared_roles
            ]
            if undeclared:
                return Response(
                    {
                        'detail': "One or more roles are not declared by the pool's definition.",
                        'undeclared': undeclared,
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )

        with transaction.atomic():
            for user_id, role_names in body.items():
                PoolRoleGrant.objects.filter(pool=pool, user=user_id).delete()
                PoolRoleGrant.objects.bulk_create([
                    PoolRoleGrant(pool=pool, user=user_id, role=role_name)
                    for role_name in role_names
                ])

        return Response(serializers.PoolRoleGrantsSerializer(_grants_by_user(pool)).data)


@extend_schema_view(
    get=extend_schema(operation_id='sandboxes_topology_node_connection_data_retrieve')
)
@extend_schema(
    responses={
        200: OpenApiResponse(
            response=serializers.NodeAccessDataSerializer,
            description=(
                'Information necessary to access the node via Guacamole or other alternative.'
            ),
        ),
        **SANDBOX_RESPONSES,
    }
)
class TopologyNodeConnectionData(OrgScopedMixin, APIView):
    """API view to retrieve connection data for a node in a sandbox topology."""

    queryset = Sandbox.objects.none()
    serializer_class = serializers.NodeAccessDataSerializer
    org_field = 'allocation_unit__pool__definition__organization'

    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Retrieves data needed to establish connection to a node in the topology."""
        sandbox = self.get_object_for_org(Sandbox, pk=kwargs['sandbox_uuid'], ready=True)
        if sandbox is None:
            raise Http404(f'Sandbox with UUID {kwargs["sandbox_uuid"]} does not exist.')
        node_name = kwargs['node_name']
        topology_instance = sandboxes.get_topology_instance(sandbox)
        node = topology_instance.get_node(node_name)
        if node is None:
            raise Http404(
                f'Node with name {node_name} does not exist'
                f' in the topology of sandbox {sandbox.id}.'
            )
        users_roles = roles.resolve_users_roles(request, sandbox.allocation_unit.pool)
        return Response(
            serializers.NodeAccessDataSerializer(
                nodes.get_node_access_data(topology_instance, node, users_roles)
            ).data
        )


@extend_schema(
    responses={
        200: OpenApiResponse(
            response=serializers.SandboxVpnConfigSerializer,
            description='Netbird VPN client configuration for this sandbox.',
        ),
        **SANDBOX_RESPONSES,
    }
)
class SandboxVpnView(OrgScopedMixin, APIView):
    """
    Returns the Netbird VPN client configuration for this sandbox.

    The setup key granted is scoped to the requesting user's own roles in the
    pool: a role-free pool grants its one shared access setup key to everyone.
    A role-declaring pool grants a role's own key to a single-role holder, one
    key spanning every held role's access group to a multi-role holder or a
    privileged requester (minted on the first request for that role
    combination and reused afterwards), and the shared key to a requester
    holding none of the sandbox's roles. ``routes`` is the union of the CIDRs
    of entrypoints the same roles can reach.

    ``setup_key`` is null whenever ``reason`` is not: ``no_role`` (the requester
    holds none of the sandbox's roles and no shared key is provisioned either),
    ``not_provisioned`` (the sandbox has no VPN, or the Netbird objects the
    requester is admitted to never finished provisioning), or ``error``
    (minting a multi-role key failed). ``reason`` is null whenever ``setup_key``
    is present.

    ``command`` is the ready-to-run NetBird CLI line a client pastes to connect
    (it embeds ``management_url`` and ``setup_key``); it is null whenever
    ``setup_key`` is null, so the frontend can key its connect button off either
    field. The structured ``management_url``/``setup_key``/``routes`` fields are
    retained so callers can also consume the configuration programmatically or
    render the reachable ``routes``.

    Uses the default permission classes (like the sibling sandbox read views),
    so it is accessible to any authenticated user who can read the sandbox,
    including trainees.
    """

    queryset = Sandbox.objects.none()
    serializer_class = serializers.SandboxVpnConfigSerializer
    org_field = 'allocation_unit__pool__definition__organization'

    # noinspection PyMethodMayBeStatic
    def get(self, request: Request, *args: Any, **kwargs: Any) -> Response:
        """Returns the Netbird VPN client configuration for this sandbox."""
        sandbox = self.get_object_for_org(Sandbox, pk=self.kwargs['sandbox_uuid'], ready=True)
        users_roles = roles.resolve_users_roles(request, sandbox.allocation_unit.pool)
        setup_key, reason = netbird.resolve_vpn_setup_key_with_reason(sandbox, users_roles)
        management_url = get_client_management_url()

        routes: list[str] = []
        command: str | None = None
        if setup_key:
            routes = netbird.resolve_vpn_routes(sandbox, users_roles)
            # Build the command server-side so the NetBird CLI syntax lives in
            # one place; shlex.quote keeps a key/URL with shell-special
            # characters from breaking when pasted into a shell.
            command = (
                f'netbird up --management-url {shlex.quote(management_url)}'
                f' --setup-key {shlex.quote(setup_key)}'
            )

        return Response({
            'management_url': management_url,
            'setup_key': setup_key,
            'reason': reason,
            'routes': routes,
            'command': command,
        })
