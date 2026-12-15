"""REST API view for platform settings (admin only)."""

from typing import Any

from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import serializers as drf_serializers
from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from crczp.sandbox_definition_app.models import PlatformSettings
from crczp.sandbox_uag.permissions import AdminPermission


class PlatformSettingsSerializer(drf_serializers.Serializer[Any]):
    managed_repo_url = drf_serializers.URLField(required=False, allow_blank=True)


@extend_schema(
    methods=['GET'],
    responses={200: PlatformSettingsSerializer},
)
@extend_schema(
    methods=['PUT'],
    request=PlatformSettingsSerializer,
    responses={
        200: PlatformSettingsSerializer,
        403: OpenApiResponse(description='Forbidden — admin only'),
    },
)
class PlatformSettingsView(APIView):
    """Get or update platform-wide settings. Admin only."""

    permission_classes = [AdminPermission]

    def get(self, request: Request, *_args: Any, **_kwargs: Any) -> Response:
        settings = PlatformSettings.load()
        return Response(PlatformSettingsSerializer(settings).data)

    def put(self, request: Request, *_args: Any, **_kwargs: Any) -> Response:
        serializer = PlatformSettingsSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        settings = PlatformSettings.load()
        for key, value in serializer.validated_data.items():
            setattr(settings, key, value)
        settings.save()
        return Response(PlatformSettingsSerializer(settings).data)
