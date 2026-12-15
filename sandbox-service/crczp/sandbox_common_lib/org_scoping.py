"""Centralized organization-scoped queryset filtering for DRF views."""

import structlog
from django.db.models import Q
from django.http import Http404
from rest_framework.exceptions import PermissionDenied
from rest_framework.permissions import SAFE_METHODS
from rest_framework.request import Request

from crczp.sandbox_common_lib.org_context import get_org_id, is_platform_admin
from crczp.sandbox_common_lib.utils import get_object_or_404

LOG = structlog.get_logger()

SHARED_READ_ONLY_MESSAGE = (
    'Shared definitions can only be changed by platform admins. '
    'Copy it into your organization to make changes.'
)


class OrgScopedMixin:
    """DRF mixin that restricts querysets and manual lookups to the caller's org.

    Platform admins (ADMIN role) bypass org scoping and see all records.
    Missing org_id on a non-admin request raises 403 (fail-closed).

    Set ``org_field`` on the view to the ORM lookup path for the org column.
    Defaults to ``'organization'`` (direct field on the model). For models
    that reach the org through a FK, use the Django ORM path, e.g.
    ``'definition__organization'``.

    Shared catalogue: views of shareable models use ``SharedCatalogueScopedMixin``
    (or set ``shared_field``). Shared rows are then visible on reads (GET, HEAD,
    OPTIONS) to every organization, but never on writes: a non-admin write to a
    shared row gets 403. Views without ``shared_field`` never expose shared rows
    to non-admins.

    Usage:
        class MyView(SharedCatalogueScopedMixin, generics.ListAPIView):
            queryset = Definition.objects.all()
            ...

        class PoolView(OrgScopedMixin, generics.ListAPIView):
            queryset = Pool.objects.all()
            org_field = 'definition__organization'
    """

    request: Request
    org_field: str = 'organization'
    shared_field: str | None = None

    def _is_read(self) -> bool:
        return self.request.method in SAFE_METHODS

    def _scope_q(self, org_id: str, org_field: str, shared_field: str | None) -> Q:
        q = Q(**{org_field: org_id})
        if shared_field and self._is_read():
            q |= Q(**{shared_field: True})
        return q

    def get_queryset(self):
        parent_get_queryset = getattr(super(), 'get_queryset', None)
        if parent_get_queryset is None:
            qs = self.__class__.queryset.all()
        else:
            qs = parent_get_queryset()
        if is_platform_admin(self.request):
            LOG.debug('org_scope_bypass', reason='admin', user=getattr(self.request.user, 'username', None))
            return qs
        org_id = get_org_id(self.request)
        LOG.debug('org_scope_filter', org_id=org_id, field=self.org_field, user=getattr(self.request.user, 'username', None))
        return qs.filter(self._scope_q(org_id, self.org_field, self.shared_field))

    def get_object(self):
        """Resolve the object, turning a non-admin write to a shared row into 403 instead of 404."""
        try:
            return super().get_object()  # type: ignore[misc]
        except Http404:
            self._raise_if_shared_write(self.__class__.queryset.model, self.shared_field, **{
                self.lookup_field: self.kwargs[self.lookup_url_kwarg or self.lookup_field],  # type: ignore[attr-defined]
            })
            raise

    def _raise_if_shared_write(self, model, shared_field: str | None, **kwargs) -> None:
        if shared_field is None or self._is_read():
            return
        if model.objects.filter(**kwargs, **{shared_field: True}).exists():
            LOG.info('org_scope_denied', reason='shared_write', model=model.__name__,
                     user=getattr(self.request.user, 'username', None), **kwargs)
            raise PermissionDenied(SHARED_READ_ONLY_MESSAGE)

    def get_object_for_org(self, model, *, org_field=None, **kwargs):
        """Org-safe replacement for get_object_or_404 in views that do manual lookups.

        Uses the view's ``org_field``/``shared_field``; pass ``org_field`` when the
        lookup model differs from the view's primary model.
        """
        if is_platform_admin(self.request):
            LOG.debug('org_scope_bypass_manual', reason='admin', model=model.__name__)
            return get_object_or_404(model, **kwargs)
        org_id = get_org_id(self.request)
        field = org_field or self.org_field
        try:
            return get_object_or_404(model, self._scope_q(org_id, field, self.shared_field), **kwargs)
        except Http404:
            self._raise_if_shared_write(model, self.shared_field, **kwargs)
            raise


class SharedCatalogueScopedMixin(OrgScopedMixin):
    """``OrgScopedMixin`` for models with a ``shared`` flag (the shared catalogue)."""

    shared_field = 'shared'
