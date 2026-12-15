"""Organization context extraction from OIDC-verified requests."""

import structlog
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.request import Request

from crczp.sandbox_uag.permissions import EndpointPermissionClass, caller_has_role

LOG = structlog.get_logger()

ORG_ID_CLAIM = 'organization'
ORG_HEADER = 'HTTP_X_ORG_ID'


def _get_org_memberships(request: Request) -> list[str]:
    """Return the list of orgs the caller belongs to, from the token claim."""
    auth = request.auth
    if not isinstance(auth, dict):
        LOG.warning('org_id_missing', reason='request.auth is not a dict')
        raise PermissionDenied('Organization context required.')

    raw = auth.get(ORG_ID_CLAIM)
    if raw is None:
        LOG.warning('org_id_missing', reason='organization claim absent', sub=auth.get('sub'))
        raise PermissionDenied('Organization context required.')

    if isinstance(raw, dict):
        orgs = [str(k) for k in raw.keys() if k]
    elif isinstance(raw, str):
        orgs = [raw]
    elif isinstance(raw, list):
        orgs = [str(o) for o in raw if o]
    else:
        orgs = [str(raw)]

    if not orgs:
        LOG.warning('org_id_empty', reason='organization claim resolved to empty list', sub=auth.get('sub'))
        raise PermissionDenied('Organization context required.')

    return orgs


def get_org_id(request: Request) -> str:
    """Return the active org for this request.

    If the caller belongs to one org, that org is used automatically.
    If the caller belongs to multiple orgs, the X-Org-Id header selects which
    one this request targets. The header value must be in the caller's org list.
    """
    orgs = _get_org_memberships(request)

    header_value = request.META.get(ORG_HEADER)
    if header_value:
        header_value = header_value.strip().lstrip('/')

    if len(orgs) == 1:
        if header_value and header_value != orgs[0]:
            raise PermissionDenied(f'You are not a member of organization {header_value!r}.')
        return orgs[0]

    # Multiple orgs — header is required.
    if not header_value:
        raise ValidationError(
            f'You belong to multiple organizations ({", ".join(orgs)}). '
            f'Set the X-Org-Id header to select which one.'
        )

    if header_value not in orgs:
        raise PermissionDenied(f'You are not a member of organization {header_value!r}.')

    LOG.debug('org_selected', org_id=header_value, available=orgs,
              user=getattr(request.user, 'username', None))
    return header_value


def is_platform_admin(request: Request) -> bool:
    """Check if the caller has the platform ADMIN role (bypasses org scoping)."""
    return caller_has_role(request, EndpointPermissionClass.AccessLevel.ADMIN)


def has_org_membership(request: Request) -> bool:
    """Return True if the caller's token names at least one organization."""
    try:
        return bool(_get_org_memberships(request))
    except PermissionDenied:
        return False


def resolve_definition_owner(request: Request, want_shared: bool) -> str | None:
    """Return the organization a new definition belongs to, or None for a shared definition.

    * ``want_shared`` is allowed for platform admins only.
    * An admin who belongs to no organization always creates shared definitions:
      shared catalogue authoring is the only kind of authoring outside an organization.
    * Everyone else creates in their active organization (see :func:`get_org_id`).
    """
    admin = is_platform_admin(request)
    if want_shared:
        if not admin:
            LOG.warning('shared_create_denied', reason='not_admin',
                        user=getattr(request.user, 'username', None))
            raise PermissionDenied('Only platform admins can create shared definitions.')
        return None
    if admin and not has_org_membership(request):
        return None
    return get_org_id(request)
