"""Shared catalogue: admins author shared definitions, every organization reads and copies them."""

import os
from typing import Any, cast
from unittest import mock

import pytest
from django.conf import settings
from django.contrib.auth import models as auth_models
from django.contrib.auth.models import Group
from django.db import IntegrityError, transaction
from rest_framework.test import APIRequestFactory, force_authenticate

from crczp.sandbox_common_lib.org_context import resolve_definition_owner
from crczp.sandbox_definition_app import views
from crczp.sandbox_definition_app.lib import managed_definitions
from crczp.sandbox_definition_app.models import Definition
from crczp.sandbox_uag.auth import create_roles, get_unique_username
from crczp.sandbox_uag.permissions import EndpointPermissionClass

pytestmark = pytest.mark.django_db

AccessLevel = EndpointPermissionClass.AccessLevel
ROLES_DEFINITION = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(__file__))),
    'sandbox_service_project',
    'permissions',
    'roles.yml',
)
EXTERNAL_URL = 'https://gitlab.example.test/ranges/web.git'
MANAGED_URL = 'https://github.com/example/managed-topologies'

factory = APIRequestFactory()


@pytest.fixture(autouse=True)
def rest_auth_enabled(mocker):
    """Turn REST API authentication on, as deployments run."""
    mocker.patch.object(
        settings,
        'CRCZP_SERVICE_CONFIG',
        mock.Mock(authentication=mock.Mock(authenticated_rest_api=True)),
    )
    create_roles(ROLES_DEFINITION)


def make_user(sub: str, *levels: AccessLevel) -> auth_models.User:
    """Create a user in the given role groups, as OIDC authentication does."""
    user = auth_models.User.objects.create(username=get_unique_username(sub, 'https://oidc.test'))
    names = [EndpointPermissionClass.get_role_string(level) for level in levels]
    user.groups.set(Group.objects.filter(name__in=names))
    return user


def call(view: Any, method: str, user: auth_models.User, orgs: list[str] | None,
         data: dict[str, Any] | None = None, **kwargs: Any) -> Any:
    """Call the view as the user, with the given organization memberships in the token."""
    request = getattr(factory, method)('/x', data or {}, format='json')
    token: dict[str, Any] = {'sub': user.username}
    if orgs is not None:
        token['organization'] = {org: {} for org in orgs}
    force_authenticate(request, user=user, token=cast(Any, token))
    return view.as_view()(request, **kwargs)


@pytest.fixture
def admin():
    return make_user('admin', AccessLevel.TRAINEE, AccessLevel.ADMIN)


@pytest.fixture
def instructor_a():
    return make_user('inst-a', AccessLevel.TRAINEE, AccessLevel.DESIGNER, AccessLevel.ORGANIZER)


@pytest.fixture
def instructor_b():
    return make_user('inst-b', AccessLevel.TRAINEE, AccessLevel.DESIGNER, AccessLevel.ORGANIZER)


@pytest.fixture
def shared_def(admin):
    return Definition.objects.create(
        name='web', url=EXTERNAL_URL, rev='master', organization=None, shared=True,
        created_by=admin,
    )


@pytest.fixture
def def_a(instructor_a):
    return Definition.objects.create(
        name='only-a', url=EXTERNAL_URL, rev='master', organization='org-a',
        created_by=instructor_a,
    )


@pytest.fixture
def def_b(instructor_b):
    return Definition.objects.create(
        name='only-b', url=EXTERNAL_URL, rev='master', organization='org-b',
        created_by=instructor_b,
    )


class TestModel:
    def test_shared_with_organization_is_rejected(self):
        with pytest.raises(IntegrityError), transaction.atomic():
            Definition.objects.create(name='x', url=EXTERNAL_URL, organization='org-a', shared=True)

    def test_unshared_without_organization_is_rejected(self):
        with pytest.raises(IntegrityError), transaction.atomic():
            Definition.objects.create(name='x', url=EXTERNAL_URL, organization=None, shared=False)

    def test_shared_duplicates_are_rejected(self, shared_def):
        with pytest.raises(IntegrityError), transaction.atomic():
            Definition.objects.create(
                name=shared_def.name, url=shared_def.url, rev=shared_def.rev,
                organization=None, shared=True,
            )


class TestResolveOwner:
    def _request(self, user, orgs):
        request = factory.post('/x')
        token: dict[str, Any] = {'sub': user.username}
        if orgs is not None:
            token['organization'] = {o: {} for o in orgs}
        force_authenticate(request, user=user, token=cast(Any, token))
        return views.DefinitionListCreateView().initialize_request(request)

    def test_admin_without_org_creates_shared(self, admin):
        assert resolve_definition_owner(self._request(admin, None), False) is None

    def test_admin_asking_for_shared_gets_shared(self, admin):
        assert resolve_definition_owner(self._request(admin, ['org-a']), True) is None

    def test_admin_with_org_creates_in_org_by_default(self, admin):
        assert resolve_definition_owner(self._request(admin, ['org-a']), False) == 'org-a'

    def test_instructor_cannot_create_shared(self, instructor_a):
        from rest_framework.exceptions import PermissionDenied
        with pytest.raises(PermissionDenied):
            resolve_definition_owner(self._request(instructor_a, ['org-a']), True)

    def test_instructor_creates_in_own_org(self, instructor_a):
        assert resolve_definition_owner(self._request(instructor_a, ['org-a']), False) == 'org-a'


class TestVisibility:
    def test_list_shows_own_and_shared_only(self, instructor_a, shared_def, def_a, def_b):
        response = call(views.DefinitionListCreateView, 'get', instructor_a, ['org-a'])
        assert response.status_code == 200
        ids = {d['id'] for d in response.data['results']}
        assert ids == {shared_def.id, def_a.id}

    @pytest.mark.parametrize('flag, expected', [('false', 'own'), ('true', 'shared')])
    def test_list_filters_by_shared(self, instructor_a, shared_def, def_a, def_b, flag, expected):
        response = call(views.DefinitionListCreateView, 'get', instructor_a, ['org-a'],
                        {'shared': flag})
        ids = {d['id'] for d in response.data['results']}
        assert ids == ({def_a.id} if expected == 'own' else {shared_def.id})

    def test_admin_sees_everything(self, admin, shared_def, def_a, def_b):
        response = call(views.DefinitionListCreateView, 'get', admin, None)
        ids = {d['id'] for d in response.data['results']}
        # Other test modules may leave rows behind; only ours matter here.
        assert {shared_def.id, def_a.id, def_b.id} <= ids

    def test_shared_flag_is_serialized(self, instructor_a, shared_def):
        response = call(views.DefinitionDetailDeleteView, 'get', instructor_a, ['org-a'],
                        definition_id=shared_def.id)
        assert response.status_code == 200
        assert response.data['shared'] is True
        assert response.data['organization'] is None

    def test_other_org_definition_stays_hidden(self, instructor_a, def_b):
        response = call(views.DefinitionDetailDeleteView, 'get', instructor_a, ['org-a'],
                        definition_id=def_b.id)
        assert response.status_code == 404


class TestWrites:
    def test_instructor_cannot_delete_shared(self, instructor_a, shared_def):
        response = call(views.DefinitionDetailDeleteView, 'delete', instructor_a, ['org-a'],
                        definition_id=shared_def.id)
        assert response.status_code == 403
        assert Definition.objects.filter(pk=shared_def.pk).exists()

    def test_admin_can_delete_shared(self, mocker, admin, shared_def):
        mocker.patch.object(views, 'delete_managed_definition')
        response = call(views.DefinitionDetailDeleteView, 'delete', admin, None,
                        definition_id=shared_def.id)
        assert response.status_code == 204
        assert not Definition.objects.filter(pk=shared_def.pk).exists()

    def test_instructor_can_delete_own(self, mocker, instructor_a, def_a):
        mocker.patch.object(views, 'delete_managed_definition')
        response = call(views.DefinitionDetailDeleteView, 'delete', instructor_a, ['org-a'],
                        definition_id=def_a.id)
        assert response.status_code == 204

    def test_create_passes_resolved_owner(self, mocker, admin, shared_def):
        create = mocker.patch.object(views.definitions, 'create_definition', return_value=shared_def)
        response = call(views.DefinitionListCreateView, 'post', admin, None,
                        {'url': EXTERNAL_URL, 'rev': 'master'})
        assert response.status_code == 201
        assert create.call_args.kwargs['organization'] is None

    def test_instructor_asking_for_shared_is_forbidden(self, mocker, instructor_a):
        create = mocker.patch.object(views.definitions, 'create_definition')
        response = call(views.DefinitionListCreateView, 'post', instructor_a, ['org-a'],
                        {'url': EXTERNAL_URL, 'shared': True})
        assert response.status_code == 403
        create.assert_not_called()


class TestCopy:
    @pytest.fixture(autouse=True)
    def no_managed_repo(self, mocker):
        mocker.patch.object(managed_definitions, '_cached_managed_repo_url', return_value='')

    def test_copy_external_shared(self, instructor_a, shared_def):
        response = call(views.DefinitionCopyView, 'post', instructor_a, ['org-a'],
                        definition_id=shared_def.id)
        assert response.status_code == 201
        copy = Definition.objects.get(pk=response.data['id'])
        assert (copy.organization, copy.shared, copy.copied_from_id) == ('org-a', False, shared_def.id)
        assert (copy.url, copy.rev, copy.name) == (shared_def.url, shared_def.rev, shared_def.name)

    def test_second_copy_is_rejected(self, instructor_a, shared_def):
        call(views.DefinitionCopyView, 'post', instructor_a, ['org-a'], definition_id=shared_def.id)
        response = call(views.DefinitionCopyView, 'post', instructor_a, ['org-a'],
                        definition_id=shared_def.id)
        assert response.status_code == 400

    def test_two_orgs_can_copy_the_same_definition(self, instructor_a, instructor_b, shared_def):
        a = call(views.DefinitionCopyView, 'post', instructor_a, ['org-a'], definition_id=shared_def.id)
        b = call(views.DefinitionCopyView, 'post', instructor_b, ['org-b'], definition_id=shared_def.id)
        assert (a.status_code, b.status_code) == (201, 201)

    def test_cannot_copy_another_orgs_definition(self, instructor_a, def_b):
        response = call(views.DefinitionCopyView, 'post', instructor_a, ['org-a'],
                        definition_id=def_b.id)
        assert response.status_code == 404

    def test_user_without_org_cannot_copy(self, instructor_a, shared_def):
        response = call(views.DefinitionCopyView, 'post', instructor_a, None,
                        definition_id=shared_def.id)
        assert response.status_code == 403

    def test_trainee_cannot_copy(self, shared_def):
        trainee = make_user('trainee', AccessLevel.TRAINEE)
        response = call(views.DefinitionCopyView, 'post', trainee, ['org-a'],
                        definition_id=shared_def.id)
        assert response.status_code == 403


class TestManaged:
    def test_shared_branch_name_cannot_clash_with_an_org(self):
        assert managed_definitions.managed_branch_name(None, 'web') == '_shared/web'
        with pytest.raises(Exception):
            managed_definitions.managed_branch_name('_shared', 'web')

    def test_copy_managed_creates_branch_from_source(self, mocker, instructor_a, admin):
        mocker.patch.object(managed_definitions, '_cached_managed_repo_url', return_value=MANAGED_URL)
        provider = mocker.patch.object(managed_definitions, '_get_provider').return_value
        mocker.patch.object(managed_definitions, '_invalidate_topology_cache')
        source = Definition.objects.create(
            name='web', url=MANAGED_URL, rev='_shared/web', organization=None, shared=True,
            created_by=admin,
        )
        copy = managed_definitions.copy_definition(source, org_id='org-a', created_by=instructor_a)
        provider.create_branch.assert_called_once_with('org-a/web', source='_shared/web')
        assert (copy.url, copy.rev, copy.organization, copy.copied_from) == (
            MANAGED_URL, 'org-a/web', 'org-a', source,
        )

    def test_failed_copy_removes_the_new_branch(self, mocker, instructor_a, admin):
        mocker.patch.object(managed_definitions, '_cached_managed_repo_url', return_value=MANAGED_URL)
        provider = mocker.patch.object(managed_definitions, '_get_provider').return_value
        source = Definition.objects.create(
            name='web', url=MANAGED_URL, rev='_shared/web', organization=None, shared=True,
        )
        mocker.patch.object(Definition.objects, 'create', side_effect=RuntimeError('db down'))
        with pytest.raises(RuntimeError):
            managed_definitions.copy_definition(source, org_id='org-a', created_by=instructor_a)
        assert provider.delete_branch.call_args_list[-1] == mock.call('org-a/web')
