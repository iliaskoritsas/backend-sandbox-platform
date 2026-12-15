"""Tests of the file name the SSH access downloads announce and of its CORS exposure."""

import io
import zipfile

import pytest
from corsheaders.middleware import CorsMiddleware
from django.contrib.auth.models import AnonymousUser
from django.http import HttpResponse, HttpResponseBase
from rest_framework.test import APIRequestFactory

from crczp.cloud_commons import StackNotReady
from crczp.sandbox_instance_app.lib import pools
from crczp.sandbox_instance_app.views import PoolManagementSSHAccessView, SandboxUserSSHAccessView


def call_get(view_class, request, **kwargs):
    """Call the view's get directly, with the request dispatch would have set on the view."""
    request.user = AnonymousUser()
    view = view_class()
    view.request = request
    view.kwargs = kwargs
    return view.get(request, **kwargs)


POOL_ID = 7
ALLOCATION_UNIT_ID = 11


@pytest.fixture
def request_factory() -> APIRequestFactory:
    return APIRequestFactory()


def test_management_ssh_access_names_the_zip_in_content_disposition(mocker, request_factory):
    # ITI multi-tenancy: the view looks the pool up through the organization scoping.
    mocker.patch.object(PoolManagementSSHAccessView, 'get_object_for_org')
    mocker.patch(
        'crczp.sandbox_instance_app.lib.pools.get_management_ssh_access',
        return_value=io.BytesIO(b'zip'),
    )

    response = call_get(PoolManagementSSHAccessView, request_factory.get('/'), pool_id=POOL_ID)

    assert response['Content-Disposition'] == 'attachment; filename=ssh-access.zip'
    assert response['Content-Type'] == 'application/zip'


def test_user_ssh_access_names_the_zip_after_pool_and_allocation_unit(mocker, request_factory):
    sandbox = mocker.MagicMock()
    sandbox.allocation_unit.pool.id = POOL_ID
    sandbox.allocation_unit.id = ALLOCATION_UNIT_ID
    # ITI multi-tenancy: the view looks the sandbox up through the organization scoping.
    mocker.patch.object(SandboxUserSSHAccessView, 'get_object_for_org', return_value=sandbox)
    mocker.patch(
        'crczp.sandbox_instance_app.lib.sandboxes.get_user_ssh_access',
        return_value=io.BytesIO(b'zip'),
    )

    response = call_get(SandboxUserSSHAccessView, request_factory.get('/'), sandbox_uuid='uuid')

    assert response['Content-Disposition'] == (
        f'attachment; filename=user-ssh-access-pool-{POOL_ID}-sandbox-{ALLOCATION_UNIT_ID}.zip'
    )


def test_cors_exposes_content_disposition_to_browser_scripts(settings, request_factory):
    settings.CORS_ALLOW_ALL_ORIGINS = True
    cors_middleware = CorsMiddleware(lambda request: HttpResponse())

    response = cors_middleware(request_factory.get('/', HTTP_ORIGIN='https://frontend.example'))

    assert isinstance(response, HttpResponseBase)
    assert 'Content-Disposition' in response['Access-Control-Expose-Headers']


def test_management_ssh_access_lists_sandboxes_that_are_not_built(mocker):
    """A sandbox without machines gets no config, but does not fail the whole download."""
    built, building = mocker.Mock(id='built-uuid'), mocker.Mock(id='building-uuid')
    mocker.patch(
        'crczp.sandbox_instance_app.lib.pools.get_sandboxes_in_pool',
        return_value=[building, built],
    )

    def get_config(sandbox, _key_path):
        if sandbox is building:
            raise StackNotReady('no ports')
        return mocker.Mock(serialize=lambda: 'Host man')

    mocker.patch(
        'crczp.sandbox_instance_app.lib.sandboxes.get_management_sshconfig', side_effect=get_config
    )
    pool = mocker.Mock(id=POOL_ID, private_management_key='private', public_management_key='public')
    prefix = f'pool-id-{POOL_ID}'

    with zipfile.ZipFile(pools.get_management_ssh_access(pool)) as zip_file:
        files = {name: zip_file.read(name).decode('utf-8') for name in zip_file.namelist()}

    unavailable = files.pop(f'{prefix}-sandboxes-without-config.txt')
    assert 'building-uuid' in unavailable
    assert 'built-uuid' not in unavailable
    assert files == {
        f'{prefix}-sandbox-id-built-uuid-management-config': 'Host man',
        f'{prefix}-management-key': 'private',
        f'{prefix}-management-key.pub': 'public',
    }
