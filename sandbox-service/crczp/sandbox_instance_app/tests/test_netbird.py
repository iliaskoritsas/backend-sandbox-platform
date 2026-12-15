"""Tests for NetBird provisioning, teardown, and the sandbox VPN API view."""

# This module exercises NetBird's private helpers directly, uses locally
# defined fixtures, and injects side-effect-only fixtures, so the test-only
# diagnostics below are noise here.
# pylint: disable=protected-access,redefined-outer-name,unused-argument

import time
from dataclasses import dataclass
from types import SimpleNamespace
from unittest.mock import MagicMock, call

import pytest
from django.contrib.auth.models import AnonymousUser
from django.db import OperationalError
from django_rq import get_queue
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory
from rq.job import Job, JobStatus
from rq.registry import StartedJobRegistry

from crczp.cloud_commons import UNIVERSAL_ROLES
from crczp.sandbox_common_lib.netbird_client import NetbirdApiError, NetbirdConfigError
from crczp.sandbox_instance_app.lib import netbird
from crczp.sandbox_instance_app.models import (
    AllocationRequest,
    Sandbox,
    SandboxNetbirdAccess,
    SandboxNetbirdEphemeralKey,
    SandboxNetbirdResources,
)
from crczp.sandbox_instance_app.views import SandboxVpnView

pytestmark = pytest.mark.django_db

NETBIRD_MODULE = 'crczp.sandbox_instance_app.lib.netbird'


@dataclass
class FakeEntrypoint:  # pylint: disable=too-few-public-methods
    """Stand-in for a topology VPN entrypoint with a name, routes, and declared roles."""

    name: str
    routes: list[str]
    accessible_by_roles: list[str] | None = None


@dataclass
class FakeDns:  # pylint: disable=too-few-public-methods
    """Stand-in for a topology vpn.dns block with servers and search domains."""

    servers: list[str]
    search_domains: list[str] | None = None


@pytest.fixture(autouse=True)
def quiet_log(mocker):
    """Silence the module logger for every test."""
    mocker.patch(f'{NETBIRD_MODULE}.LOG')


@pytest.fixture
def netbird_cfg(mocker):
    """Provide a minimal CRCZP_CONFIG with a netbird key-expiry setting."""
    # Swap the whole config object, so the test controls exactly what is read from it.
    mocker.patch(
        f'{NETBIRD_MODULE}.settings.CRCZP_CONFIG',
        new=SimpleNamespace(netbird=SimpleNamespace(key_expiry_seconds=1209600)),
    )
    # A role-free pool's declared role set, so provisioning takes the role-free
    # branch; role-declaring scenarios override this.
    mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles', return_value=set())


class TestShortStackName:
    """Tests for the stack-name zero-padding stripper."""

    def test_strips_zero_padding(self):
        """The zero-padded pool/sandbox numbers are collapsed."""
        assert netbird._short_stack_name('kypo-p0000000123-s0000000045') == 'kypo-p123-s45'

    def test_keeps_single_zero_when_all_zeros(self):
        """An all-zero number collapses to a single zero."""
        assert netbird._short_stack_name('kypo-p0000000000-s0000000000') == 'kypo-p0-s0'

    def test_leaves_prefix_with_digits_untouched(self):
        """Digits in the prefix are not touched, only the suffix."""
        assert netbird._short_stack_name('demo01-p0000000007-s0000000001') == 'demo01-p7-s1'

    def test_returns_unchanged_when_no_suffix(self):
        """A name without the expected suffix is returned unchanged."""
        assert netbird._short_stack_name('something-else') == 'something-else'


class TestMakeNetworkId:
    """Tests for the NetBird network-id builder."""

    def test_sanitises_separators(self):
        """Slashes, dots and colons are removed from the id."""
        result = netbird._make_network_id('stack', 'host', '10.0.0.0/24')
        assert '/' not in result
        assert '.' not in result
        assert ':' not in result

    def test_sanitises_ipv6_colons(self):
        """IPv6 colons are removed from the id."""
        result = netbird._make_network_id('stack', 'host', 'fd00::/8')
        assert ':' not in result

    def test_truncated_to_max_len(self):
        """The id is truncated to Netbird's network_id character limit."""
        result = netbird._make_network_id('a' * 30, 'b' * 30, '10.0.0.0/24')
        assert len(result) <= netbird._NETBIRD_NETWORK_ID_MAX_LEN

    def test_host_name_truncated_to_prefix_len(self):
        """Only the configured prefix length of the host name is kept."""
        host_name = 'c' * 30
        result = netbird._make_network_id('stack', host_name, '10.0.0.0/24')
        kept_prefix = host_name[: netbird._HOST_NAME_ID_PREFIX_LEN]
        assert kept_prefix in result
        assert host_name not in result


class TestRouteListHelpers:
    """Tests for the comma-separated route id/cidr accessors on the model."""

    def test_get_route_id_list_empty_when_none(self):
        """An unset route_ids field yields an empty list."""
        assert SandboxNetbirdResources().get_route_id_list() == []

    def test_route_id_round_trip(self):
        """Route ids survive a set/get round trip."""
        nbr = SandboxNetbirdResources()
        nbr.set_route_id_list(['r1', 'r2'])
        assert nbr.route_ids == 'r1,r2'
        assert nbr.get_route_id_list() == ['r1', 'r2']

    def test_get_route_id_list_filters_empty_segments(self):
        """Empty comma segments are filtered out."""
        nbr = SandboxNetbirdResources()
        nbr.route_ids = 'r1,,r2,'
        assert nbr.get_route_id_list() == ['r1', 'r2']

    def test_get_route_cidr_list_empty_when_none(self):
        """An unset route_cidrs field yields an empty list."""
        assert SandboxNetbirdResources().get_route_cidr_list() == []

    def test_route_cidr_round_trip(self):
        """Route CIDRs survive a set/get round trip."""
        nbr = SandboxNetbirdResources()
        nbr.set_route_cidr_list(['10.0.0.0/24', '10.0.1.0/24'])
        assert nbr.route_cidrs == '10.0.0.0/24,10.0.1.0/24'
        assert nbr.get_route_cidr_list() == ['10.0.0.0/24', '10.0.1.0/24']


class TestGetVpnEntrypoints:
    """Tests for resolving a sandbox's VPN entrypoints from its definition."""

    def test_returns_entrypoints_when_present(self, mocker, sandbox):
        """Entrypoints declared on the definition's vpn block are returned."""
        ep = FakeEntrypoint('server', ['10.0.0.0/24'])
        mocker.patch(
            f'{NETBIRD_MODULE}.definitions.get_definition',
            return_value=SimpleNamespace(vpn=SimpleNamespace(entrypoints=[ep])),
        )
        assert netbird._get_vpn_entrypoints(sandbox) == [ep]

    def test_returns_empty_when_vpn_none(self, mocker, sandbox):
        """A null vpn attribute yields an empty list."""
        mocker.patch(
            f'{NETBIRD_MODULE}.definitions.get_definition',
            return_value=SimpleNamespace(vpn=None),
        )
        assert netbird._get_vpn_entrypoints(sandbox) == []

    def test_returns_empty_when_entrypoints_none(self, mocker, sandbox):
        """A vpn block with a null entrypoints attribute yields an empty list."""
        mocker.patch(
            f'{NETBIRD_MODULE}.definitions.get_definition',
            return_value=SimpleNamespace(vpn=SimpleNamespace(entrypoints=None)),
        )
        assert netbird._get_vpn_entrypoints(sandbox) == []

    def test_returns_empty_when_attribute_missing(self, mocker, sandbox):
        """A definition without a vpn attribute yields an empty list."""
        mocker.patch(
            f'{NETBIRD_MODULE}.definitions.get_definition',
            return_value=SimpleNamespace(),
        )
        assert netbird._get_vpn_entrypoints(sandbox) == []


class TestGetVpnDns:
    """Tests for resolving a sandbox's VPN DNS settings from its definition."""

    def test_returns_dns_when_present(self, mocker, sandbox):
        """The dns block declared on the definition's vpn block is returned."""
        dns = FakeDns(['10.0.0.5'])
        mocker.patch(
            f'{NETBIRD_MODULE}.definitions.get_definition',
            return_value=SimpleNamespace(vpn=SimpleNamespace(dns=dns)),
        )
        assert netbird._get_vpn_dns(sandbox) is dns

    def test_returns_none_when_vpn_none(self, mocker, sandbox):
        """A null vpn attribute yields None."""
        mocker.patch(
            f'{NETBIRD_MODULE}.definitions.get_definition',
            return_value=SimpleNamespace(vpn=None),
        )
        assert netbird._get_vpn_dns(sandbox) is None

    def test_returns_none_when_dns_absent(self, mocker, sandbox):
        """A vpn block without a dns attribute yields None."""
        mocker.patch(
            f'{NETBIRD_MODULE}.definitions.get_definition',
            return_value=SimpleNamespace(vpn=SimpleNamespace(dns=None)),
        )
        assert netbird._get_vpn_dns(sandbox) is None


class TestProvision:  # pylint: disable=too-many-public-methods
    """Tests for provision_netbird_for_sandbox."""

    @pytest.fixture(autouse=True)
    def _default_no_dns(self, mocker):
        """Default to no VPN DNS settings; the DNS-specific tests re-patch this."""
        return mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=None)

    def test_skipped_when_no_client(self, mocker, sandbox):
        """No client configured: provisioning is a no-op."""
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=None)
        spy = mocker.patch(f'{NETBIRD_MODULE}._get_vpn_entrypoints')

        netbird.provision_netbird_for_sandbox(sandbox)

        spy.assert_not_called()
        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).count() == 0

    def test_skipped_when_no_entrypoints(self, mocker, sandbox):
        """No entrypoints and no DNS: nothing is created, and no role lookup is made."""
        client = MagicMock()
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_entrypoints', return_value=[])
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=None)
        get_declared_roles = mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles')

        netbird.provision_netbird_for_sandbox(sandbox)

        client.create_group.assert_not_called()
        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).count() == 0
        get_declared_roles.assert_not_called()
        netbird.LOG.debug.assert_called_once_with(
            'netbird_provision_skipped', sandbox_id=sandbox.id, reason='no_vpn_settings'
        )

    def test_skipped_on_config_error(self, mocker, sandbox):
        """A config error building the client must not propagate or provision."""
        mocker.patch(
            f'{NETBIRD_MODULE}.get_netbird_client',
            side_effect=NetbirdConfigError('missing pat file'),
        )
        spy = mocker.patch(f'{NETBIRD_MODULE}._get_vpn_entrypoints')

        # Must not raise: a misconfigured PAT must never break allocation.
        netbird.provision_netbird_for_sandbox(sandbox)

        spy.assert_not_called()
        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).count() == 0

    def test_skipped_when_entrypoint_lookup_fails(self, mocker, sandbox):
        """A failing definition fetch must not propagate or provision."""
        client = MagicMock()
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            side_effect=RuntimeError('git fetch failed'),
        )

        # Must not raise: a transient definition error must never break allocation.
        netbird.provision_netbird_for_sandbox(sandbox)

        client.create_group.assert_not_called()
        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).count() == 0
        netbird.LOG.warning.assert_called_once_with(
            'netbird_provision_skipped',
            sandbox_id=sandbox.id,
            reason='vpn_settings_lookup_failed',
            error='git fetch failed',
        )

    def test_skipped_when_declared_roles_lookup_fails(self, mocker, sandbox):
        """A failing role lookup, past the entrypoint/DNS fetch, must not propagate or provision."""
        client = MagicMock()
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=None)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_declared_roles', side_effect=RuntimeError('git fetch failed')
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        client.create_group.assert_not_called()
        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).count() == 0
        netbird.LOG.warning.assert_called_once_with(
            'netbird_provision_skipped',
            sandbox_id=sandbox.id,
            reason='vpn_settings_lookup_failed',
            error='git fetch failed',
        )

    def test_entry_point_never_raises_on_unexpected_error(self, mocker, sandbox):
        """The public entry point swallows unexpected errors.

        It is the target of the provisioning job that the user-ansible stage
        depends on; a raised exception would fail the job and wedge that stage.
        """
        mocker.patch(
            f'{NETBIRD_MODULE}._provision_netbird_for_sandbox',
            side_effect=RuntimeError('unexpected db error'),
        )

        # Must not raise.
        netbird.provision_netbird_for_sandbox(sandbox)

    @pytest.fixture
    def tracked_request(self, sandbox):
        """The allocation request of the sandbox's unit, tracking the NetBird job 'netbird'."""
        allocation_request, _ = AllocationRequest.objects.get_or_create(
            allocation_unit=sandbox.allocation_unit
        )
        allocation_request.netbird_job_id = 'netbird'
        allocation_request.save()
        return allocation_request

    @pytest.mark.parametrize('failure', [None, RuntimeError('unexpected db error')])
    def test_the_job_clears_its_tracked_id_once_it_ends(
        self, mocker, sandbox, tracked_request, failure
    ):
        """Provisioning inside its RQ job forgets the job id, whether it succeeded or not."""
        mocker.patch(
            f'{NETBIRD_MODULE}.get_current_job', return_value=SimpleNamespace(id='netbird')
        )
        mocker.patch(
            f'{NETBIRD_MODULE}._provision_netbird_for_sandbox', side_effect=failure, return_value=[]
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        tracked_request.refresh_from_db()
        assert tracked_request.netbird_job_id is None

    @pytest.mark.parametrize(
        ('outcome', 'recorded'),
        [
            ([], None),
            (["entrypoint 'gw': down"], "entrypoint 'gw': down"),
        ],
    )
    def test_the_job_records_why_it_left_part_of_the_vpn_out(
        self, mocker, sandbox, tracked_request, outcome, recorded
    ):
        """The networking stage quotes what the job recorded; one that failed nothing clears it."""
        tracked_request.netbird_error = 'from an earlier job'
        tracked_request.save()
        mocker.patch(
            f'{NETBIRD_MODULE}.get_current_job', return_value=SimpleNamespace(id='netbird')
        )
        mocker.patch(f'{NETBIRD_MODULE}._provision_netbird_for_sandbox', return_value=outcome)

        netbird.provision_netbird_for_sandbox(sandbox)

        tracked_request.refresh_from_db()
        assert tracked_request.netbird_error == recorded

    def test_the_job_records_an_unexpected_error(self, mocker, sandbox, tracked_request):
        mocker.patch(
            f'{NETBIRD_MODULE}.get_current_job', return_value=SimpleNamespace(id='netbird')
        )
        mocker.patch(
            f'{NETBIRD_MODULE}._provision_netbird_for_sandbox',
            side_effect=RuntimeError('unexpected db error'),
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        tracked_request.refresh_from_db()
        assert tracked_request.netbird_error == 'unexpected error: unexpected db error'

    def test_a_job_no_longer_tracked_records_nothing(self, mocker, sandbox, tracked_request):
        """A later job owns the request's record, which an earlier one must not overwrite."""
        mocker.patch(f'{NETBIRD_MODULE}.get_current_job', return_value=SimpleNamespace(id='old'))
        mocker.patch(f'{NETBIRD_MODULE}._provision_netbird_for_sandbox', return_value=['failure'])

        netbird.provision_netbird_for_sandbox(sandbox)

        tracked_request.refresh_from_db()
        assert tracked_request.netbird_error is None

    @pytest.mark.parametrize(
        ('failures', 'summary'),
        [
            ([], None),
            (['a', 'b'], 'a; b'),
            ([f'f{n}' for n in range(7)], 'f0; f1; f2; f3; f4 (+2 more)'),
        ],
    )
    def test_keeps_the_first_failures(self, failures, summary):
        assert netbird._summarize_failures(failures) == summary

    def test_reports_a_config_error(self, mocker, sandbox):
        mocker.patch(
            f'{NETBIRD_MODULE}.get_netbird_client',
            side_effect=NetbirdConfigError('missing pat file'),
        )

        assert netbird._provision_netbird_for_sandbox(sandbox) == [
            'NetBird client unavailable: missing pat file'
        ]

    def test_reports_a_failed_settings_lookup(self, mocker, sandbox):
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=MagicMock())
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints', side_effect=RuntimeError('git fetch failed')
        )

        assert netbird._provision_netbird_for_sandbox(sandbox) == [
            'VPN settings lookup failed: git fetch failed'
        ]

    def test_reports_each_failed_part(self, mocker, sandbox, netbird_cfg):
        """A role's access and an entrypoint fail apart; each failure is reported."""
        mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red'})
        client = MagicMock()
        client.create_group.side_effect = [
            'flat-grp',
            NetbirdApiError('POST', 'groups', 500, 'down\n'),
            'host-grp',
        ]
        client.create_setup_key.side_effect = [
            ('flat-key-id', 'flat-key'),
            ('host-key-id', 'host-key'),
        ]
        client.create_policy.side_effect = NetbirdApiError('POST', 'policies', 502, 'bad gateway')
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )

        assert netbird._provision_netbird_for_sandbox(sandbox) == [
            "VPN access for role 'red': Netbird API POST groups returned 500: down",
            "entrypoint 'server': Netbird API POST policies returned 502: bad gateway",
        ]

    def test_the_job_does_nothing_once_its_request_no_longer_tracks_it(
        self, mocker, sandbox, tracked_request
    ):
        """A job that cancellation already forgot provisions nothing and leaves the id alone."""
        mocker.patch(f'{NETBIRD_MODULE}.get_current_job', return_value=SimpleNamespace(id='old'))
        provision = mocker.patch(f'{NETBIRD_MODULE}._provision_netbird_for_sandbox')

        netbird.provision_netbird_for_sandbox(sandbox)

        provision.assert_not_called()
        tracked_request.refresh_from_db()
        assert tracked_request.netbird_job_id == 'netbird'

    def test_outside_a_job_the_tracked_id_is_left_alone(self, mocker, sandbox, tracked_request):
        mocker.patch(f'{NETBIRD_MODULE}._provision_netbird_for_sandbox', return_value=[])

        netbird.provision_netbird_for_sandbox(sandbox)

        tracked_request.refresh_from_db()
        assert tracked_request.netbird_job_id == 'netbird'

    def test_creates_all_resources(self, mocker, sandbox, netbird_cfg):
        """Happy path: access and per-entrypoint resources are all created."""
        client = MagicMock()
        # The shared access group/key are created first, then the per-entrypoint
        # host group/key.
        client.create_group.side_effect = ['access-grp', 'host-grp']
        client.create_setup_key.side_effect = [
            ('access-key-id', 'access-key-val'),
            ('host-key-id', 'host-key-val'),
        ]
        client.create_route.return_value = 'route-1'
        client.create_policy.return_value = 'pol-1'
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        access = SandboxNetbirdAccess.objects.get(sandbox=sandbox)
        assert access.access_group_id == 'access-grp'
        assert access.access_setup_key_id == 'access-key-id'
        assert access.access_setup_key_value == 'access-key-val'

        nbr = SandboxNetbirdResources.objects.get(sandbox=sandbox, entrypoint_host_name='server')
        assert nbr.host_group_id == 'host-grp'
        assert nbr.host_setup_key_id == 'host-key-id'
        assert nbr.host_setup_key_value == 'host-key-val'
        assert nbr.get_route_id_list() == ['route-1']
        assert nbr.get_route_cidr_list() == ['10.0.0.0/24']
        assert nbr.policy_id == 'pol-1'

        assert client.create_group.call_count == 2
        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        client.create_route.assert_called_once_with(
            network_id=netbird._make_network_id(stack_name, 'server', '10.0.0.0/24'),
            cidr='10.0.0.0/24',
            peer_group_ids=['host-grp'],
            client_group_ids=['access-grp'],
            description=f'{stack_name} server route 10.0.0.0/24',
        )
        client.create_policy.assert_called_once_with(
            name=f'{stack_name}-server-policy',
            source_group_ids=['access-grp'],
            destination_group_ids=['host-grp'],
        )
        # No vpn.dns in this topology, so no nameserver group is created.
        client.create_nameserver_group.assert_not_called()
        assert access.dns_nameserver_group_id is None

    @staticmethod
    def _one_entrypoint_client(mocker, routes: list[str]) -> MagicMock:
        """Patch in a client that provisions one entrypoint with ``routes`` successfully."""
        client = MagicMock()
        client.create_group.side_effect = ['access-grp', 'host-grp']
        client.create_setup_key.side_effect = [
            ('access-key-id', 'access-key-val'),
            ('host-key-id', 'host-key-val'),
        ]
        client.create_policy.return_value = 'pol-1'
        client.create_route.side_effect = [f'route-{i}' for i in range(1, len(routes) + 1)]
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', routes)],
        )
        return client

    def test_creates_policy_before_routes(self, mocker, sandbox, netbird_cfg):
        """The policy exists before any route, so no route is ever left without it."""
        client = self._one_entrypoint_client(mocker, ['10.0.0.0/24', '10.0.1.0/24'])

        netbird.provision_netbird_for_sandbox(sandbox)

        call_names = [c[0] for c in client.mock_calls]
        assert call_names.index('create_policy') < call_names.index('create_route')

    def test_host_key_failure_discards_entrypoint(self, mocker, sandbox, netbird_cfg):
        """A failing entrypoint is caught, and what it created is torn down with its row."""
        client = self._one_entrypoint_client(mocker, ['10.0.0.0/24'])
        client.create_setup_key.side_effect = [
            ('access-key-id', 'access-key-val'),
            NetbirdApiError('POST', 'url', 500, 'fail'),
        ]

        # Must not raise: a failing entrypoint is caught and logged.
        netbird.provision_netbird_for_sandbox(sandbox)

        client.delete_group.assert_called_once_with('host-grp')
        assert not SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()
        access = SandboxNetbirdAccess.objects.get(sandbox=sandbox)
        assert access.access_setup_key_value == 'access-key-val'

    def test_policy_failure_discards_entrypoint(self, mocker, sandbox, netbird_cfg):
        """A failing policy create creates no route and tears down the host key and group."""
        client = self._one_entrypoint_client(mocker, ['10.0.0.0/24'])
        client.create_policy.side_effect = NetbirdApiError('POST', 'url', 500, 'fail')

        netbird.provision_netbird_for_sandbox(sandbox)

        client.create_route.assert_not_called()
        client.delete_policy.assert_not_called()
        client.delete_setup_key.assert_called_once_with('host-key-id')
        client.delete_group.assert_called_once_with('host-grp')
        assert not SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()

    def test_route_failure_discards_policy_and_created_routes(self, mocker, sandbox, netbird_cfg):
        """A route failing part-way tears down the policy and the routes created before it."""
        client = self._one_entrypoint_client(mocker, ['10.0.0.0/24', '10.0.1.0/24'])
        client.create_route.side_effect = ['route-1', NetbirdApiError('POST', 'url', 500, 'fail')]

        netbird.provision_netbird_for_sandbox(sandbox)

        client.delete_policy.assert_called_once_with('pol-1')
        client.delete_route.assert_called_once_with('route-1')
        client.delete_setup_key.assert_called_once_with('host-key-id')
        client.delete_group.assert_called_once_with('host-grp')
        assert not SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()

    def test_failed_cleanup_keeps_row_for_teardown(self, mocker, sandbox, netbird_cfg):
        """If the cleanup cannot delete everything, the row stays without key value or CIDRs."""
        client = self._one_entrypoint_client(mocker, ['10.0.0.0/24'])
        client.create_route.side_effect = NetbirdApiError('POST', 'url', 500, 'fail')
        client.delete_group.side_effect = NetbirdApiError('DELETE', 'url', 503, 'down')

        netbird.provision_netbird_for_sandbox(sandbox)

        nbr = SandboxNetbirdResources.objects.get(sandbox=sandbox, entrypoint_host_name='server')
        # The IDs stay for the sandbox teardown to retry.
        assert nbr.host_group_id == 'host-grp'
        assert nbr.host_setup_key_id == 'host-key-id'
        assert nbr.policy_id == 'pol-1'
        # Ansible skips the entrypoint VM, and the VPN view advertises nothing for it.
        assert nbr.host_setup_key_value is None
        assert nbr.get_route_cidr_list() == []

    def test_failed_cleanup_after_all_routes_keeps_no_cidrs(self, mocker, sandbox, netbird_cfg):
        """A kept row advertises no CIDRs, even when only recording them failed."""
        client = self._one_entrypoint_client(mocker, ['10.0.0.0/24'])
        client.delete_group.side_effect = NetbirdApiError('DELETE', 'url', 503, 'down')
        save = SandboxNetbirdResources.save
        failed = []

        def _fail_recording_cidrs(nbr, *args, **kwargs):
            if nbr.route_cidrs and not failed:
                failed.append(True)
                raise OperationalError('statement timeout')
            save(nbr, *args, **kwargs)

        mocker.patch.object(SandboxNetbirdResources, 'save', _fail_recording_cidrs)

        netbird.provision_netbird_for_sandbox(sandbox)

        client.delete_policy.assert_called_once_with('pol-1')
        client.delete_route.assert_called_once_with('route-1')
        nbr = SandboxNetbirdResources.objects.get(sandbox=sandbox, entrypoint_host_name='server')
        assert nbr.host_setup_key_value is None
        assert nbr.get_route_cidr_list() == []

    def test_discards_entrypoint_whose_row_was_deleted_mid_provision(
        self, mocker, sandbox, netbird_cfg
    ):
        """Regression: the entrypoint is torn down even if its DB row is gone.

        The error path must use the in-memory handle rather than re-read the
        deleted row, or the host key and group it created would be orphaned.
        """
        client = self._one_entrypoint_client(mocker, ['10.0.0.0/24'])

        def _delete_row_then_fail(**_kwargs):
            SandboxNetbirdResources.objects.filter(sandbox=sandbox).delete()
            raise NetbirdApiError('POST', 'url', 500, 'fail')

        client.create_policy.side_effect = _delete_row_then_fail

        netbird.provision_netbird_for_sandbox(sandbox)

        client.delete_setup_key.assert_called_once_with('host-key-id')
        client.delete_group.assert_called_once_with('host-grp')

    def test_failed_entrypoint_does_not_stop_the_next(self, mocker, sandbox, netbird_cfg):
        """A failed entrypoint is discarded and the next one is still provisioned."""
        client = MagicMock()
        client.create_group.side_effect = ['access-grp', 'grp-a', 'grp-b']
        client.create_setup_key.side_effect = [('ak-id', 'ak'), ('ka-id', 'ka'), ('kb-id', 'kb')]
        client.create_policy.side_effect = [NetbirdApiError('POST', 'url', 500, 'fail'), 'pol-b']
        client.create_route.return_value = 'route-b'
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[
                FakeEntrypoint('a', ['10.0.0.0/24']),
                FakeEntrypoint('b', ['10.0.1.0/24']),
            ],
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        client.delete_group.assert_called_once_with('grp-a')
        nbr = SandboxNetbirdResources.objects.get(sandbox=sandbox)
        assert nbr.entrypoint_host_name == 'b'
        assert nbr.policy_id == 'pol-b'
        assert nbr.get_route_cidr_list() == ['10.0.1.0/24']

    def test_non_api_error_in_cleanup_still_hides_the_entrypoint(
        self, mocker, sandbox, netbird_cfg
    ):
        """A teardown that raises still leaves the kept row without key value or CIDRs."""
        client = self._one_entrypoint_client(mocker, ['10.0.0.0/24'])
        client.create_route.side_effect = NetbirdApiError('POST', 'url', 500, 'fail')
        client.list_group_peer_ids.side_effect = ValueError('malformed peer list')

        netbird.provision_netbird_for_sandbox(sandbox)

        client.delete_setup_key.assert_called_once_with('host-key-id')
        nbr = SandboxNetbirdResources.objects.get(sandbox=sandbox, entrypoint_host_name='server')
        assert nbr.host_setup_key_value is None
        assert nbr.get_route_cidr_list() == []

    @staticmethod
    def _red_team_client(mocker, routes: list[str]) -> MagicMock:
        """Patch in a client for one red-team-only entrypoint in a pool declaring red-team."""
        mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red-team'})
        client = MagicMock()
        client.create_group.side_effect = ['flat-grp', 'red-grp', 'host-grp']
        client.create_setup_key.side_effect = [
            ('flat-key-id', 'flat-key'),
            ('red-key-id', 'red-key'),
            ('host-key-id', 'host-key'),
        ]
        client.create_policy.return_value = 'pol-1'
        client.create_route.side_effect = [f'route-{i}' for i in range(1, len(routes) + 1)]
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', routes, ['red-team'])],
        )
        return client

    def test_role_scoped_route_failure_discards_only_the_entrypoint(
        self, mocker, sandbox, netbird_cfg
    ):
        """A role-scoped route failing part-way tears down that entrypoint, not the roles."""
        client = self._red_team_client(mocker, ['10.0.0.0/24', '10.0.1.0/24'])
        client.create_route.side_effect = ['route-1', NetbirdApiError('POST', 'url', 500, 'fail')]

        netbird.provision_netbird_for_sandbox(sandbox)

        assert client.create_policy.call_args.kwargs['source_group_ids'] == ['red-grp']
        call_names = [c[0] for c in client.mock_calls]
        assert call_names.index('create_policy') < call_names.index('create_route')
        client.delete_policy.assert_called_once_with('pol-1')
        client.delete_route.assert_called_once_with('route-1')
        client.delete_group.assert_called_once_with('host-grp')
        assert not SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()
        access = {a.role: a.access_setup_key_value for a in SandboxNetbirdAccess.objects.all()}
        assert access == {'': 'flat-key', 'red-team': 'red-key'}

    def test_role_scoped_kept_row_advertises_nothing_and_is_torn_down_later(
        self, mocker, sandbox, netbird_cfg
    ):
        """A kept role-scoped row hides its routes and goes before the groups at teardown."""
        client = self._red_team_client(mocker, ['10.0.0.0/24'])
        client.create_route.side_effect = NetbirdApiError('POST', 'url', 500, 'fail')
        client.delete_group.side_effect = NetbirdApiError('DELETE', 'url', 503, 'down')

        netbird.provision_netbird_for_sandbox(sandbox)

        nbr = SandboxNetbirdResources.objects.get(sandbox=sandbox, entrypoint_host_name='server')
        assert nbr.host_setup_key_value is None
        assert netbird.resolve_vpn_routes(sandbox, frozenset({'red-team'})) == []

        teardown = MagicMock()
        teardown.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=teardown)
        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        calls = list(teardown.mock_calls)
        host_group_delete = calls.index(call.delete_group('host-grp'))
        red_group_delete = calls.index(call.delete_group('red-grp'))
        flat_group_delete = calls.index(call.delete_group('flat-grp'))
        assert host_group_delete < red_group_delete < flat_group_delete
        assert not SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()
        assert not SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exists()

    def test_access_failure_skips_entrypoints(self, mocker, sandbox, netbird_cfg):
        """If the shared access group cannot be created, no entrypoint is provisioned."""
        client = MagicMock()
        client.create_group.side_effect = NetbirdApiError('POST', 'url', 500, 'fail')
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        # Access group creation failed, so the host group is never attempted.
        client.create_group.assert_called_once()
        client.create_setup_key.assert_not_called()
        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).count() == 0

    def test_start_guard_skips_when_sandbox_deleted(self, mocker, sandbox, netbird_cfg):
        """Start guard: sandbox row absent before any cloud calls → no create_* calls."""
        client = MagicMock()
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )
        # Delete the sandbox so the start guard fires.
        sandbox.delete()

        netbird.provision_netbird_for_sandbox(sandbox)

        client.create_group.assert_not_called()
        client.create_setup_key.assert_not_called()
        client.create_route.assert_not_called()
        client.create_policy.assert_not_called()

    def test_start_guard_skips_when_a_restart_took_over(self, mocker, sandbox, netbird_cfg):
        """A restart that stopped waiting for this job provisions the sandbox itself."""
        client = MagicMock()
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )
        mocker.patch(f'{NETBIRD_MODULE}._superseded', return_value=True)

        netbird.provision_netbird_for_sandbox(sandbox)

        client.create_group.assert_not_called()
        client.create_setup_key.assert_not_called()
        netbird.LOG.warning.assert_called_once_with(
            'netbird_provision_skipped', sandbox_id=sandbox.id, reason='superseded'
        )

    def test_end_guard_tears_down_when_sandbox_deleted_mid_provision(
        self, mocker, sandbox, netbird_cfg
    ):
        """End guard: sandbox deleted while provisioning → delete_* called for created resources."""
        client = MagicMock()
        client.create_group.side_effect = ['access-grp', 'host-grp']
        client.create_setup_key.side_effect = [
            ('access-key-id', 'access-key-val'),
            ('host-key-id', 'host-key-val'),
        ]
        client.create_route.return_value = 'route-1'
        client.create_policy.return_value = 'pol-1'
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )

        # Simulate the sandbox being deleted mid-provision: the start guard sees
        # it as existing (True), but the end guard sees it as gone (False).
        exists_results = iter([True, False])
        mocker.patch(
            f'{NETBIRD_MODULE}.Sandbox.objects.filter',
            side_effect=lambda **_kw: type(
                '_QS', (), {'exists': lambda self: next(exists_results)}
            )(),
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        # The provisioning ran and then the end guard triggered teardown of both
        # the entrypoint and the shared access resources.
        client.delete_policy.assert_called_once_with('pol-1')
        client.delete_route.assert_called_once_with('route-1')
        client.delete_setup_key.assert_any_call('host-key-id')
        client.delete_setup_key.assert_any_call('access-key-id')
        client.delete_group.assert_any_call('host-grp')
        client.delete_group.assert_any_call('access-grp')

    def test_end_guard_tears_down_access_group_when_row_deleted_mid_provision(
        self, mocker, sandbox, netbird_cfg
    ):
        """Regression: the access group is torn down even if its DB row is gone.

        If the sandbox is cascade-deleted mid-provision, the SandboxNetbirdAccess
        row disappears while a Netbird object already exists. The error path must
        keep the in-memory handle (not re-read the deleted row as None) so the end
        guard can still delete the created access group rather than orphan it.
        """
        client = MagicMock()
        client.create_group.side_effect = ['access-grp', 'host-grp']
        client.list_group_peer_ids.return_value = []

        def _delete_row_then_fail(*_args, **_kwargs):
            # The access group already exists in Netbird; now simulate the
            # sandbox's cascade-delete removing the access row mid-provision.
            SandboxNetbirdAccess.objects.filter(sandbox=sandbox).delete()
            raise NetbirdApiError('POST', 'url', 500, 'fail')

        client.create_setup_key.side_effect = _delete_row_then_fail
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )

        # Start guard sees the sandbox (True); end guard sees it gone (False).
        exists_results = iter([True, False])
        mocker.patch(
            f'{NETBIRD_MODULE}.Sandbox.objects.filter',
            side_effect=lambda **_kw: type(
                '_QS', (), {'exists': lambda self: next(exists_results)}
            )(),
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        # The created access group is torn down from the retained handle even
        # though its DB row was deleted before the error handler ran.
        client.delete_group.assert_any_call('access-grp')

    def test_end_guard_destroys_the_flat_access_row_last(self, mocker, sandbox, netbird_cfg):
        """Regression: Netbird refuses to delete a group a setup key still names.

        Every role key also names the flat group, so the end guard must delete the
        role rows before the flat one, as destroy_netbird_for_unit does.
        """
        mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red-team'})
        client = MagicMock()
        client.create_group.side_effect = ['flat-grp', 'red-grp', 'host-grp']
        client.create_setup_key.side_effect = [
            ('flat-key-id', 'flat-key'),
            ('red-key-id', 'red-key'),
            ('host-key-id', 'host-key'),
        ]
        client.create_route.return_value = 'route-1'
        client.create_policy.return_value = 'pol-1'
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )
        exists_results = iter([True, False])
        mocker.patch(
            f'{NETBIRD_MODULE}.Sandbox.objects.filter',
            side_effect=lambda **_kw: type(
                '_QS', (), {'exists': lambda self: next(exists_results)}
            )(),
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        deletes = [c for c in client.mock_calls if c[0] in ('delete_setup_key', 'delete_group')]
        flat_group_delete = deletes.index(call.delete_group('flat-grp'))
        assert deletes.index(call.delete_setup_key('red-key-id')) < flat_group_delete
        assert deletes.index(call.delete_group('red-grp')) < flat_group_delete

    def test_creates_dns_primary_nameserver_group(self, mocker, sandbox, netbird_cfg):
        """vpn.dns without search domains creates a primary nameserver group."""
        client = MagicMock()
        client.create_group.side_effect = ['access-grp', 'host-grp']
        client.create_setup_key.side_effect = [('ak-id', 'ak'), ('hk-id', 'hk')]
        client.create_route.return_value = 'route-1'
        client.create_policy.return_value = 'pol-1'
        client.create_nameserver_group.return_value = 'ns-1'
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=FakeDns(['10.0.0.5']))

        netbird.provision_netbird_for_sandbox(sandbox)

        access = SandboxNetbirdAccess.objects.get(sandbox=sandbox)
        assert access.dns_nameserver_group_id == 'ns-1'
        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        client.create_nameserver_group.assert_called_once_with(
            name=f'{stack_name}-dns',
            servers=['10.0.0.5'],
            distribution_group_ids=['access-grp'],
            primary=True,
            domains=[],
            search_domains_enabled=False,
            description=f'{stack_name} DNS',
        )

    def test_creates_dns_domain_scoped_nameserver_group(self, mocker, sandbox, netbird_cfg):
        """vpn.dns with search domains creates a non-primary, domain-scoped group."""
        client = MagicMock()
        client.create_group.side_effect = ['access-grp', 'host-grp']
        client.create_setup_key.side_effect = [('ak-id', 'ak'), ('hk-id', 'hk')]
        client.create_route.return_value = 'route-1'
        client.create_policy.return_value = 'pol-1'
        client.create_nameserver_group.return_value = 'ns-1'
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_dns',
            return_value=FakeDns(['10.0.0.5', '10.0.0.6'], ['sandbox.local']),
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        access = SandboxNetbirdAccess.objects.get(sandbox=sandbox)
        assert access.dns_nameserver_group_id == 'ns-1'
        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        client.create_nameserver_group.assert_called_once_with(
            name=f'{stack_name}-dns',
            servers=['10.0.0.5', '10.0.0.6'],
            distribution_group_ids=['access-grp'],
            primary=False,
            domains=['sandbox.local'],
            search_domains_enabled=True,
            description=f'{stack_name} DNS',
        )

    def test_dns_failure_does_not_break_entrypoints(self, mocker, sandbox, netbird_cfg):
        """A failing nameserver-group create is contained; the entrypoint still provisions."""
        client = MagicMock()
        client.create_group.side_effect = ['access-grp', 'host-grp']
        client.create_setup_key.side_effect = [('ak-id', 'ak'), ('hk-id', 'hk')]
        client.create_route.return_value = 'route-1'
        client.create_policy.return_value = 'pol-1'
        client.create_nameserver_group.side_effect = NetbirdApiError('POST', 'url', 500, 'fail')
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=FakeDns(['10.0.0.5']))

        # Must not raise: a failing DNS provision is caught and logged.
        netbird.provision_netbird_for_sandbox(sandbox)

        nbr = SandboxNetbirdResources.objects.get(sandbox=sandbox, entrypoint_host_name='server')
        assert nbr.policy_id == 'pol-1'
        access = SandboxNetbirdAccess.objects.get(sandbox=sandbox)
        assert access.dns_nameserver_group_id is None

    def test_dns_provisioned_without_entrypoints(self, mocker, sandbox, netbird_cfg):
        """vpn.dns with no entrypoints still creates the access group and nameserver group."""
        client = MagicMock()
        client.create_group.return_value = 'access-grp'
        client.create_setup_key.return_value = ('ak-id', 'ak')
        client.create_nameserver_group.return_value = 'ns-1'
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_entrypoints', return_value=[])
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=FakeDns(['10.0.0.5']))

        netbird.provision_netbird_for_sandbox(sandbox)

        access = SandboxNetbirdAccess.objects.get(sandbox=sandbox)
        assert access.allocation_unit_id == sandbox.allocation_unit_id
        assert access.access_group_id == 'access-grp'
        assert access.dns_nameserver_group_id == 'ns-1'
        # No entrypoints, so no per-host policy or resources rows.
        client.create_policy.assert_not_called()
        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).count() == 0

    def test_dns_uses_a_role_qualified_name_per_role(self, mocker, sandbox):
        """Each role's nameserver group is named uniquely, avoiding a Netbird name clash."""
        mocker.patch(
            f'{NETBIRD_MODULE}.settings.CRCZP_CONFIG',
            new=SimpleNamespace(netbird=SimpleNamespace(key_expiry_seconds=1209600)),
        )
        mocker.patch(
            f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red-team', 'blue-team'}
        )
        client = MagicMock()
        client.create_group.side_effect = ['flat-grp', 'blue-grp', 'red-grp']
        client.create_setup_key.side_effect = [
            ('flat-key-id', 'flat-key'),
            ('blue-key-id', 'blue-key'),
            ('red-key-id', 'red-key'),
        ]
        client.create_nameserver_group.side_effect = ['flat-ns', 'blue-ns', 'red-ns']
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_entrypoints', return_value=[])
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=FakeDns(['10.0.0.5']))

        netbird.provision_netbird_for_sandbox(sandbox)

        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        names = [call.kwargs['name'] for call in client.create_nameserver_group.call_args_list]
        assert names == [
            f'{stack_name}-dns',
            f'{stack_name}-dns_blue-team',
            f'{stack_name}-dns_red-team',
        ]
        assert len(set(names)) == len(names)

    def test_role_keys_also_name_the_flat_access_group(self, mocker, sandbox):
        """Each role's stored key also names the flat group, not just its own."""
        mocker.patch(
            f'{NETBIRD_MODULE}.settings.CRCZP_CONFIG',
            new=SimpleNamespace(netbird=SimpleNamespace(key_expiry_seconds=1209600)),
        )
        mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red-team'})
        client = MagicMock()
        client.create_group.side_effect = ['flat-grp', 'red-grp']
        client.create_setup_key.side_effect = [
            ('flat-key-id', 'flat-key'),
            ('red-key-id', 'red-key'),
        ]
        client.create_nameserver_group.side_effect = ['flat-ns', 'red-ns']
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_entrypoints', return_value=[])
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=FakeDns(['10.0.0.5']))

        netbird.provision_netbird_for_sandbox(sandbox)

        flat_call, red_call = client.create_setup_key.call_args_list
        assert set(flat_call.kwargs['auto_group_ids']) == {'flat-grp'}
        assert set(red_call.kwargs['auto_group_ids']) == {'red-grp', 'flat-grp'}

    def test_role_keys_name_the_flat_group_even_when_its_own_key_fails(
        self, mocker, sandbox, netbird_cfg
    ):
        """Regression: a failed flat key must not drop the flat group from role keys.

        Unscoped entrypoints still source from the flat group once it exists, so
        role holders would otherwise lose them.
        """
        mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red-team'})
        client = MagicMock()
        client.create_group.side_effect = ['flat-grp', 'red-grp']
        client.create_setup_key.side_effect = [
            NetbirdApiError('POST', 'url', 500, 'fail'),
            ('red-key-id', 'red-key'),
        ]
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_entrypoints', return_value=[])
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=FakeDns(['10.0.0.5']))

        netbird.provision_netbird_for_sandbox(sandbox)

        red_call = client.create_setup_key.call_args_list[1]
        assert set(red_call.kwargs['auto_group_ids']) == {'red-grp', 'flat-grp'}

    def test_unscoped_entrypoint_sources_from_the_flat_group_alone(
        self, mocker, sandbox, netbird_cfg
    ):
        """An entrypoint declaring no accessible_by_roles sources from the flat group alone."""
        mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red-team'})
        client = MagicMock()
        client.create_group.side_effect = ['flat-grp', 'red-grp', 'host-grp']
        client.create_setup_key.side_effect = [
            ('flat-key-id', 'flat-key'),
            ('red-key-id', 'red-key'),
            ('host-key-id', 'host-key'),
        ]
        client.create_route.return_value = 'route-1'
        client.create_policy.return_value = 'pol-1'
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'])],
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        kwargs = client.create_policy.call_args.kwargs
        assert kwargs['source_group_ids'] == ['flat-grp']
        nbr = SandboxNetbirdResources.objects.get(sandbox=sandbox, entrypoint_host_name='server')
        assert nbr.get_source_role_list() == []

    def test_role_scoped_entrypoint_sources_only_its_named_roles(
        self, mocker, sandbox, netbird_cfg
    ):
        """An entrypoint naming specific roles sources only those roles' groups."""
        mocker.patch(
            f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red-team', 'blue-team'}
        )
        client = MagicMock()
        client.create_group.side_effect = ['flat-grp', 'blue-grp', 'red-grp', 'host-grp']
        client.create_setup_key.side_effect = [
            ('flat-key-id', 'flat-key'),
            ('blue-key-id', 'blue-key'),
            ('red-key-id', 'red-key'),
            ('host-key-id', 'host-key'),
        ]
        client.create_route.return_value = 'route-1'
        client.create_policy.return_value = 'pol-1'
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('server', ['10.0.0.0/24'], ['red-team'])],
        )

        netbird.provision_netbird_for_sandbox(sandbox)

        kwargs = client.create_policy.call_args.kwargs
        assert kwargs['source_group_ids'] == ['red-grp']
        nbr = SandboxNetbirdResources.objects.get(sandbox=sandbox, entrypoint_host_name='server')
        assert nbr.get_source_role_list() == ['red-team']


class TestRestart:  # pylint: disable=too-many-public-methods
    """Tests for restart_netbird_for_sandbox."""

    @staticmethod
    def _client(mocker) -> MagicMock:
        """Patch in a client whose setup keys come out as new-key-id-<n> / new-key-<n>."""
        client = MagicMock()
        client.create_setup_key.side_effect = [
            (f'new-key-id-{n}', f'new-key-{n}') for n in (1, 2, 3)
        ]
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        return client

    @pytest.fixture(autouse=True)
    def _topology(self, mocker, netbird_cfg):
        """The VPN that _provisioned records in full: the 'router' entrypoint and a 'red' role."""
        mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[FakeEntrypoint('router', ['10.0.0.0/24'])],
        )
        mocker.patch(f'{NETBIRD_MODULE}._get_vpn_dns', return_value=None)
        mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red'})

    @staticmethod
    def _provisioned(
        sandbox: Sandbox,
    ) -> tuple[SandboxNetbirdResources, SandboxNetbirdAccess, SandboxNetbirdAccess]:
        """Record one entrypoint, the flat access row and a 'red' role's row."""
        nbr = SandboxNetbirdResources.objects.create(
            sandbox=sandbox,
            entrypoint_host_name='router',
            host_group_id='host-grp',
            host_setup_key_id='host-key-id',
            host_setup_key_value='host-key',
            policy_id='pol-1',
            route_ids='route-1',
            route_cidrs='10.0.0.0/24',
        )
        flat = SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            access_group_id='flat-grp',
            access_setup_key_id='flat-key-id',
            access_setup_key_value='flat-key',
        )
        red = SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            role='red',
            access_group_id='red-grp',
            access_setup_key_id='red-key-id',
            access_setup_key_value='red-key',
            dns_nameserver_group_id='red-dns',
        )
        return nbr, flat, red

    @staticmethod
    def _key(row: SandboxNetbirdResources | SandboxNetbirdAccess) -> tuple[str | None, str | None]:
        row.refresh_from_db()
        if isinstance(row, SandboxNetbirdResources):
            return row.host_setup_key_id, row.host_setup_key_value
        return row.access_setup_key_id, row.access_setup_key_value

    @staticmethod
    def _restart(sandbox: Sandbox, rerun_networking: bool = True) -> None:
        netbird.restart_netbird_for_sandbox(sandbox, rerun_networking=rerun_networking)

    def test_renews_every_setup_key_in_its_groups(self, mocker, sandbox, netbird_cfg):
        """Each key is replaced by one of the same name and groups; nothing else changes."""
        client = self._client(mocker)
        nbr, flat, red = self._provisioned(sandbox)

        self._restart(sandbox)

        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        assert client.create_setup_key.call_args_list == [
            call(
                name=f'{stack_name}-access',
                auto_group_ids=['flat-grp'],
                expires_in_seconds=1209600,
            ),
            call(
                name=f'{stack_name}-access_red',
                auto_group_ids=['red-grp', 'flat-grp'],
                expires_in_seconds=1209600,
            ),
            call(
                name=f'{stack_name}-router-host',
                auto_group_ids=['host-grp'],
                expires_in_seconds=1209600,
            ),
        ]
        assert client.delete_setup_key.call_args_list == [
            call('flat-key-id'),
            call('red-key-id'),
            call('host-key-id'),
        ]
        assert self._key(flat) == ('new-key-id-1', 'new-key-1')
        assert self._key(red) == ('new-key-id-2', 'new-key-2')
        assert self._key(nbr) == ('new-key-id-3', 'new-key-3')
        assert (nbr.host_group_id, nbr.policy_id, nbr.get_route_id_list()) == (
            'host-grp',
            'pol-1',
            ['route-1'],
        )
        assert red.dns_nameserver_group_id == 'red-dns'
        for untouched in ('create_group', 'create_policy', 'create_route', 'delete_group'):
            getattr(client, untouched).assert_not_called()
        client.delete_peer.assert_not_called()
        assert netbird.missing_vpn_parts(sandbox) == []

    def test_keeps_host_keys_when_networking_does_not_rerun(self, mocker, sandbox, netbird_cfg):
        """Only networking joins the entrypoints, so only the access keys are renewed."""
        client = self._client(mocker)
        nbr, flat, red = self._provisioned(sandbox)

        self._restart(sandbox, rerun_networking=False)

        assert self._key(nbr) == ('host-key-id', 'host-key')
        assert self._key(red) == ('new-key-id-1', 'new-key-1')
        assert self._key(flat) == ('new-key-id-2', 'new-key-2')
        assert call('host-key-id') not in client.delete_setup_key.call_args_list

    @pytest.mark.parametrize(
        'left',
        [
            # A failed discard keeps the row for its teardown, its key value dropped.
            {'host_setup_key_value': None},
            # None of its roles' access groups existed, so it got no policy or route.
            {'policy_id': None, 'route_ids': None, 'route_cidrs': None},
            # The topology's routes are not all recorded.
            {'route_cidrs': ''},
        ],
    )
    def test_rebuilds_an_entrypoint_an_earlier_attempt_left_incomplete(
        self, mocker, sandbox, netbird_cfg, left
    ):
        """Its objects are torn down, peers included, and it is provisioned afresh."""
        client = self._client(mocker)
        client.list_group_peer_ids.return_value = ['peer-1']
        client.create_group.return_value = 'new-host-grp'
        client.create_policy.return_value = 'new-pol'
        client.create_route.return_value = 'new-route'
        nbr, _, _ = self._provisioned(sandbox)
        SandboxNetbirdResources.objects.filter(pk=nbr.pk).update(**left)

        self._restart(sandbox)

        assert not SandboxNetbirdResources.objects.filter(pk=nbr.pk).exists()
        client.delete_peer.assert_called_once_with('peer-1')
        client.delete_group.assert_called_once_with('host-grp')
        rebuilt = SandboxNetbirdResources.objects.get(sandbox=sandbox)
        assert (
            rebuilt.host_group_id,
            rebuilt.host_setup_key_id,
            rebuilt.policy_id,
            rebuilt.get_route_id_list(),
            rebuilt.get_route_cidr_list(),
        ) == ('new-host-grp', 'new-key-id-3', 'new-pol', ['new-route'], ['10.0.0.0/24'])
        client.create_policy.assert_called_once_with(
            name=mocker.ANY, source_group_ids=['flat-grp'], destination_group_ids=['new-host-grp']
        )
        assert netbird.missing_vpn_parts(sandbox) == []

    def test_provisions_what_the_first_attempt_left_out(self, mocker, sandbox, netbird_cfg):
        """A role whose group failed and a discarded entrypoint are created; kept keys renewed."""
        client = self._client(mocker)
        client.create_group.side_effect = ['red-grp', 'host-grp']
        client.create_policy.return_value = 'pol-1'
        client.create_route.return_value = 'route-1'
        nbr, flat, red = self._provisioned(sandbox)
        nbr.delete()
        SandboxNetbirdAccess.objects.filter(pk=red.pk).update(
            access_group_id=None, access_setup_key_id=None, access_setup_key_value=None
        )

        self._restart(sandbox)

        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        assert client.create_group.call_args_list == [
            call(f'{stack_name}-access_red'),
            call(f'{stack_name}-router'),
        ]
        assert client.create_setup_key.call_args_list[1] == call(
            name=f'{stack_name}-access_red',
            auto_group_ids=['red-grp', 'flat-grp'],
            expires_in_seconds=1209600,
        )
        client.delete_setup_key.assert_called_once_with('flat-key-id')
        assert self._key(flat) == ('new-key-id-1', 'new-key-1')
        assert self._key(red) == ('new-key-id-2', 'new-key-2')
        assert netbird.missing_vpn_parts(sandbox) == []

    @pytest.mark.parametrize('failing', ['create', 'delete'])
    def test_a_role_key_older_than_the_flat_group_stays_incomplete_until_replaced(
        self, mocker, sandbox, netbird_cfg, failing
    ):
        """The kept key cannot name the new flat group, so the role is reported missing."""
        client = self._client(mocker)
        client.create_group.side_effect = ['flat-grp', 'host-grp']
        client.create_policy.return_value = 'pol-1'
        client.create_route.return_value = 'route-1'
        error = NetbirdApiError('POST', 'setup-keys', 500, 'down')
        if failing == 'create':
            client.create_setup_key.side_effect = [
                ('new-key-id-1', 'new-key-1'),
                error,
                ('new-key-id-3', 'new-key-3'),
            ]
        else:

            def delete_setup_key(key_id: str) -> None:
                if key_id == 'red-key-id':
                    raise error

            client.delete_setup_key.side_effect = delete_setup_key
        nbr, flat, red = self._provisioned(sandbox)
        nbr.delete()
        SandboxNetbirdAccess.objects.filter(pk=flat.pk).update(
            access_group_id=None, access_setup_key_id=None, access_setup_key_value=None
        )

        failures = netbird._restart_netbird_for_sandbox(sandbox, rerun_networking=True)

        assert failures == [f"VPN access for role 'red': {error}"]
        assert self._key(red) == ('red-key-id', None)
        assert self._key(flat) == ('new-key-id-1', 'new-key-1')
        assert netbird.missing_vpn_parts(sandbox) == ["VPN access for role 'red'"]

        client.create_setup_key.reset_mock()
        client.create_setup_key.side_effect = [
            (f'new-key-id-{n}', f'new-key-{n}') for n in (4, 5, 6)
        ]
        client.delete_setup_key.side_effect = None

        assert netbird._restart_netbird_for_sandbox(sandbox, rerun_networking=True) == []
        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        assert client.create_setup_key.call_args_list[1] == call(
            name=f'{stack_name}-access_red',
            auto_group_ids=['red-grp', 'flat-grp'],
            expires_in_seconds=1209600,
        )
        client.delete_setup_key.assert_any_call('red-key-id')
        assert self._key(red) == ('new-key-id-5', 'new-key-5')
        assert netbird.missing_vpn_parts(sandbox) == []

    def test_keeps_a_role_key_that_names_the_flat_group_when_its_renewal_fails(
        self, mocker, sandbox, netbird_cfg
    ):
        """A flat group older than this run is named by the kept key, so the role stays complete."""
        client = self._client(mocker)
        client.create_setup_key.side_effect = [
            ('new-key-id-1', 'new-key-1'),
            NetbirdApiError('POST', 'setup-keys', 500, 'down'),
            ('new-key-id-3', 'new-key-3'),
        ]
        _, _, red = self._provisioned(sandbox)

        failures = netbird._restart_netbird_for_sandbox(sandbox, rerun_networking=True)

        assert failures == [
            "VPN access for role 'red': Netbird API POST setup-keys returned 500: down"
        ]
        assert self._key(red) == ('red-key-id', 'red-key')
        assert netbird.missing_vpn_parts(sandbox) == []

    def test_reports_an_incomplete_entrypoint_it_cannot_tear_down(
        self, mocker, sandbox, netbird_cfg
    ):
        """Its row is kept for the unit teardown, and nothing is provisioned over it."""
        client = self._client(mocker)
        client.delete_group.side_effect = NetbirdApiError('DELETE', 'groups', 503, 'down')
        nbr, _, _ = self._provisioned(sandbox)
        SandboxNetbirdResources.objects.filter(pk=nbr.pk).update(policy_id=None)

        failures = netbird._restart_netbird_for_sandbox(sandbox, rerun_networking=True)

        assert failures == [
            "entrypoint 'router': group host-grp: Netbird API DELETE groups returned 503: down"
        ]
        assert SandboxNetbirdResources.objects.filter(pk=nbr.pk).exists()
        client.create_policy.assert_not_called()
        assert netbird.missing_vpn_parts(sandbox) == ["entrypoint 'router'"]

    def test_creates_an_access_key_the_first_attempt_failed_to_create(
        self, mocker, sandbox, netbird_cfg
    ):
        """Users get the access key once the sandbox is ready, so a missing one is created."""
        client = self._client(mocker)
        flat = SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_group_id='flat-grp')

        self._restart(sandbox, rerun_networking=False)

        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        client.create_setup_key.assert_called_once_with(
            name=f'{stack_name}-access', auto_group_ids=['flat-grp'], expires_in_seconds=1209600
        )
        client.delete_setup_key.assert_not_called()
        assert self._key(flat) == ('new-key-id-1', 'new-key-1')

    def test_renews_when_no_entrypoint_was_provisioned(self, mocker, sandbox, netbird_cfg):
        """Without networking, access groups without an entrypoint row only get new keys."""
        self._client(mocker)
        provision = mocker.patch(f'{NETBIRD_MODULE}._provision_netbird_for_sandbox')
        nbr, flat, red = self._provisioned(sandbox)
        nbr.delete()

        self._restart(sandbox, rerun_networking=False)

        provision.assert_not_called()
        assert self._key(red) == ('new-key-id-1', 'new-key-1')
        assert self._key(flat) == ('new-key-id-2', 'new-key-2')

    @pytest.mark.parametrize('rerun_networking', [True, False])
    def test_provisions_only_when_nothing_was_provisioned(
        self, mocker, sandbox, netbird_cfg, rerun_networking
    ):
        """An empty first attempt is provisioned again only if networking joins the result."""
        get_client = mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client')
        provision = mocker.patch(f'{NETBIRD_MODULE}._provision_netbird_for_sandbox')
        # A failed access group leaves its row with no NetBird object.
        SandboxNetbirdAccess.objects.create(sandbox=sandbox)

        self._restart(sandbox, rerun_networking=rerun_networking)

        if rerun_networking:
            provision.assert_called_once_with(sandbox)
        else:
            provision.assert_not_called()
        get_client.assert_not_called()

    @pytest.mark.parametrize(
        ('rerun_networking', 'error', 'event'),
        [
            (True, NetbirdApiError('POST', 'url', 500, 'fail'), 'netbird_provision_failed'),
            (True, ValueError('malformed response'), 'netbird_provision_access_error'),
            (
                False,
                NetbirdApiError('POST', 'url', 500, 'fail'),
                'netbird_setup_key_renewal_failed',
            ),
            (False, ValueError('malformed response'), 'netbird_setup_key_renewal_error'),
        ],
    )
    def test_keeps_the_old_key_when_creating_a_new_one_fails(
        self, mocker, sandbox, netbird_cfg, rerun_networking, error, event
    ):
        """A failed key is logged and reported, and the next one is still renewed."""
        client = self._client(mocker)
        client.create_setup_key.side_effect = [
            error,
            ('new-key-id-2', 'new-key-2'),
            ('new-key-id-3', 'new-key-3'),
        ]
        _, flat, red = self._provisioned(sandbox)
        # Provisioning renews the flat key first, the renewal alone the role keys first.
        failed, renewed = (flat, red) if rerun_networking else (red, flat)

        failures = netbird._restart_netbird_for_sandbox(sandbox, rerun_networking)

        old_key_id = 'flat-key-id' if rerun_networking else 'red-key-id'
        assert self._key(failed) == (old_key_id, old_key_id.removesuffix('-id'))
        assert self._key(renewed) == ('new-key-id-2', 'new-key-2')
        assert call(old_key_id) not in client.delete_setup_key.call_args_list
        assert netbird.LOG.warning.call_args_list[0].args == (event,)
        role = 'every player' if rerun_networking else "role 'red'"
        assert failures == [f'VPN access for {role}: {error}']

    def test_drops_the_new_key_when_storing_it_fails(self, mocker, sandbox, netbird_cfg):
        """A key no row records would keep NetBird from deleting the groups it names."""
        client = self._client(mocker)
        nbr, flat, _ = self._provisioned(sandbox)
        mocker.patch(
            'django.db.models.query.QuerySet.update', side_effect=OperationalError('db down')
        )

        self._restart(sandbox)

        assert client.delete_setup_key.call_args_list == [
            call('new-key-id-1'),
            call('new-key-id-2'),
            call('new-key-id-3'),
        ]
        assert self._key(nbr) == ('host-key-id', 'host-key')
        assert self._key(flat) == ('flat-key-id', 'flat-key')

    def test_retries_a_failed_delete_of_the_old_key(self, mocker, sandbox, netbird_cfg):
        """A delete whose response was lost may have gone through; the retry finds out."""
        client = self._client(mocker)
        deleted: list[str] = []

        def delete_setup_key(key_id: str) -> None:
            deleted.append(key_id)
            if deleted == ['flat-key-id']:
                raise NetbirdApiError('DELETE', 'url', 0, 'connection reset')

        client.delete_setup_key.side_effect = delete_setup_key
        _, flat, _ = self._provisioned(sandbox)

        self._restart(sandbox)

        assert self._key(flat) == ('new-key-id-1', 'new-key-1')
        assert deleted[:2] == ['flat-key-id', 'flat-key-id']
        assert 'new-key-id-1' not in deleted

    def test_goes_back_to_the_old_key_when_it_cannot_be_deleted(self, mocker, sandbox, netbird_cfg):
        """An old key left unrecorded would block its group's teardown, so the new one goes."""
        client = self._client(mocker)

        def delete_setup_key(key_id: str) -> None:
            if key_id == 'host-key-id':
                raise NetbirdApiError('DELETE', 'url', 503, 'down')

        client.delete_setup_key.side_effect = delete_setup_key
        nbr, flat, _ = self._provisioned(sandbox)

        self._restart(sandbox)

        assert self._key(nbr) == ('host-key-id', 'host-key')
        assert call('new-key-id-3') in client.delete_setup_key.call_args_list
        assert self._key(flat) == ('new-key-id-1', 'new-key-1')

    def test_drops_the_new_key_when_the_row_changed_meanwhile(self, mocker, sandbox, netbird_cfg):
        """The new key is stored only while the row still holds the old one."""
        client = self._client(mocker)
        nbr, _, _ = self._provisioned(sandbox)

        def create_setup_key(**kwargs: object) -> tuple[str, str]:
            if kwargs['auto_group_ids'] == ['host-grp']:
                SandboxNetbirdResources.objects.filter(pk=nbr.pk).update(
                    host_setup_key_id='other-key-id', host_setup_key_value='other-key'
                )
            return f'new-{kwargs["name"]}-id', f'new-{kwargs["name"]}'

        client.create_setup_key.side_effect = create_setup_key

        self._restart(sandbox)

        assert self._key(nbr) == ('other-key-id', 'other-key')
        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        assert call(f'new-{stack_name}-router-host-id') in client.delete_setup_key.call_args_list
        assert call('host-key-id') not in client.delete_setup_key.call_args_list

    def test_end_guard_tears_down_when_sandbox_deleted_mid_restart(
        self, mocker, sandbox, netbird_cfg
    ):
        """A forced cleanup cannot delete the groups that a renewed key names, so the job does."""
        client = self._client(mocker)

        def delete_setup_key(key_id: str) -> None:
            if key_id == 'flat-key-id':
                Sandbox.objects.filter(pk=sandbox.pk).delete()

        client.delete_setup_key.side_effect = delete_setup_key
        self._provisioned(sandbox)

        self._restart(sandbox)

        deleted_keys = [c.args[0] for c in client.delete_setup_key.call_args_list]
        assert deleted_keys[-3:] == ['new-key-id-3', 'new-key-id-2', 'new-key-id-1']
        assert client.delete_group.call_args_list == [
            call('host-grp'),
            call('red-grp'),
            call('flat-grp'),
        ]
        client.delete_policy.assert_called_once_with('pol-1')

    def test_end_guard_tears_down_the_key_a_row_went_back_to(self, mocker, sandbox, netbird_cfg):
        """After going back to the old key, the teardown deletes that one, not the new one."""
        client = self._client(mocker)

        def delete_setup_key(key_id: str) -> None:
            if key_id == 'flat-key-id':
                Sandbox.objects.filter(pk=sandbox.pk).delete()
                raise NetbirdApiError('DELETE', 'url', 503, 'down')

        client.delete_setup_key.side_effect = delete_setup_key
        self._provisioned(sandbox)

        self._restart(sandbox)

        deleted_keys = [c.args[0] for c in client.delete_setup_key.call_args_list]
        assert deleted_keys.count('new-key-id-1') == 1
        assert deleted_keys[-1] == 'flat-key-id'

    @pytest.mark.parametrize(
        ('rerun_networking', 'event'),
        [(True, 'netbird_provision_skipped'), (False, 'netbird_restart_skipped')],
    )
    def test_skipped_on_config_error(self, mocker, sandbox, netbird_cfg, rerun_networking, event):
        """A config error building the client leaves every key as it was, and is reported."""
        mocker.patch(
            f'{NETBIRD_MODULE}.get_netbird_client', side_effect=NetbirdConfigError('missing pat')
        )
        nbr, flat, _ = self._provisioned(sandbox)

        failures = netbird._restart_netbird_for_sandbox(sandbox, rerun_networking)

        assert self._key(nbr) == ('host-key-id', 'host-key')
        assert self._key(flat) == ('flat-key-id', 'flat-key')
        netbird.LOG.warning.assert_called_once_with(
            event,
            sandbox_id=sandbox.id,
            reason='config_error',
            error='missing pat',
        )
        assert failures == ['NetBird client unavailable: missing pat']

    @pytest.mark.parametrize(
        ('rerun_networking', 'event'),
        [(True, 'netbird_provision_skipped'), (False, 'netbird_restart_skipped')],
    )
    def test_skipped_without_a_client(self, mocker, sandbox, netbird_cfg, rerun_networking, event):
        """A worker without the NetBird config renews nothing."""
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=None)
        nbr, _, _ = self._provisioned(sandbox)

        failures = netbird._restart_netbird_for_sandbox(sandbox, rerun_networking)

        assert self._key(nbr) == ('host-key-id', 'host-key')
        netbird.LOG.debug.assert_called_once_with(event, sandbox_id=sandbox.id, reason='no_config')
        assert not failures

    @pytest.mark.parametrize('previous_job_id', ['job-1', None])
    def test_waits_for_the_previous_netbird_job_first(self, mocker, sandbox, previous_job_id):
        """Nothing is renewed or provisioned while the previous NetBird job may still run."""
        calls: list[tuple[str, object]] = []
        mocker.patch(
            f'{NETBIRD_MODULE}._wait_for_netbird_job',
            side_effect=lambda job_id: calls.append(('wait', job_id)) or False,
        )
        mocker.patch(
            f'{NETBIRD_MODULE}._restart_netbird_for_sandbox',
            side_effect=lambda *args: calls.append(('restart', args)),
        )

        netbird.restart_netbird_for_sandbox(
            sandbox, rerun_networking=True, previous_job_id=previous_job_id
        )

        waits = [('wait', previous_job_id)] if previous_job_id else []
        assert calls == [*waits, ('restart', (sandbox, True, False))]

    def test_a_failed_wait_still_restarts(self, mocker, sandbox):
        """Like a wait that times out, one that fails goes on."""
        mocker.patch(
            f'{NETBIRD_MODULE}._wait_for_netbird_job', side_effect=RuntimeError('unexpected')
        )
        restart = mocker.patch(f'{NETBIRD_MODULE}._restart_netbird_for_sandbox')

        netbird.restart_netbird_for_sandbox(sandbox, rerun_networking=True, previous_job_id='job-1')

        restart.assert_called_once_with(sandbox, True, False)
        netbird.LOG.warning.assert_called_once_with(
            'netbird_restart_wait_failed', sandbox_id=sandbox.id, job_id='job-1', error='unexpected'
        )

    def test_keeps_the_keys_while_the_previous_job_still_runs(self, mocker, sandbox, netbird_cfg):
        """That job made the keys or is making them, and its saves would undo a renewal."""
        mocker.patch(f'{NETBIRD_MODULE}._wait_for_netbird_job', return_value=True)
        client = self._client(mocker)
        nbr, flat, _ = self._provisioned(sandbox)

        netbird.restart_netbird_for_sandbox(sandbox, rerun_networking=True, previous_job_id='job-1')

        client.create_setup_key.assert_not_called()
        assert self._key(nbr) == ('host-key-id', 'host-key')
        assert self._key(flat) == ('flat-key-id', 'flat-key')
        netbird.LOG.warning.assert_called_once_with(
            'netbird_restart_skipped', sandbox_id=sandbox.id, reason='previous_job_running'
        )
        assert netbird._restart_netbird_for_sandbox(sandbox, True, previous_job_running=True) == [
            'the previous NetBird job of the sandbox was still running'
        ]

    def test_provisions_while_the_previous_job_still_runs_but_recorded_nothing(
        self, mocker, sandbox, netbird_cfg
    ):
        """A provisioning job stuck before its first NetBird call steps aside once it resumes."""
        mocker.patch(f'{NETBIRD_MODULE}._wait_for_netbird_job', return_value=True)
        provision = mocker.patch(f'{NETBIRD_MODULE}._provision_netbird_for_sandbox')

        netbird.restart_netbird_for_sandbox(sandbox, rerun_networking=True, previous_job_id='job-1')

        provision.assert_called_once_with(sandbox)

    def test_steps_aside_for_a_later_restart(self, mocker, sandbox):
        """A later restart's NetBird job, which waits for this one, does the work instead."""
        mocker.patch(f'{NETBIRD_MODULE}._superseded', return_value=True)
        restart = mocker.patch(f'{NETBIRD_MODULE}._restart_netbird_for_sandbox')

        self._restart(sandbox)

        restart.assert_not_called()
        netbird.LOG.info.assert_called_once_with(
            'netbird_restart_skipped', sandbox_id=sandbox.id, reason='superseded'
        )

    def test_entry_point_never_raises_on_unexpected_error(self, mocker, sandbox):
        """A raised exception would fail the job and wedge the stage that waits for it."""
        mocker.patch(
            f'{NETBIRD_MODULE}._restart_netbird_for_sandbox',
            side_effect=RuntimeError('unexpected db error'),
        )

        self._restart(sandbox)

        netbird.LOG.warning.assert_called_once_with(
            'netbird_restart_unexpected_error', sandbox_id=sandbox.id, error='unexpected db error'
        )


class TestMissingVpnParts:
    """Tests for missing_vpn_parts, which the networking stage fails on."""

    @pytest.fixture(autouse=True)
    def _topology(self, mocker, netbird_cfg):
        """A 'red' role, DNS servers, a 'router' that only red reaches and a 'gw' all reach."""
        self.entrypoints = mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_entrypoints',
            return_value=[
                FakeEntrypoint('router', ['10.0.0.0/24'], ['red']),
                FakeEntrypoint('gw', ['10.0.1.0/24', '10.0.2.0/24']),
            ],
        )
        self.dns = mocker.patch(
            f'{NETBIRD_MODULE}._get_vpn_dns', return_value=FakeDns(['10.0.0.53'])
        )
        mocker.patch(f'{NETBIRD_MODULE}._get_declared_roles', return_value={'red'})

    @staticmethod
    def _complete(sandbox: Sandbox) -> None:
        for role in ('', 'red'):
            SandboxNetbirdAccess.objects.create(
                sandbox=sandbox,
                role=role,
                access_group_id=f'{role or "flat"}-grp',
                access_setup_key_id='key-id',
                access_setup_key_value='key',
                dns_nameserver_group_id='dns',
            )
        for name, routes, roles in (
            ('router', '10.0.0.0/24', 'red'),
            ('gw', '10.0.1.0/24,10.0.2.0/24', ''),
        ):
            SandboxNetbirdResources.objects.create(
                sandbox=sandbox,
                entrypoint_host_name=name,
                host_group_id='host-grp',
                host_setup_key_id='key-id',
                host_setup_key_value='key',
                policy_id='pol',
                route_ids='route',
                route_cidrs=routes,
                source_roles=roles,
            )

    def test_nothing_is_missing_once_complete(self, sandbox):
        self._complete(sandbox)

        assert netbird.missing_vpn_parts(sandbox) == []

    def test_nothing_is_missing_without_netbird(self, mocker, sandbox):
        """A deployment without NetBird never fetches the definition for the check."""
        mocker.patch(f'{NETBIRD_MODULE}.settings.CRCZP_CONFIG', new=SimpleNamespace(netbird=None))

        assert netbird.missing_vpn_parts(sandbox) == []
        self.entrypoints.assert_not_called()

    def test_nothing_is_missing_without_a_vpn(self, sandbox):
        self.entrypoints.return_value = []
        self.dns.return_value = None

        assert netbird.missing_vpn_parts(sandbox) == []

    def test_lists_every_part_when_nothing_was_provisioned(self, sandbox):
        assert netbird.missing_vpn_parts(sandbox) == [
            'VPN access for every player',
            "VPN access for role 'red'",
            "entrypoint 'router'",
            "entrypoint 'gw'",
        ]

    @pytest.mark.parametrize(
        ('field', 'part'),
        [
            ('access_group_id', "VPN access for role 'red'"),
            ('access_setup_key_id', "VPN access for role 'red'"),
            ('access_setup_key_value', "VPN access for role 'red'"),
            ('dns_nameserver_group_id', "DNS for role 'red'"),
        ],
    )
    def test_an_access_without_one_of_its_objects(self, sandbox, field, part):
        self._complete(sandbox)
        SandboxNetbirdAccess.objects.filter(sandbox=sandbox, role='red').update(**{field: None})

        assert netbird.missing_vpn_parts(sandbox) == [part]

    def test_dns_is_needed_only_when_declared(self, sandbox):
        self._complete(sandbox)
        SandboxNetbirdAccess.objects.filter(sandbox=sandbox).update(dns_nameserver_group_id=None)
        self.dns.return_value = None

        assert netbird.missing_vpn_parts(sandbox) == []

    @pytest.mark.parametrize(
        'left',
        [
            {'host_group_id': None},
            {'host_setup_key_value': None},
            {'policy_id': None},
            {'route_cidrs': ''},
            # Sourced from the flat role, though only 'red' is to reach it.
            {'source_roles': ''},
        ],
    )
    def test_an_incomplete_entrypoint(self, sandbox, left):
        self._complete(sandbox)
        SandboxNetbirdResources.objects.filter(
            sandbox=sandbox, entrypoint_host_name='router'
        ).update(**left)

        assert netbird.missing_vpn_parts(sandbox) == ["entrypoint 'router'"]

    def test_an_entrypoint_without_a_row(self, sandbox):
        self._complete(sandbox)
        SandboxNetbirdResources.objects.filter(sandbox=sandbox, entrypoint_host_name='gw').delete()

        assert netbird.missing_vpn_parts(sandbox) == ["entrypoint 'gw'"]


@pytest.mark.integration
@pytest.mark.django_db(transaction=True)
class TestWaitForNetbirdJob:
    """Tests for _wait_for_netbird_job, which a restart's NetBird job runs first."""

    @pytest.fixture
    def queue(self, mocker):
        """The ansible queue, with the waiting code running as one of its jobs."""
        queue = get_queue('ansible')
        mocker.patch(
            f'{NETBIRD_MODULE}.get_current_job',
            return_value=SimpleNamespace(connection=queue.connection, id='this-job'),
        )
        return queue

    @staticmethod
    def _job(queue, status: JobStatus, started_registry_score: float | None = None) -> Job:
        """Enqueue a job in ``status``, with a started-registry entry when a score is given."""
        job = queue.enqueue(netbird.is_netbird_configured)
        job.set_status(status)
        if started_registry_score is not None:
            registry = StartedJobRegistry(job.origin, connection=queue.connection)
            queue.connection.zadd(registry.key, {job.id: started_registry_score})
        return job

    @staticmethod
    def _forbid_polling(mocker) -> None:
        """Fail at the first poll, rather than when the real 600 s bound runs out."""
        mocker.patch(f'{NETBIRD_MODULE}.time.sleep', side_effect=AssertionError('polled'))

    def test_returns_at_once_outside_a_job(self, mocker):
        """Without an rq job there is no connection to read the other job's status over."""
        mocker.patch(f'{NETBIRD_MODULE}.get_current_job', return_value=None)
        self._forbid_polling(mocker)

        assert netbird._wait_for_netbird_job('job-1') is False

    @pytest.mark.parametrize('status', [JobStatus.FINISHED, JobStatus.FAILED, None])
    def test_returns_at_once_for_a_settled_or_missing_job(self, mocker, queue, status):
        """A finished or failed job, or one whose result has expired, holds nothing up."""
        job_id = self._job(queue, status).id if status is not None else 'missing-job'
        self._forbid_polling(mocker)

        assert netbird._wait_for_netbird_job(job_id) is False

    def test_returns_at_once_for_a_job_whose_worker_died(self, mocker, queue):
        """A started job whose registry score has lapsed stays STARTED until rq sweeps it."""
        job = self._job(queue, JobStatus.STARTED, started_registry_score=time.time() - 30)
        self._forbid_polling(mocker)

        assert netbird._wait_for_netbird_job(job.id) is False

    @pytest.mark.parametrize(
        ('status', 'registry_score_offset'),
        [
            (JobStatus.QUEUED, None),
            (JobStatus.DEFERRED, None),
            (JobStatus.SCHEDULED, None),
            # A live worker keeps a started job's registry score ahead of now.
            (JobStatus.STARTED, 90),
            # The status is set just before the worker registers the job.
            (JobStatus.STARTED, None),
        ],
    )
    def test_waits_while_the_job_is_pending(self, mocker, queue, status, registry_score_offset):
        """The wait polls until the job is no longer queued or running."""
        score = None if registry_score_offset is None else time.time() + registry_score_offset
        job = self._job(queue, status, started_registry_score=score)
        mocker.patch(f'{NETBIRD_MODULE}._PREVIOUS_JOB_WAIT_SECONDS', 5)
        sleep = mocker.patch(
            f'{NETBIRD_MODULE}.time.sleep',
            side_effect=lambda _: job.set_status(JobStatus.FINISHED),
        )

        assert netbird._wait_for_netbird_job(job.id) is False

        sleep.assert_called_once_with(netbird._PREVIOUS_JOB_POLL_SECONDS)

    def test_keeps_waiting_through_a_redis_error(self, mocker, queue):
        """One failed poll does not end the wait: the job may well still run."""
        mocker.patch(
            f'{NETBIRD_MODULE}._netbird_job_pending',
            side_effect=[RuntimeError('redis down'), False],
        )
        sleep = mocker.patch(f'{NETBIRD_MODULE}.time.sleep')

        assert netbird._wait_for_netbird_job('job-1') is False

        sleep.assert_called_once_with(netbird._PREVIOUS_JOB_POLL_SECONDS)
        netbird.LOG.warning.assert_called_once_with(
            'netbird_restart_wait_poll_failed', job_id='job-1', error='redis down'
        )

    def test_gives_up_on_a_job_that_never_finishes(self, mocker, queue):
        """A job that hangs on a live worker is not waited for past the bound."""
        job = self._job(queue, JobStatus.STARTED, started_registry_score=time.time() + 90)
        mocker.patch(f'{NETBIRD_MODULE}._PREVIOUS_JOB_WAIT_SECONDS', 0)
        self._forbid_polling(mocker)

        assert netbird._wait_for_netbird_job(job.id) is True

        netbird.LOG.warning.assert_called_once_with('netbird_restart_wait_timed_out', job_id=job.id)

    def test_waits_a_bounded_time_and_polls_often(self):
        """The tests patch these, so pin that they stay sane."""
        assert 0 < netbird._PREVIOUS_JOB_POLL_SECONDS <= 10
        assert 60 <= netbird._PREVIOUS_JOB_WAIT_SECONDS <= 3600

    @pytest.mark.parametrize(
        ('recorded_job_id', 'superseded'),
        [('this-job', False), ('later-job', True), (None, False)],
    )
    def test_superseded_only_by_a_later_recorded_job(
        self, queue, sandbox, recorded_job_id, superseded
    ):
        """A job recorded before this deploy, or one that expired, supersedes nothing."""
        if recorded_job_id is not None:
            queue.connection.set(netbird.NETBIRD_JOB_KEY.format(sandbox.id), recorded_job_id)

        assert netbird._superseded(sandbox) is superseded

    def test_not_superseded_outside_a_job(self, mocker, sandbox):
        """Called outside an rq job, e.g. directly, nothing has taken over."""
        mocker.patch(f'{NETBIRD_MODULE}.get_current_job', return_value=None)

        assert netbird._superseded(sandbox) is False


class TestDestroy:
    """Tests for destroy_netbird_for_unit."""

    @staticmethod
    def _create_full_resources(sandbox: Sandbox) -> SandboxNetbirdResources:
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            allocation_unit_id=sandbox.allocation_unit_id,
            access_group_id='access-grp',
            access_setup_key_id='access-key',
            access_setup_key_value='akv',
        )
        nbr = SandboxNetbirdResources.objects.create(
            sandbox=sandbox,
            allocation_unit_id=sandbox.allocation_unit_id,
            entrypoint_host_name='server',
            host_group_id='host-grp',
            host_setup_key_id='host-key',
            host_setup_key_value='hkv',
            policy_id='pol-1',
        )
        nbr.set_route_id_list(['route-1', 'route-2'])
        nbr.set_route_cidr_list(['10.0.0.0/24'])
        nbr.save()
        return nbr

    def test_skipped_when_no_client(self, mocker, sandbox):
        """No client configured: resources are left in place."""
        self._create_full_resources(sandbox)
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=None)

        failures = netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        assert failures == []

        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()

    def test_no_op_when_no_resources(self, mocker, sandbox):
        """A unit with no NetBird rows builds no client and makes no API call."""
        get_client = mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client')

        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        get_client.assert_not_called()

    def test_rows_outlive_the_sandbox_and_go_by_unit(self, mocker, sandbox):
        """Rows kept past the sandbox delete are torn down through the unit."""
        self._create_full_resources(sandbox)
        unit = sandbox.allocation_unit
        sandbox.delete()
        assert SandboxNetbirdAccess.objects.filter(allocation_unit=unit).exists()
        assert SandboxNetbirdResources.objects.filter(allocation_unit=unit).exists()
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        netbird.destroy_netbird_for_unit(unit)

        client.delete_policy.assert_called_once_with('pol-1')
        client.delete_group.assert_has_calls([call('host-grp'), call('access-grp')])
        assert not SandboxNetbirdAccess.objects.filter(allocation_unit=unit).exists()
        assert not SandboxNetbirdResources.objects.filter(allocation_unit=unit).exists()

    def test_rows_go_with_their_unit(self, sandbox):
        """Deleting the allocation unit deletes its NetBird rows."""
        self._create_full_resources(sandbox)
        unit = sandbox.allocation_unit
        unit_id = unit.id
        sandbox.delete()
        unit.delete()

        assert not SandboxNetbirdAccess.objects.filter(allocation_unit_id=unit_id).exists()
        assert not SandboxNetbirdResources.objects.filter(allocation_unit_id=unit_id).exists()

    def test_skipped_on_config_error_keeps_rows(self, mocker, sandbox):
        """A config error building the client must not propagate or drop rows."""
        self._create_full_resources(sandbox)
        mocker.patch(
            f'{NETBIRD_MODULE}.get_netbird_client',
            side_effect=NetbirdConfigError('missing pat file'),
        )

        # Must not raise: cleanup must proceed even if Netbird is misconfigured.
        failures = netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        assert failures == ['NetBird client unavailable: missing pat file']

        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()
        assert SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exists()

    def test_stops_when_time_budget_exceeded(self, mocker, sandbox):
        """Once the budget is exceeded mid-teardown, no further cloud calls run."""
        self._create_full_resources(sandbox)
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        mocker.patch(f'{NETBIRD_MODULE}._teardown_budget_seconds', return_value=100)

        # A controllable monotonic clock: the deadline is 0 + 100 = 100, and the
        # very first cloud call (delete_policy) pushes the clock past it, so the
        # deadline is checked before every subsequent call and stops the teardown.
        now = [0.0]
        mocker.patch(f'{NETBIRD_MODULE}.time.monotonic', side_effect=lambda: now[0])
        client.delete_policy.side_effect = lambda *_a, **_k: now.__setitem__(0, 1000.0)

        failures = netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        assert netbird.BUDGET_EXCEEDED_FAILURE in failures

        # The first call happened; everything after the budget expired is skipped.
        client.delete_policy.assert_called_once_with('pol-1')
        client.delete_route.assert_not_called()
        client.delete_setup_key.assert_not_called()  # neither host nor access key
        client.delete_group.assert_not_called()
        # The shared access teardown never ran, so its row remains for cascade.
        assert SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exists()
        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()

    def test_budget_does_not_cut_short_a_healthy_teardown(self, mocker, sandbox):
        """With a normal budget and a fast endpoint, everything is torn down."""
        self._create_full_resources(sandbox)
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        client.delete_policy.assert_called_once_with('pol-1')
        client.delete_setup_key.assert_has_calls([call('host-key'), call('access-key')])
        client.delete_group.assert_has_calls([call('host-grp'), call('access-grp')])
        assert not SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()
        assert not SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exists()

    def test_every_roles_access_resources_are_torn_down(self, mocker, sandbox):
        """Every SandboxNetbirdAccess row of the unit is torn down, not just one."""
        red = SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            allocation_unit_id=sandbox.allocation_unit_id,
            role='red-team',
            access_group_id='red-grp',
            access_setup_key_id='red-key-id',
            access_setup_key_value='red-key-val',
        )
        blue = SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            allocation_unit_id=sandbox.allocation_unit_id,
            role='blue-team',
            access_group_id='blue-grp',
            access_setup_key_id='blue-key-id',
            access_setup_key_value='blue-key-val',
        )
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        client.delete_group.assert_has_calls([call('red-grp'), call('blue-grp')], any_order=True)
        client.delete_setup_key.assert_has_calls(
            [call('red-key-id'), call('blue-key-id')], any_order=True
        )
        assert not SandboxNetbirdAccess.objects.filter(pk__in=[red.pk, blue.pk]).exists()

    def test_deletes_ephemeral_keys_before_the_access_groups_they_reference(self, mocker, sandbox):
        """A minted multi-role key is deleted before the access groups it names."""
        unit_id = sandbox.allocation_unit_id
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, allocation_unit_id=unit_id, role='red-team', access_group_id='red-grp'
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            allocation_unit_id=unit_id,
            role='blue-team',
            access_group_id='blue-grp',
        )
        SandboxNetbirdEphemeralKey.objects.create(
            sandbox=sandbox,
            allocation_unit_id=unit_id,
            role_set='blue-team,red-team',
            key_id='ephemeral-id',
            key_value='v',
        )
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        calls = [c[0] for c in client.method_calls]
        ephemeral_calls = [
            i
            for i, c in enumerate(client.method_calls)
            if c[0] == 'delete_setup_key' and c.args[0] == 'ephemeral-id'
        ]
        group_calls = [
            i
            for i, c in enumerate(client.method_calls)
            if c[0] == 'delete_group' and c.args[0] in ('red-grp', 'blue-grp')
        ]
        assert ephemeral_calls and len(group_calls) == 2
        assert max(ephemeral_calls) < min(group_calls)
        assert calls.count('delete_group') == 2
        assert not SandboxNetbirdEphemeralKey.objects.filter(sandbox=sandbox).exists()

    def test_destroying_a_freshly_minted_multi_role_key_leaves_nothing_behind(
        self, mocker, sandbox, netbird_cfg
    ):
        """A key minted through the real resolution path is fully torn down afterward."""
        unit_id = sandbox.allocation_unit_id
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, allocation_unit_id=unit_id, role='red-team', access_group_id='red-grp'
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            allocation_unit_id=unit_id,
            role='blue-team',
            access_group_id='blue-grp',
        )
        client = MagicMock()
        client.create_setup_key.return_value = ('ephemeral-id', 'ephemeral-key')
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)
        result = netbird.resolve_vpn_setup_key(sandbox, frozenset({'red-team', 'blue-team'}))
        assert result == 'ephemeral-key'

        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        calls = list(client.method_calls)
        ephemeral_delete = next(
            i
            for i, c in enumerate(calls)
            if c[0] == 'delete_setup_key' and c.args[0] == 'ephemeral-id'
        )
        group_deletes = [
            i
            for i, c in enumerate(calls)
            if c[0] == 'delete_group' and c.args[0] in ('red-grp', 'blue-grp')
        ]
        assert len(group_deletes) == 2
        assert ephemeral_delete < min(group_deletes)
        assert not SandboxNetbirdEphemeralKey.objects.filter(sandbox=sandbox).exists()
        assert not SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exists()

    def test_ephemeral_keys_outlive_the_sandbox_and_go_by_unit(self, mocker, sandbox):
        """A minted key kept past the sandbox delete is deleted through the unit."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            allocation_unit_id=sandbox.allocation_unit_id,
            role='red-team',
            access_group_id='red-grp',
        )
        SandboxNetbirdEphemeralKey.objects.create(
            sandbox=sandbox,
            allocation_unit_id=sandbox.allocation_unit_id,
            role_set='blue-team,red-team',
            key_id='ephemeral-id',
            key_value='v',
        )
        unit = sandbox.allocation_unit
        sandbox.delete()
        assert SandboxNetbirdEphemeralKey.objects.filter(allocation_unit=unit).exists()
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        failures = netbird.destroy_netbird_for_unit(unit)

        assert failures == []
        client.delete_setup_key.assert_called_once_with('ephemeral-id')
        assert not SandboxNetbirdEphemeralKey.objects.filter(allocation_unit=unit).exists()

    def test_failed_ephemeral_key_delete_is_reported_and_keeps_the_record(self, mocker, sandbox):
        """A minted key NetBird does not delete stays recorded for a later teardown."""
        SandboxNetbirdEphemeralKey.objects.create(
            sandbox=sandbox,
            allocation_unit_id=sandbox.allocation_unit_id,
            role_set='blue-team,red-team',
            key_id='ephemeral-id',
            key_value='v',
        )
        client = MagicMock()
        client.delete_setup_key.side_effect = NetbirdApiError('DELETE', 'url', 503, 'down')
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        failures = netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        assert len(failures) == 1
        assert failures[0].startswith('setup key ephemeral-id:')
        assert SandboxNetbirdEphemeralKey.objects.filter(sandbox=sandbox).exists()

    def test_destroys_the_flat_access_row_last(self, mocker, sandbox):
        """The flat row's group is destroyed only after every role row's key is gone.

        Every role's stored key also names the flat group, so deleting the flat
        group before a role's key is gone would be rejected by Netbird.
        """
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            allocation_unit_id=sandbox.allocation_unit_id,
            access_group_id='flat-grp',
            access_setup_key_id='flat-key-id',
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            allocation_unit_id=sandbox.allocation_unit_id,
            role='red-team',
            access_group_id='red-grp',
            access_setup_key_id='red-key-id',
        )
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        calls = list(client.method_calls)
        red_key_delete = next(
            i
            for i, c in enumerate(calls)
            if c[0] == 'delete_setup_key' and c.args[0] == 'red-key-id'
        )
        flat_group_delete = next(
            i for i, c in enumerate(calls) if c[0] == 'delete_group' and c.args[0] == 'flat-grp'
        )
        assert red_key_delete < flat_group_delete

    def test_deletes_all_resources_and_row(self, mocker, sandbox):
        """All resources are deleted in order and the rows removed."""
        self._create_full_resources(sandbox)
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        client.delete_policy.assert_called_once_with('pol-1')
        client.delete_route.assert_has_calls([call('route-1'), call('route-2')])
        # Entrypoint host key first, then the shared access key.
        client.delete_setup_key.assert_has_calls([call('host-key'), call('access-key')])
        client.delete_group.assert_has_calls([call('host-grp'), call('access-grp')])
        # No DNS nameserver group was provisioned for these resources.
        client.delete_nameserver_group.assert_not_called()
        assert not SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()
        assert not SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exists()

    def test_deletes_dns_nameserver_group_before_access_group(self, mocker, sandbox):
        """A provisioned nameserver group is deleted before the access group it targets."""
        self._create_full_resources(sandbox)
        access = SandboxNetbirdAccess.objects.get(sandbox=sandbox)
        access.dns_nameserver_group_id = 'ns-1'
        access.save()
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        client.delete_nameserver_group.assert_called_once_with('ns-1')
        # The nameserver group references the access group as its distribution
        # group, so it must be deleted before the access group itself.
        order = client.mock_calls.index(call.delete_nameserver_group('ns-1'))
        assert order < client.mock_calls.index(call.delete_group('access-grp'))
        assert not SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exists()

    def test_api_error_is_reported_and_keeps_the_records(self, mocker, sandbox):
        """A NetbirdApiError during teardown is reported and its records are kept for a retry."""
        self._create_full_resources(sandbox)
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        client.delete_policy.side_effect = NetbirdApiError('DELETE', 'url', 500, 'fail')
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        failures = netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        # Remaining resources are still cleaned up; the records stay.
        client.delete_group.assert_has_calls([call('host-grp'), call('access-grp')])
        assert failures
        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()
        assert not SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exists()

    def test_tolerates_unexpected_exception_keeps_row(self, mocker, sandbox):
        """An unexpected exception is contained but leaves the row for retry."""
        self._create_full_resources(sandbox)
        client = MagicMock()
        client.list_group_peer_ids.return_value = []
        # A non-NetbirdApiError is not swallowed inside _destroy_single_entrypoint;
        # the per-entrypoint guard in destroy_netbird_for_unit must still
        # prevent it from propagating, but the row is left for a later retry.
        client.delete_policy.side_effect = ValueError('boom')
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        failures = netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        assert failures

        assert SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()

    def test_deletes_peers_in_each_group(self, mocker, sandbox):
        """Every group's peers are deleted before the group itself."""
        self._create_full_resources(sandbox)
        client = MagicMock()
        peer_map = {'host-grp': ['hp1'], 'access-grp': ['ap1', 'ap2']}
        client.list_group_peer_ids.side_effect = lambda gid: peer_map[gid]
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        netbird.destroy_netbird_for_unit(sandbox.allocation_unit)

        client.delete_peer.assert_any_call('hp1')
        client.delete_peer.assert_any_call('ap1')
        client.delete_peer.assert_any_call('ap2')
        assert client.delete_peer.call_count == 3
        assert not SandboxNetbirdResources.objects.filter(sandbox=sandbox).exists()
        assert not SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exists()

        # Peers of a group must be deleted before the group itself.
        all_calls = client.mock_calls
        call_names = [(c[0], c[1][0] if c[1] else None) for c in all_calls]
        hp1_idx = next(
            i for i, (n, a) in enumerate(call_names) if n == 'delete_peer' and a == 'hp1'
        )
        host_grp_idx = next(
            i for i, (n, a) in enumerate(call_names) if n == 'delete_group' and a == 'host-grp'
        )
        ap1_idx = next(
            i for i, (n, a) in enumerate(call_names) if n == 'delete_peer' and a == 'ap1'
        )
        access_grp_idx = next(
            i for i, (n, a) in enumerate(call_names) if n == 'delete_group' and a == 'access-grp'
        )
        assert hp1_idx < host_grp_idx
        assert ap1_idx < access_grp_idx


class TestResolveVpnSetupKey:
    """Tests for resolving the Netbird setup key a requesting user's roles admit."""

    def test_role_free_pool_returns_the_flat_stored_key(self, sandbox):
        """A role-free pool's requester gets the role='' row's stored key, unchanged."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')

        assert netbird.resolve_vpn_setup_key(sandbox, frozenset()) == 'flat-key'

    def test_roleless_requester_in_role_declaring_pool_gets_the_flat_key(self, sandbox):
        """A requester resolving to no role in a role-declaring pool falls back to the flat key."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_setup_key_value='red-team-key'
        )

        assert netbird.resolve_vpn_setup_key(sandbox, frozenset()) == 'flat-key'

    def test_roleless_requester_gets_none_when_no_flat_key_either(self, sandbox):
        """A requester resolving to no role gets None when no flat key is provisioned either."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox)
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_setup_key_value='red-team-key'
        )

        assert netbird.resolve_vpn_setup_key(sandbox, frozenset()) is None

    def test_single_role_holder_gets_that_roles_stored_key(self, mocker, sandbox):
        """A single-role holder gets that role's own stored key; no Netbird call is made."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            role='red-team',
            access_group_id='red-grp',
            access_setup_key_value='red-team-key',
        )
        client_factory = mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client')

        result = netbird.resolve_vpn_setup_key(sandbox, frozenset({'red-team'}))

        assert result == 'red-team-key'
        client_factory.assert_not_called()

    def test_multi_role_holder_gets_a_freshly_minted_key(self, mocker, sandbox, netbird_cfg):
        """A multi-role holder gets one freshly minted key naming every held role's group."""
        red = SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            role='red-team',
            access_group_id='red-grp',
            access_setup_key_value='red-team-key',
        )
        blue = SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            role='blue-team',
            access_group_id='blue-grp',
            access_setup_key_value='blue-team-key',
        )
        client = MagicMock()
        client.create_setup_key.return_value = ('ephemeral-id', 'ephemeral-key')
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        result = netbird.resolve_vpn_setup_key(sandbox, frozenset({'red-team', 'blue-team'}))

        assert result == 'ephemeral-key'
        kwargs = client.create_setup_key.call_args.kwargs
        stack_name = netbird._short_stack_name(sandbox.allocation_unit.get_stack_name())
        assert set(kwargs['auto_group_ids']) == {'red-grp', 'blue-grp'}
        assert kwargs['expires_in_seconds'] == 1209600
        assert kwargs['name'] == f'{stack_name}-access-ephemeral_blue-team_red-team'
        # Not written onto either role's own row.
        red.refresh_from_db()
        blue.refresh_from_db()
        assert red.access_setup_key_value == 'red-team-key'
        assert blue.access_setup_key_value == 'blue-team-key'
        # Persisted under the role combination instead, so a repeat request reuses it.
        stored = SandboxNetbirdEphemeralKey.objects.get(
            sandbox=sandbox, role_set='blue-team,red-team'
        )
        assert stored.key_id == 'ephemeral-id'
        assert stored.key_value == 'ephemeral-key'

    def test_multi_role_holder_reuses_a_previously_minted_key(self, mocker, sandbox, netbird_cfg):
        """A repeat request for the same role combination reuses the stored key."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='blue-team', access_group_id='blue-grp'
        )
        SandboxNetbirdEphemeralKey.objects.create(
            sandbox=sandbox, role_set='blue-team,red-team', key_id='old-id', key_value='old-key'
        )
        client_factory = mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client')

        result = netbird.resolve_vpn_setup_key(sandbox, frozenset({'red-team', 'blue-team'}))

        assert result == 'old-key'
        client_factory.assert_not_called()

    def test_concurrent_first_mint_hands_out_the_stored_key_and_drops_its_own(
        self, mocker, sandbox, netbird_cfg
    ):
        """Regression: losing a concurrent first mint must neither 500 nor leak its key."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='blue-team', access_group_id='blue-grp'
        )
        client = MagicMock()

        def _concurrent_request_stores_first(**_kwargs):
            SandboxNetbirdEphemeralKey.objects.create(
                sandbox=sandbox,
                role_set='blue-team,red-team',
                key_id='winner-id',
                key_value='winner-key',
            )
            return ('loser-id', 'loser-key')

        client.create_setup_key.side_effect = _concurrent_request_stores_first
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        result = netbird.resolve_vpn_setup_key(sandbox, frozenset({'red-team', 'blue-team'}))

        assert result == 'winner-key'
        client.delete_setup_key.assert_called_once_with('loser-id')
        stored = SandboxNetbirdEphemeralKey.objects.filter(sandbox=sandbox)
        assert list(stored.values_list('key_id', flat=True)) == ['winner-id']

    def test_multi_role_holder_gets_none_when_netbird_unreachable(
        self, mocker, sandbox, netbird_cfg
    ):
        """A minting failure yields None rather than raising."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='blue-team', access_group_id='blue-grp'
        )
        client = MagicMock()
        client.create_setup_key.side_effect = NetbirdApiError('POST', 'url', 500, 'fail')
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        assert netbird.resolve_vpn_setup_key(sandbox, frozenset({'red-team', 'blue-team'})) is None

    def test_multi_role_holder_gets_none_on_a_config_error(self, mocker, sandbox, netbird_cfg):
        """A missing or invalid Netbird configuration yields None rather than raising."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='blue-team', access_group_id='blue-grp'
        )
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', side_effect=NetbirdConfigError)

        assert netbird.resolve_vpn_setup_key(sandbox, frozenset({'red-team', 'blue-team'})) is None

    def test_multi_role_holder_gets_none_when_netbird_unconfigured(
        self, mocker, sandbox, netbird_cfg
    ):
        """Netbird not being configured at all yields None rather than raising."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='blue-team', access_group_id='blue-grp'
        )
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=None)

        assert netbird.resolve_vpn_setup_key(sandbox, frozenset({'red-team', 'blue-team'})) is None

    def test_privileged_requester_role_free_pool_gets_the_flat_key(self, sandbox):
        """UNIVERSAL_ROLES in a role-free pool gets the role='' row's stored key."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')

        assert netbird.resolve_vpn_setup_key(sandbox, UNIVERSAL_ROLES) == 'flat-key'

    def test_privileged_requester_gets_a_key_spanning_every_declared_role(
        self, mocker, sandbox, netbird_cfg
    ):
        """UNIVERSAL_ROLES with several declared roles mints a key spanning all of them."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='blue-team', access_group_id='blue-grp'
        )
        client = MagicMock()
        client.create_setup_key.return_value = ('ephemeral-id', 'ephemeral-key')
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        result = netbird.resolve_vpn_setup_key(sandbox, UNIVERSAL_ROLES)

        assert result == 'ephemeral-key'
        kwargs = client.create_setup_key.call_args.kwargs
        assert set(kwargs['auto_group_ids']) == {'red-grp', 'blue-grp'}

    def test_reason_is_none_when_a_key_is_resolved(self, sandbox):
        """The reason is None alongside a successfully resolved key."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')

        assert netbird.resolve_vpn_setup_key_with_reason(sandbox, frozenset()) == ('flat-key', None)

    def test_reason_is_not_provisioned_for_an_unprovisioned_flat_pool(self, sandbox):
        """A sandbox with no access row at all (no VPN) reports not_provisioned."""
        assert netbird.resolve_vpn_setup_key_with_reason(sandbox, frozenset()) == (
            None,
            'not_provisioned',
        )

    def test_roleless_requester_gets_the_flat_key_when_one_is_provisioned(self, sandbox):
        """A roleless requester in a role-declaring pool falls back to the flat key."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )

        assert netbird.resolve_vpn_setup_key_with_reason(sandbox, frozenset()) == (
            'flat-key',
            None,
        )

    def test_reason_is_no_role_for_a_roleless_requester_with_no_flat_key(self, sandbox):
        """A roleless requester reports no_role when no flat key is provisioned either."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox)
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )

        assert netbird.resolve_vpn_setup_key_with_reason(sandbox, frozenset()) == (
            None,
            'no_role',
        )

    def test_stray_grant_naming_no_declared_role_gets_the_flat_key(self, sandbox):
        """A role held by the requester but declared on no access row falls back to the flat key."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )

        assert netbird.resolve_vpn_setup_key_with_reason(sandbox, frozenset({'observer'})) == (
            'flat-key',
            None,
        )

    def test_reason_is_not_provisioned_for_an_admitted_but_unprovisioned_role(self, sandbox):
        """An admitted role whose access group never provisioned reports not_provisioned."""
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, role='red-team')

        assert netbird.resolve_vpn_setup_key_with_reason(sandbox, frozenset({'red-team'})) == (
            None,
            'not_provisioned',
        )

    def test_reason_is_error_when_minting_a_multi_role_key_fails(
        self, mocker, sandbox, netbird_cfg
    ):
        """A multi-role minting failure reports error."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_group_id='red-grp'
        )
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='blue-team', access_group_id='blue-grp'
        )
        client = MagicMock()
        client.create_setup_key.side_effect = NetbirdApiError('POST', 'url', 500, 'fail')
        mocker.patch(f'{NETBIRD_MODULE}.get_netbird_client', return_value=client)

        result = netbird.resolve_vpn_setup_key_with_reason(
            sandbox, frozenset({'red-team', 'blue-team'})
        )

        assert result == (None, 'error')


class TestSandboxVpnView:
    """Tests for the sandbox VPN API view."""

    @pytest.fixture(autouse=True)
    def set_up(self, mocker, sandbox):
        """Patch sandbox lookup and the client management URL for the view."""
        # pylint: disable-next=attribute-defined-outside-init
        self.factory = APIRequestFactory()
        mocker.patch('crczp.sandbox_instance_app.views.sandboxes.get_sandbox', return_value=sandbox)
        mocker.patch(
            'crczp.sandbox_instance_app.views.get_client_management_url',
            return_value='https://client.example.com',
        )

    def _call(self, sandbox: Sandbox) -> Response:
        request = self.factory.get(f'/sandboxes/{sandbox.id}/vpn')
        request.user = AnonymousUser()
        view = SandboxVpnView()
        view.request = request  # set by dispatch, which this direct call skips
        view.kwargs = {'sandbox_uuid': sandbox.id}
        return view.get(request)

    def test_returns_single_key_and_union_of_routes(self, sandbox):
        """The view returns the shared key and the de-duplicated route union."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            access_setup_key_value='access-key-val',
        )
        first = SandboxNetbirdResources.objects.create(
            sandbox=sandbox, entrypoint_host_name='server'
        )
        first.set_route_cidr_list(['10.0.0.0/24', '10.0.1.0/24'])
        first.save()
        second = SandboxNetbirdResources.objects.create(
            sandbox=sandbox, entrypoint_host_name='gateway'
        )
        # Overlapping CIDR must be de-duplicated in the union.
        second.set_route_cidr_list(['10.0.1.0/24', '10.0.2.0/24'])
        second.save()

        response = self._call(sandbox)

        assert response.status_code == 200
        assert response.data == {
            'management_url': 'https://client.example.com',
            'setup_key': 'access-key-val',
            'reason': None,
            'routes': ['10.0.0.0/24', '10.0.1.0/24', '10.0.2.0/24'],
            'command': (
                'netbird up --management-url https://client.example.com --setup-key access-key-val'
            ),
        }

    def test_setup_key_null_when_access_not_ready(self, sandbox):
        """A missing setup key yields null and no leaked routes."""
        # Access row exists but the key is not provisioned yet: no routes leak.
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value=None)
        nbr = SandboxNetbirdResources.objects.create(sandbox=sandbox, entrypoint_host_name='server')
        nbr.set_route_cidr_list(['10.0.0.0/24'])
        nbr.save()

        response = self._call(sandbox)

        assert response.status_code == 200
        assert response.data == {
            'management_url': 'https://client.example.com',
            'setup_key': None,
            'reason': 'not_provisioned',
            'routes': [],
            'command': None,
        }

    def test_command_shell_quotes_setup_key(self, sandbox):
        """A setup key with shell-special characters is quoted in the command."""
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            access_setup_key_value='ab cd$x',
        )

        response = self._call(sandbox)

        assert response.status_code == 200
        assert response.data['command'] == (
            "netbird up --management-url https://client.example.com --setup-key 'ab cd$x'"
        )

    def test_returns_empty_when_no_resources(self, sandbox):
        """With no resources the view returns a null key, empty routes and no command."""
        response = self._call(sandbox)
        assert response.status_code == 200
        assert response.data == {
            'management_url': 'https://client.example.com',
            'setup_key': None,
            'reason': 'not_provisioned',
            'routes': [],
            'command': None,
        }

    def test_single_role_holder_receives_their_own_teams_key(self, mocker, sandbox):
        """A requester resolving to one role receives that role's own stored key."""
        mocker.patch(
            'crczp.sandbox_instance_app.views.roles.resolve_users_roles',
            return_value=frozenset({'red-team'}),
        )
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox,
            role='red-team',
            access_group_id='red-grp',
            access_setup_key_value='red-team-key',
        )

        response = self._call(sandbox)

        assert response.status_code == 200
        assert response.data['setup_key'] == 'red-team-key'

    def test_roleless_requester_in_role_declaring_pool_receives_the_flat_key(self, mocker, sandbox):
        """A requester resolving to no role in a role-declaring pool gets the flat key."""
        mocker.patch(
            'crczp.sandbox_instance_app.views.roles.resolve_users_roles',
            return_value=frozenset(),
        )
        SandboxNetbirdAccess.objects.create(sandbox=sandbox, access_setup_key_value='flat-key')
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_setup_key_value='red-team-key'
        )

        response = self._call(sandbox)

        assert response.status_code == 200
        assert response.data == {
            'management_url': 'https://client.example.com',
            'setup_key': 'flat-key',
            'reason': None,
            'routes': [],
            'command': (
                'netbird up --management-url https://client.example.com --setup-key flat-key'
            ),
        }

    def test_roleless_requester_in_role_declaring_pool_with_no_flat_key_receives_nothing(
        self, mocker, sandbox
    ):
        """A requester resolving to no role gets nothing when no flat key is provisioned either."""
        mocker.patch(
            'crczp.sandbox_instance_app.views.roles.resolve_users_roles',
            return_value=frozenset(),
        )
        SandboxNetbirdAccess.objects.create(sandbox=sandbox)
        SandboxNetbirdAccess.objects.create(
            sandbox=sandbox, role='red-team', access_setup_key_value='red-team-key'
        )

        response = self._call(sandbox)

        assert response.status_code == 200
        assert response.data == {
            'management_url': 'https://client.example.com',
            'setup_key': None,
            'reason': 'no_role',
            'routes': [],
            'command': None,
        }
