"""NetBird VPN provisioning and teardown for sandbox entrypoints."""

import re
import time
from collections.abc import Callable
from functools import partial
from typing import Any

import structlog
from django.conf import settings
from django.db import IntegrityError, transaction
from rq import get_current_job
from rq.exceptions import NoSuchJobError
from rq.job import Job, JobStatus
from rq.registry import StartedJobRegistry

from crczp.cloud_commons import UsersRoles
from crczp.sandbox_common_lib.netbird_client import (
    NetbirdApiError,
    NetbirdClient,
    NetbirdConfigError,
    get_netbird_client,
)
from crczp.sandbox_definition_app.lib import definitions
from crczp.sandbox_instance_app.models import (
    FLAT_ROLE,
    AllocationRequest,
    Sandbox,
    SandboxAllocationUnit,
    SandboxNetbirdAccess,
    SandboxNetbirdEphemeralKey,
    SandboxNetbirdResources,
)

LOG = structlog.get_logger()

# Fallback teardown budget used when the Netbird config does not specify one.
_DEFAULT_TEARDOWN_BUDGET_SECONDS = 60

# How long a restart's NetBird job waits for the sandbox's previous NetBird job,
# which takes seconds; the bound covers one that hangs.
_PREVIOUS_JOB_WAIT_SECONDS = 600
_PREVIOUS_JOB_POLL_SECONDS = 2
_PENDING_JOB_STATUSES = frozenset({
    JobStatus.QUEUED,
    JobStatus.DEFERRED,
    JobStatus.SCHEDULED,
    JobStatus.STARTED,
})

# Holds the ID of a sandbox's latest NetBird job, its provisioning or a restart's:
# the next restart's NetBird job waits for it, and an earlier job that finds a
# later one recorded leaves the sandbox to it. It outlives any job still pending.
NETBIRD_JOB_KEY = 'netbird-job:{}'
NETBIRD_JOB_KEY_TTL_SECONDS = 7 * 24 * 3600

# How many of a NetBird job's failures its allocation request keeps; the rest are counted.
_MAX_RECORDED_FAILURES = 5

# Netbird's route `network_id` accepts at most 40 characters.
_NETBIRD_NETWORK_ID_MAX_LEN = 40
# Number of leading characters of the entrypoint host name kept in a network id.
_HOST_NAME_ID_PREFIX_LEN = 8


def _teardown_budget_seconds() -> int:
    """Return the per-sandbox teardown time budget, with a safe fallback.

    Only an unset value falls back to the default; the configuration refuses a budget
    below 1 second.
    """
    cfg = getattr(settings.CRCZP_CONFIG, 'netbird', None)
    if cfg is None:
        return _DEFAULT_TEARDOWN_BUDGET_SECONDS
    budget = getattr(cfg, 'teardown_budget_seconds', None)
    if budget is None:
        return _DEFAULT_TEARDOWN_BUDGET_SECONDS
    return int(budget)


def _expired(deadline: float | None) -> bool:
    """Whether the teardown time budget has been exhausted (None = no budget)."""
    return deadline is not None and time.monotonic() > deadline


def is_netbird_configured() -> bool:
    """Whether NetBird integration is configured for this deployment.

    This is a cheap, in-memory check (no PAT-file read, no definition fetch) used
    to decide at allocation time whether to enqueue a netbird provisioning job at all.
    """
    return getattr(settings.CRCZP_CONFIG, 'netbird', None) is not None


def _get_vpn_entrypoints(sandbox: Sandbox) -> list[Any]:
    vpn = _get_vpn_settings(sandbox)
    if vpn is None:
        return []
    return getattr(vpn, 'entrypoints', None) or []


def _get_vpn_settings(sandbox: Sandbox) -> Any | None:
    pool = sandbox.allocation_unit.pool
    top_def = definitions.get_definition(pool.definition.url, pool.rev_sha, settings.CRCZP_CONFIG, definition_obj=pool.definition)
    return getattr(top_def, 'vpn', None)


def _get_vpn_dns(sandbox: Sandbox) -> Any | None:
    vpn = _get_vpn_settings(sandbox)
    if vpn is None:
        return None
    return getattr(vpn, 'dns', None)


def _get_declared_roles(sandbox: Sandbox) -> set[str]:
    pool = sandbox.allocation_unit.pool
    top_def = definitions.get_definition(pool.definition.url, pool.rev_sha, settings.CRCZP_CONFIG, definition_obj=pool.definition)
    return top_def.get_declared_roles()


# Matches the zero-padded "-p<pool>-s<sandbox>" suffix that get_stack_name()
# appends (e.g. "-p0000000123-s0000000045"). Anchored to the end so the
# configurable stack-name prefix is never touched.
_STACK_SUFFIX_RE = re.compile(r'-p0*(\d+)-s0*(\d+)$')


def _short_stack_name(stack_name: str) -> str:
    """Strip the zero-padding from the pool/sandbox numbers in a stack name.

    Netbird resource names are derived from the stack name; the full
    zero-padded form (e.g. "...-p0000000123-s0000000045") is too long to be
    fully visible in the Netbird GUI. This collapses it to "...-p123-s45"
    while leaving the prefix intact. A name that doesn't match the expected
    suffix is returned unchanged.
    """
    return _STACK_SUFFIX_RE.sub(r'-p\1-s\2', stack_name)


def _make_network_id(stack_name: str, host_name: str, cidr: str) -> str:
    sanitised = cidr.replace('/', '-').replace('.', '-').replace(':', '-')
    raw = f'{stack_name}-{host_name[:_HOST_NAME_ID_PREFIX_LEN]}-{sanitised}'
    return raw[:_NETBIRD_NETWORK_ID_MAX_LEN]


def _access_name(stack_name: str, role: str) -> str:
    """Name of a role's (or the sandbox's flat) access group and setup key."""
    return f'{stack_name}-access' if role == FLAT_ROLE else f'{stack_name}-access_{role}'


def _access_key_group_ids(access_group_id: str, flat_group_id: str | None) -> list[str]:
    """Groups an access setup key names: its own, plus the flat group for a role's key."""
    if flat_group_id and flat_group_id != access_group_id:
        return [access_group_id, flat_group_id]
    return [access_group_id]


def _host_key_name(stack_name: str, host_name: str) -> str:
    """Name of an entrypoint's host setup key."""
    return f'{stack_name}-{host_name}-host'


def _role_text(role: str) -> str:
    """How a failure or a missing part names a role's (or the flat) VPN access."""
    return 'every player' if role == FLAT_ROLE else f"role '{role}'"


def _describe(exc: Exception) -> str:
    return str(exc).strip() or type(exc).__name__


def _provision_access(
    client: NetbirdClient,
    access: SandboxNetbirdAccess,
    access_name: str,
    flat_group_id: str | None = None,
) -> None:
    """Populate one role's (or the sandbox's flat) access group and setup key onto ``access``.

    Every entrypoint reachable by ``access``'s role sources its policy from this
    access group and distributes its routes to it; the setup key is what a client
    resolving to this role is issued via the VPN API endpoint. ``flat_group_id``,
    when given, is also named on the key so its holder stays able to reach
    entrypoints sourced from the flat role alone, homologous to a Network's
    accessible_by_user: True fallback.

    A group an earlier attempt created is kept, and a key it created is replaced,
    so the key names the flat group even when that group is new.
    """
    if not access.access_group_id:
        access.access_group_id = client.create_group(access_name)
        access.save()

    if not _replace_setup_key(
        client,
        access,
        'access',
        access_name,
        _access_key_group_ids(access.access_group_id, flat_group_id),
    ):
        raise RuntimeError('its access row changed while its setup key was created')


def _provision_dns(
    client: NetbirdClient,
    sandbox: Sandbox,
    stack_name: str,
    access: SandboxNetbirdAccess,
    dns: Any,
) -> None:
    """Create a DNS nameserver group distributed to the sandbox access group.

    ``dns`` carries ``servers`` and optional ``search_domains`` from the topology
    ``vpn.dns`` block. When search domains are given the servers resolve only
    those domains (a non-primary, domain-scoped group with search enabled);
    otherwise they act as the primary resolver for every access-group peer. The
    created group ID is stored on the access row so teardown can remove it.
    """
    access_group_id = access.access_group_id
    servers = [str(s) for s in (getattr(dns, 'servers', None) or [])]
    if not servers or not access_group_id:
        return
    search_domains = [str(d) for d in (getattr(dns, 'search_domains', None) or [])]
    dns_name = f'{stack_name}-dns' if not access.role else f'{stack_name}-dns_{access.role}'

    nameserver_group_id = client.create_nameserver_group(
        name=dns_name,
        servers=servers,
        distribution_group_ids=[access_group_id],
        primary=not search_domains,
        domains=search_domains,
        search_domains_enabled=bool(search_domains),
        description=f'{stack_name} DNS',
    )
    access.dns_nameserver_group_id = nameserver_group_id
    access.save()


def _provision_single_entrypoint(
    client: NetbirdClient,
    nbr: SandboxNetbirdResources,
    stack_name: str,
    routes: list[str],
    key_expiry_seconds: int,
    access_group_ids: list[str],
    source_roles: list[str],
) -> None:
    """Create the entrypoint's host group, host setup key, policy and routes on ``nbr``.

    With no access group to source from, only the host group and key are created.
    The policy comes before the routes because NetBird gives a route only to
    clients that a policy connects to its routing peer: a route without its
    policy would be advertised by the VPN view yet reach no client.
    ``route_cidrs``, which the view advertises, is recorded last.
    """
    # pylint: disable=too-many-arguments,too-many-positional-arguments
    host_name = nbr.entrypoint_host_name
    nbr.set_source_role_list(source_roles)
    nbr.save()

    host_group_id = client.create_group(f'{stack_name}-{host_name}')
    nbr.host_group_id = host_group_id
    nbr.save()

    host_key_id, host_key_value = client.create_setup_key(
        name=_host_key_name(stack_name, host_name),
        auto_group_ids=[host_group_id],
        expires_in_seconds=key_expiry_seconds,
    )
    nbr.host_setup_key_id = host_key_id
    nbr.host_setup_key_value = host_key_value
    nbr.save()

    if not access_group_ids:
        # No role's access group resolved for this entrypoint (a role named on no
        # provisioned access row, or every named role failing to provision): a
        # route or policy sourced from no group is rejected by Netbird, so none
        # is created, and the entrypoint stays reachable by nobody rather than
        # half-provisioned.
        LOG.warning('netbird_entrypoint_unreachable', sandbox_id=nbr.sandbox_id, host=host_name)
        return

    nbr.policy_id = client.create_policy(
        name=f'{stack_name}-{host_name}-policy',
        source_group_ids=access_group_ids,
        destination_group_ids=[host_group_id],
    )
    nbr.save()

    route_ids = []
    for cidr in routes:
        route_id = client.create_route(
            network_id=_make_network_id(stack_name, host_name, cidr),
            cidr=cidr,
            peer_group_ids=[host_group_id],
            client_group_ids=access_group_ids,
            description=f'{stack_name} {host_name} route {cidr}',
        )
        route_ids.append(route_id)
        # Saved per route so a failure part-way still records every route
        # created so far for the teardown.
        nbr.set_route_id_list(route_ids)
        nbr.save()
    nbr.set_route_cidr_list(routes)
    nbr.save()


def _discard_failed_entrypoint(
    client: NetbirdClient, nbr: SandboxNetbirdResources, log: Any
) -> bool:
    """Tear down what a failed entrypoint created; return whether its row is kept.

    A failed entrypoint is discarded entirely. The row is kept only when the
    teardown does not finish (e.g. NetBird is down or the PAT was revoked
    mid-run), so the unit teardown can retry with the IDs it holds. Its setup
    key value and route CIDRs are dropped first, so that ansible skips the
    entrypoint VM and the VPN view advertises none of its routes even if the
    teardown raises.
    """
    nbr.host_setup_key_value = None
    nbr.set_route_cidr_list([])
    try:
        if not _destroy_single_entrypoint(client, nbr):
            return False
    except Exception as exc:  # pylint: disable=broad-exception-caught
        log.warning('netbird_provision_cleanup_failed', error=str(exc))
    try:
        nbr.save()
    except Exception as exc:  # pylint: disable=broad-exception-caught
        log.warning('netbird_provision_cleanup_failed', error=str(exc))
    return True


def _provision_role_access(
    client: NetbirdClient,
    sandbox: Sandbox,
    stack_name: str,
    declared_roles: set[str],
    failures: list[str],
) -> dict[str, SandboxNetbirdAccess]:
    """Provision the sandbox's flat access group/key (role='') and one per declared role.

    A failure on one role is caught, logged and appended to ``failures``: the row is
    kept in the returned mapping (for the end guard or a later teardown to find) even
    without a Netbird group, and that role is simply absent from what an entrypoint
    can source from.

    Every role's key also names the flat access group (provisioned first, role=''),
    so a role holder stays able to reach entrypoints sourced from the flat role alone.
    A role key that predates the flat group cannot name it, so when its replacement
    fails, its value is dropped and the role stays incomplete until one succeeds.
    """
    # Read before any cloud call: once the sandbox is deleted, its rows no longer name it.
    existing = {
        access.role: access for access in SandboxNetbirdAccess.objects.filter(sandbox=sandbox)
    }
    flat_group_existed = bool(existing.get(FLAT_ROLE) and existing[FLAT_ROLE].access_group_id)
    access_rows: dict[str, SandboxNetbirdAccess] = {}
    flat_group_id: str | None = None
    for role in [FLAT_ROLE, *sorted(declared_roles)]:
        access_name = _access_name(stack_name, role)
        try:
            access = existing.get(role)
            if access is None:
                access, _ = SandboxNetbirdAccess.objects.get_or_create(
                    sandbox=sandbox,
                    role=role,
                    defaults={'allocation_unit_id': sandbox.allocation_unit_id},
                )
            access_rows[role] = access
            _provision_access(client, access, access_name, flat_group_id)
            LOG.info(
                'netbird_access_provisioned',
                sandbox_id=sandbox.id,
                role=role,
                access_group_id=access.access_group_id,
            )
        except Exception as exc:  # pylint: disable=broad-exception-caught
            event = (
                'netbird_provision_failed'
                if isinstance(exc, NetbirdApiError)
                else 'netbird_provision_access_error'
            )
            LOG.warning(event, sandbox_id=sandbox.id, role=role, error=str(exc))
            failures.append(f'VPN access for {_role_text(role)}: {_describe(exc)}')
            if flat_group_id and not flat_group_existed and role in access_rows:
                _drop_stale_access_key(access_rows[role])
        # Outside the try: unscoped entrypoints source from the flat group whenever
        # it exists, so role keys must name it even if the flat key itself failed.
        if role == FLAT_ROLE and role in access_rows:
            flat_group_id = access_rows[role].access_group_id
    return access_rows


def _drop_stale_access_key(access: SandboxNetbirdAccess) -> None:
    """Drop the value of a role key that lacks the flat group, keeping its id for the teardown."""
    if not access.access_setup_key_value:
        return
    SandboxNetbirdAccess.objects.filter(
        pk=access.pk, access_setup_key_id=access.access_setup_key_id
    ).update(access_setup_key_value=None)
    access.access_setup_key_value = None
    LOG.warning(
        'netbird_access_key_stale',
        sandbox_id=access.sandbox_id,
        role=access.role,
        key_id=access.access_setup_key_id,
    )


def _provision_role_dns(
    client: NetbirdClient,
    sandbox: Sandbox,
    stack_name: str,
    access_rows: dict[str, SandboxNetbirdAccess],
    dns: Any,
    failures: list[str],
) -> None:
    """Provision a DNS nameserver group for every role with an access group but none yet.

    Best-effort per role: a failure is caught, logged and appended to ``failures`` so
    the remaining roles still get DNS distributed.
    """
    for role, access in access_rows.items():
        if not access.access_group_id or access.dns_nameserver_group_id:
            continue
        try:
            _provision_dns(client, sandbox, stack_name, access, dns)
            LOG.info(
                'netbird_dns_provisioned',
                sandbox_id=sandbox.id,
                role=role,
                nameserver_group_id=access.dns_nameserver_group_id,
            )
        except Exception as exc:  # pylint: disable=broad-exception-caught
            event = (
                'netbird_provision_failed'
                if isinstance(exc, NetbirdApiError)
                else 'netbird_provision_dns_error'
            )
            LOG.warning(event, sandbox_id=sandbox.id, role=role, error=str(exc))
            failures.append(f'DNS for {_role_text(role)}: {_describe(exc)}')


def _source_roles(
    ep_roles: list[str] | None,
    access_rows: dict[str, SandboxNetbirdAccess],
) -> list[str]:
    """Resolve the declared roles whose provisioned access group reaches an entrypoint.

    No declaration (None) names the flat role='', reachable by every player regardless
    of team — homologous to a Network's accessible_by_user: True fallback. A declared
    list names exactly those roles; a role with no provisioned group contributes
    nothing, leaving the entrypoint reachable by no one.
    """
    candidate_roles = [FLAT_ROLE] if ep_roles is None else list(ep_roles)
    return [
        role
        for role in candidate_roles
        if access_rows.get(role) is not None and access_rows[role].access_group_id
    ]


def _source_group_ids(
    source_roles: list[str], access_rows: dict[str, SandboxNetbirdAccess]
) -> list[str]:
    """Resolve the access group ids backing an already-resolved set of source roles."""
    return [access_rows[role].access_group_id for role in source_roles]


def _intended_source_roles(ep: Any) -> list[str]:
    """The declared roles an entrypoint is to be sourced from, sorted, as its row stores them.

    The row leaves out the flat role, so an entrypoint that names no role intends none.
    """
    ep_roles = getattr(ep, 'accessible_by_roles', None)
    return sorted(ep_roles) if ep_roles is not None else []


def _entrypoint_complete(nbr: SandboxNetbirdResources, ep: Any) -> bool:
    """Whether the row holds every object the entrypoint declares, sourced from all its roles.

    An entrypoint is sourced from at least one role, the flat one when it names none, so a
    complete one always has a policy. A row an attempt left without a policy, its roles'
    groups missing, or with its key value dropped by a failed discard, is incomplete.
    """
    return (
        bool(
            nbr.host_group_id
            and nbr.host_setup_key_id
            and nbr.host_setup_key_value
            and nbr.policy_id
        )
        and nbr.get_route_cidr_list() == list(ep.routes)
        and sorted(nbr.get_source_role_list() or []) == _intended_source_roles(ep)
    )


def _access_complete(access: SandboxNetbirdAccess | None) -> bool:
    """Whether the row holds its role's access group and a setup key into it."""
    return access is not None and bool(
        access.access_group_id and access.access_setup_key_id and access.access_setup_key_value
    )


def missing_vpn_parts(sandbox: Sandbox) -> list[str]:
    """
    List the parts of the sandbox's declared VPN that NetBird provisioning left out.

    Every role's access, flat included, needs its group and setup key, and its DNS when the
    topology declares DNS servers; every entrypoint needs its objects sourced from all its
    roles. Nothing is missing when NetBird is not configured or the topology declares no VPN;
    the configuration is checked before the definition is fetched.
    """
    if not is_netbird_configured():
        return []
    entrypoints = _get_vpn_entrypoints(sandbox)
    dns = _get_vpn_dns(sandbox)
    if not entrypoints and dns is None:
        return []
    needs_dns = dns is not None and bool(getattr(dns, 'servers', None))
    accesses = {
        access.role: access for access in SandboxNetbirdAccess.objects.filter(sandbox=sandbox)
    }
    missing: list[str] = []
    for role in [FLAT_ROLE, *sorted(_get_declared_roles(sandbox))]:
        access = accesses.get(role)
        if not _access_complete(access):
            missing.append(f'VPN access for {_role_text(role)}')
        elif needs_dns and access is not None and not access.dns_nameserver_group_id:
            missing.append(f'DNS for {_role_text(role)}')
    nbrs = {
        nbr.entrypoint_host_name: nbr
        for nbr in SandboxNetbirdResources.objects.filter(sandbox=sandbox)
    }
    for ep in entrypoints:
        nbr = nbrs.get(ep.name)
        if nbr is None or not _entrypoint_complete(nbr, ep):
            missing.append(f"entrypoint '{ep.name}'")
    return missing


def _teardown_provisioned_resources(
    client: NetbirdClient,
    sandbox: Sandbox,
    created: list[SandboxNetbirdResources],
    access_rows: list[SandboxNetbirdAccess],
) -> None:
    """Best-effort teardown of every NetBird object created during provisioning.

    Used by the end guards when the sandbox is deleted mid-provision or
    mid-restart: every cloud object we already created is destroyed so we don't
    leave orphans behind.
    """
    for nbr in created:
        try:
            _destroy_single_entrypoint(client, nbr)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            LOG.warning(
                'netbird_provision_abort_destroy_failed',
                sandbox_id=sandbox.id,
                entrypoint_host=nbr.entrypoint_host_name,
                error=str(exc),
            )
    for access in access_rows:
        try:
            _destroy_access(client, access)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            LOG.warning(
                'netbird_provision_abort_destroy_access_failed',
                sandbox_id=sandbox.id,
                role=access.role,
                error=str(exc),
            )


def provision_netbird_for_sandbox(sandbox: Sandbox) -> None:
    """Best-effort entry point for NetBird provisioning; guaranteed never to raise.

    This is the target of the provisioning RQ job that the networking stage
    depends on. If the job ended FAILED, RQ would defer the networking stage
    forever and wedge the allocation, so every escaping exception is caught here
    and the job is allowed to finish. The realistic failure modes (missing PAT,
    unreachable NetBird, definition-fetch error) are already handled inside the
    implementation; this outer guard only backstops unexpected errors (e.g. a
    transient DB error in a guard query). The networking stage instead fails when
    the job left part of the VPN out, quoting why.

    Run as an RQ job, it does nothing once its allocation request no longer tracks the
    job, and when it ends, whatever the outcome, clears the tracked job id and records
    why it left part of the VPN out.
    """
    job = get_current_job()
    failures: list[str] = []
    try:
        if job is None or _is_tracked_by_allocation_request(sandbox, job.id):
            failures = _provision_netbird_for_sandbox(sandbox)
        else:
            LOG.info(
                'netbird_provision_skipped', sandbox_id=sandbox.id, reason='job_no_longer_tracked'
            )
    except Exception as exc:  # pylint: disable=broad-exception-caught
        LOG.warning(
            'netbird_provision_unexpected_error',
            sandbox_id=getattr(sandbox, 'id', None),
            error=str(exc),
        )
        failures.append(f'unexpected error: {_describe(exc)}')
    if job is not None:
        _forget_job(sandbox, job.id, failures)


def _is_tracked_by_allocation_request(sandbox: Sandbox, job_id: str) -> bool:
    """Whether the allocation request of the sandbox's unit tracks the given NetBird job."""
    return AllocationRequest.objects.filter(
        allocation_unit_id=sandbox.allocation_unit_id, netbird_job_id=job_id
    ).exists()


def _summarize_failures(failures: list[str]) -> str | None:
    """Join the first failures for the allocation request to keep; None when there are none."""
    if not failures:
        return None
    shown = '; '.join(failures[:_MAX_RECORDED_FAILURES])
    hidden = len(failures) - _MAX_RECORDED_FAILURES
    return f'{shown} (+{hidden} more)' if hidden > 0 else shown


def _forget_job(sandbox: Sandbox, job_id: str, failures: list[str]) -> None:
    """Clear the NetBird job id of the sandbox's allocation request when it is the given job,
    recording the job's failures on it."""
    try:
        AllocationRequest.objects.filter(
            allocation_unit_id=sandbox.allocation_unit_id, netbird_job_id=job_id
        ).update(netbird_job_id=None, netbird_error=_summarize_failures(failures))
    except Exception as exc:  # pylint: disable=broad-exception-caught
        LOG.warning(
            'netbird_job_forget_failed',
            sandbox_id=getattr(sandbox, 'id', None),
            job_id=job_id,
            error=str(exc),
        )


def _start_guard_blocks(sandbox: Sandbox) -> bool:
    """Whether provisioning must make no cloud call for the sandbox; logs why."""
    if not Sandbox.objects.filter(pk=sandbox.pk).exists():
        # E.g. a forced cleanup raced with the provisioning worker.
        reason = 'sandbox_deleted'
    elif _superseded(sandbox):
        # A restart that stopped waiting for this job provisions the sandbox itself.
        reason = 'superseded'
    else:
        return False
    LOG.warning('netbird_provision_skipped', sandbox_id=sandbox.id, reason=reason)
    return True


def _provision_netbird_for_sandbox(sandbox: Sandbox) -> list[str]:
    """Bring the sandbox's NetBird objects to what its topology's VPN declares.

    On a first run nothing exists and everything is created. A rerun, the restart of
    an allocation whose networking re-runs, keeps every access group and complete
    entrypoint, replaces their setup keys, and creates or rebuilds what an earlier
    attempt left out.

    Provisioning is best-effort: a misconfigured PAT file or a transient
    definition-fetch error for one sandbox is caught and logged rather than
    propagated (it would otherwise fail the provisioning job and, via the
    networking-stage dependency, wedge the allocation).

    :returns: Why each part of the VPN failed to be provisioned; empty once nothing failed.
    """
    try:
        client = get_netbird_client()
    except NetbirdConfigError as exc:
        LOG.warning(
            'netbird_provision_skipped',
            sandbox_id=sandbox.id,
            reason='config_error',
            error=str(exc),
        )
        return [f'NetBird client unavailable: {_describe(exc)}']
    if client is None:
        LOG.debug('netbird_provision_skipped', sandbox_id=sandbox.id, reason='no_config')
        return []

    try:
        entrypoints = _get_vpn_entrypoints(sandbox)
        dns = _get_vpn_dns(sandbox)
        if not entrypoints and dns is None:
            LOG.debug('netbird_provision_skipped', sandbox_id=sandbox.id, reason='no_vpn_settings')
            return []
        declared_roles = _get_declared_roles(sandbox)
    except Exception as exc:  # pylint: disable=broad-exception-caught
        # The topology definition is fetched from git here; any failure must not
        # break allocation, so we skip provisioning rather than crash the worker.
        LOG.warning(
            'netbird_provision_skipped',
            sandbox_id=sandbox.id,
            reason='vpn_settings_lookup_failed',
            error=str(exc),
        )
        return [f'VPN settings lookup failed: {_describe(exc)}']

    # Start guard: bail out before making any cloud calls.
    if _start_guard_blocks(sandbox):
        return []

    stack_name = _short_stack_name(sandbox.allocation_unit.get_stack_name())

    LOG.info(
        'netbird_provision_start',
        sandbox_id=sandbox.id,
        stack_name=stack_name,
        entrypoint_count=len(entrypoints),
    )

    failures: list[str] = []
    # Read before any cloud call: once the sandbox is deleted, its rows no longer
    # name it, and the end guard must still find every one this run holds.
    entrypoint_rows = {
        nbr.entrypoint_host_name: nbr
        for nbr in SandboxNetbirdResources.objects.filter(sandbox=sandbox)
    }

    # Both the flat access group + key (role='') and one further group + key per
    # declared role must exist before the entrypoint loop, which sources each
    # entrypoint's policy from one or more of them and distributes its routes to them.
    access_rows = _provision_role_access(client, sandbox, stack_name, declared_roles, failures)

    if any(access.access_group_id for access in access_rows.values()):
        # DNS rides on each access group like the policies/routes, so it is
        # torn down by _destroy_access via the persisted group ID.
        if dns is not None:
            _provision_role_dns(client, sandbox, stack_name, access_rows, dns, failures)

        for ep in entrypoints:
            nbr = _provision_entrypoint(
                client, sandbox, stack_name, ep, access_rows, entrypoint_rows.get(ep.name), failures
            )
            if nbr is None:
                entrypoint_rows.pop(ep.name, None)
            else:
                entrypoint_rows[ep.name] = nbr

    # End guard: if the sandbox was deleted while we were provisioning, tear down
    # every cloud object we already created so we don't leave orphans behind.
    # The teardown issues slow HTTP calls, so it deliberately runs outside any DB
    # transaction — holding one open across network I/O would pin a connection.
    if Sandbox.objects.filter(pk=sandbox.pk).exists():
        return failures
    # Same order as destroy_netbird_for_unit: role keys name the flat group,
    # so the flat row ('', sorting last) goes after every role row.
    _teardown_provisioned_resources(
        client,
        sandbox,
        list(entrypoint_rows.values()),
        sorted(access_rows.values(), key=lambda a: a.role, reverse=True),
    )
    LOG.warning('netbird_provision_aborted_sandbox_deleted', sandbox_id=sandbox.id)
    return failures


def _provision_entrypoint(
    client: NetbirdClient,
    sandbox: Sandbox,
    stack_name: str,
    ep: Any,
    access_rows: dict[str, SandboxNetbirdAccess],
    nbr: SandboxNetbirdResources | None,
    failures: list[str],
) -> SandboxNetbirdResources | None:
    """Bring one entrypoint to what it declares; return the row that holds its objects, if any.

    ``nbr`` is the entrypoint's row an earlier attempt left. A complete one keeps its
    objects and gets a new host setup key; an incomplete one is torn down, peers
    included, and provisioned afresh, as is an entrypoint with no row. A failure is
    logged and appended to ``failures``.
    """
    # pylint: disable=too-many-arguments,too-many-positional-arguments
    label = f"entrypoint '{ep.name}'"
    log = LOG.bind(sandbox_id=sandbox.id, stack_name=stack_name, host=ep.name)
    if nbr is not None:
        if _entrypoint_complete(nbr, ep):
            try:
                _replace_setup_key(
                    client,
                    nbr,
                    'host',
                    _host_key_name(stack_name, ep.name),
                    [nbr.host_group_id],
                )
            except Exception as exc:  # pylint: disable=broad-exception-caught
                log.warning('netbird_setup_key_renewal_failed', error=str(exc))
                failures.append(f'{label}: {_describe(exc)}')
            return nbr
        try:
            leftovers = _destroy_single_entrypoint(client, nbr)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            leftovers = [_describe(exc)]
        if leftovers:
            log.warning('netbird_rebuild_teardown_failed', error='; '.join(leftovers))
            failures.append(f'{label}: {"; ".join(leftovers)}')
            return nbr

    source_roles = _source_roles(getattr(ep, 'accessible_by_roles', None), access_rows)
    nbr = None
    try:
        nbr, _ = SandboxNetbirdResources.objects.get_or_create(
            sandbox=sandbox,
            entrypoint_host_name=ep.name,
            defaults={'allocation_unit_id': sandbox.allocation_unit_id},
        )
        _provision_single_entrypoint(
            client,
            nbr,
            stack_name,
            list(ep.routes),
            settings.CRCZP_CONFIG.netbird.key_expiry_seconds,
            _source_group_ids(source_roles, access_rows),
            source_roles,
        )
        log.info('netbird_provisioned', policy_id=nbr.policy_id)
        return nbr
    except Exception as exc:  # pylint: disable=broad-exception-caught
        # NetbirdApiError is the expected failure; any other exception
        # (e.g. an IntegrityError from a concurrent sandbox.delete() cascade)
        # is also caught so the loop continues to the end guard instead of
        # crashing the worker.
        event = (
            'netbird_provision_failed'
            if isinstance(exc, NetbirdApiError)
            else 'netbird_provision_entrypoint_error'
        )
        log.warning(event, error=str(exc))
        failures.append(f'{label}: {_describe(exc)}')
        # The in-memory handle still holds every ID created so far, even
        # if a cascade has already deleted the row.
        if nbr is not None and _discard_failed_entrypoint(client, nbr, log):
            return nbr
        return None


def restart_netbird_for_sandbox(
    sandbox: Sandbox, *, rerun_networking: bool, previous_job_id: str | None = None
) -> None:
    """Best-effort NetBird step of a restart; guaranteed never to raise.

    This is the target of the job that the first re-run ansible stage of a
    restart depends on, so, like provision_netbird_for_sandbox, it must never
    end FAILED and wedge that stage. It first waits for the sandbox's previous
    NetBird job: cancelling a failed request stops only its stages, so that job
    may still be queued or running, and two of them at once could each
    provision, or one overwrite the keys the other renews. A later restart's
    NetBird job takes over from this one.

    Run as an RQ job, it does nothing once its allocation request no longer tracks the
    job, and when it ends, whatever the outcome, clears the tracked job id and records
    why it left part of the VPN out.
    """
    job = get_current_job()
    failures: list[str] = []
    previous_job_running = False
    if previous_job_id is not None:
        try:
            previous_job_running = _wait_for_netbird_job(previous_job_id)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # Like a wait that times out, one that fails goes on with the restart.
            LOG.warning(
                'netbird_restart_wait_failed',
                sandbox_id=getattr(sandbox, 'id', None),
                job_id=previous_job_id,
                error=str(exc),
            )
    try:
        if job is not None and not _is_tracked_by_allocation_request(sandbox, job.id):
            LOG.info(
                'netbird_restart_skipped', sandbox_id=sandbox.id, reason='job_no_longer_tracked'
            )
        elif _superseded(sandbox):
            LOG.info('netbird_restart_skipped', sandbox_id=sandbox.id, reason='superseded')
        else:
            failures = _restart_netbird_for_sandbox(sandbox, rerun_networking, previous_job_running)
    except Exception as exc:  # pylint: disable=broad-exception-caught
        LOG.warning(
            'netbird_restart_unexpected_error',
            sandbox_id=getattr(sandbox, 'id', None),
            error=str(exc),
        )
        failures.append(f'unexpected error: {_describe(exc)}')
    if job is not None:
        _forget_job(sandbox, job.id, failures)


def _wait_for_netbird_job(job_id: str) -> bool:
    """Wait, for at most _PREVIOUS_JOB_WAIT_SECONDS, while the job ``job_id`` is pending.

    The wait is made here rather than through an rq dependency, which would
    never be released if the worker running ``job_id`` died. Returns whether it
    gave up on a job still pending.
    """
    current_job = get_current_job()
    if current_job is None:
        return False
    deadline = time.monotonic() + _PREVIOUS_JOB_WAIT_SECONDS
    while True:
        try:
            if not _netbird_job_pending(job_id, current_job):
                return False
        except Exception as exc:  # pylint: disable=broad-exception-caught
            # A Redis hiccup must not end the wait: the job may well still run.
            LOG.warning('netbird_restart_wait_poll_failed', job_id=job_id, error=str(exc))
        if time.monotonic() >= deadline:
            LOG.warning('netbird_restart_wait_timed_out', job_id=job_id)
            return True
        time.sleep(_PREVIOUS_JOB_POLL_SECONDS)


def _superseded(sandbox: Sandbox) -> bool:
    """Whether a later NetBird job has been recorded for the sandbox than the running one."""
    current_job = get_current_job()
    if current_job is None:
        return False
    latest_job_id = current_job.connection.get(NETBIRD_JOB_KEY.format(sandbox.id))
    return isinstance(latest_job_id, bytes) and latest_job_id.decode() != current_job.id


def _netbird_job_pending(job_id: str, current_job: Job) -> bool:
    """Whether the job ``job_id`` is queued or running, as read over ``current_job``'s Redis.

    A job whose worker died stays STARTED until a worker's maintenance sweeps it,
    which can take a quarter of an hour. Its started-registry score, which a live
    worker keeps pushing a minute and a half ahead, then lies in the past.
    """
    connection = current_job.connection
    try:
        job = Job.fetch(job_id, connection=connection)
    except NoSuchJobError:
        return False
    status = job.get_status()
    if status == JobStatus.STARTED and job.origin:
        registry = StartedJobRegistry(job.origin, connection=connection)
        expires_at = connection.zscore(registry.key, job_id)
        if isinstance(expires_at, float) and expires_at < time.time():
            return False
    return status in _PENDING_JOB_STATUSES


def _has_netbird_objects(sandbox: Sandbox) -> bool:
    """Whether provisioning recorded any NetBird object for the sandbox.

    Every object hangs off an access group or an entrypoint's host group, which
    provisioning creates first and records at once.
    """
    return (
        SandboxNetbirdAccess.objects.filter(sandbox=sandbox, access_group_id__isnull=False).exists()
        or SandboxNetbirdResources.objects.filter(
            sandbox=sandbox, host_group_id__isnull=False
        ).exists()
    )


def _restart_netbird_for_sandbox(
    sandbox: Sandbox, rerun_networking: bool, previous_job_running: bool = False
) -> list[str]:
    """Bring the sandbox's NetBird resources up to date for the re-run stages.

    When networking re-runs, the sandbox is provisioned again: what the first attempt
    made is kept and its setup keys are replaced, and what it left out is created or
    rebuilt, since the networking stage fails on a VPN with parts missing. Otherwise
    networking found the VPN complete, so only the access keys are replaced. Keys are
    replaced because they may have expired since the first attempt and NetBird cannot
    extend a key's lifetime. A restartable sandbox was never ready, so none of the keys
    was handed out, and a peer that already joined logs in by its WireGuard key, not by
    the setup key. Everything is kept while the previous NetBird job still runs: it made
    the objects within its own timeout, or is making them, and its saves would undo the
    renewal; a sandbox it recorded nothing for yet is still provisioned.

    :returns: Why each part of the VPN failed to be provisioned or renewed.
    """
    has_objects = _has_netbird_objects(sandbox)
    if has_objects and previous_job_running:
        LOG.warning('netbird_restart_skipped', sandbox_id=sandbox.id, reason='previous_job_running')
        return ['the previous NetBird job of the sandbox was still running']
    if rerun_networking:
        return _provision_netbird_for_sandbox(sandbox)
    if not has_objects:
        LOG.info('netbird_restart_skipped', sandbox_id=sandbox.id, reason='not_provisioned')
        return []

    try:
        client = get_netbird_client()
    except NetbirdConfigError as exc:
        LOG.warning(
            'netbird_restart_skipped', sandbox_id=sandbox.id, reason='config_error', error=str(exc)
        )
        return [f'NetBird client unavailable: {_describe(exc)}']
    if client is None:
        LOG.debug('netbird_restart_skipped', sandbox_id=sandbox.id, reason='no_config')
        return []
    return _renew_access_keys(client, sandbox)


def _renew_access_keys(client: NetbirdClient, sandbox: Sandbox) -> list[str]:
    """Replace the sandbox's access keys, creating those the first attempt failed to.

    :returns: Why each renewal failed.
    """
    stack_name = _short_stack_name(sandbox.allocation_unit.get_stack_name())
    # Descending by role, the order the end guard's teardown needs.
    access_rows = list(SandboxNetbirdAccess.objects.filter(sandbox=sandbox).order_by('-role'))
    flat_access = _flat_access_row(sandbox)
    flat_group_id = flat_access.access_group_id if flat_access else None

    failures: list[str] = []
    for access in access_rows:
        if not access.access_group_id:
            continue
        name = _access_name(stack_name, access.role)
        try:
            if _replace_setup_key(
                client,
                access,
                'access',
                name,
                _access_key_group_ids(access.access_group_id, flat_group_id),
            ):
                LOG.info('netbird_setup_key_renewed', sandbox_id=sandbox.id, key_name=name)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            event = (
                'netbird_setup_key_renewal_failed'
                if isinstance(exc, NetbirdApiError)
                else 'netbird_setup_key_renewal_error'
            )
            LOG.warning(event, sandbox_id=sandbox.id, key_name=name, error=str(exc))
            failures.append(f'VPN access for {_role_text(access.role)}: {_describe(exc)}')

    # End guard, as in provisioning: a forced cleanup that ran meanwhile could not
    # delete the groups a renewed key names, so tear down what the rows now hold.
    if Sandbox.objects.filter(pk=sandbox.pk).exists():
        return failures
    _teardown_provisioned_resources(client, sandbox, [], access_rows)
    LOG.warning('netbird_restart_aborted_sandbox_deleted', sandbox_id=sandbox.id)
    return failures


def _replace_setup_key(
    client: NetbirdClient,
    row: SandboxNetbirdResources | SandboxNetbirdAccess,
    prefix: str,
    name: str,
    auto_group_ids: list[str],
) -> bool:
    """Replace the ``<prefix>_setup_key`` that ``row`` stores, if any, with a new key in its groups.

    NetBird refuses to delete a group that any setup key names, so every such
    key must stay recorded for the teardown. The new key is therefore stored
    only while the row still holds the old one, and if the old key cannot be
    deleted the row goes back to it and the new key is deleted instead. The
    in-memory ``row`` follows what is stored. Returns whether the key was replaced.
    """
    id_field, value_field = f'{prefix}_setup_key_id', f'{prefix}_setup_key_value'
    old_id, old_value = getattr(row, id_field), getattr(row, value_field)
    new_id, new_value = client.create_setup_key(
        name=name,
        auto_group_ids=auto_group_ids,
        expires_in_seconds=settings.CRCZP_CONFIG.netbird.key_expiry_seconds,
    )
    stored = type(row).objects.filter(pk=row.pk)
    try:
        swapped = stored.filter(**{id_field: old_id}).update(**{
            id_field: new_id,
            value_field: new_value,
        })
    except Exception:
        _delete_unrecorded_setup_key(client, row.sandbox_id, new_id)
        raise
    if not swapped:
        # The row was deleted or rekeyed meanwhile, e.g. by a forced cleanup.
        LOG.warning(
            'netbird_setup_key_renewal_skipped',
            sandbox_id=row.sandbox_id,
            key_name=name,
            reason='row_changed',
        )
        _delete_unrecorded_setup_key(client, row.sandbox_id, new_id)
        return False
    setattr(row, id_field, new_id)
    setattr(row, value_field, new_value)
    if not old_id:
        return True
    try:
        _delete_replaced_setup_key(client, old_id)
    except NetbirdApiError:
        stored.filter(**{id_field: new_id}).update(**{id_field: old_id, value_field: old_value})
        setattr(row, id_field, old_id)
        setattr(row, value_field, old_value)
        _delete_unrecorded_setup_key(client, row.sandbox_id, new_id)
        raise
    return True


def _delete_replaced_setup_key(client: NetbirdClient, key_id: str) -> None:
    """Delete a replaced setup key, retrying once.

    A delete that failed may still have gone through with its response lost;
    the retry then gets a 404, which counts as deleted.
    """
    try:
        client.delete_setup_key(key_id)
    except NetbirdApiError:
        client.delete_setup_key(key_id)


def _delete_unrecorded_setup_key(
    client: NetbirdClient, sandbox_id: str | None, key_id: str
) -> None:
    """Delete a setup key that no row records, logging instead of raising on failure."""
    try:
        client.delete_setup_key(key_id)
    except Exception as exc:  # pylint: disable=broad-exception-caught
        LOG.warning(
            'netbird_setup_key_cleanup_failed', sandbox_id=sandbox_id, key_id=key_id, error=str(exc)
        )


BUDGET_EXCEEDED_FAILURE = 'teardown time budget exceeded'


def _delete_object(
    failures: list[str], log: Any, kind: str, object_id: str, delete: Callable[[str], None]
) -> None:
    """Delete one NetBird object, appending why a failed deletion failed to ``failures``."""
    try:
        delete(object_id)
    except NetbirdApiError as exc:
        log.warning('netbird_delete_failed', kind=kind, object_id=object_id, error=str(exc))
        failures.append(f'{kind} {object_id}: {exc}')
    else:
        log.info('netbird_object_deleted', kind=kind, object_id=object_id)


def _delete_group_peers(
    client: NetbirdClient,
    group_id: str | None,
    log: Any,
    failures: list[str],
    deadline: float | None = None,
) -> None:
    """Delete every peer registered into `group_id`, appending each failure to ``failures``."""
    if not group_id:
        return
    try:
        peer_ids = client.list_group_peer_ids(group_id)
    except NetbirdApiError as exc:
        log.warning('netbird_list_group_peers_failed', group_id=group_id, error=str(exc))
        failures.append(f'peers of group {group_id}: {exc}')
        return
    for peer_id in peer_ids:
        if _expired(deadline):
            failures.append(BUDGET_EXCEEDED_FAILURE)
            return
        _delete_object(failures, log, 'peer', peer_id, client.delete_peer)


def _destroy_single_entrypoint(
    client: NetbirdClient, nbr: SandboxNetbirdResources, deadline: float | None = None
) -> list[str]:
    """
    Tear down the NetBird objects of one entrypoint and delete its record once none failed.

    `deadline` bounds the teardown time; it is checked before every cloud call so a single
    entrypoint with many routes/peers cannot overrun. Without a deadline the teardown is
    never cut short.

    :returns: Why each deletion that failed or was cut short failed; empty once the
        entrypoint is gone. The record stays while any remain, for a later retry.
    """
    log = LOG.bind(sandbox_id=nbr.sandbox_id, entrypoint_host=nbr.entrypoint_host_name)
    failures: list[str] = []

    if _expired(deadline):
        return [BUDGET_EXCEEDED_FAILURE]

    if nbr.policy_id:
        _delete_object(failures, log, 'policy', nbr.policy_id, client.delete_policy)

    for route_id in nbr.get_route_id_list():
        if _expired(deadline):
            return [*failures, BUDGET_EXCEEDED_FAILURE]
        _delete_object(failures, log, 'route', route_id, client.delete_route)

    if _expired(deadline):
        return [*failures, BUDGET_EXCEEDED_FAILURE]

    if nbr.host_setup_key_id:
        _delete_object(failures, log, 'setup key', nbr.host_setup_key_id, client.delete_setup_key)

    _delete_group_peers(client, nbr.host_group_id, log, failures, deadline)

    if _expired(deadline):
        return [*failures, BUDGET_EXCEEDED_FAILURE]

    if nbr.host_group_id:
        _delete_object(failures, log, 'group', nbr.host_group_id, client.delete_group)

    if not failures:
        nbr.delete()
        log.info('netbird_resources_record_deleted')
    return failures


def _destroy_access(
    client: NetbirdClient, access: SandboxNetbirdAccess, deadline: float | None = None
) -> list[str]:
    """Tear down one role's (or the sandbox's flat) access key and group, then its record.

    Must run only after every entrypoint's policy and routes (which reference
    this access group) have been deleted, otherwise the group delete is rejected
    by Netbird for still being in use. `deadline` bounds the teardown time; the
    provision end-guard passes none, so its teardown is never cut short.

    :returns: Why each deletion that failed or was cut short failed; empty once the access
        is gone. The record stays while any remain, for a later retry.
    """
    log = LOG.bind(sandbox_id=access.sandbox_id)
    failures: list[str] = []

    if _expired(deadline):
        return [BUDGET_EXCEEDED_FAILURE]

    # Delete the DNS nameserver group first: it lists the access group as its
    # distribution group, so the access-group delete below would be rejected
    # while it still exists.
    if access.dns_nameserver_group_id:
        _delete_object(
            failures,
            log,
            'nameserver group',
            access.dns_nameserver_group_id,
            client.delete_nameserver_group,
        )

    if _expired(deadline):
        return [*failures, BUDGET_EXCEEDED_FAILURE]

    if access.access_setup_key_id:
        _delete_object(
            failures, log, 'setup key', access.access_setup_key_id, client.delete_setup_key
        )

    _delete_group_peers(client, access.access_group_id, log, failures, deadline)

    if _expired(deadline):
        return [*failures, BUDGET_EXCEEDED_FAILURE]

    if access.access_group_id:
        _delete_object(failures, log, 'group', access.access_group_id, client.delete_group)

    if not failures:
        access.delete()
        log.info('netbird_access_record_deleted')
    return failures


def _destroy_ephemeral_key(
    client: NetbirdClient, ephemeral_key: SandboxNetbirdEphemeralKey
) -> list[str]:
    """Delete one minted multi-role setup key, then its record.

    :returns: Why the deletion failed; empty once the key is gone. The record stays on a
        failure, for a later retry.
    """
    log = LOG.bind(sandbox_id=ephemeral_key.sandbox_id, role_set=ephemeral_key.role_set)
    failures: list[str] = []
    _delete_object(failures, log, 'setup key', ephemeral_key.key_id, client.delete_setup_key)
    if not failures:
        ephemeral_key.delete()
        log.info('netbird_ephemeral_key_record_deleted')
    return failures


def destroy_netbird_for_unit(unit: SandboxAllocationUnit) -> list[str]:
    """
    Tear down the Netbird resources recorded for the allocation unit,
    those of every sandbox it held included.

    A unit with no recorded resources, and a deployment without NetBird, are left alone
    without building a client. The record of an entrypoint or access is deleted only once
    every object it names is gone, so a later teardown of the unit retries what is left.

    The time spent talking to Netbird for one unit is bounded by
    ``teardown_budget_seconds``: the deadline is checked before every cloud call,
    so the worst-case overrun is one in-flight call's timeout. Once the budget is
    exceeded the remaining resources and their records are left behind.

    :returns: Why each teardown that failed or was cut short failed; empty once every
        recorded object is gone. A client that cannot be built counts as a failure.
    """
    resources = list(SandboxNetbirdResources.objects.filter(allocation_unit=unit))
    ephemeral_keys = list(SandboxNetbirdEphemeralKey.objects.filter(allocation_unit=unit))
    # Descending by role: every role-specific key also names the flat group, so
    # the flat row ('', sorting last) must be destroyed after every other row.
    accesses = list(SandboxNetbirdAccess.objects.filter(allocation_unit=unit).order_by('-role'))
    if not resources and not ephemeral_keys and not accesses:
        return []

    try:
        client = get_netbird_client()
    except NetbirdConfigError as exc:
        LOG.warning(
            'netbird_destroy_skipped', unit_id=unit.id, reason='config_error', error=str(exc)
        )
        return [f'NetBird client unavailable: {exc}']
    if client is None:
        return []

    deadline = time.monotonic() + _teardown_budget_seconds()
    failures: list[str] = []

    for nbr in resources:
        if _expired(deadline):
            LOG.warning(
                'netbird_destroy_time_budget_exceeded', unit_id=unit.id, stage='entrypoints'
            )
            return [*failures, BUDGET_EXCEEDED_FAILURE]
        failures += _guarded(
            partial(_destroy_single_entrypoint, client, nbr, deadline),
            LOG.bind(unit_id=unit.id, entrypoint_host=nbr.entrypoint_host_name),
        )

    # Delete every minted multi-role key before the access groups it references:
    # Netbird rejects deleting a group a setup key still names.
    for ephemeral_key in ephemeral_keys:
        if _expired(deadline):
            LOG.warning(
                'netbird_destroy_time_budget_exceeded', unit_id=unit.id, stage='ephemeral_keys'
            )
            return [*failures, BUDGET_EXCEEDED_FAILURE]
        failures += _guarded(
            partial(_destroy_ephemeral_key, client, ephemeral_key),
            LOG.bind(unit_id=unit.id, role_set=ephemeral_key.role_set),
        )

    # Tear down every role's access resources last: every entrypoint policy/route
    # and ephemeral key that referenced any access group has now been deleted, so
    # none of the groups are in use any longer and all of them can be removed.
    for access in accesses:
        if _expired(deadline):
            LOG.warning('netbird_destroy_time_budget_exceeded', unit_id=unit.id, stage='access')
            return [*failures, BUDGET_EXCEEDED_FAILURE]
        failures += _guarded(
            partial(_destroy_access, client, access, deadline),
            LOG.bind(unit_id=unit.id, role=access.role),
        )
    return failures


def _guarded(teardown: Callable[[], list[str]], log: Any) -> list[str]:
    """Run one teardown, turning an unexpected exception into a failure."""
    try:
        return teardown()
    except Exception as exc:  # pylint: disable=broad-exception-caught
        log.warning('netbird_destroy_failed', error=str(exc))
        return [str(exc) or type(exc).__name__]


def _flat_access_row(sandbox: Sandbox) -> SandboxNetbirdAccess | None:
    """Return the sandbox's flat (role='') access row, or None if never provisioned."""
    return SandboxNetbirdAccess.objects.filter(sandbox=sandbox, role=FLAT_ROLE).first()


def resolve_vpn_setup_key(sandbox: Sandbox, users_roles: UsersRoles) -> str | None:
    """Resolve the Netbird setup key a requesting user's roles admit for `sandbox`.

    A role-free pool (or a privileged requester when no role is declared) gets
    the sandbox's one shared, stored setup key, unchanged. A requester resolving
    to exactly one role gets that role's own stored key, no new Netbird call. One
    resolving to several roles at once gets a single setup key, minted once and
    then reused, naming every one of those roles' access groups. A requester
    resolving to no declared role gets the flat key when one is provisioned,
    homologous to an unscoped entrypoint's own fallback.
    """
    return resolve_vpn_setup_key_with_reason(sandbox, users_roles)[0]


def resolve_vpn_setup_key_with_reason(
    sandbox: Sandbox, users_roles: UsersRoles
) -> tuple[str | None, str | None]:
    """Resolve `resolve_vpn_setup_key`'s key alongside a reason for a null one.

    The reason is None whenever a key is returned; otherwise one of: 'no_role'
    (the requester holds none of the sandbox's declared roles, and no flat key is
    provisioned either), 'not_provisioned' (the sandbox has no access row at all,
    i.e. no VPN, or the flat row or an admitted role's access group or setup key
    never finished provisioning), or 'error' (minting a multi-role key failed).
    """
    declared_rows = SandboxNetbirdAccess.objects.filter(sandbox=sandbox).exclude(role=FLAT_ROLE)
    if not declared_rows.exists():
        flat_access = _flat_access_row(sandbox)
        if flat_access and flat_access.access_setup_key_value:
            return flat_access.access_setup_key_value, None
        return None, 'not_provisioned'

    if isinstance(users_roles, frozenset):
        resolved_roles = set(users_roles)
    else:
        resolved_roles = set(declared_rows.values_list('role', flat=True))

    if not resolved_roles:
        flat_access = _flat_access_row(sandbox)
        if flat_access and flat_access.access_setup_key_value:
            return flat_access.access_setup_key_value, None
        return None, 'no_role'

    candidate_rows = list(
        SandboxNetbirdAccess.objects.filter(sandbox=sandbox, role__in=resolved_roles)
    )
    if not candidate_rows:
        flat_access = _flat_access_row(sandbox)
        if flat_access and flat_access.access_setup_key_value:
            return flat_access.access_setup_key_value, None
        return None, 'no_role'
    matching_rows = [row for row in candidate_rows if row.access_group_id]
    if not matching_rows:
        return None, 'not_provisioned'
    if len(matching_rows) == 1:
        key = matching_rows[0].access_setup_key_value
        return (key, None) if key else (None, 'not_provisioned')
    role_set = ','.join(sorted(row.role for row in matching_rows))
    key = _mint_ephemeral_vpn_setup_key(sandbox, role_set, matching_rows)
    return (key, None) if key else (None, 'error')


def _mint_ephemeral_vpn_setup_key(
    sandbox: Sandbox, role_set: str, access_rows: list[SandboxNetbirdAccess]
) -> str | None:
    """Resolve the setup key spanning every one of ``access_rows``'s groups.

    Persisted per (sandbox, role_set): a repeat request for the same role
    combination reuses the stored key rather than minting (and eventually
    orphaning) another. Netbird's own ``expires_in_seconds`` bounds its
    lifetime, exactly as every other provisioned key's.
    """
    existing = SandboxNetbirdEphemeralKey.objects.filter(sandbox=sandbox, role_set=role_set).first()
    if existing is not None:
        return existing.key_value

    try:
        client = get_netbird_client()
    except NetbirdConfigError as exc:
        LOG.warning('netbird_ephemeral_key_failed', sandbox_id=sandbox.id, error=str(exc))
        return None
    if client is None:
        LOG.warning('netbird_ephemeral_key_failed', sandbox_id=sandbox.id, error='no_config')
        return None

    stack_name = _short_stack_name(sandbox.allocation_unit.get_stack_name())
    key_expiry_seconds = settings.CRCZP_CONFIG.netbird.key_expiry_seconds
    auto_group_ids = {row.access_group_id for row in access_rows if row.access_group_id}
    flat_access = _flat_access_row(sandbox)
    if flat_access and flat_access.access_group_id:
        auto_group_ids.add(flat_access.access_group_id)
    try:
        key_id, key_value = client.create_setup_key(
            name=f'{stack_name}-access-ephemeral_{role_set.replace(",", "_")}',
            auto_group_ids=list(auto_group_ids),
            expires_in_seconds=key_expiry_seconds,
        )
    except Exception as exc:  # pylint: disable=broad-exception-caught
        LOG.warning('netbird_ephemeral_key_failed', sandbox_id=sandbox.id, error=str(exc))
        return None
    try:
        with transaction.atomic():
            SandboxNetbirdEphemeralKey.objects.create(
                sandbox=sandbox,
                allocation_unit_id=sandbox.allocation_unit_id,
                role_set=role_set,
                key_id=key_id,
                key_value=key_value,
            )
    except IntegrityError:
        # A concurrent request for the same role set stored its key first. Hand out
        # that one and drop ours: an unrecorded key would keep Netbird from deleting
        # the groups it names at teardown.
        try:
            client.delete_setup_key(key_id)
        except Exception as exc:  # pylint: disable=broad-exception-caught
            LOG.warning(
                'netbird_ephemeral_key_cleanup_failed',
                sandbox_id=sandbox.id,
                key_id=key_id,
                error=str(exc),
            )
        winner = SandboxNetbirdEphemeralKey.objects.filter(
            sandbox=sandbox, role_set=role_set
        ).first()
        return winner.key_value if winner is not None else None
    return key_value


def resolve_vpn_routes(sandbox: Sandbox, users_roles: UsersRoles) -> list[str]:
    """Return the CIDRs of `sandbox`'s entrypoints a requester's roles can reach.

    An entrypoint sourced from the flat role, from no role, or from a row that
    predates this tracking (`None`) is reachable by every requester.
    """
    routes: list[str] = []
    for nbr in sandbox.netbird_resources.all():
        source_roles = nbr.get_source_role_list()
        if (
            source_roles
            and isinstance(users_roles, frozenset)
            and not set(source_roles) & users_roles
        ):
            continue
        routes.extend(nbr.get_route_cidr_list())
    return list(dict.fromkeys(routes))
