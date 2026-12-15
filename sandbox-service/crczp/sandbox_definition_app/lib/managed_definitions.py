"""Business logic for platform-managed topology definitions.

Managed definitions live in a single platform-owned GitHub repo. Each definition
gets its own branch named ``{org_id}/{topology_name}`` (``_shared/{topology_name}``
for shared catalogue definitions) with files at the repo root (``topology.yml``, ``provisioning/playbook.yml``). This layout lets the
upstream Ansible container — which clones at a given ref and runs
``cd provisioning`` from root — work without modification.
"""

from __future__ import annotations

import io
import posixpath
import re
import time
from typing import TYPE_CHECKING

import structlog
from django.conf import settings
from django.contrib.auth.models import User

if TYPE_CHECKING:
    from crczp.topology_definition.models import TopologyDefinition

from django.core.cache import caches

from crczp.sandbox_common_lib import exceptions, utils
from crczp.sandbox_definition_app.lib.definition_providers import GitHubProvider
from crczp.sandbox_definition_app.lib.definitions import (
    SANDBOX_DEFINITION_FILENAME,
    load_definition,
    topology_cache_key,
    validate_build_requirements,
    validate_topology_definition,
)
from crczp.sandbox_definition_app.models import Definition, PlatformSettings

LOG = structlog.get_logger()

TOPOLOGY_FILENAME = 'topology.yml'
PROVISIONING_PLAYBOOK = 'provisioning/playbook.yml'
NOOP_PLAYBOOK = '---\n- hosts: all\n  gather_facts: false\n  tasks: []\n'
SAFE_SLUG = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$')
# Branch prefix for shared definitions. SAFE_SLUG requires an alphanumeric first
# character, so no organization id can ever produce this prefix.
SHARED_BRANCH_PREFIX = '_shared'

_managed_repo_url_cache: tuple[float, str] | None = None
_MANAGED_URL_TTL = 60.0


def _invalidate_topology_cache(definition: Definition) -> None:
    """Evict the topology cache entries for a managed definition.

    The managed repo is on GitHub. In the default AGGRESSIVE (and FRESH_IMPORT) mode the
    cache key holds the branch name as ``rev_sha``, so it does not change on a new commit
    and must be deleted here. In FRESH mode the key follows the commit SHA by itself.
    Both possible topology paths (branch root and legacy sub-directory) are evicted.
    """
    cache = caches['topology_cache']
    url = definition.url
    rev = definition.rev
    legacy_path = f'{definition.organization}/{definition.name}/{SANDBOX_DEFINITION_FILENAME}'
    for topo_path in (SANDBOX_DEFINITION_FILENAME, legacy_path):
        cache.delete(topology_cache_key(url, rev, topo_path))
    LOG.debug('topology_cache_invalidated', definition_id=definition.id, rev=rev)


def _validate_slug(value: str, label: str) -> None:
    if not SAFE_SLUG.fullmatch(value):
        raise exceptions.ValidationError(
            f'{label} must be 1-100 alphanumeric characters, hyphens, or underscores '
            f'(starting with alphanumeric). Got: {value!r}'
        )


def managed_branch_name(org_id: str | None, name: str) -> str:
    """Return the git branch name for a managed definition (org_id None = shared)."""
    _validate_slug(name, 'topology name')
    if org_id is None:
        return f'{SHARED_BRANCH_PREFIX}/{name}'
    _validate_slug(org_id, 'org_id')
    return f'{org_id}/{name}'


def _owner_label(org_id: str | None) -> str:
    return 'the shared catalogue' if org_id is None else f'org {org_id}'


def _cached_managed_repo_url() -> str:
    """Return managed repo URL with 60s TTL cache. Returns empty string when unset."""
    global _managed_repo_url_cache
    now = time.monotonic()
    if _managed_repo_url_cache is not None and now - _managed_repo_url_cache[0] < _MANAGED_URL_TTL:
        return _managed_repo_url_cache[1]
    url = PlatformSettings.load().managed_repo_url
    _managed_repo_url_cache = (now, url)
    return url


def is_managed_definition(definition: Definition) -> bool:
    """Return True if the definition lives in the platform-managed repo."""
    url = _cached_managed_repo_url()
    return bool(url and definition.url == url)


def _get_managed_repo_url() -> str:
    url = _cached_managed_repo_url()
    if not url:
        raise exceptions.ValidationError(
            'Managed repository URL is not configured. An admin must set it in Platform Settings.'
        )
    return url


def _get_provider(repo_url: str | None = None) -> GitHubProvider:
    """Return a GitHubProvider for the platform-managed repo."""
    return GitHubProvider(repo_url or _get_managed_repo_url(), settings.CRCZP_CONFIG)


def _validate_topology_yaml(topology_yaml: str) -> TopologyDefinition:
    """Validate topology YAML through all stages; return the parsed definition."""
    top_def = load_definition(io.StringIO(topology_yaml))
    validate_build_requirements(top_def)
    validate_topology_definition(top_def)
    client = utils.get_terraform_client()
    client.validate_topology_definition(top_def)
    return top_def


def _ensure_provisioning_playbook(provider: GitHubProvider, branch: str) -> None:
    """Create a no-op provisioning playbook if the definition doesn't have one."""
    try:
        provider.get_file(PROVISIONING_PLAYBOOK, branch)
    except exceptions.GitError:
        provider.create_or_update_file(
            path=PROVISIONING_PLAYBOOK,
            content=NOOP_PLAYBOOK,
            message='Add default provisioning playbook',
            branch=branch,
        )


_SAFE_EXTRA_PATH = re.compile(r'^provisioning/[A-Za-z0-9][A-Za-z0-9_./-]*$')


def _commit_extra_files(
    provider: GitHubProvider,
    branch: str,
    extra_files: list[dict[str, str]],
) -> None:
    """Commit extra files (provisioning playbooks etc.) at the branch root."""
    for entry in extra_files:
        raw_path = entry['path'].lstrip('/')
        normalized = posixpath.normpath(raw_path)
        if (
            not _SAFE_EXTRA_PATH.fullmatch(normalized)
            or any(part.startswith('.') for part in normalized.split('/'))
        ):
            raise exceptions.ValidationError(
                f'Extra files must be under provisioning/ with no dotfile components. '
                f'Got: {raw_path!r}'
            )
        provider.create_or_update_file(
            path=normalized,
            content=entry['content'],
            message=f'Update {normalized}',
            branch=branch,
        )


def _delete_branch_quietly(provider, branch: str, repo_url: str) -> None:
    """Remove a branch left without a Definition row, logging instead of raising on failure."""
    try:
        provider.delete_branch(branch)
    except Exception:  # pylint: disable=broad-exception-caught
        LOG.error('orphan_branch_cleanup_failed', branch=branch, repo=repo_url, exc_info=True)


def create_managed_definition(
    *,
    name: str,
    topology_yaml: str,
    org_id: str | None,
    created_by: User | None,
    extra_files: list[dict[str, str]] | None = None,
) -> Definition:
    """Validate topology YAML, commit to managed repo on a per-definition branch, create Definition record.

    ``org_id`` None creates a shared catalogue definition.
    """
    top_def = _validate_topology_yaml(topology_yaml)

    if top_def.name != name:
        raise exceptions.ValidationError(
            f'Topology name in YAML ("{top_def.name}") must match '
            f'the requested name ("{name}").'
        )

    repo_url = _get_managed_repo_url()
    branch = managed_branch_name(org_id, name)

    existing = Definition.objects.filter(
        url=repo_url, rev=branch, name=name, **Definition.owner_fields(org_id),
    ).first()
    if existing and existing.created_by is not None and existing.created_by != created_by:
        raise exceptions.ValidationError(
            f'Topology "{top_def.name}" already exists in {_owner_label(org_id)} '
            f'and belongs to another user.'
        )

    provider = _get_provider(repo_url)

    is_new_branch = not existing
    try:
        provider.create_branch(branch)
    except exceptions.GitError:
        LOG.error('managed_definition_branch_create_failed', branch=branch, exc_info=True)
        raise

    has_playbook_in_extras = extra_files and any(
        posixpath.normpath(f['path'].lstrip('/')) == 'provisioning/playbook.yml'
        for f in extra_files
    )

    try:
        commit_sha = provider.create_or_update_file(
            path=TOPOLOGY_FILENAME,
            content=topology_yaml,
            message=f'{"Update" if existing else "Create"} topology {name} for {_owner_label(org_id)}',
            branch=branch,
        )
        if extra_files:
            _commit_extra_files(provider, branch, extra_files)
        if not has_playbook_in_extras:
            _ensure_provisioning_playbook(provider, branch)
    except Exception:
        if is_new_branch:
            _delete_branch_quietly(provider, branch, repo_url)
        raise

    if existing:
        definition = existing
    else:
        try:
            definition = Definition.objects.create(
                url=repo_url,
                rev=branch,
                name=name,
                created_by=created_by,
                **Definition.owner_fields(org_id),
            )
        except Exception:
            _delete_branch_quietly(provider, branch, repo_url)
            raise

    _invalidate_topology_cache(definition)
    LOG.info(
        'managed_definition_updated' if existing else 'managed_definition_created',
        definition_id=definition.id,
        org_id=org_id,
        name=name,
        branch=branch,
        commit_sha=commit_sha,
    )
    return definition


def get_managed_topology_yaml(definition: Definition) -> str:
    """Read the raw YAML from the repo for a managed definition."""
    provider = _get_provider()
    branch = _assert_valid_managed_rev(definition)
    try:
        return provider.get_file(TOPOLOGY_FILENAME, branch)
    except exceptions.GitError as exc:
        raise exceptions.GitError(
            f'Failed to read managed topology for {definition.name!r}'
        ) from exc


def get_managed_definition(definition: Definition) -> 'TopologyDefinition':
    """Parse and validate a managed topology, returning a TopologyDefinition."""
    yaml_content = get_managed_topology_yaml(definition)
    top_def = load_definition(io.StringIO(yaml_content))
    validate_topology_definition(top_def)
    return top_def


def _assert_valid_managed_rev(definition: Definition) -> str:
    """Verify definition.rev is the expected branch name. Returns the branch."""
    expected = managed_branch_name(definition.organization, definition.name)
    if definition.rev != expected:
        raise exceptions.ValidationError(
            f'Definition {definition.id} has rev={definition.rev!r} but expected '
            f'managed branch {expected!r}. Refusing git operation.'
        )
    return expected


def delete_managed_definition(definition: Definition) -> None:
    """Remove the git branch for a managed definition, if applicable."""
    if not is_managed_definition(definition):
        return
    branch = _assert_valid_managed_rev(definition)
    try:
        provider = _get_provider()
        provider.delete_branch(branch)
    except exceptions.GitError:
        LOG.warning(
            'managed_definition_git_cleanup_failed',
            definition_id=definition.id,
            org_id=definition.organization,
            branch=branch,
            exc_info=True,
        )


def update_managed_topology_yaml(
    definition: Definition,
    topology_yaml: str,
    *,
    extra_files: list[dict[str, str]] | None = None,
) -> Definition:
    """Validate, commit update to the definition's branch, and return the refreshed Definition."""
    top_def = _validate_topology_yaml(topology_yaml)

    if top_def.name != definition.name:
        raise exceptions.ValidationError(
            f'Topology name in YAML ("{top_def.name}") must match '
            f'the existing definition name ("{definition.name}").'
        )

    provider = _get_provider()
    branch = _assert_valid_managed_rev(definition)
    commit_sha = provider.create_or_update_file(
        path=TOPOLOGY_FILENAME,
        content=topology_yaml,
        message=f'Update topology {definition.name} for {_owner_label(definition.organization)}',
        branch=branch,
    )
    if extra_files:
        _commit_extra_files(provider, branch, extra_files)
    has_playbook_in_extras = extra_files and any(
        posixpath.normpath(f['path'].lstrip('/')) == 'provisioning/playbook.yml'
        for f in extra_files
    )
    if not has_playbook_in_extras:
        _ensure_provisioning_playbook(provider, branch)
    _invalidate_topology_cache(definition)
    LOG.info(
        'managed_definition_updated',
        definition_id=definition.id,
        org_id=definition.organization,
        branch=branch,
        commit_sha=commit_sha,
    )
    return definition


def copy_definition(
    source: Definition,
    *,
    org_id: str,
    created_by: User | None,
) -> Definition:
    """Copy a definition into an organization as an independent, editable definition.

    * Managed definitions get their own branch ``{org_id}/{name}``, created from the
      source branch, so later changes to either side do not affect the other.
    * Definitions from an external repository are references to that repository: the
      copy points at the same url and rev, so it is owned by the organization (and can
      be run there) but its content still comes from the external repository.

    The copy keeps the source name and records ``copied_from``.
    """
    # A managed definition's url is the managed repo, so ``source.url`` is the copy's url
    # in both cases.
    if Definition.objects.filter(url=source.url, organization=org_id, name=source.name).exists():
        raise exceptions.ValidationError(
            f'A definition named "{source.name}" already exists in your organization. '
            'Delete or rename it before copying again.'
        )

    managed = is_managed_definition(source)
    rev = source.rev
    if managed:
        source_branch = _assert_valid_managed_rev(source)
        rev = managed_branch_name(org_id, source.name)
        provider = _get_provider(source.url)
        # No Definition row uses this branch (checked above), so an existing branch is an
        # orphan left by a failed cleanup. Remove it so the copy starts from the source.
        provider.delete_branch(rev)
        provider.create_branch(rev, source=source_branch)

    try:
        definition = Definition.objects.create(
            name=source.name,
            url=source.url,
            rev=rev,
            created_by=created_by,
            copied_from=source,
            **Definition.owner_fields(org_id),
        )
    except Exception:
        if managed:
            _delete_branch_quietly(provider, rev, source.url)
        raise

    if managed:
        _invalidate_topology_cache(definition)
    LOG.info('definition_copied', kind='managed' if managed else 'external',
             source_id=source.id, definition_id=definition.id, org_id=org_id, rev=rev)
    return definition

    source_branch = _assert_valid_managed_rev(source)
    branch = managed_branch_name(org_id, source.name)
    repo_url = _get_managed_repo_url()
    provider = _get_provider(repo_url)

    # No Definition row uses this branch (checked above), so an existing branch is an
    # orphan left by a failed cleanup. Remove it so the copy starts from the source.
    provider.delete_branch(branch)
    provider.create_branch(branch, source=source_branch)
    try:
        definition = Definition.objects.create(
            name=source.name,
            url=repo_url,
            rev=branch,
            organization=org_id,
            shared=False,
            created_by=created_by,
            copied_from=source,
        )
    except Exception:
        try:
            provider.delete_branch(branch)
        except Exception:
            LOG.error('orphan_branch_cleanup_failed', branch=branch, repo=repo_url, exc_info=True)
        raise

    _invalidate_topology_cache(definition)
    LOG.info('definition_copied', kind='managed', source_id=source.id,
             definition_id=definition.id, org_id=org_id, branch=branch,
             source_branch=source_branch)
    return definition
