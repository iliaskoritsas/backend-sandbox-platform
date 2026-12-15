"""
Definition Service module for Definition management.
"""

import io
import os
import re
import time
from typing import TextIO

import structlog
import yaml
from django.conf import settings
from django.contrib.auth.models import User
from django.core.cache import caches
from generator.var_object import Variable

from crczp.cloud_commons import Image
from crczp.sandbox_ansible_app.lib.inventory import DefaultAnsibleHostsGroups
from crczp.sandbox_common_lib import exceptions, git_config, utils
from crczp.sandbox_common_lib.common_cloud import list_images
from crczp.sandbox_common_lib.crczp_config import CrczpConfiguration, GitType, TopologyCacheMode
from crczp.sandbox_definition_app import serializers
from crczp.sandbox_definition_app.lib.definition_providers import (
    DefinitionProvider,
    GitHubProvider,
    GitlabProvider,
)
from crczp.sandbox_definition_app.models import Definition, PlatformSettings
from crczp.topology_definition.image_naming import image_name_replace
from crczp.topology_definition.models import DockerContainers, Host, TopologyDefinition, Volume
from crczp.topology_definition.yaml_model import YamlModelError

LOG = structlog.get_logger()

SANDBOX_DEFINITION_FILENAME = 'topology.yml'
DOCKER_CONTAINERS_FILENAME = 'containers.yml'
DOCKERFILE_FILENAME = 'Dockerfile'
VARIABLES_FILENAME = 'variables.yml'
EBS_SNAPSHOT_ID = re.compile(r'snap-([0-9a-f]{8}|[0-9a-f]{17})')


_managed_repo_url_cache: tuple[float, str] | None = None
_MANAGED_URL_TTL = 60.0


def _get_managed_repo_url() -> str:
    global _managed_repo_url_cache
    now = time.monotonic()
    if _managed_repo_url_cache is not None and now - _managed_repo_url_cache[0] < _MANAGED_URL_TTL:
        return _managed_repo_url_cache[1]
    url = PlatformSettings.load().managed_repo_url
    _managed_repo_url_cache = (now, url)
    return url


def topology_cache_key(url: str, rev_sha: str, topo_path: str = SANDBOX_DEFINITION_FILENAME) -> str:
    """Return the topology cache key; the only place its format is defined.

    Upstream's key for the usual root topology.yml; legacy managed sub-paths get their own.
    """
    path_part = '' if topo_path == SANDBOX_DEFINITION_FILENAME else f'-{topo_path}'
    return f'definition-{url}-rev-sha-{rev_sha}{path_part}-topology-v2'


def _topology_file_path(definition: Definition | None) -> str:
    """Return the in-repo path to topology.yml for a Definition.

    Branch-based managed definitions (rev != 'main') have topology.yml at the
    repo root on their branch. Legacy managed definitions still on rev='main'
    use the old ``{org}/{name}/topology.yml`` sub-directory path. Regular
    (non-managed) definitions always use the repo root.
    """
    if definition is not None:
        managed_url = _get_managed_repo_url()
        if managed_url and definition.url == managed_url:
            if definition.rev == 'main':
                return f'{definition.organization}/{definition.name}/{SANDBOX_DEFINITION_FILENAME}'
            return SANDBOX_DEFINITION_FILENAME
    return SANDBOX_DEFINITION_FILENAME


def create_definition(
    url: str,
    created_by: User | None,
    rev: str = 'master',
    organization: str | None = 'legacy',
) -> Definition:
    """Validates and creates a new definition in database.

    :param url: URL of sandbox definition Git repository
    :param created_by: User creating sandbox definition
    :param rev: Revision of the repository
    :param organization: Organization ID from Keycloak org_id claim, or None for a
        shared catalogue definition
    :return: New definition instance
    """
    force_refresh = (
        git_config.get_git_type(url) == GitType.GITHUB
        and settings.CRCZP_CONFIG.topology_cache_mode is TopologyCacheMode.FRESH_IMPORT
    )
    top_def = get_definition(url, rev, settings.CRCZP_CONFIG, force_refresh=force_refresh)
    validate_build_requirements(top_def)
    validate_topology_definition(top_def)
    validate_docker_containers(url, rev, settings.CRCZP_CONFIG)

    client = utils.get_terraform_client()
    client.validate_topology_definition(top_def)

    serializer = serializers.DefinitionSerializerCreate(
        data={'name': top_def.name, 'url': url, 'rev': rev}
    )
    if not serializer.is_valid():
        raise exceptions.ValidationError(f'Unknown error: {serializer.errors}')
    # Uniqueness is per owner (an organization, or the shared catalogue), matching the
    # model constraints; the serializer cannot check it because the owner is not input.
    if Definition.objects.filter(
        url=url, rev=rev, name=top_def.name, **Definition.owner_fields(organization),
    ).exists():
        raise exceptions.ValidationError('Error: Definition with these parameters already exists')
    return serializer.save(
        created_by=created_by, **Definition.owner_fields(organization),
    )


def load_definition(stream: TextIO) -> TopologyDefinition:
    """Load TopologyDefinition from opened stream and make appropriate transformation.

    :param stream: The opened stream from which the TopologyDefinition will be loaded
    :raise: ValidationError if the TopologyDefinition cannot be loaded
    """
    try:
        topology_definition = TopologyDefinition.load(stream)
    except YamlModelError as ex:
        raise exceptions.ValidationError(ex) from ex

    image_naming_strategy = settings.CRCZP_CONFIG.image_naming_strategy
    if image_naming_strategy:
        topology_definition = image_name_replace(
            image_naming_strategy.pattern, image_naming_strategy.replace, topology_definition
        )

    flavor_mapping = settings.CRCZP_CONFIG.flavor_mapping
    if flavor_mapping:
        for host in topology_definition.hosts:
            if host.flavor in flavor_mapping:
                host.flavor = flavor_mapping[host.flavor]
        for router in topology_definition.routers:
            if router.flavor in flavor_mapping:
                router.flavor = flavor_mapping[router.flavor]

    return topology_definition


def load_docker_containers(stream: TextIO) -> DockerContainers:
    """Load DockerContainers from opened stream and make appropriate transformation.

    :param stream: The opened stream from which the DockerContainers will be loaded
    :raise: ValidationError if the DockerContainers cannot be loaded
    """
    try:
        containers = DockerContainers.load(stream)
    except YamlModelError as ex:
        raise exceptions.ValidationError(ex) from ex
    return containers


def get_definition(
    url: str, rev: str, config: CrczpConfiguration, *,
    force_refresh: bool = False,
    definition_obj: Definition | None = None,
) -> TopologyDefinition:
    """Get sandbox definition file content as TopologyDefinition.

    :param url: URL of sandbox definition Git repository
    :param rev: Revision of the repository
    :param config: CrczpConfiguration
    :param force_refresh: Skip the cache read and fetch fresh, still refreshing the cache entry
    :param definition_obj: Optional Definition model; when provided, managed
        definitions resolve to the correct sub-path automatically.
    :return: Topology definition
    :raise: GitError if GIT error occurs, ValidationError if definition is incorrect
    """
    topo_path = _topology_file_path(definition_obj)
    cache = caches['topology_cache']
    provider = get_def_provider(url, config)
    rev_sha = provider.get_rev_sha(rev)
    cache_key = topology_cache_key(url, rev_sha, topo_path)
    if not force_refresh:
        top_def = cache.get(cache_key, None)
        if top_def is not None:
            return top_def

    try:
        file_content = provider.get_file(topo_path, rev_sha)
    except exceptions.GitError as ex:
        raise exceptions.GitError(
            f'Failed to get sandbox definition file {topo_path}.\n' + str(ex)
        ) from ex

    top_def = load_definition(io.StringIO(file_content))
    validate_topology_definition(top_def)
    cache.set(cache_key, top_def)
    return top_def


def get_containers(url: str, rev: str, config: CrczpConfiguration) -> DockerContainers | None:
    """Get containers.yml file content as DockerContainers if the file exists, None otherwise.

    :param url: URL of sandbox definition Git repository
    :param rev: Revision of the repository
    :param config: CrczpConfiguration
    :return: DockerContainers, None if not found
    """
    try:
        provider = get_def_provider(url, config)
        containers = provider.get_file(DOCKER_CONTAINERS_FILENAME, rev)
    except exceptions.GitError:
        return None

    return load_docker_containers(io.StringIO(containers))


def get_dockerfile(url: str, rev: str, config: CrczpConfiguration, path: str) -> str:
    """Det Dockerfile from the gitlab repository as string

    :param url: URL of sandbox definition Git repository
    :param rev: Revision of the repository
    :param config: CrczpConfiguration
    :param path: Path to Dockerfile in the repository
    :return: Dockerfile as str
    :raise: GitError if GIT error occurs
    """
    provider = get_def_provider(url, config)
    return provider.get_file(os.path.join(path, DOCKERFILE_FILENAME), rev)


def get_variables(url: str, rev: str, config: CrczpConfiguration) -> list[Variable]:
    """Get APG variables file contents as an array of Variable object.

    :param url: URL of sandbox definition Git repository
    :param rev: Revision of the repository
    :param config: CrczpConfiguration
    :return: array of Variables
    :raise: GitError if GIT error occurs
    """
    try:
        provider = get_def_provider(url, config)
        variables_file = provider.get_file(VARIABLES_FILENAME, rev)
    except exceptions.GitError as ex:
        raise exceptions.GitError(
            f'Unable to retrieve {VARIABLES_FILENAME} file from repository.\n' + str(ex)
        ) from ex
    var_list = yaml.safe_load(variables_file)

    variables = []
    for var in var_list:
        v_name = var
        v_type = var_list[var]['type']
        v_min = var_list[var].get('min')
        v_max = var_list[var].get('max')
        v_length = var_list[var].get('length')
        v_prohibited = var_list[var].get('prohibited')
        if v_prohibited is None:
            v_prohibited = []
        variables.append(Variable(v_name, v_type, v_min, v_max, v_prohibited, v_length))
    return variables


def get_def_provider(url: str, config: CrczpConfiguration) -> DefinitionProvider:
    """Return correct provider according to the repository url."""
    git_type = git_config.get_git_type(url)
    if git_type == GitType.GITLAB:
        return GitlabProvider(url, config)
    if git_type == GitType.GITHUB:
        return GitHubProvider(url, config)
    raise exceptions.ImproperlyConfigured(
        f'Cannot determine provider type: {git_config.get_rest_server(url)} '
        f'Supported types: gitlab, github'
    )


def validate_build_requirements(topology_definition: TopologyDefinition) -> None:
    """
    Runs the checks that apply only where a definition, pool or stack is created.

    They depend on deployment settings and cloud state that may change after import, so running
    them on reads could make already imported definitions unreadable.

    :param topology_definition: Topology definition
    :raise: ValidationError if the definition cannot be built on this deployment
    """
    validate_network_forwarding_enabled(topology_definition)
    validate_volumes(topology_definition)


def validate_network_forwarding_enabled(topology_definition: TopologyDefinition) -> None:
    """
    Rejects a definition that declares network forwarding when the deployment does not enable it.

    :param topology_definition: Topology definition
    :raise: ValidationError if network forwarding is declared but not enabled
    """
    if (
        topology_definition.network_forwarding
        and not settings.CRCZP_CONFIG.network_forwarding_enabled
    ):
        raise exceptions.ValidationError(
            'This sandbox definition declares network_forwarding, but the feature is not enabled '
            'on this deployment (application_configuration.network_forwarding_enabled).'
        )


def _list_images_with(names: set[str]) -> list[Image]:
    """
    Return the cached image list, refetched once if any of ``names`` is missing from it, so that
    images uploaded after the list was cached are found.
    """
    images = list_images()
    if names <= {image.name for image in images}:
        return images
    return list_images(cached=False)


def validate_volumes(topology_definition: TopologyDefinition) -> None:
    """
    Validates that the images (OpenStack) or snapshots (AWS) of host volumes exist and that no
    volume is smaller than the image or snapshot it is created from.

    :param topology_definition: Topology definition
    :raise: ValidationError if a volume source is missing or larger than the volume
    """
    hosts = [(host, volumes) for host in topology_definition.hosts if (volumes := host.volumes)]
    if not hosts:
        return
    extra_images = {
        volume.image for _, volumes in hosts for volume in volumes[1:] if volume.image is not None
    }
    image_names = {host.base_box.image for host, _ in hosts}
    if not settings.AWS_PROVIDER_CONFIGURED:
        image_names |= extra_images
    min_disks = {image.name: image.min_disk or 0 for image in _list_images_with(image_names)}
    if settings.AWS_PROVIDER_CONFIGURED:
        extra_sizes = _get_snapshot_sizes(extra_images)
        extra_source = 'size of snapshot'
    else:
        extra_sizes = {image: _get_min_disk(min_disks, image) for image in extra_images}
        extra_source = 'minimum of image'

    for host, volumes in hosts:
        base_image = host.base_box.image
        _validate_volume_size(
            host,
            0,
            volumes[0],
            _get_min_disk(min_disks, base_image),
            f'minimum of image {base_image}',
        )
        for index, volume in enumerate(volumes[1:], start=1):
            if volume.image is not None:
                _validate_volume_size(
                    host, index, volume, extra_sizes[volume.image], f'{extra_source} {volume.image}'
                )


def _get_min_disk(min_disks: dict[str, int], image: str) -> int:
    if image not in min_disks:
        raise exceptions.ValidationError(f'Image {image} was not found on the terraform backend.')
    return min_disks[image]


def _get_snapshot_sizes(snapshot_ids: set[str]) -> dict[str, int]:
    """Return the sizes of the EBS snapshots, rejecting ids the platform account does not own."""
    ids = sorted(snapshot_ids)
    for snapshot in ids:
        if not EBS_SNAPSHOT_ID.fullmatch(snapshot):
            raise exceptions.ValidationError(f'Volume image {snapshot} is not an EBS snapshot id.')
    if not ids:
        return {}
    sizes = utils.get_terraform_client().get_snapshot_sizes(ids)
    for snapshot in ids:
        if snapshot not in sizes:
            raise exceptions.ValidationError(
                f'Volume image {snapshot} is not an EBS snapshot owned by the platform account.'
            )
    return sizes


def _validate_volume_size(
    host: Host, index: int, volume: Volume, minimum: int, source: str
) -> None:
    if volume.size < minimum:
        raise exceptions.ValidationError(
            f'Host {host.name}: volume {index} size {volume.size} GB is below the {minimum} GB '
            f'{source}.'
        )


def validate_topology_definition(topology_definition: TopologyDefinition) -> None:
    """
    Validates that the topology definition does not redefine the default ansible hosts groups
    and uses only flavors and images that exist on the terraform backend.

    :param topology_definition: Topology definition
    :raise: ValidationError if definition is incorrect
    """
    user_defined_hosts_groups = topology_definition.groups
    default_hosts_groups = [group.value for group in DefaultAnsibleHostsGroups.__members__.values()]

    for group in user_defined_hosts_groups:
        if group.name in default_hosts_groups:
            raise exceptions.ValidationError(
                f'Cannot redefine default CRCZP ansible hosts groups.'
                f' Colliding hosts group in topology definition:'
                f" '{group.name}'."
            )

    client = utils.get_terraform_client()
    terraform_flavors = client.get_flavors_dict()

    used_flavors = [host.flavor for host in topology_definition.hosts] + [
        router.flavor for router in topology_definition.routers
    ]

    used_images = [host.base_box.image for host in topology_definition.hosts] + [
        router.base_box.image for router in topology_definition.routers
    ]
    terraform_images = {image.name for image in _list_images_with(set(used_images))}

    for flavor in used_flavors:
        if flavor not in terraform_flavors:
            raise exceptions.ValidationError(
                f'Flavor {flavor} was not found on the terraform backend.'
            )

    for image in used_images:
        if image not in terraform_images:
            raise exceptions.ValidationError(
                f'Image {image} was not found on the terraform backend.'
            )


def validate_docker_containers(url: str, rev: str, config: CrczpConfiguration) -> None:
    """
    Validates docker containers in relation to themselves and the topology definition (ensures that
    container_mappings contains existing containers and hosts) and that each container has either
    an image or dockerfile path

    :param url: URL of sandbox definition Git repository
    :param rev: Revision of the repository
    :param config: CrczpConfiguration
    :raise: GitError if GIT error occurs, Validation error if containers are misconfigured
    """
    topology_definition = get_definition(url, rev, config)
    containers = get_containers(url, rev, config)
    if not containers:
        return
    for container in containers.containers:
        if (not container.image and not container.dockerfile) or (
            container.image and container.dockerfile
        ):
            raise exceptions.ValidationError(
                f'Container {container.name} must have either image or dockerfile specified.'
            )
        if container.dockerfile:
            try:
                get_dockerfile(url, rev, config, container.dockerfile)
            except exceptions.GitError as ex:
                raise exceptions.ValidationError(
                    f'Container {container.name} contains invalid Dockerfile path. Error: {ex}'
                ) from ex
        # Note: image existence check not yet implemented
        # client = utils.get_terraform_client()
        # images = client.list_images()
    topdef_host_names = [host.name for host in topology_definition.hosts]
    unmanaged_host_names = {host.name for host in topology_definition.hosts if not host.managed}
    container_names = [container.name for container in containers.containers]

    for container_mapping in containers.container_mappings:
        if container_mapping.container not in container_names:
            raise exceptions.ValidationError(
                f'Invalid docker container mappings in containers.yml.'
                f' Container {container_mapping.container} is not'
                f' defined in containers section.'
            )
        if container_mapping.host not in topdef_host_names:
            raise exceptions.ValidationError(
                f'Invalid docker container mappings in containers.yml.'
                f' Host {container_mapping.host} does not exist.'
            )
        if container_mapping.host in unmanaged_host_names:
            raise exceptions.ValidationError(
                f'Host "{container_mapping.host}" is managed: false,'
                f' so stage one never installs docker on it.'
            )
