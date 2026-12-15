"""
Module containing CyberRangeCZ Platform Terraform client manager.
"""

import json
import os
import re
import shutil
import subprocess  # noqa: S404  # tofu runs with argument lists, never through a shell
import tempfile
from collections.abc import Iterator
from typing import IO, Any

from crczp.cloud_commons import (
    CrczpCloudClientBase,
    CrczpException,
    Image,
    StackNameScheme,
    StackNotFound,
    StackNotReady,
    TopologyInstance,
    TransformationConfiguration,
)
from crczp.terraform_driver.terraform_backend import (
    TERRAFORM_STATE_FILE_NAME,
    CrczpTerraformBackend,
)
from crczp.terraform_driver.terraform_client_elements import (
    CrczpTerraformBackendType,
    TerraformInstance,
)
from crczp.terraform_driver.terraform_exc_handlers import (
    command_error_handler,
    find_state_lock_id,
)
from crczp.terraform_driver.terraform_exceptions import (
    TerraformInitFailed,
    TerraformStateLocked,
    TerraformUnlockFailed,
    TerraformWorkspaceFailed,
)

# The service's own stack directory inside its container, not a shared temp file.
STACKS_DIR = '/var/tmp/crczp/terraform-stacks/'  # noqa: S108
TEMPLATE_FILE_NAME = 'deploy.tf'
TERRAFORM_BACKEND_FILE_NAME = 'backend.tf'
TERRAFORM_PROVIDER_FILE_NAME = 'provider.tf'
TERRAFORM_WORKSPACE_PATH = 'terraform.tfstate.d/{}/' + TERRAFORM_STATE_FILE_NAME
TERRAFORM_LOCAL_WORKSPACES_DIR = 'terraform.tfstate.d'
LOCK_ID_PATTERN = re.compile(r'\w[\w.-]*')
TERRAFORM_DEFAULT_WORKSPACE = 'default'
TERRAFORM_RETRY_NEW_WORKSPACE_COMMAND = 5
INSTANCE_RESOURCE_TYPES = ('openstack_compute_instance_v2', 'aws_instance')
PORT_RESOURCE_TYPES = ('openstack_networking_port_v2', 'aws_network_interface')


class CrczpTerraformClientManager:  # pylint: disable=too-many-public-methods
    """
    Manager class for CrczpTerraformClient
    """

    def __init__(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        stacks_dir: str | None,
        cloud_client: CrczpCloudClientBase,
        trc: TransformationConfiguration,
        template_file_name: str | None,
        terraform_backend: CrczpTerraformBackend,
    ):
        self.cloud_client = cloud_client
        self.stacks_dir = stacks_dir if stacks_dir else STACKS_DIR
        self.template_file_name = template_file_name if template_file_name else TEMPLATE_FILE_NAME
        self.trc = trc
        self.create_directories(self.stacks_dir)
        self.terraform_backend = terraform_backend

    @staticmethod
    def _execute_command(
        command: list[str],
        cwd: str,
        stdout: IO[Any] | int | None = None,
        stderr: IO[Any] | int | None = None,
    ) -> subprocess.Popen[str]:
        """
        Execute command in cwd and return subprocess.Popen object.

        :param command: Command to execute
        :param cwd: Working directory
        :param stdout: Redirect stdout to file
        :param stderr: Redirect stderr to file
        :return: subprocess.Popen object
        """
        full_command = command if '-no-color' in command else command + ['-no-color']
        # An argument list without a shell, so no value can inject a command.
        return subprocess.Popen(  # noqa: S603
            full_command, cwd=cwd, stdout=stdout, stderr=stderr, text=True, errors='replace'
        )

    def _create_terraform_backend_file(self, stack_dir: str) -> None:
        """
        Create backend.tf file containing configuration for Terraform backend.

        :param stack_dir: The path to the stack directory
        :return: None
        """
        template = self.terraform_backend.template

        self.create_file(os.path.join(stack_dir, TERRAFORM_BACKEND_FILE_NAME), template)

    def _create_terraform_provider(self, stack_dir: str) -> None:
        """
        Create file with Terraform provider configuration.
        :param stack_dir: The path to the stack directory
        :return: None
        """
        provider = self.cloud_client.get_terraform_provider()

        self.create_file(os.path.join(stack_dir, TERRAFORM_PROVIDER_FILE_NAME), provider)

    def _initialize_stack_dir(self, stack_name: str, terraform_template: str | None = None) -> None:
        """

        :param stack_name: The name of Terraform stack.
        :param terraform_template: Terraform template specifying resources of the stack.
        :return: None
        :raise CrczpException: If should_raise is True and Terraform command fails.
        """
        stack_dir = self.get_stack_dir(stack_name)
        self.create_directories(stack_dir)
        self._create_terraform_backend_file(stack_dir)
        self._create_terraform_provider(stack_dir)

        if terraform_template:
            self.create_file(os.path.join(stack_dir, self.template_file_name), terraform_template)

        self.init_terraform(stack_dir, stack_name)

    def _pull_terraform_state(self, stack_name: str) -> None:
        """
        Pull Terraform state from remote backend.

        :param stack_name: The name of Terraform stack.
        :return: None
        """
        self._initialize_stack_dir(stack_name)
        stack_dir = self.get_stack_dir(stack_name)
        try:
            self._switch_terraform_workspace(stack_name, stack_dir)
        except TerraformWorkspaceFailed as exc:
            raise CrczpException('Failed to switch Terraform workspace') from exc

        terraform_state_file_path = os.path.join(stack_dir, TERRAFORM_STATE_FILE_NAME)
        command = ['tofu', 'state', 'pull']
        with open(terraform_state_file_path, 'w', encoding='utf-8') as terraform_state_file:
            process = self._execute_command(
                command, cwd=stack_dir, stdout=terraform_state_file, stderr=subprocess.PIPE
            )
            _, stderr, return_code = self.wait_for_process(process)
            if return_code:
                command_error_handler(
                    CrczpException,
                    'Failed to pull Terraform state',
                    command=' '.join(command),
                    stack_name=stack_name,
                    stderr=stderr,
                )

    def _switch_terraform_workspace(self, workspace: str, stack_dir: str) -> None:
        """
        Switch Terraform workspace.

        :param workspace: The name of the workspace.
        :param stack_dir: The path to the stack directory
        :return: None
        """
        command = ['tofu', 'workspace', 'select', workspace]
        process = self._execute_command(
            command, cwd=stack_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        _, stderr, return_code = self.wait_for_process(process)
        if return_code:
            command_error_handler(
                TerraformWorkspaceFailed,
                'Failed to switch Terraform workspace',
                command=' '.join(command),
                workspace=workspace,
                stderr=stderr,
            )

    @staticmethod
    def create_directories(dir_path: str) -> None:
        """
        Create directory and all subdirectories defined in path.

        :param dir_path: Directory path
        :return: None
        """
        os.makedirs(dir_path, exist_ok=True)

    @staticmethod
    def create_file(file_path: str, content: str) -> None:
        """
        Create file and write content to it.

        :param file_path: Path to the file
        :param content: The content of the file
        :return: None
        """
        with open(file_path, 'w', encoding='utf-8') as file:
            file.write(content)
            file.flush()

    @staticmethod
    def remove_directory(dir_path: str) -> None:
        """
        Remove directory.

        :param dir_path: Directory path
        :return: None
        :raise StackNotFound: Terraform stack directory not found
        """
        try:
            shutil.rmtree(dir_path)
        except FileNotFoundError as exc:
            raise StackNotFound(exc) from exc

    @staticmethod
    def wait_for_process(
        process: subprocess.Popen[str], timeout: float | None = None
    ) -> tuple[str, str, int]:
        """
        Wait for process to finish and return stdout, stderr and return code.
        :param process: The process to wait for
        :param timeout: The timeout in seconds
        :return: Tuple of stdout, stderr and return code
        """
        stdout, stderr = process.communicate(timeout=timeout)
        return_code = process.returncode
        if process.stdout:
            process.stdout.close()
        if process.stderr:
            process.stderr.close()
        if process.stdin:
            process.stdin.close()

        return stdout, stderr or '', return_code

    @staticmethod
    def get_process_output(process: subprocess.Popen[str]) -> Iterator[str]:
        """
        Get the standard output of process.

        :param process: The process creating output
        :return: Standard output of process line by line
        """
        assert process.stdout is not None
        yield from iter(process.stdout.readline, '')

    def get_stack_dir(self, stack_name: str) -> str:
        """
        Get Terraform stack directory.

        :param stack_name: The name of Terraform stack
        :return: Path to the stack directory
        """
        return os.path.join(self.stacks_dir, stack_name)

    def init_terraform(self, stack_dir: str, stack_name: str) -> None:
        """
        Initialize Terraform properties in stack directory.

        :param stack_dir: Path to the stack directory
        :param stack_name: The name of Terraform stack
        :return: None
        :raise TerraformInitFailed: The 'terraform init' command fails.
        :raise TerraformWorkspaceFailed: Could not create new workspace.
        """
        command = ['tofu', 'init']
        process = self._execute_command(
            command, cwd=stack_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        _, stderr, return_code = self.wait_for_process(process)
        if return_code:
            command_error_handler(
                TerraformInitFailed,
                'Failed to initialize Terraform',
                command=' '.join(command),
                stack_name=stack_name,
                stderr=stderr,
            )

    def create_terraform_workspace(
        self, stack_dir: str, stack_name: str, should_raise: bool = True
    ) -> None:
        """
        Create new Terraform workspace.

        :param stack_dir: Path to the stack directory
        :param stack_name: The name of Terraform stack
        :param should_raise: Raise exception if workspace creation fails
        :return: None
        :raise TerraformWorkspaceFailed: Could not create new workspace.
        """
        retry_count = 1
        stderr = ''
        command = ['tofu', 'workspace', 'new', stack_name]
        while retry_count <= TERRAFORM_RETRY_NEW_WORKSPACE_COMMAND:
            process = self._execute_command(
                command, cwd=stack_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            _, stderr, return_code = self.wait_for_process(process)
            if not (return_code and should_raise) or ('already exists' in stderr):
                break
            retry_count += 1
        if retry_count > TERRAFORM_RETRY_NEW_WORKSPACE_COMMAND:
            command_error_handler(
                TerraformWorkspaceFailed,
                'Failed to create new workspace: command retry limit exceeded',
                command=' '.join(command),
                stack_name=stack_name,
                stderr=stderr,
            )

    def create_terraform_template(
        self, topology_instance: TopologyInstance, *args: Any, **kwargs: Any
    ) -> str:
        """
        Create Terraform template.

        :param topology_instance: The TopologyDefinition from which the template is created
        :param args, kwargs: Can contain other attributes required for rendering of template
        :return: Rendered Terraform template
        :raise CrczpException: Invalid template of attributes.
        """
        return self.cloud_client.create_terraform_template(topology_instance, *args, **kwargs)

    def create_stack(  # pylint: disable=too-many-arguments,too-many-positional-arguments
        self,
        topology_instance: TopologyInstance,
        dry_run: bool,
        stack_name: str,
        key_pair_name_ssh: str,
        key_pair_name_cert: str,
        *args: Any,
        **kwargs: Any,
    ) -> subprocess.Popen[str]:
        """
        Create Terraform stack on the cloud.

        :param topology_instance: TopologyInstance from which is the stack created
        :param dry_run: Create only Terraform plan without allocation
        :param stack_name: The name of the stack
        :param key_pair_name_ssh: Name of the SSH key pair
        :param key_pair_name_cert: Name of the certificate key pair
        :param args, kwargs: Can contain other attributes required for rendering of template
        :return: The process that is executing the creation
        :raise CrczpException: Stack creation has failed
        """
        terraform_template = self.create_terraform_template(
            topology_instance,
            *args,
            key_pair_name_ssh=key_pair_name_ssh,
            key_pair_name_cert=key_pair_name_cert,
            resource_prefix=stack_name,
            **kwargs,
        )
        stack_dir = self.get_stack_dir(stack_name)
        self._initialize_stack_dir(stack_name, terraform_template)
        self.create_terraform_workspace(stack_dir, stack_name)

        if dry_run:
            return self._execute_command(
                ['tofu', 'plan'], cwd=stack_dir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
            )

        return self._execute_command(
            ['tofu', 'apply', '-auto-approve', '-no-color'],
            cwd=stack_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

    def delete_stack(self, stack_name: str) -> subprocess.Popen[str] | None:
        """
        Delete Terraform stack.

        :param stack_name: Name of stack that is deleted
        :return: The process that is executing the deletion
        :raise CrczpException: Stack deletion has failed
        """
        stack_dir = self.get_stack_dir(stack_name)
        try:
            self._initialize_stack_dir(stack_name)
            self._switch_terraform_workspace(stack_name, stack_dir)
        except (TerraformInitFailed, TerraformWorkspaceFailed):
            return None
        return self._execute_command(
            ['tofu', 'destroy', '-auto-approve', '-no-color'],
            cwd=stack_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )

    def wait_for_destroy(
        self, process: subprocess.Popen[str], timeout: float | None = None
    ) -> tuple[str, str, int]:
        """
        Wait for a destroy process to finish and report a state lock that blocked it.

        :param process: The process executing the destroy
        :param timeout: The timeout in seconds
        :return: Tuple of stdout, stderr and return code
        :raise TerraformStateLocked: The destroy failed on a held state lock
        :raise CrczpException: The destroy outlived the timeout; its process has been killed
        """
        try:
            stdout, stderr, return_code = self.wait_for_process(process, timeout)
        except subprocess.TimeoutExpired as exc:
            process.kill()
            process.communicate()
            raise CrczpException(f'Destroy did not finish within {timeout} seconds') from exc
        if return_code:
            lock_id = find_state_lock_id(f'{stdout or ""}\n{stderr}')
            if lock_id:
                raise TerraformStateLocked(lock_id)
        return stdout, stderr, return_code

    def force_unlock_stack(self, stack_name: str, lock_id: str) -> None:
        """
        Release the state lock of a stack. Only safe once nothing holds the lock any more.

        :param stack_name: Name of the stack whose workspace is locked
        :param lock_id: The id of the lock, as reported by the blocked command
        :return: None
        :raise ValueError: The lock id is not a plain identifier
        :raise TerraformUnlockFailed: The unlock command fails
        :raise TerraformInitFailed: The stack directory cannot be initialized
        :raise TerraformWorkspaceFailed: The stack workspace cannot be selected
        """
        if not LOCK_ID_PATTERN.fullmatch(lock_id):
            raise ValueError('Invalid state lock id')
        stack_dir = self.get_stack_dir(stack_name)
        self._initialize_stack_dir(stack_name)
        self._switch_terraform_workspace(stack_name, stack_dir)
        command = ['tofu', 'force-unlock', '-force', '-no-color', lock_id]
        process = self._execute_command(
            command, cwd=stack_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        _, stderr, return_code = self.wait_for_process(process)
        if return_code:
            command_error_handler(
                TerraformUnlockFailed,
                'Failed to unlock Terraform state',
                command=' '.join(command),
                stack_name=stack_name,
                stderr=stderr,
            )

    def delete_stack_directory(self, stack_name: str) -> None:
        """
        Delete the stack directory.

        :param stack_name: Name of stack
        :return: None
        :raise CrczpException: Stack directory is not found
        """
        stack_dir = self.get_stack_dir(stack_name)
        self.remove_directory(stack_dir)

    def delete_terraform_workspace(self, stack_name: str, *, force: bool = False) -> None:
        """
        Delete Terraform workspace.

        :param stack_name: Name of stack
        :param force: Delete the workspace even when its state still tracks resources
        :return: None
        :raise CrczpException: Terraform workspace is not found
        """
        stack_dir = self.get_stack_dir(stack_name)
        self._switch_terraform_workspace(TERRAFORM_DEFAULT_WORKSPACE, stack_dir)
        command = ['tofu', 'workspace', 'delete', *(['-force'] if force else []), stack_name]
        process = self._execute_command(
            command, cwd=stack_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        _, stderr, return_code = self.wait_for_process(process)
        if return_code:
            command_error_handler(
                TerraformWorkspaceFailed,
                'Failed to delete Terraform workspace',
                command=' '.join(command),
                stderr=stderr,
            )

    def get_image(self, image_id: str) -> Image:
        """
        Get image data from cloud.

        :param image_id: ID of image
        :return: The image data as Image object
        """
        return self.cloud_client.get_image(image_id)

    def list_stacks(self) -> list[str]:
        """
        List created Terraform stacks.

        :return: The list containing stack names
        """
        return os.listdir(self.stacks_dir)

    def list_workspaces(self, stack_names: StackNameScheme) -> list[str]:
        """
        List the workspaces of the configured backend that are named after a stack of one
        deployment.

        :param stack_names: The stack names of the deployment
        :return: The list containing workspace names
        :raise TerraformInitFailed: The backend cannot be initialized
        :raise CrczpException: The workspace listing fails
        """
        return stack_names.select_stack_names(self._list_backend_workspaces(), 'the workspaces')

    def _list_backend_workspaces(self) -> list[str]:
        """
        List every workspace of the configured backend, the default workspace excluded.

        :return: The list containing workspace names
        :raise TerraformInitFailed: The backend cannot be initialized
        :raise CrczpException: The workspace listing fails
        """
        if self.terraform_backend.backend_type == CrczpTerraformBackendType.LOCAL:
            return self._list_local_workspaces()
        with tempfile.TemporaryDirectory() as scratch_dir:
            self._create_terraform_backend_file(scratch_dir)
            self.init_terraform(scratch_dir, 'workspace listing')
            command = ['tofu', 'workspace', 'list', '-no-color']
            process = self._execute_command(
                command, cwd=scratch_dir, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )
            stdout, stderr, return_code = self.wait_for_process(process)
        if return_code:
            command_error_handler(
                CrczpException,
                'Failed to list Terraform workspaces',
                command=' '.join(command),
                stderr=stderr,
            )
        names = (line.strip().removeprefix('*').strip() for line in stdout.splitlines())
        return [name for name in names if name and name != TERRAFORM_DEFAULT_WORKSPACE]

    def _list_local_workspaces(self) -> list[str]:
        """
        List the workspaces kept in the stack directories of the local backend.

        :return: The list containing workspace names
        """
        workspaces: list[str] = []
        for stack_name in self.list_stacks():
            workspaces_dir = os.path.join(
                self.get_stack_dir(stack_name), TERRAFORM_LOCAL_WORKSPACES_DIR
            )
            if os.path.isdir(workspaces_dir):
                workspaces.extend(os.listdir(workspaces_dir))
        return sorted(workspaces)

    def list_stack_resources(self, stack_name: str) -> list[dict[str, Any]]:
        """
        List stack resources and its attributes.

        :param stack_name: The name of stack
        :return: The list of dictionaries containing resources
        :raise StackNotReady: if the stack has no state, as nothing was created yet
        """
        self._pull_terraform_state(stack_name)
        stack_dir = self.get_stack_dir(stack_name)
        with open(os.path.join(stack_dir, TERRAFORM_STATE_FILE_NAME), encoding='utf-8') as file:
            state = file.read()
        # `tofu state pull` prints nothing for a workspace without a state.
        if not state.strip():
            raise StackNotReady(f'Stack {stack_name} has no resources yet.')
        return [res for res in json.loads(state)['resources'] if res['mode'] == 'managed']

    def get_resource_dict(self, stack_name: str) -> dict[str, Any]:
        """
        Get dictionary of instance resources. The keys are resource names and values are instances.
        Other resource types are skipped as they may share a name with a node.

        :param stack_name: The name of stack
        :return: Dictionary of resources
        """
        list_of_resources = self.list_stack_resources(stack_name)
        return {
            res['name']: res['instances']
            for res in list_of_resources
            if res['type'] in INSTANCE_RESOURCE_TYPES
        }

    def get_resource_id(self, stack_name: str, node_name: str) -> str:
        """
        Get ID of stack's resource.

        :param stack_name: The name of stack
        :param node_name: The name of node
        :return: The ID of resource
        """
        resource_dict = self.get_resource_dict(stack_name)
        resource_id = resource_dict[f'{stack_name}-{node_name}'][0]['attributes']['id']
        return resource_id

    def get_node(self, stack_name: str, node_name: str) -> TerraformInstance:
        """
        Get data about node.

        :param stack_name: The name of stack
        :param node_name: The name of node
        :return: TerraformInstance object
        """
        resource_dict = self.get_resource_dict(stack_name)
        resource_dict = resource_dict[f'{stack_name}-{node_name}'][0]['attributes']
        node_details = self.cloud_client.get_node_details(resource_dict)
        image_id = node_details.image_id
        if image_id == 'Attempt to boot from volume - no image supplied':
            if (
                'block_device' in resource_dict
                and len(resource_dict['block_device'])
                and 'uuid' in resource_dict['block_device'][0]
            ):
                image_id = resource_dict['block_device'][0]['uuid']
            else:
                raise CrczpException('Image id could not be retrieved from the node')

        image = self.get_image(image_id)
        status = node_details.status
        flavor = node_details.flavor
        instance = TerraformInstance(
            name=node_name,
            instance_id=resource_dict['id'],
            status=status,
            image=image,
            flavor_name=flavor,
        )

        for network in resource_dict.get('network', []):
            name = network['name']
            link = {key: value for key, value in network.items() if key != 'name'}
            instance.add_link(name, link)

        return instance

    def get_console_url(self, stack_name: str, node_name: str, console_type: str) -> str:
        """
        Get console url of a node.

        :param stack_name: The name of stack
        :param node_name: The name of node
        :param console_type: Type can be novnc, xvpvnc, spice-html5, rdp-html5, serial and webmks
        :return: Url to console
        """
        node = self.get_node(stack_name, node_name)
        if node.status != 'active':
            raise CrczpException(f'Cannot get {console_type} console from inactive machine')

        resource_id = self.get_resource_id(stack_name, node_name)
        return self.cloud_client.get_console_url(resource_id, console_type)

    def get_enriched_topology_instance(
        self, stack_name: str, topology_instance: TopologyInstance
    ) -> TopologyInstance:
        """
        Get enriched TopologyInstance.

        Enriches TopologyInstance with openstack cloud instance data like
            port IP addresses and port mac addresses.

        :param stack_name: The name of stack
        :param topology_instance: The TopologyInstance
        :return: TopologyInstance with additional properties
        :raise StackNotReady: if some of the ports have not been created
        """
        topology_instance.name = stack_name
        list_of_resources = self.list_stack_resources(stack_name)
        resources_dict = {
            res['name']: res for res in list_of_resources if res['type'] in PORT_RESOURCE_TYPES
        }

        def get_port_attributes(name: str) -> dict[str, Any]:
            port = resources_dict.get(f'{stack_name}-{name}')
            if port is None or not port['instances']:
                raise StackNotReady(f'Port {name} of stack {stack_name} has not been created.')
            return port['instances'][0]['attributes']

        man_out_port_dict = get_port_attributes(self.trc.man_out_port)
        topology_instance.ip = self.cloud_client.get_private_ip(man_out_port_dict)

        for link in topology_instance.get_links():
            port_dict = get_port_attributes(link.name)
            link.ip = self.cloud_client.get_private_ip(port_dict)
            link.mac = port_dict['mac_address']

        return topology_instance
