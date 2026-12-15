"""Git provider implementations for accessing sandbox definition files."""

import base64
from abc import ABC, abstractmethod
from typing import Any, override
from urllib.parse import ParseResult, urlparse

import gitlab
import requests
import structlog
from github import Auth, Github, GithubException, UnknownObjectException
from github.Branch import Branch
from github.Tag import Tag

from crczp.sandbox_common_lib import exceptions, git_config
from crczp.sandbox_common_lib.crczp_config import CrczpConfiguration, TopologyCacheMode

LOG = structlog.get_logger()
CRCZP_GIT_PREFIX = 'repos'


class DefinitionProvider(ABC):
    """Abstract base class for definition providers."""

    def __init__(self, url: str, config: CrczpConfiguration) -> None:
        super().__init__()
        self.git_rest_server = git_config.get_rest_server(url)
        self.git_access_token = git_config.get_git_token(self.git_rest_server, config)

    @abstractmethod
    def get_file(self, path: str, rev: str) -> str:
        """Get file from repo as a string."""

    @abstractmethod
    def get_refs(self) -> list[Any]:
        """Get a list of refs (branches + tags)."""

    @abstractmethod
    def get_rev_sha(self, rev: str) -> str:
        """Get a sha of a rev."""

    @staticmethod
    def validate_https(url: str) -> ParseResult:
        """Validate and parse an HTTPS git URL."""
        if not url.startswith('https://') or not url.endswith('.git'):
            raise exceptions.GitError(
                f'Invalid URL. Has to be a GIT URL cloned with HTTPS: expected='
                f'https://example.gitlab.com/[url path].git, actual={url}'
            )

        return urlparse(url)


class GitlabProvider(DefinitionProvider):
    """Definition provider for Gitlab API."""

    def __init__(self, url: str, config: CrczpConfiguration):
        super().__init__(url, config)
        url_parsed = self.validate_https(url)
        self.project_path = self.get_project_path(url_parsed)

        if self.git_access_token:
            self.gl = gitlab.Gitlab(
                self.git_rest_server,
                private_token=self.git_access_token,
                ssl_verify=not config.git_skip_ssl_verification,
            )
        else:
            self.gl = gitlab.Gitlab(
                self.git_rest_server, ssl_verify=not config.git_skip_ssl_verification
            )

    @override
    def get_file(self, path: str, rev: str) -> str:
        """Get file from repo as a string."""
        try:
            project = self.gl.projects.get(self.project_path)
            file = project.files.get(file_path=path, ref=rev)
            return file.decode().decode()  # One decode to get content, one from bytes to str
        except (requests.exceptions.RequestException, gitlab.exceptions.GitlabError) as ex:
            raise exceptions.GitError(ex) from ex

    def get_branches(self) -> list[Any]:
        """Return a list of branches for this repository."""
        try:
            project = self.gl.projects.get(self.project_path)
            return project.branches.list()
        except (requests.exceptions.RequestException, gitlab.exceptions.GitlabError) as ex:
            raise exceptions.GitError(ex) from ex

    def get_tags(self) -> list[Any]:
        """Return a list of tags for this repository."""
        try:
            project = self.gl.projects.get(self.project_path)
            return project.tags.list()
        except (requests.exceptions.RequestException, gitlab.exceptions.GitlabError) as ex:
            raise exceptions.GitError(ex) from ex

    @override
    def get_refs(self) -> list[Any]:
        return self.get_branches() + self.get_tags()

    @override
    def get_rev_sha(self, rev: str) -> str:
        try:
            for ref in self.get_refs():
                if ref.name == rev:
                    return ref.commit['id']
            project = self.gl.projects.get(self.project_path)
            commit = project.commits.get(rev)
            return commit.id
        except (requests.exceptions.RequestException, gitlab.exceptions.GitlabError) as ex:
            raise exceptions.GitError('Failed to get sha of the GIT rev.', ex) from ex

    @staticmethod
    def get_project_path(url_parsed: ParseResult) -> str:
        """Extract the GitLab project path from a parsed HTTPS URL."""
        project_path = url_parsed.path[:-4] if url_parsed.path[-4:] == '.git' else url_parsed.path
        path_start = project_path.index('/') + 1
        return project_path[path_start:]


class GitHubProvider(DefinitionProvider):
    """
    Sandbox definition provider compatible with GitHub.
    """

    def __init__(self, url: str, config: CrczpConfiguration) -> None:
        super().__init__(url, config)
        self.topology_cache_mode = config.topology_cache_mode
        if self.git_access_token:
            github_client = Github(auth=Auth.Token(self.git_access_token))
        else:
            github_client = Github()

        repo_name = self._get_repo_name(url)
        try:
            self.repo = github_client.get_repo(repo_name)
        except (GithubException, requests.exceptions.RequestException) as exc:
            raise exceptions.GitError(f'Cannot find the GitHub repository [url: {url}]') from exc

    def _get_repo_name(self, url: str) -> str:
        return url.removeprefix(self.git_rest_server).removesuffix('.git')

    @override
    def get_file(self, path: str, rev: str) -> str:
        """
        Get the plain text content of the file.
        """
        try:
            contents = self.repo.get_contents(path, ref=rev)
        except (
            UnknownObjectException,
            GithubException,
            requests.exceptions.RequestException,
        ) as exc:
            raise exceptions.GitError(
                f"Cannot find '{path}' in {self.repo.name} [rev: '{rev}']"
            ) from exc
        if isinstance(contents, list):
            raise exceptions.GitError(
                f"Path '{path}' is a directory in {self.repo.name} [rev: '{rev}']"
            )
        return base64.b64decode(contents.content).decode()

    @override
    def get_refs(self) -> list[Branch | Tag]:
        """Return a list of branches and tags for this repository."""
        try:
            return list(self.repo.get_branches()) + list(self.repo.get_tags())
        except (GithubException, requests.exceptions.RequestException) as exc:
            raise exceptions.GitError('Failed to get refs from GitHub repository.') from exc

    @override
    def get_rev_sha(self, rev: str) -> str:
        """
        Resolve a rev to the value used in the topology cache key.

        In FRESH mode, resolve the branch/tag/rev to its commit SHA via GitHub, so a
        moved branch yields a new cache key and pushes are picked up. In AGGRESSIVE and
        FRESH_IMPORT modes, return the rev unchanged (branch name) for a cache key that
        is stable per branch.
        """
        if self.topology_cache_mode is not TopologyCacheMode.FRESH:
            return rev
        try:
            return self.repo.get_commit(rev).sha
        except (
            UnknownObjectException,
            GithubException,
            requests.exceptions.RequestException,
        ) as exc:
            raise exceptions.GitError('Failed to get sha of the GIT rev.', exc) from exc

    def create_or_update_file(self, path: str, content: str, message: str, branch: str = 'main') -> str:
        """Commit a file to the repo. Returns the commit SHA."""
        try:
            existing = self.repo.get_contents(path, ref=branch)
            if isinstance(existing, list):
                raise exceptions.GitError(f"Path '{path}' is a directory, cannot update as file.")
            result = self.repo.update_file(path, message, content, existing.sha, branch=branch)
        except UnknownObjectException:
            result = self.repo.create_file(path, message, content, branch=branch)
        except (GithubException, requests.exceptions.RequestException) as exc:
            raise exceptions.GitError(f'Failed to write {path} to GitHub.') from exc
        return result['commit'].sha

    def delete_file(self, path: str, message: str, branch: str = 'main') -> None:
        """Delete a file from the repo."""
        try:
            existing = self.repo.get_contents(path, ref=branch)
            if isinstance(existing, list):
                raise exceptions.GitError(f"Path '{path}' is a directory, cannot delete as file.")
            self.repo.delete_file(path, message, existing.sha, branch=branch)
        except UnknownObjectException:
            LOG.warning('delete_file_not_found', path=path, branch=branch)
        except (GithubException, requests.exceptions.RequestException) as exc:
            raise exceptions.GitError(f'Failed to delete {path} from GitHub.') from exc

    def create_branch(self, branch_name: str, source: str = 'main') -> str:
        """Create a new branch from *source*. Returns the new branch's HEAD SHA.

        Idempotent: if the branch already exists, returns its current HEAD SHA
        without raising.
        """
        try:
            source_sha = self.repo.get_commit(source).sha
        except (UnknownObjectException, GithubException, requests.exceptions.RequestException) as exc:
            raise exceptions.GitError(
                f'Cannot resolve source branch {source!r} for new branch {branch_name!r}.'
            ) from exc
        try:
            self.repo.create_git_ref(f'refs/heads/{branch_name}', source_sha)
            LOG.info(
                'branch_created',
                branch=branch_name, source=source, source_sha=source_sha,
                repo=self.repo.full_name,
            )
            return source_sha
        except GithubException as exc:
            if exc.status == 422:
                existing = self.repo.get_branch(branch_name)
                LOG.info(
                    'branch_already_exists',
                    branch=branch_name, sha=existing.commit.sha,
                    repo=self.repo.full_name,
                )
                return existing.commit.sha
            raise exceptions.GitError(
                f'Failed to create branch {branch_name!r} in {self.repo.full_name}.'
            ) from exc

    def delete_branch(self, branch_name: str) -> None:
        """Delete a branch. Idempotent: does not raise if already gone."""
        try:
            ref = self.repo.get_git_ref(f'heads/{branch_name}')
            ref.delete()
            LOG.info(
                'branch_deleted',
                branch=branch_name, repo=self.repo.full_name,
            )
        except UnknownObjectException:
            LOG.warning(
                'branch_delete_not_found',
                branch=branch_name, repo=self.repo.full_name,
            )
        except (GithubException, requests.exceptions.RequestException) as exc:
            raise exceptions.GitError(
                f'Failed to delete branch {branch_name!r} from {self.repo.full_name}.'
            ) from exc
