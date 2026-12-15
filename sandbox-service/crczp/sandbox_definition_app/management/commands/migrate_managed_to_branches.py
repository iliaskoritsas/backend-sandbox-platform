"""One-time migration: move managed definitions from sub-directories on 'main' to per-definition branches.

For each managed Definition with rev='main', this command:
1. Creates a branch named '{org}/{name}' from main.
2. Copies topology.yml and provisioning/ files from the sub-directory to the branch root.
3. Updates Definition.rev to the branch name.

Run with --dry-run first to preview changes.

Usage:
    python manage.py migrate_managed_to_branches --dry-run
    python manage.py migrate_managed_to_branches
"""

from django.conf import settings
from django.core.management.base import BaseCommand

from crczp.sandbox_common_lib import exceptions
from crczp.sandbox_definition_app.lib.definition_providers import GitHubProvider
from crczp.sandbox_definition_app.lib.managed_definitions import NOOP_PLAYBOOK
from crczp.sandbox_definition_app.models import Definition, PlatformSettings


class Command(BaseCommand):
    help = 'Migrate managed definitions from sub-directories on main to per-definition branches.'

    def add_arguments(self, parser):
        parser.add_argument(
            '--dry-run', action='store_true',
            help='Preview what would be migrated without making changes.',
        )

    def handle(self, *args, **options):
        dry_run = options['dry_run']
        managed_url = PlatformSettings.load().managed_repo_url
        if not managed_url:
            self.stderr.write('No managed_repo_url configured. Nothing to migrate.')
            return

        definitions = Definition.objects.filter(url=managed_url, rev='main')
        if not definitions.exists():
            self.stdout.write('No managed definitions with rev=main found. Nothing to migrate.')
            return

        self.stdout.write(f'Found {definitions.count()} definition(s) to migrate.')
        if dry_run:
            for defn in definitions:
                branch = f'{defn.organization}/{defn.name}'
                self.stdout.write(f'  [DRY RUN] Would migrate: {defn.name} (org={defn.organization}) -> branch {branch}')
            return

        provider = GitHubProvider(managed_url, settings.CRCZP_CONFIG)
        migrated = 0
        failed = 0

        for defn in definitions:
            branch = f'{defn.organization}/{defn.name}'
            old_topo_path = f'{defn.organization}/{defn.name}/topology.yml'
            old_prov_path = f'{defn.organization}/{defn.name}/provisioning/playbook.yml'
            self.stdout.write(f'Migrating {defn.name} (org={defn.organization}) -> branch {branch} ...')

            try:
                provider.create_branch(branch, source='main')

                try:
                    topo_content = provider.get_file(old_topo_path, 'main')
                    provider.create_or_update_file(
                        path='topology.yml',
                        content=topo_content,
                        message=f'Migrate topology.yml for {defn.name} from sub-directory to branch root',
                        branch=branch,
                    )
                except exceptions.GitError as exc:
                    self.stderr.write(f'  WARNING: Could not copy topology.yml: {exc}')

                try:
                    prov_content = provider.get_file(old_prov_path, 'main')
                    provider.create_or_update_file(
                        path='provisioning/playbook.yml',
                        content=prov_content,
                        message=f'Migrate provisioning/playbook.yml for {defn.name} from sub-directory to branch root',
                        branch=branch,
                    )
                except exceptions.GitError:
                    provider.create_or_update_file(
                        path='provisioning/playbook.yml',
                        content=NOOP_PLAYBOOK,
                        message=f'Add default provisioning playbook for {defn.name}',
                        branch=branch,
                    )

                defn.rev = branch
                defn.save(update_fields=['rev'])
                self.stdout.write(self.style.SUCCESS(f'  OK: {defn.name} migrated to branch {branch}'))
                migrated += 1

            except Exception as exc:
                self.stderr.write(self.style.ERROR(f'  FAILED: {defn.name} — {exc}'))
                failed += 1

        self.stdout.write(f'\nDone. Migrated: {migrated}, Failed: {failed}')
        if failed:
            self.stderr.write('Some migrations failed. The old sub-directories on main are untouched.')
