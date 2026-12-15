"""Tests for CRCZP configuration parsing."""

import os
import re
from io import StringIO
from pathlib import Path

import pytest

from crczp.sandbox_common_lib.crczp_config import (
    OpenStackConfiguration,
    OpenStackConsoleType,
    TopologyCacheMode,
)
from crczp.sandbox_common_lib.crczp_service_config import CrczpServiceConfig
from crczp.sandbox_common_lib.exceptions import ImproperlyConfigured

TEST_CONFIG = (
    Path(__file__).parents[2] / 'sandbox_service_project' / 'tests' / 'config.yml'
).read_text(encoding='utf-8')
APP_CONFIG_KEY = 'application_configuration:\n'
OPENSTACK_BLOCK = re.compile(r'^    openstack:\n(?:(?:        .*)?\n)*', re.MULTILINE)
CONSOLE_TYPE_LINE = '        #console_type: spice-html5\n'
IDENTITY_FILE_LINE = '        IdentityFile: /tmp/id_rsa\n'


def _replace_once(text: str, old: str, new: str) -> str:
    assert text.count(old) == 1, old
    return text.replace(old, new)


def _with_app_setting(line: str, text: str = TEST_CONFIG) -> str:
    return _replace_once(text, APP_CONFIG_KEY, f'{APP_CONFIG_KEY}    {line}\n')


def _load(text: str) -> CrczpServiceConfig:
    return CrczpServiceConfig.load(StringIO(text))


class TestTopologyCacheModeCreate:
    """Tests for TopologyCacheMode.create input parsing."""

    @pytest.mark.parametrize(
        ('value', 'expected'),
        [
            ('AGGRESSIVE', TopologyCacheMode.AGGRESSIVE),
            ('FRESH', TopologyCacheMode.FRESH),
            ('FRESH_IMPORT', TopologyCacheMode.FRESH_IMPORT),
            ('fresh_import', TopologyCacheMode.FRESH_IMPORT),
            ('fresh-import', TopologyCacheMode.FRESH_IMPORT),
        ],
    )
    def test_create_valid(self, value, expected):
        """Test that valid values (case- and dash-insensitive) resolve to the right member."""
        assert TopologyCacheMode.create(value) is expected

    def test_create_invalid_raises_readable_value_error(self):
        """Test that an unknown value raises ValueError naming the value and valid options."""
        with pytest.raises(ValueError) as exc_info:
            TopologyCacheMode.create('BOGUS')
        message = str(exc_info.value)
        assert 'BOGUS' in message
        assert 'AGGRESSIVE' in message
        assert 'FRESH_IMPORT' in message


class TestOpenStackConfiguration:
    """Tests for the nested OpenStack provider config block."""

    def test_parses_nested_block(self):
        """All OpenStack settings parse from the nested map."""
        config = OpenStackConfiguration.load(
            'auth_url: http://keystone\n'
            'application_credential_id: cred-id\n'
            'application_credential_secret: cred-secret\n'
            'console_type: novnc\n'
        )
        assert config.auth_url == 'http://keystone'
        assert config.application_credential_id == 'cred-id'
        assert config.console_type is OpenStackConsoleType.NOVNC

    def test_defaults_when_unset(self):
        """Omitted settings fall back to their defaults (console spice-html5)."""
        config = OpenStackConfiguration.load('auth_url: http://keystone\n')
        assert config.console_type is OpenStackConsoleType.SPICE_HTML5


class TestServiceConfigLoad:
    """Tests loading variants of the real test config through CrczpServiceConfig.load."""

    def test_test_config_loads(self):
        """The unmodified test config loads."""
        assert _load(TEST_CONFIG).app_config.openstack.auth_url == ''

    def test_legacy_openstack_keys_move_under_openstack(self):
        """ITI: flat os_* keys are moved to their openstack.* paths instead of being rejected."""
        text = OPENSTACK_BLOCK.sub('', TEST_CONFIG, count=1)
        text = _with_app_setting(
            'os_auth_url: http://keystone\n'
            '    os_application_credential_id: cred-id\n'
            '    os_application_credential_secret: cred-secret\n'
            '    os_console_type: novnc',
            text,
        )

        openstack = _load(text).app_config.openstack

        assert openstack.auth_url == 'http://keystone'
        assert openstack.application_credential_id == 'cred-id'
        assert openstack.application_credential_secret == 'cred-secret'
        assert openstack.console_type.value == 'novnc'

    def test_legacy_openstack_key_joins_an_existing_openstack_block(self):
        """ITI: a flat os_* key is added to an openstack block that lacks it."""
        text = TEST_CONFIG
        block = OPENSTACK_BLOCK.search(text).group(0)
        assert not re.search(r'^\s+console_type:', block, re.MULTILINE)
        text = _with_app_setting('os_console_type: serial', text)

        assert _load(text).app_config.openstack.console_type.value == 'serial'

    def test_missing_openstack_block_gets_fresh_defaults_per_load(self):
        """Without an openstack block every load gets its own default OpenStackConfiguration."""
        text = OPENSTACK_BLOCK.sub('', TEST_CONFIG, count=1)
        assert 'openstack:' not in text
        text = _with_app_setting('aws:\n        region: eu-central-1', text)

        first = _load(text).app_config
        second = _load(text).app_config

        assert first.aws is not None
        assert first.aws.region == 'eu-central-1'
        assert first.openstack is not second.openstack
        assert first.openstack.console_type is OpenStackConsoleType.SPICE_HTML5
        assert second.openstack.console_type is OpenStackConsoleType.SPICE_HTML5

    @pytest.mark.parametrize('value', ['spice', ''])
    def test_invalid_console_type_lists_valid_values(self, value):
        """An unknown or empty console_type is a positioned ImproperlyConfigured."""
        text = _replace_once(TEST_CONFIG, CONSOLE_TYPE_LINE, f'        console_type: {value}\n')
        with pytest.raises(
            ImproperlyConfigured,
            match=r'(?s)Expected one of: novnc, xvpvnc, spice-html5, rdp-html5, serial, '
            r'webmks\..*start:',
        ):
            _load(text)

    @pytest.mark.parametrize('value', ['bogus', ''])
    def test_invalid_topology_cache_mode_lists_valid_values(self, value):
        """An unknown or empty topology_cache_mode is a positioned ImproperlyConfigured."""
        with pytest.raises(
            ImproperlyConfigured,
            match=r'(?s)Expected one of: AGGRESSIVE, FRESH, FRESH_IMPORT\..*start:',
        ):
            _load(_with_app_setting(f'topology_cache_mode: {value}'))

    @pytest.mark.parametrize(
        ('identity_file', 'expected'),
        [
            ('~/proxy-key', os.path.join(os.path.expanduser('~'), 'proxy-key')),
            ('keys/proxy-key', os.path.join(os.getcwd(), 'keys', 'proxy-key')),
        ],
    )
    def test_identity_file_made_absolute(self, identity_file, expected):
        """The ProxyJump IdentityFile is expanded and made absolute on load."""
        text = _replace_once(
            TEST_CONFIG, IDENTITY_FILE_LINE, f'        IdentityFile: {identity_file}\n'
        )
        assert _load(text).app_config.proxy_jump_to_man.IdentityFile == expected

    def test_empty_identity_file_stays_empty(self):
        """An unset IdentityFile is not turned into the working directory."""
        text = _replace_once(TEST_CONFIG, IDENTITY_FILE_LINE, '        IdentityFile: ""\n')
        assert _load(text).app_config.proxy_jump_to_man.IdentityFile == ''


class TestLostJobObserverConfiguration:
    """Tests for the lost_job_observer section."""

    def test_defaults(self):
        """Without the section, the observer has a grace of 60 seconds."""
        observer = _load(TEST_CONFIG).app_config.lost_job_observer

        assert observer.grace_seconds == 60


class TestTraineeSandboxCleanupConfiguration:
    """Tests for the trainee_sandbox_cleanup section."""

    def test_defaults(self):
        """Without the section, the cleanup keeps sandboxes for a day."""
        cleanup = _load(TEST_CONFIG).app_config.trainee_sandbox_cleanup

        assert cleanup.max_age_hours == 24

    def test_reads_the_section(self):
        """The section sets the age."""
        text = _with_app_setting('trainee_sandbox_cleanup:\n        max_age_hours: 6')

        cleanup = _load(text).app_config.trainee_sandbox_cleanup

        assert cleanup.max_age_hours == 6

    def test_rejects_an_age_below_one_hour(self):
        """An age of zero would remove sandboxes trainees just got."""
        text = _with_app_setting('trainee_sandbox_cleanup:\n        max_age_hours: 0')

        with pytest.raises(ImproperlyConfigured, match='max_age_hours'):
            _load(text)
