"""Sandbox Definition App urls."""

from django.urls import path

from crczp.sandbox_definition_app import views, views_managed, views_settings

urlpatterns = [
    path(
        'settings/platform',
        views_settings.PlatformSettingsView.as_view(),
        name='platform-settings',
    ),
    path('definitions', views.DefinitionListCreateView.as_view(), name='definition-list'),
    path(
        'definitions/managed',
        views_managed.ManagedTopologyCreateView.as_view(),
        name='managed-topology-create',
    ),
    path(
        'definitions/<int:definition_id>',
        views.DefinitionDetailDeleteView.as_view(),
        name='definition-detail',
    ),
    path(
        'definitions/<int:definition_id>/copy',
        views.DefinitionCopyView.as_view(),
        name='definition-copy',
    ),
    path(
        'definitions/<int:definition_id>/refs',
        views.DefinitionRefsListView.as_view(),
        name='definition-rev-list',
    ),
    path(
        'definitions/<int:definition_id>/topology',
        views.DefinitionTopologyView.as_view(),
        name='definition-topology',
    ),
    path(
        'definitions/<int:definition_id>/local-variables',
        views.LocalSandboxVariablesView.as_view(),
        name='local-variables',
    ),
    path(
        'definitions/<int:definition_id>/variables',
        views.DefinitionVariablesView.as_view(),
        name='definition-variables',
    ),
    path(
        'definitions/<int:definition_id>/roles',
        views.DefinitionRolesView.as_view(),
        name='definition-roles',
    ),
    path(
        'definitions/<int:definition_id>/yaml',
        views_managed.ManagedTopologyYamlView.as_view(),
        name='managed-topology-yaml',
    ),
]
