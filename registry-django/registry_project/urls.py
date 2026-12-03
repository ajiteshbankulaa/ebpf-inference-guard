from django.urls import path
from agents_api import views

urlpatterns = [
    path("healthz", views.healthz),
    path("api/v1/agents", views.agents_collection),
    path("api/v1/agents/<uuid:agent_id>", views.agent_detail),
    path("api/v1/agents/<uuid:agent_id>/rotate-key", views.rotate_key),
    path("api/v1/agents/<uuid:agent_id>/revoke", views.revoke_agent),
]
