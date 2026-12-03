import hmac
import json
from django.conf import settings
from django.db import IntegrityError, transaction
from django.http import JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_GET, require_http_methods, require_POST

from agents_api.cache import write_through_agent
from agents_api.models import Agent, TIER_LIMITS, validate_ed25519_key


def _parse_json(request):
    try:
        data = json.loads(request.body or b"{}")
    except json.JSONDecodeError:
        return None, JsonResponse({"error": "invalid JSON"}, status=400)
    if not isinstance(data, dict):
        return None, JsonResponse({"error": "JSON object required"}, status=400)
    return data, None


def _authorized(request) -> bool:
    expected = settings.REGISTRY_ADMIN_TOKEN
    if not expected:
        return True
    provided = request.headers.get("X-Admin-Token", "")
    return hmac.compare_digest(provided, expected)


@require_GET
def healthz(request):
    return JsonResponse({"status": "ok"})


@require_http_methods(["GET", "POST"])
def agents_collection(request):
    if request.method == "GET":
        agents = [a.to_dict() for a in Agent.objects.order_by("created_at")[:100]]
        return JsonResponse({"agents": agents})
    if not _authorized(request):
        return JsonResponse({"error": "unauthorized"}, status=401)
    data, err = _parse_json(request)
    if err:
        return err
    name = str(data.get("name", "")).strip()
    tier = str(data.get("rate_limit_tier", "free")).strip()
    if not name or len(name) > 128 or tier not in TIER_LIMITS:
        return JsonResponse({"error": "valid name and rate_limit_tier (free|pro|enterprise) required"}, status=400)
    try:
        pubkey = validate_ed25519_key(data.get("public_key", ""))
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    try:
        with transaction.atomic():
            agent = Agent.objects.create(name=name, public_key=pubkey, rate_limit_tier=tier)
            transaction.on_commit(lambda: write_through_agent(agent))
    except IntegrityError:
        return JsonResponse({"error": "agent name already exists"}, status=409)
    return JsonResponse(agent.to_dict(), status=201)


@require_GET
def agent_detail(request, agent_id):
    agent = get_object_or_404(Agent, id=agent_id)
    write_through_agent(agent)
    return JsonResponse(agent.to_dict())


@require_POST
def rotate_key(request, agent_id):
    if not _authorized(request):
        return JsonResponse({"error": "unauthorized"}, status=401)
    data, err = _parse_json(request)
    if err:
        return err
    try:
        pubkey = validate_ed25519_key(data.get("public_key", ""))
    except ValueError as exc:
        return JsonResponse({"error": str(exc)}, status=400)
    with transaction.atomic():
        agent = get_object_or_404(Agent.objects.select_for_update(), id=agent_id)
        agent.public_key = pubkey
        agent.save(update_fields=["public_key", "updated_at"])
        transaction.on_commit(lambda: write_through_agent(agent))
    return JsonResponse(agent.to_dict())


@require_POST
def revoke_agent(request, agent_id):
    if not _authorized(request):
        return JsonResponse({"error": "unauthorized"}, status=401)
    with transaction.atomic():
        agent = get_object_or_404(Agent.objects.select_for_update(), id=agent_id)
        agent.status = "revoked"
        agent.save(update_fields=["status", "updated_at"])
        transaction.on_commit(lambda: write_through_agent(agent))
    return JsonResponse(agent.to_dict())
