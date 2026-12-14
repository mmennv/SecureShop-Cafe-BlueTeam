"""Server-side authorization policies for the shop and the Lab 7 exercise."""
from dataclasses import dataclass
from enum import Enum


class Effect(Enum):
    ALLOW = 'ALLOW'
    DENY = 'DENY'
    NOT_APPLICABLE = 'NOT_APPLICABLE'


@dataclass(frozen=True)
class Decision:
    model: str
    effect: Effect
    reason: str


def decide(model, allowed, reason):
    return Decision(model, Effect.ALLOW if allowed else Effect.DENY, reason)


def combine(decisions):
    effects = {decision.effect for decision in decisions}
    return Effect.ALLOW if Effect.ALLOW in effects and Effect.DENY not in effects else Effect.DENY


ROLE_PERMISSIONS = {
    'user': {'order.read'},
    'admin': {'shop.manage'},
    'barista': {'record.read', 'record.write', 'folder.read'},
    'manager': {'record.share', 'record.approve'},
}
ROLE_PARENT = {'admin': 'user', 'manager': 'barista'}


def permissions(role):
    result = set()
    while role in ROLE_PERMISSIONS:
        result.update(ROLE_PERMISSIONS[role])
        role = ROLE_PARENT.get(role)
    return result


@dataclass(frozen=True)
class Principal:
    id: int
    role: str
    clearance: int = 0
    department: str = ''


@dataclass(frozen=True)
class Resource:
    id: str = ''
    owner: int | None = None
    label: int = 0
    department: str = ''
    parent: str = ''
    readers: frozenset[int] = frozenset()


@dataclass(frozen=True)
class Context:
    hour: int = 0
    on_duty: bool = False
    recipient: Principal | None = None
    relationships: frozenset[tuple] = frozenset()


def dac(user, action, resource, context):
    if action in {'order.read', 'record.read'}:
        allowed = user.id == resource.owner or user.id in resource.readers
        return decide('DAC', allowed, 'Owner or explicitly granted reader')
    if action in {'record.write', 'record.share'}:
        return decide('DAC', user.id == resource.owner, 'Only the owner may edit or share')
    return Decision('DAC', Effect.NOT_APPLICABLE, 'No ownership rule for this action')


def mac(user, action, resource, context):
    if action == 'record.share':
        allowed = (context.recipient is not None and
                   min(user.clearance, context.recipient.clearance) >= resource.label)
        return decide('MAC', allowed, 'Sender and recipient must be cleared for the label')
    if action == 'record.write':
        return decide('MAC', user.clearance == resource.label, 'Read at or below clearance and never write down')
    if action in {'record.read', 'record.approve'}:
        return decide('MAC', user.clearance >= resource.label, 'Clearance must meet the label')
    return Decision('MAC', Effect.NOT_APPLICABLE, 'This resource has no security label')


def rbac(user, action, resource, context):
    allowed = action in permissions(user.role)
    if action == 'record.approve' and user.id == resource.owner:
        return decide('RBAC', False, 'The author cannot approve their own record')
    return decide('RBAC', allowed, 'The role must have permission for the action')


def abac(user, action, resource, context):
    if action in {'record.read', 'record.write'}:
        allowed = user.department == resource.department and context.on_duty and 8 <= context.hour < 22
        return decide('ABAC', allowed, 'Matching department and on-duty café hours (08:00–21:59)')
    return Decision('ABAC', Effect.NOT_APPLICABLE, 'No contextual attributes required')


def policy_decision_point(user, action, resource, context):
    allowed = {
        'shop.manage': user.role == 'admin',
        'record.share': user.role == 'manager' and context.recipient is not None and context.recipient.id != user.id,
        'record.approve': user.role == 'manager' and resource.owner != user.id,
    }
    if action in allowed:
        return decide('PBAC', allowed[action], 'Central policy for administrative, sharing, or approval actions')
    return Decision('PBAC', Effect.NOT_APPLICABLE, 'No central policy for this action')


def rebac(user, action, resource, context):
    if action == 'folder.read':
        memberships = {target for source, relation, target in context.relationships
                       if source == user.id and relation == 'member'}
        allowed = any((team, 'viewer', resource.parent) in context.relationships for team in memberships)
        return decide('ReBAC', allowed, 'User membership → café team → viewing access to the parent folder')
    return Decision('ReBAC', Effect.NOT_APPLICABLE, 'No relationship rule for this action')


def evaluate(user, action, resource=Resource(), context=Context()):
    if user is None:
        return (decide('PEP', False, 'An authenticated principal is required'),)
    policies = (dac, mac, rbac, abac, policy_decision_point, rebac)
    return tuple(policy(user, action, resource, context) for policy in policies)


def permits(user, action, resource=Resource(), context=Context()):
    return combine(evaluate(user, action, resource, context)) is Effect.ALLOW
