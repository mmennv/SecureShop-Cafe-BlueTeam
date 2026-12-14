"""Synthetic café records for the Admin-only Lab 7 policy exercise."""
from dataclasses import dataclass, replace

from authorization import Context, Principal, Resource, evaluate


@dataclass(frozen=True)
class Scenario:
    title: str
    user: Principal
    action: str
    resource: Resource
    context: Context = Context()

    def decisions(self, readers=frozenset()):
        return evaluate(self.user, self.action, replace(self.resource, readers=readers), self.context)


manager = Principal(1, 'manager', 2, 'coffee')
barista = Principal(2, 'barista', 1, 'coffee')
peer = Principal(3, 'manager', 2, 'coffee')
outsider = Principal(4, 'barista', 1, 'bakery')
recipe = Resource('seasonal-recipe', manager.id, 1, 'coffee')
supplier = Resource('supplier-pricing', manager.id, 2, 'coffee')
guide = Resource('drink-guide', parent='training')
duty = Context(hour=10, on_duty=True)
team = Context(relationships=frozenset({(barista.id, 'member', 'coffee-team'), ('coffee-team', 'viewer', 'training')}))

SCENARIOS = {
    'share-recipe': Scenario('Manager shares a seasonal recipe with a barista', manager, 'record.share',
                             recipe, Context(recipient=barista)),
    'share-pricing': Scenario('Manager shares restricted supplier pricing with a barista', manager, 'record.share',
                              supplier, Context(recipient=barista)),
    'read-recipe': Scenario('Barista reads the seasonal recipe while on duty', barista, 'record.read', recipe, duty),
    'read-off-duty': Scenario('Barista reads the seasonal recipe while off duty', barista, 'record.read', recipe),
    'write-down': Scenario('Manager edits a lower-classification recipe', manager, 'record.write', recipe, duty),
    'approve-own': Scenario('Manager approves their own supplier record', manager, 'record.approve', supplier),
    'approve-peer': Scenario('Another manager approves the supplier record', peer, 'record.approve', supplier),
    'read-guide': Scenario('Coffee team member views the barista guide', barista, 'folder.read', guide, team),
    'read-guide-denied': Scenario('Bakery employee views the barista guide', outsider, 'folder.read', guide, team),
}
