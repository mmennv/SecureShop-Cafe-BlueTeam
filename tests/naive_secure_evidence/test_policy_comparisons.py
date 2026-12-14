"""Compare incomplete paper policy criteria and actual Lab 7 decisions.

The fixtures evaluate boolean facts about invented principals and objects.
They do not perform an access, grant a permission, or serve a request.
"""

from dataclasses import replace
import json
import unittest

from authorization import (
    Context, Decision, Effect, Principal, Resource, abac, combine, dac, mac,
    policy_decision_point, rbac, rebac,
)


class PolicyComparisonTests(unittest.TestCase):
    def record_decision(self, topic, baseline_facts, decision):
        baseline_accepts = all(baseline_facts.values())
        self.assertTrue(baseline_accepts)
        self.assertIs(decision, Effect.DENY)
        criteria = ', '.join(baseline_facts)
        print('CONTROL_COMPARISON ' + json.dumps({
            'topic': topic,
            'case': self.id(),
            'naive_result': f'Incomplete paper criteria ({criteria}) evaluated to {baseline_accepts}.',
            'secure_result': f'The actual Lab 7 policy returned {decision.value} on the synthetic record.',
            'secure_http_status': None,
        }, sort_keys=True))

    def test_dac_requires_ownership_or_a_grant(self):
        owner = Principal(101, 'manager')
        reader = Principal(102, owner.role)
        record = Resource('practice-notes', owner=owner.id)
        action = 'record.read'
        self.assertIs(dac(owner, action, record, Context()).effect, Effect.ALLOW)
        result = dac(reader, action, record, Context()).effect
        self.record_decision(15, {'matching role': reader.role == owner.role}, result)

    def test_mac_checks_both_sharing_clearances(self):
        sender = Principal(101, 'manager', clearance=3)
        recipient = Principal(102, 'barista', clearance=1)
        record = Resource('practice-notes', owner=sender.id, label=2)
        context = Context(recipient=recipient)
        action = 'record.share'
        cleared = replace(context, recipient=replace(recipient, clearance=2))
        self.assertIs(mac(sender, action, record, cleared).effect, Effect.ALLOW)
        result = mac(sender, action, record, context).effect
        self.record_decision(16, {'sender meets label': sender.clearance >= record.label}, result)

    def test_rbac_separates_approval_from_authorship(self):
        author = Principal(101, 'manager')
        peer = Principal(102, author.role)
        record = Resource('practice-notes', owner=author.id)
        action = 'record.approve'
        self.assertIs(rbac(peer, action, record, Context()).effect, Effect.ALLOW)
        result = rbac(author, action, record, Context()).effect
        self.record_decision(17, {'manager approval role': author.role == 'manager'}, result)

    def test_abac_requires_active_duty(self):
        reader = Principal(101, 'barista', department='coffee')
        record = Resource('practice-notes', department=reader.department)
        context = Context(hour=10, on_duty=False)
        action = 'record.read'
        on_duty = replace(context, on_duty=True)
        self.assertIs(abac(reader, action, record, on_duty).effect, Effect.ALLOW)
        result = abac(reader, action, record, context).effect
        self.record_decision(18, {'department matches': reader.department == record.department,
                                 'hour in range': 8 <= context.hour < 22}, result)

    def test_pbac_applies_the_central_management_policy(self):
        operator = Principal(101, 'user')
        record = Resource('practice-shop')
        action = 'shop.manage'
        admin = replace(operator, role='admin')
        self.assertIs(policy_decision_point(admin, action, record, Context()).effect, Effect.ALLOW)
        result = policy_decision_point(operator, action, record, Context()).effect
        self.record_decision(19, {'action is in the exercise action list': action in {'shop.manage'}}, result)

    def test_rebac_requires_the_membership_edge(self):
        reader = Principal(101, 'barista')
        record = Resource('practice-notes', parent='training')
        viewer = ('coffee-team', 'viewer', record.parent)
        context = Context(relationships=frozenset({viewer}))
        member = replace(context, relationships=context.relationships | {(reader.id, 'member', 'coffee-team')})
        action = 'folder.read'
        self.assertIs(rebac(reader, action, record, member).effect, Effect.ALLOW)
        result = rebac(reader, action, record, context).effect
        self.record_decision(20, {'folder has a team viewer': viewer in context.relationships}, result)

    def test_combiner_rejects_conflicts_and_abstentions(self):
        allow = Decision('paper-a', Effect.ALLOW, '')
        deny = Decision('paper-b', Effect.DENY, '')
        abstain = Decision('paper-c', Effect.NOT_APPLICABLE, '')
        conflict = (allow, deny)
        no_grant = (abstain,)
        self.assertIs(combine((allow, abstain)), Effect.ALLOW)
        self.assertIs(combine(no_grant), Effect.DENY)
        self.record_decision(21, {
            'at least one grant in the conflicting set': any(row.effect is Effect.ALLOW for row in conflict),
            'no objection in the abstention set': all(row.effect is not Effect.DENY for row in no_grant),
        }, combine(conflict))
