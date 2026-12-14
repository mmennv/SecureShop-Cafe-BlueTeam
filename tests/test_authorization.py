import unittest

from authorization import Decision, Effect, Principal, Resource, combine, evaluate, permits
from authorization_demo import SCENARIOS


class AuthorizationTests(unittest.TestCase):
    def test_fail_closed_and_deny_overrides(self):
        abstain = Decision('example', Effect.NOT_APPLICABLE, '')
        grant = Decision('example', Effect.ALLOW, '')
        deny = Decision('example', Effect.DENY, '')
        self.assertIs(combine([]), Effect.DENY)
        self.assertIs(combine([abstain]), Effect.DENY)
        self.assertIs(combine([abstain, grant]), Effect.ALLOW)
        self.assertIs(combine([grant, abstain, deny]), Effect.DENY)
        self.assertEqual(combine(evaluate(None, 'order.read')), Effect.DENY)
        self.assertFalse(permits(Principal(1, 'admin'), 'unknown.action'))

    def test_real_policies_keep_admin_and_order_ownership_separate(self):
        admin = Principal(1, 'admin')
        customer = Principal(2, 'user')
        self.assertTrue(permits(admin, 'shop.manage'))
        self.assertFalse(permits(customer, 'shop.manage'))
        self.assertTrue(permits(customer, 'order.read', Resource(owner=2)))
        self.assertTrue(permits(admin, 'order.read', Resource(owner=1)))
        self.assertFalse(permits(admin, 'order.read', Resource(owner=2)))

    def test_lab_cases_match_the_governing_models(self):
        expected = {
            'share-recipe': (Effect.ALLOW, None), 'share-pricing': (Effect.DENY, 'MAC'),
            'read-recipe': (Effect.ALLOW, None), 'read-off-duty': (Effect.DENY, 'ABAC'),
            'write-down': (Effect.DENY, 'MAC'), 'approve-own': (Effect.DENY, 'RBAC'),
            'approve-peer': (Effect.ALLOW, None), 'read-guide': (Effect.ALLOW, None),
            'read-guide-denied': (Effect.DENY, 'ReBAC'),
        }
        for key, (effect, controlling_model) in expected.items():
            with self.subTest(scenario=key):
                decisions = SCENARIOS[key].decisions(frozenset({2}))
                self.assertIs(combine(decisions), effect)
                if controlling_model:
                    self.assertIn(controlling_model, {row.model for row in decisions if row.effect is Effect.DENY})
        self.assertIs(combine(SCENARIOS['read-recipe'].decisions()), Effect.DENY)
