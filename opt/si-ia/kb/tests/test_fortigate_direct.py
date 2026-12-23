import copy
import importlib.util
import unittest

spec = importlib.util.spec_from_file_location('fg_direct', '/usr/local/lib/si-ia/execution/fortigate_direct.py')
fg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fg)


class FakeFortiGate:
    url = 'https://fortigate.example'
    vdom = 'root'

    def __init__(self):
        self.rule = {'policyid': 4, 'name': 'test', 'comments': 'initial', 'status': 'enable'}
        self.writes = []
        self.fail = False

    def get(self, path):
        return {'revision': 'revision-test', 'results': [copy.deepcopy(self.rule)]}

    def put_policy(self, ident, values):
        self.writes.append((ident, copy.deepcopy(values)))
        if self.fail:
            raise TimeoutError('indeterminate network result')
        self.rule.update(values)


class DirectChangeTests(unittest.TestCase):
    def setUp(self):
        self.client = FakeFortiGate()
        self.plan = fg.prepare({'cible': 'test', 'policyid': 4, 'patch': {'comments': 'nouveau'},
                                'motif': 'Modification de test contrôlée'}, self.client)

    def test_apply_then_rollback_verified(self):
        saved = []
        fg.apply_verified(self.plan, self.client, self.plan['empreinte'], persist=lambda p: saved.append(copy.deepcopy(p)))
        self.assertEqual(saved[0]['statut'], 'application_a_verifier')
        self.assertEqual(self.client.writes[0], (4, {'comments': 'nouveau'}))
        self.assertEqual(self.plan['statut'], 'applique_verifie')
        fg.apply_verified(self.plan, self.client, self.plan['empreinte'], rollback=True)
        self.assertEqual(self.client.rule['comments'], 'initial')
        self.assertEqual(self.plan['statut'], 'restaure_verifie')

    def test_changed_plan_or_approval_rejected_before_write(self):
        with self.assertRaises(ValueError):
            fg.apply_verified(self.plan, self.client, '0' * 64)
        self.plan['patch']['comments'] = 'autre'
        with self.assertRaises(ValueError):
            fg.apply_verified(self.plan, self.client, self.plan['empreinte'])
        self.assertEqual(self.client.writes, [])

    def test_drift_before_apply_and_before_rollback_rejected(self):
        self.client.rule['name'] = 'changement tiers'
        with self.assertRaises(ValueError):
            fg.apply_verified(self.plan, self.client, self.plan['empreinte'])
        self.assertEqual(self.client.writes, [])
        self.client.rule['name'] = 'test'
        fg.apply_verified(self.plan, self.client, self.plan['empreinte'])
        self.client.rule['name'] = 'autre modification'
        with self.assertRaises(ValueError):
            fg.apply_verified(self.plan, self.client, self.plan['empreinte'], rollback=True)
        self.assertEqual(len(self.client.writes), 1)

    def test_timeout_preserves_uncertain_intent_and_refuses_retry(self):
        self.client.fail = True
        saved = []
        with self.assertRaises(TimeoutError):
            fg.apply_verified(self.plan, self.client, self.plan['empreinte'], persist=lambda p: saved.append(copy.deepcopy(p)))
        self.assertEqual(saved[0]['statut'], 'application_a_verifier')
        with self.assertRaises(ValueError):
            fg.apply_verified(self.plan, self.client, self.plan['empreinte'])
        self.assertEqual(len(self.client.writes), 1)

    def test_rule_identity_and_unknown_fields_protected(self):
        for patch in ({'policyid': 5}, {'inconnu': 'x'}, {'comments': 4}, {'comments': 'initial'}):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                fg.patch_rule(self.client.rule, patch)


if __name__ == '__main__':
    unittest.main()
