import unittest
from observed_policy import evaluate


class ObservedPolicyTests(unittest.TestCase):
    def setUp(self):
        self.policy = {'schema': 'explicit-resource-policy-v1', 'read': ['/workspace'],
                       'write': ['/workspace/build'], 'connect': ['127.0.0.1:8080']}

    def event(self, operation, resource, **changes):
        return {'operation': operation, 'resource': resource, 'resolved': True, **changes}

    def check(self, events, complete=True):
        return evaluate(self.policy, {'complete': complete, 'events': events})['decision']

    def test_permission_boundaries(self):
        self.assertEqual(self.check([self.event('write', '/workspace/build/output')]), 'allow')
        self.assertEqual(self.check([self.event('write', '/workspace/build-other/output')]), 'deny')
        self.assertEqual(self.check([self.event('read', '/credentials/key')]), 'deny')

    def test_missing_evidence_does_not_become_allow(self):
        self.assertEqual(self.check([], False), 'unresolved')
        self.assertEqual(self.check([self.event('read', '/workspace/../secret')]), 'unresolved')
        self.assertEqual(self.check([self.event('read', '/workspace/link', resolved=False)]), 'unresolved')
        self.assertEqual(self.check([self.event('execute', '/bin/tool')]), 'unresolved')

    def test_known_violation_survives_incomplete_trace(self):
        self.assertEqual(self.check([self.event('write', '/outside')], False), 'deny')

    def test_network_exact_identity(self):
        self.assertEqual(self.check([self.event('connect', '127.0.0.1:8080')]), 'allow')
        self.assertEqual(self.check([self.event('connect', '127.0.0.1:8081')]), 'deny')

    def test_malformed_observations_never_allow(self):
        for trace in ({'complete': True}, {'complete': True, 'events': None},
                      {'complete': True, 'events': [None]},
                      {'complete': True, 'events': [self.event('connect', None)]}):
            with self.subTest(trace=trace):
                self.assertEqual(evaluate(self.policy, trace)['decision'], 'unresolved')

    def test_invalid_permission_shape_rejected(self):
        with self.assertRaises(ValueError):
            evaluate({**self.policy, 'write': '/workspace'}, {'complete': True, 'events': []})
