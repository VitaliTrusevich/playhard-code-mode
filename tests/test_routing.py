"""Registration and discovery tests. Real model decisions are measured separately."""
import json
import unittest
from unittest.mock import Mock, patch

import ph_code_mode as cm


class Routing(unittest.TestCase):
    def test_first_decision_precedes_search(self):
        for policy in ({}, {'automatic_mcp_reads': True}, {'compact_schema': True}):
            ctx = Mock()
            with patch.object(cm, 'policy', return_value=policy):
                cm.register(ctx)
            tool = ctx.register_tool.call_args.kwargs
            self.assertIs(tool['handler'], cm.handle)
            desc = tool['schema']['description']
            self.assertLess(desc.index('native MCP'), desc.index('op=search'))
            self.assertIn('skip this tool', desc)
            self.assertIn('counts', desc)
            self.assertIn('Never retry denials', desc)
            self.assertNotIn('run source', desc)

    def search(self, rules, query=''):
        config = dict(enabled=True, rules=rules)
        check = Mock()
        host = ((None, None, None), check)
        send = Mock()
        with patch.object(cm, 'policy', return_value=config), \
             patch.object(cm, 'guarded_host', return_value=host), \
             patch.object(cm.bridge, 'route', return_value=(lambda: rules, send)):
            raw = cm.handle({'op': 'search', 'query': query}, phcm_scope={'session_id': 'test'})
        send.assert_not_called()
        check.assert_called_once()
        self.assertLessEqual(len(raw.encode()), cm.RESULT_LIMIT)
        return json.loads(raw)

    def test_hints_follow_only_visible_matches(self):
        rules = {'paged': {'paging': {'sum': {}, 'report': {}}},
                 'direct': {'args': {}, 'fields': ['id'], 'fixed': {}}}
        paged = self.search(rules, 'paged')
        self.assertEqual(paged['matches']['paged']['auto'], ['count', 'sum', 'report'])
        self.assertIn('Never use run', paged['usage'])
        self.assertNotIn('run source', paged['usage'])
        direct = self.search(rules, 'direct')
        self.assertIn('run source', direct['usage'])
        self.assertNotIn('page_count', direct['usage'])
        self.assertNotIn('usage', self.search(rules, 'missing'))
        mixed = self.search(rules)
        self.assertIn('Never use run', mixed['usage'])
        self.assertIn('run source', mixed['usage'])

    def test_help_never_pushes_valid_catalog_over_limit(self):
        rule = {'args': {'description': ''}, 'fields': ['id']}
        bare = dict(matches={'direct': rule}, more=False)
        rule['args']['description'] = 'x' * (cm.RESULT_LIMIT - len(cm.core.encode(bare)))
        self.assertEqual(self.search({'direct': rule}), bare)
        rule['args']['description'] += 'x'
        self.assertFalse(self.search({'direct': rule})['complete'])

    def test_untrusted_turn_still_refused(self):
        with patch.object(cm, 'policy', return_value={'enabled':True}):
            for kw in ({}, {'phcm_scope':{'session_id':'test'}, 'turn_origin':'external'}):
                self.assertEqual(json.loads(cm.handle({'op':'search'}, **kw)), {'error':'unavailable'})


if __name__ == '__main__':
    unittest.main()
