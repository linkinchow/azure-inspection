"""0.10.12: AKS support dates from AKS's own notifications; retiring features judged from cluster configuration.
All data here is invented (fictional subscriptions, clusters and dates)."""
import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

CID = '/subscriptions/s1/resourceGroups/rg/providers/Microsoft.ContainerService/managedClusters/demo-aks'


def event(cluster, version, eol, kind='KubernetesVersionEOLOneWeek', under='properties'):
    return {'id': cluster + '/scheduledEvents/x', under: {
        'eventSource': 'EOLNotification', 'description': kind, 'resources': [cluster],
        'eventDetails': json.dumps({'eolDate': eol, 'kubernetesVersion': version, 'supportType': 'Community'})}}


class EolEventTests(unittest.TestCase):
    # the region's version list still marked a minor past its end as supported: 7 of one customer's clusters were missed
    def test_latest_date_per_cluster_and_minor(self):
        from azinspect.waf.aks_support import eol_by_cluster, support_end
        rows = [event(CID, '1.32.9', '2026-03-01T00:00:00Z'), event(CID, '1.32.9', '2026-03-31T00:00:00Z', under='p'),
                event(CID, '1.34.2', '2026-11-01T00:00:00Z')]
        by = eol_by_cluster(rows)
        self.assertEqual(support_end(CID.upper(), '1.32.9', by)['date'].date().isoformat(), '2026-03-31')
        self.assertEqual(support_end(CID, '1.34.7', by)['date'].date().isoformat(), '2026-11-01')
        self.assertIsNone(support_end(CID, '1.36.1', by))

    def test_targets_skip_ended_minors(self):
        from azinspect.waf.aks_support import ended_minors, supported_targets
        rows = [event(CID, '1.34.2', '2026-11-01T00:00:00Z'), event(CID, '1.35.1', '2027-03-01T00:00:00Z')]
        ended = ended_minors(rows, datetime(2026, 11, 9, tzinfo=timezone.utc))
        self.assertEqual(ended, {'1.34'})
        self.assertEqual(supported_targets(['1.34', '1.35', '1.36'], '1.33', ended), ['1.35', '1.36'])


class ManagedNginxTests(unittest.TestCase):
    # a retirement only found through its notice was missed when the notice was not among the recent events
    def test_feature_in_use_from_configuration(self):
        from azinspect.waf.aks_support import retiring_features, config_severity
        on = {'ingressProfile': {'webAppRouting': {'enabled': True, 'nginx': {'mode': 'Enabled'}}}}
        off = {'ingressProfile': {'webAppRouting': {'enabled': True, 'nginx': {'mode': 'None'}}}}
        gateway = {'ingressProfile': {'gatewayAPI': {'installation': 'Standard'}}}
        self.assertEqual([r['key'] for r in retiring_features(on)], ['aks-managed-nginx'])
        self.assertEqual(retiring_features(off), [])
        self.assertEqual(retiring_features(gateway), [])
        now = datetime(2026, 11, 9, tzinfo=timezone.utc)
        self.assertEqual(config_severity(datetime(2026, 11, 30, tzinfo=timezone.utc), now), '高')
        self.assertEqual(config_severity(datetime(2027, 6, 30, tzinfo=timezone.utc), now), '中')


def r9_run(cluster_props, version, events, versions_plans=('KubernetesOfficial', 'AKSLongTermSupport'), notices=()):
    """A minimal reliability run for R9: one production cluster in region 'regiona'."""
    import importlib
    from azinspect.waf.common import coverage_entry
    ra = importlib.import_module('azinspect.waf.reliability.analyze')
    cl = {'id': CID, 'name': 'demo-aks', 'location': 'regiona', 'sku': {'tier': 'Standard'},
          'properties': {'kubernetesVersion': version, 'autoUpgradeProfile': {'upgradeChannel': 'none'}, **cluster_props}}
    vals = [{'version': v, 'capabilities': {'supportPlan': list(versions_plans)}} for v in ('1.33', '1.34', '1.35', '1.36')]
    files = {'aks/k8s-versions.json': {'s1/regiona': {'status': 200, 'data': {'values': vals}}},
             'arg/aks_eol_events.json': {'status': 200, 'rows': events},
             'arg/aks.json': {'rows': [{**cl, 'subscriptionId': 's1', 'resourceGroup': 'rg'}]},
             'arg/retirements.json': {'rows': list(notices)}}
    added = []

    class Findings:
        items = added
    run = SimpleNamespace(
        raw=SimpleNamespace(load=lambda rel, default=None: files.get(rel, default)),
        rows=lambda name: (files.get(f'arg/{name}.json') or {}).get('rows') or [],
        clusters=[{'cluster': cl, 'agentPools': [], 'poolUpgradeProfiles': {}}],
        cluster_env=lambda c: {'value': 'prod', 'label': '生产', 'basis': ''}, env=lambda *a, **k: {'value': 'prod', 'label': '生产', 'basis': ''},
        now=datetime(2026, 11, 9, tzinfo=timezone.utc), coverage={'R9': coverage_entry(), 'R1-R9': coverage_entry()},
        cover=lambda *a: None, subname=lambda x: 'sub1', findings=Findings, inventory={})

    def add(check, sev, rid, rtype, name, env, finding, evidence, rec, confirm=None, **k):
        f = {'check': check, 'severity': sev, 'resourceName': name, 'resourceId': rid, 'finding': finding, 'evidence': evidence, 'recommendation': rec, 'key': k.get('key'),
             'confirm': confirm}
        added.append(f)
        return f
    run.add = add
    from unittest import mock
    with mock.patch.object(ra, '_advisor', lambda run, inv: None), \
            mock.patch.object(ra.lifecycle, '_versions', lambda *a, **k: []), mock.patch.object(ra.lifecycle, '_app_gateway', lambda *a, **k: None):
        ra.r9(run)
    return added, run


class R9SupportDateTests(unittest.TestCase):
    def test_ended_by_notification_though_listed(self):
        found, _ = r9_run({}, '1.34.2', [event(CID, '1.34.2', '2026-11-01T00:00:00Z')])
        version = [f for f in found if f['key'].endswith('|k8s-version')]
        self.assertEqual(len(version), 1)
        self.assertEqual(version[0]['severity'], '中')
        self.assertIn('1.34 已于 2026-11-01 结束社区支持', version[0]['finding'])
        self.assertIn('1.35', version[0]['recommendation'])      # the first target not ended
        # one minor behind the first supported one: not "many minors"; the notice's date, not the version list's LTS line
        self.assertNotIn('跨多个小版本', version[0]['finding'])
        self.assertNotIn('只剩 LTS', version[0]['finding'])

    def test_version_finding_names_the_feature_blocking_upgrades(self):
        props = {'ingressProfile': {'webAppRouting': {'enabled': True, 'nginx': {'mode': 'Enabled'}}}}
        other = CID.replace('demo-aks', 'demo-aks-2')   # another cluster told 1.34 has ended: the first target is 1.35
        found, _ = r9_run(props, '1.33.2', [event(CID, '1.33.2', '2026-07-31T00:00:00Z'), event(other, '1.34.2', '2026-11-01T00:00:00Z')])
        version = [f for f in found if f['key'].endswith('|k8s-version')][0]
        self.assertIn('需要跨 2 个小版本', version['finding'])
        self.assertIn('先迁移或关闭托管 NGINX Ingress', version['recommendation'])

    def test_ending_soon_is_named(self):
        found, _ = r9_run({}, '1.35.1', [event(CID, '1.35.1', '2026-12-15T00:00:00Z')])
        version = [f for f in found if f['key'].endswith('|k8s-version')]
        self.assertEqual(len(version), 1)
        self.assertIn('将于 2026-12-15 结束社区支持（还有 36 天', version[0]['finding'])

    def test_no_event_falls_back_to_the_list(self):
        found, run = r9_run({}, '1.34.2', [])
        self.assertFalse([f for f in found if f['key'].endswith('|k8s-version')])
        self.assertTrue(any('AKS 发给各集群的通知' in n for n in run.coverage['R9']['notes']))

    def test_managed_nginx_from_configuration_and_notice_joined(self):
        props = {'ingressProfile': {'webAppRouting': {'enabled': True, 'nginx': {'mode': 'Enabled'}}}}
        notice = {'trackingId': 'DEMO-1', 'title': 'Retirement: Managed NGINX ingress with the Application Routing add-on',
                  'retirementDate': '2026-11-30T00:00:00Z', 'status': 'Active', 'subscriptionId': 's1'}
        found, _ = r9_run(props, '1.36.1', [], notices=[notice])
        nginx = [f for f in found if 'NGINX' in f['finding']]
        self.assertEqual(len(nginx), 1, [f['finding'] for f in found])   # the notice joins the configuration finding
        self.assertEqual(nginx[0]['severity'], '高')
        self.assertIn('2026-11-30', nginx[0]['finding'])
        self.assertIn('才能继续获得集群升级', nginx[0]['finding'])
        self.assertIn('DEMO-1', nginx[0]['finding'])
        # an add-on on is not an ingress in use; days counted from when the configuration was read
        self.assertIn('启用了托管 NGINX Ingress 控制器', nginx[0]['finding'])
        self.assertIn('按 2026-11-09 读取的配置计还有 21 天', nginx[0]['finding'])
        self.assertIn('webapprouting.kubernetes.azure.com', nginx[0]['confirm'])

    def test_mode_not_shown_is_said_so(self):
        props = {'ingressProfile': {'webAppRouting': {'enabled': True, 'nginx': {'defaultIngressControllerType': 'AnnotationControlled'}}}}
        found, _ = r9_run(props, '1.36.1', [])
        nginx = [f for f in found if 'NGINX' in f['finding']]
        self.assertEqual(len(nginx), 1)
        self.assertIn('开启了应用路由加载项', nginx[0]['finding'])
        self.assertIn('没有写明 NGINX 控制器模式', nginx[0]['finding'])


class UncitedHighTests(unittest.TestCase):
    # a new high-risk problem (a retirement weeks away) was only in Excel: the narratives chose the report's key problems
    def test_high_findings_not_cited_are_named(self):
        from azinspect.waf.report import uncited_highs
        findings = [{'id': 'R9-new', 'severity': '高', 'check': 'R9'}, {'id': 'R5-a', 'severity': '高', 'check': 'R5', 'previousIds': ['R5-old']},
                    {'id': 'R6-b', 'severity': '中', 'check': 'R6'}]
        items = [{'title': 'x', 'findingIds': ['R5-old']}]
        self.assertEqual(uncited_highs(findings, items), ['R9-new'])
        self.assertEqual(uncited_highs(findings, None), [])        # no items written: the report picks them itself
        self.assertEqual(uncited_highs(findings + [{'id': 'R7-c', 'severity': '高', 'check': 'R7'}], items, new={'R9-new'}), ['R9-new'])

    def test_check_notes_on_checks_with_new_problems(self):
        from azinspect.waf.report import stale_check_notes
        rows = [{'check': 'R9', 'status': '新增问题'}, {'check': 'R6', 'status': '仍未处理'}, {'check': 'O2', 'status': '新增检查项发现'}]
        self.assertEqual(stale_check_notes({'R9': '旧说明', 'R6': '说明', 'O2': '说明'}, rows, '03'), ['R9'])


class SecurityAndCrossCheckTests(unittest.TestCase):
    def test_peer_standard_version_skips_ended_minor(self):
        from azinspect.peer.types_platform import standard_version
        vals = [{'version': v, 'capabilities': {'supportPlan': ['KubernetesOfficial']}} for v in ('1.34', '1.35')]
        versions = {'s/regiona': {'data': {'values': vals}}}
        self.assertEqual(standard_version('1.34', versions, ['s/regiona'], ended={'1.34'}), ('1.35', True))
        self.assertEqual(standard_version('1.34', versions, ['s/regiona']), ('1.34', False))

    def test_x12_floor_skips_ended_minor(self):
        from azinspect import crosscheck
        from azinspect.core import io
        with tempfile.TemporaryDirectory() as d:
            ws = io.Workspace(d, '2026-10')
            ws.create()
            vals = [{'version': v, 'capabilities': {'supportPlan': ['KubernetesOfficial']}} for v in ('1.34', '1.35')]
            io.write_json(ws.raw('waf/reliability/aks/k8s-versions.json'), {'s/regiona': {'status': 200, 'data': {'values': vals}}})
            io.write_json(ws.raw('waf/reliability/arg/aks_eol_events.json'), {'status': 200, 'rows': [event(CID, '1.34.2', '2026-11-01T00:00:00Z')]})
            io.write_json(ws.raw('waf/reliability/manifest.json'), {'collectedAt': '2026-11-09T00:00:00+00:00'})
            io.write_json(ws.month_dir('narrative') / '03.json', {'topIssues': [{'title': '升级', 'detail': '把集群升级到 1.34'}]})
            items = crosscheck.x12(ws)['items']
            self.assertTrue(any('1.34' in str(i) for i in items), items)


if __name__ == '__main__':
    unittest.main()
