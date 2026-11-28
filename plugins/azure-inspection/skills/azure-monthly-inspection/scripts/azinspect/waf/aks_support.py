"""When a cluster's Kubernetes minor version leaves AKS support, and features AKS retires that clusters still use.

The region's version list (kubernetesVersions) lags: a minor past its community support end can still be listed with
KubernetesOfficial while it may still be created or upgraded to. AKS tells each cluster the date in its scheduled events
(Resource Graph table containerserviceeventresources, eventSource EOLNotification). That date decides; the version list
is used only when no event was read, and for where a cluster can be upgraded to.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

# read with the reliability pillar's Resource Graph queries (raw/waf/reliability/arg/aks_eol_events.json)
EOL_QUERY = ("containerserviceeventresources | where type =~ 'microsoft.containerservice/managedclusters/scheduledevents' "
             "| where tostring(properties.eventSource) =~ 'EOLNotification' | project id, properties")
SOON_DAYS = 60       # support ending within this many days is reported before it ends
CONFIG_SOON_DAYS = 90   # a retiring feature in use: 高 within this many days or once past, else 中


def minor(version) -> str:
    return '.'.join(str(version or '').split('.')[:2])


def _minor_key(v):
    try:
        return tuple(int(x) for x in str(v).split('.')[:2])
    except ValueError:
        return (0, 0)


def _date(text):
    try:
        return datetime.fromisoformat(str(text).replace('Z', '+00:00')).astimezone(timezone.utc)
    except ValueError:
        return None


def _events(rows):
    """(cluster id lower, minor, eol datetime, support type) per EOL event. Rows as read ({'id', 'properties'}) or
    exported with the properties under 'p'."""
    for row in rows or []:
        props = row.get('properties') or row.get('p') or {}
        details = props.get('eventDetails')
        if isinstance(details, str):
            try:
                details = json.loads(details)
            except ValueError:
                details = {}
        details = details or {}
        eol = _date(details.get('eolDate') or props.get('scheduledTime'))
        version = minor(details.get('kubernetesVersion'))
        resources = props.get('resources') or [str(row.get('id') or '').split('/scheduledEvents/')[0]]
        if not eol or not version:
            continue
        for rid in resources:
            if rid:
                yield rid.lower(), version, eol, details.get('supportType')


def eol_by_cluster(rows) -> dict:
    """{cluster id lower: {minor: {'date': datetime, 'supportType': str}}}: the latest end date AKS gave for each minor
    (one cluster may be told two dates for one minor; the later one is not too early)."""
    out = {}
    for rid, version, eol, kind in _events(rows):
        cur = out.setdefault(rid, {}).get(version)
        if cur is None or eol > cur['date']:
            out[rid][version] = {'date': eol, 'supportType': kind}
    return out


def eol_by_minor(rows) -> dict:
    """{minor: latest end datetime} over all clusters: for upgrade targets and the 05 standard version."""
    out = {}
    for _rid, version, eol, _kind in _events(rows):
        if version not in out or eol > out[version]:
            out[version] = eol
    return out


def support_end(cluster_id, version, by_cluster):
    """{'date', 'supportType'} AKS gave this cluster for its current minor, or None when no event says."""
    return ((by_cluster or {}).get(str(cluster_id or '').lower()) or {}).get(minor(version))


def ended_minors(rows, on) -> set:
    """Minors whose support AKS says has ended by `on` (a datetime)."""
    return {v for v, d in eol_by_minor(rows).items() if on and d < on}


def supported_targets(official, current, ended) -> list:
    """Minors listed as supported in the region, newer than the cluster's and not ended, oldest first."""
    return sorted({v for v in official if v not in ended and _minor_key(v) > _minor_key(current)}, key=_minor_key)


# ---------------------------------------------------------------------------------------------- retiring features
def _nginx_mode(props):
    web = ((props or {}).get('ingressProfile') or {}).get('webAppRouting') or {}
    return web.get('enabled') is True, (web.get('nginx') or {}).get('mode')


def _managed_nginx(props):
    on, mode = _nginx_mode(props)
    return on and str(mode or 'Enabled').lower() not in ('none', 'disabled')


def _nginx_state(props):
    """What the configuration says: the controller on, or the add-on on without the controller's mode shown."""
    _on, mode = _nginx_mode(props)
    return ('启用了托管 NGINX Ingress 控制器（应用路由加载项）' if mode else
            '开启了应用路由加载项，配置里没有写明 NGINX 控制器模式（默认启用托管 NGINX Ingress 控制器）')


# Features with a retirement date that a cluster's own configuration shows: a notice may be missing from Service
# Health (an old notice not updated for months is not among the recent events), the configuration is not.
CONFIG_RETIREMENTS = [
    {'key': 'aks-managed-nginx', 'date': '2026-11-30', 'notice': r'NGINX', 'uses': _managed_nginx, 'state': _nginx_state,
     'label': '应用路由加载项的托管 NGINX Ingress', 'short': '托管 NGINX Ingress',
     'effect': '退役后不再获得支持，已启用的集群必须先迁移或关闭这个加载项，才能继续获得集群升级',
     'confirm': '确认集群中是否还有 Ingress 使用 webapprouting.kubernetes.azure.com 这个 IngressClass（没有就可以直接关闭加载项）。',
     'link': 'https://github.com/Azure/AKS/issues/5515',
     'recommendation': '迁移到应用路由的 Gateway API 实现或集群中已有的其他入口控制器，验证流量后关闭托管 NGINX（先在测试集群演练）；'
                       '迁移前确认这个入口当前承载的域名和流量。',
     'source': '微软退役公告（跟踪 ID TZ6D-M40）：Managed NGINX ingress with the Application Routing add-on will be retired on 30 November 2026; '
               'existing clusters with it enabled must migrate to a supported alternative or disable the add-on to continue receiving cluster upgrades'},
]


def retiring_features(props):
    """Retirement entries whose feature this cluster's properties show in use."""
    return [r for r in CONFIG_RETIREMENTS if r['uses'](props)]


def config_severity(date: datetime, now: datetime) -> str:
    return '高' if (date - now).days <= CONFIG_SOON_DAYS else '中'
