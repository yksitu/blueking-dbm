# -*- coding: utf-8 -*-
"""
TencentBlueKing is pleased to support the open source community by making 蓝鲸智云-DB管理系统(BlueKing-BK-DBM) available.
Copyright (C) 2017-2023 THL A29 Limited, a Tencent company. All rights reserved.
Licensed under the MIT License (the "License"); you may not use this file except in compliance with the License.
You may obtain a copy of the License at https://opensource.org/licenses/MIT
Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
specific language governing permissions and limitations under the License.

TenDBCluster 路由一致性组合式校验器(独立实现, 与巡检侧 _cluster_routing_check 系列解耦)

校验体系为"三方对账":
- DBMeta 元数据(期望值)
- ctl primary 权威路由表(实际值, mysql.servers)
- 各 spider 节点本地路由表(实际值, mysql.servers)

提供 5 个独立可组合的校验方法, 不同单据的 flow validator 可自由组合拼装自己的校验结果;
每个方法均支持传入 ips 做精准校验(只比对与指定 IP 相关的节点/分片), 不传则全量比对:
- check_spider_nodes_routing:        接入层路由比对(spider 节点 vs 中控 SPIDER/SPIDER_SLAVE 条目)
- check_storage_shard_routing:       存储层分片路由比对(分片 master/slave vs SPT{N}/SPT_SLAVE{N} 条目)
- check_ctl_nodes_routing:           中控路由比对(ctl 地址 vs TDBCTL 条目)
- check_duplicate_endpoint_routing:  路由质量比对(同一实例被多条路由重复指向)
- check_spider_local_routing:        节点本地路由比对(按角色消费子集 vs ctl primary 权威集)
- check_routing_nodes_connectivity:  路由节点连通性探活(经 ctl primary 转发执行 select 1)

明确不检测(已审核拍板):
- Server_name 命名不规范提不出分片序号的记录, 忽略
- Server_name 唯一性, 由 tdbctl 维护, 不检测
- spider 节点之间互比(等价于各自对 ctl primary 比对)
- mnt 节点/ctl slave 节点的本地路由(后续按需扩展)
"""
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from django.utils.translation import gettext_lazy as _

from backend.components import DRSApi
from backend.constants import IP_PORT_DIVIDER
from backend.db_meta.enums import ClusterType, InstancePhase, InstanceStatus, TenDBClusterSpiderRole
from backend.db_meta.models import Cluster, ProxyInstance
from backend.flow.engine.bamboo.scene.spider.common.exceptions import NormalSpiderFlowException
from backend.flow.engine.validate.exceptions import TicketDataException

logger = logging.getLogger("flow")

#: mysql.servers 查询列: 所有比对只依赖这四列, 显式指定列避免带出 Password 敏感列
SERVERS_QUERY_SQL = "select Server_name, Host, Port, Wrapper from mysql.servers"

#: 存储层 Wrapper -> 分片序号前缀(按 Wrapper 区分前缀, 避免 SPT_SLAVE0 误匹配 SPT 前缀)
_SHARD_PREFIX_MAP = {"mysql": "SPT", "mysql_slave": "SPT_SLAVE"}

#: 连通性探活的线程池并发数(实测 DRS 多命令请求遇到错误命令会中止后续命令,
#: 因此探活按节点独立发 DRS 调用, 用线程池并发控制整体耗时)
_CONNECTIVITY_PROBE_WORKERS = 10


class RoutingCheckType:
    """检测项标签, 用于 RoutingIssue 归类与错误信息拼接"""

    SPIDER_ROUTING = "spider_routing"
    SHARD_ROUTING = "shard_routing"
    CTL_ROUTING = "ctl_routing"
    DUPLICATE_ENDPOINT = "duplicate_endpoint"
    LOCAL_ROUTING = "local_routing"
    NODE_CONNECTIVITY = "node_connectivity"


@dataclass
class RoutingEntry:
    """mysql.servers 中的一条路由记录"""

    server_name: str
    host: str
    port: int
    wrapper: str

    @property
    def endpoint(self) -> str:
        return f"{self.host}{IP_PORT_DIVIDER}{self.port}"


@dataclass
class RoutingIssue:
    """一条校验发现的问题"""

    check: str
    message: str

    def __str__(self):
        return f"[{self.check}] {self.message}"


def issues_to_error_msg(issues: List[RoutingIssue]) -> str:
    """把问题列表拼接为错误文本(空列表返回空串), 方便 flow validator 拼装自己的校验结果"""
    return "; ".join(str(issue) for issue in issues)


class TenDBClusterRoutingValidator:
    """
    TenDBCluster 路由一致性组合式校验器

    使用方式:
        validator = TenDBClusterRoutingValidator(cluster)

        # 组合式: 各单据 validator 按需组合, 拼装自己的校验结果
        issues = validator.check_storage_shard_routing(ips=["2.2.2.2"])   # 只校验指定 ip 相关的分片路由
        issues += validator.check_spider_nodes_routing()

        # 全量入口
        issues = validator.validate_all_routing()

    错误语义:
    - 基础设施类错误(获取 primary 失败/DRS 查询失败)直接抛 NormalSpiderFlowException, 不伪装成比对结果
    - 比对差异返回 List[RoutingIssue], 空列表表示通过
    - 本地路由比对中单个节点查询失败记为一条问题并跳过, 不打断其余节点
    """

    def __init__(self, cluster: Cluster):
        if cluster.cluster_type != ClusterType.TenDBCluster.value:
            raise TicketDataException(_("{} 类型集群没有中控节点, 无法做路由一致性校验".format(cluster.cluster_type)))
        self.cluster = cluster
        self._ctl_primary_address: Optional[str] = None
        self._ctl_routing_cache: Optional[List[RoutingEntry]] = None

    # ==================== 数据获取 ====================

    def fetch_ctl_routing(self, refresh: bool = False) -> List[RoutingEntry]:
        """查询 ctl primary 的权威路由表(结果缓存, 多方法组合只查一次 DRS)"""
        if refresh or self._ctl_routing_cache is None:
            address = self.cluster.tendbcluster_ctl_primary_address(v2=True)
            entries = [self._parse_entry(row) for row in self._query_servers(address)]
            if not entries:
                raise NormalSpiderFlowException(_("ctl primary {} 的 mysql.servers 为空, 路由表疑似异常".format(address)))
            # 缓存 ctl primary 地址, 供连通性探活等后续命令下发复用
            self._ctl_primary_address = address
            self._ctl_routing_cache = entries
        return self._ctl_routing_cache

    def _query_servers(self, address: str) -> List[dict]:
        """在指定节点执行 DRS 查询 mysql.servers"""
        res = DRSApi.v2_short_rpc(
            {
                "addresses": [address],
                "cmds": [SERVERS_QUERY_SQL],
                "force": False,
                "bk_cloud_id": self.cluster.bk_cloud_id,
                "skip_set_names": True,
            }
        )
        if res[0]["error_msg"]:
            raise NormalSpiderFlowException(_("查询 {} 的 mysql.servers 失败: {}".format(address, res[0]["error_msg"])))
        return res[0]["cmd_results"][0]["table_data"]

    @staticmethod
    def _parse_entry(row: dict) -> RoutingEntry:
        try:
            return RoutingEntry(
                server_name=str(row["Server_name"]),
                host=str(row["Host"]),
                port=int(row["Port"]),
                wrapper=str(row["Wrapper"]),
            )
        except (KeyError, TypeError, ValueError) as e:
            raise NormalSpiderFlowException(_("解析 mysql.servers 记录失败: {}({})".format(row, e)))

    # ==================== 元数据侧(期望值) ====================

    def _online_spiders(self, roles: List[str]) -> List[ProxyInstance]:
        """元数据中 ONLINE 且非 UNAVAILABLE 的指定角色 spider 实例"""
        return list(
            self.cluster.proxyinstance_set.filter(
                tendbclusterspiderext__spider_role__in=roles,
                phase=InstancePhase.ONLINE.value,
            ).exclude(status=InstanceStatus.UNAVAILABLE.value)
        )

    @staticmethod
    def _endpoint(instance: ProxyInstance) -> str:
        return f"{instance.machine.ip}{IP_PORT_DIVIDER}{instance.port}"

    @staticmethod
    def _ip_of(endpoint: str) -> str:
        return endpoint.split(IP_PORT_DIVIDER)[0]

    def _metadata_spider_map(self) -> Dict[str, Set[str]]:
        """期望的接入层路由: wrapper -> {ip:port}; spider_master/mnt 记为 SPIDER, spider_slave 记为 SPIDER_SLAVE"""
        spider_map: Dict[str, Set[str]] = {"SPIDER": set(), "SPIDER_SLAVE": set()}
        for spider in self._online_spiders(
            [TenDBClusterSpiderRole.SPIDER_MASTER.value, TenDBClusterSpiderRole.SPIDER_MNT.value]
        ):
            spider_map["SPIDER"].add(self._endpoint(spider))
        for spider in self._online_spiders([TenDBClusterSpiderRole.SPIDER_SLAVE.value]):
            spider_map["SPIDER_SLAVE"].add(self._endpoint(spider))
        return spider_map

    def _metadata_shard_map(self) -> Dict[Tuple[int, str], str]:
        """期望的存储层路由: (shard_id, master/slave) -> ip:port; ejector 为 master, receiver 为 slave"""
        shard_map: Dict[Tuple[int, str], str] = {}
        for storage_set in self.cluster.tendbclusterstorageset_set.all():
            shard_tuple = storage_set.storage_instance_tuple
            shard_map[(storage_set.shard_id, "master")] = self._endpoint(shard_tuple.ejector)
            shard_map[(storage_set.shard_id, "slave")] = self._endpoint(shard_tuple.receiver)
        return shard_map

    def _metadata_ctl_set(self) -> Set[str]:
        """期望的中控路由: ctl 端口 = spider_master 端口 + 1000"""
        ctl_set = set()
        for spider in self._online_spiders([TenDBClusterSpiderRole.SPIDER_MASTER.value]):
            ctl_set.add(f"{spider.machine.ip}{IP_PORT_DIVIDER}{spider.port + 1000}")
        return ctl_set

    # ==================== 路由表侧(实际值) ====================

    @staticmethod
    def _extract_shard_id(server_name: str, prefix: str) -> Optional[int]:
        """SPT0 -> 0, SPT_SLAVE10 -> 10; 提不出序号返回 None(该类记录已确认忽略不检测)"""
        if server_name.startswith(prefix):
            match = re.search(r"\d+$", server_name[len(prefix) :])
            if match:
                return int(match.group())
        return None

    @classmethod
    def _parse_shard_map(cls, entries: List[RoutingEntry]) -> Dict[Tuple[int, str], str]:
        """路由表存储层条目 -> {(shard_id, master/slave): ip:port}"""
        shard_map: Dict[Tuple[int, str], str] = {}
        for entry in entries:
            prefix = _SHARD_PREFIX_MAP.get(entry.wrapper)
            if prefix is None:
                continue
            shard_id = cls._extract_shard_id(entry.server_name, prefix)
            if shard_id is None:
                continue
            role = "master" if entry.wrapper == "mysql" else "slave"
            shard_map[(shard_id, role)] = entry.endpoint
        return shard_map

    # ==================== 通用比对内核 ====================

    @staticmethod
    def _diff_shard_map(
        check: str, scope: str, expected: Dict[Tuple[int, str], str], actual: Dict[Tuple[int, str], str]
    ) -> List[RoutingIssue]:
        """(shard_id, 角色) -> endpoint 的双向比对: 漏 / 错 / 多"""
        issues: List[RoutingIssue] = []
        for key in sorted(expected.keys() - actual.keys()):
            issues.append(
                RoutingIssue(
                    check,
                    _("{}: 分片 {} 的 {} 路由缺失(期望 {})".format(scope, key[0], key[1], expected[key])),
                )
            )
        for key in sorted(expected.keys() & actual.keys()):
            if expected[key] != actual[key]:
                issues.append(
                    RoutingIssue(
                        check,
                        _("{}: 分片 {} 的 {} 路由指向 {}, 期望 {}".format(scope, key[0], key[1], actual[key], expected[key])),
                    )
                )
        for key in sorted(actual.keys() - expected.keys()):
            issues.append(
                RoutingIssue(
                    check,
                    _("{}: 存在多余的 {} 路由 {}, 元数据无对应分片(疑似残留)".format(scope, key[1], actual[key])),
                )
            )
        return issues

    # ==================== 组合式校验方法 ====================

    def check_spider_nodes_routing(self, ips: Optional[List[str]] = None) -> List[RoutingIssue]:
        """
        接入层路由比对: 元数据 spider_master(+mnt)/spider_slave ↔ 中控 SPIDER/SPIDER_SLAVE 条目, 双向
        @param ips: 只比对命中 ip 的节点(期望与实际两侧都过滤), 不传则全量
        """
        expected = self._metadata_spider_map()
        actual: Dict[str, Set[str]] = {"SPIDER": set(), "SPIDER_SLAVE": set()}
        for entry in self.fetch_ctl_routing():
            if entry.wrapper in actual:
                actual[entry.wrapper].add(entry.endpoint)

        if ips:
            ip_set = set(ips)
            expected = {
                wrapper: {endpoint for endpoint in endpoints if self._ip_of(endpoint) in ip_set}
                for wrapper, endpoints in expected.items()
            }
            actual = {
                wrapper: {endpoint for endpoint in endpoints if self._ip_of(endpoint) in ip_set}
                for wrapper, endpoints in actual.items()
            }

        issues: List[RoutingIssue] = []
        for wrapper in ("SPIDER", "SPIDER_SLAVE"):
            for endpoint in sorted(expected[wrapper] - actual[wrapper]):
                issues.append(
                    RoutingIssue(
                        RoutingCheckType.SPIDER_ROUTING,
                        _("{} 节点在中控路由中缺失(Wrapper={})".format(endpoint, wrapper)),
                    )
                )
            for endpoint in sorted(actual[wrapper] - expected[wrapper]):
                issues.append(
                    RoutingIssue(
                        RoutingCheckType.SPIDER_ROUTING,
                        _("中控路由存在多余 {} 条目 {}, 元数据无对应节点(疑似残留)".format(wrapper, endpoint)),
                    )
                )
        return issues

    def check_storage_shard_routing(self, ips: Optional[List[str]] = None) -> List[RoutingIssue]:
        """
        存储层分片路由比对: 元数据每分片 master(ejector)/slave(receiver) ↔ 中控 SPT{N}/SPT_SLAVE{N} 条目,
        按 (shard_id, 角色) 精确比对 host:port, 双向"漏/错/多"(含主从对调/指向陌生 IP/remote 残留)
        @param ips: 只比对与指定 ip 相关的分片——元数据或路由表任一侧 endpoint 命中该 ip 的分片条目,
                    典型场景: 重建 slave 后只校验该 slave 的路由登记是否与元数据一致; 不传则全量
        """
        expected = self._metadata_shard_map()
        actual = self._parse_shard_map(self.fetch_ctl_routing())

        if ips:
            ip_set = set(ips)
            # 相关条目 = 元数据命中 ip 的分片 ∪ 路由表命中 ip 的分片,
            # 取并集保证"路由指错到陌生 ip"的场景也能定位到对应分片并给出精确的"指向不符"报错
            related_keys = {key for key, endpoint in expected.items() if self._ip_of(endpoint) in ip_set} | {
                key for key, endpoint in actual.items() if self._ip_of(endpoint) in ip_set
            }
            expected = {key: expected[key] for key in related_keys if key in expected}
            actual = {key: actual[key] for key in related_keys if key in actual}

        return self._diff_shard_map(RoutingCheckType.SHARD_ROUTING, "中控路由表", expected, actual)

    def check_ctl_nodes_routing(self, ips: Optional[List[str]] = None) -> List[RoutingIssue]:
        """
        中控路由比对: 元数据 spider_master 的 ip:port+1000 ↔ 中控 TDBCTL 条目, 双向
        @param ips: 只比对命中 ip 的中控节点, 不传则全量
        """
        expected = self._metadata_ctl_set()
        actual = {entry.endpoint for entry in self.fetch_ctl_routing() if entry.wrapper == "TDBCTL"}

        if ips:
            ip_set = set(ips)
            expected = {endpoint for endpoint in expected if self._ip_of(endpoint) in ip_set}
            actual = {endpoint for endpoint in actual if self._ip_of(endpoint) in ip_set}

        issues: List[RoutingIssue] = []
        for endpoint in sorted(expected - actual):
            issues.append(
                RoutingIssue(
                    RoutingCheckType.CTL_ROUTING,
                    _("中控节点 {} 在路由表中缺失(Wrapper=TDBCTL)".format(endpoint)),
                )
            )
        for endpoint in sorted(actual - expected):
            issues.append(
                RoutingIssue(
                    RoutingCheckType.CTL_ROUTING,
                    _("路由表存在多余 TDBCTL 条目 {}, 元数据无对应中控(疑似残留)".format(endpoint)),
                )
            )
        return issues

    def check_duplicate_endpoint_routing(self, ips: Optional[List[str]] = None) -> List[RoutingIssue]:
        """
        路由质量比对: 同一 (host, port) 被多条路由重复指向(如两个分片条目指向同一实例)
        @param ips: 只比对命中 ip 的实例, 不传则全量
        """
        endpoint_map: Dict[str, List[str]] = {}
        for entry in self.fetch_ctl_routing():
            if ips and entry.host not in set(ips):
                continue
            endpoint_map.setdefault(entry.endpoint, []).append(entry.server_name)

        issues: List[RoutingIssue] = []
        for endpoint, server_names in sorted(endpoint_map.items()):
            if len(server_names) > 1:
                issues.append(
                    RoutingIssue(
                        RoutingCheckType.DUPLICATE_ENDPOINT,
                        _("同一实例 {} 被多条路由重复指向: {}".format(endpoint, ", ".join(sorted(server_names)))),
                    )
                )
        return issues

    def check_spider_local_routing(self, ips: Optional[List[str]] = None) -> List[RoutingIssue]:
        """
        节点本地路由比对: 各 spider 节点本地 mysql.servers 按角色消费子集, 与 ctl primary 权威集双向比对
        - spider_master 校验 mysql(SPT) 全集, spider_slave 校验 mysql_slave(SPT_SLAVE) 全集
        - 取"角色消费子集"为最低要求语义, 本地表为 ctl primary 全量镜像的节点必然通过, 不会误报
        @param ips: 只比对指定 ip 的 spider 节点的本地路由表, 不传则比对全部 spider 节点
        (需对每个节点各发一次 DRS 查询, 耗时随节点数线性增长; 单节点查询失败记为一条问题并跳过)
        """
        issues: List[RoutingIssue] = []
        ctl_shard_map = self._parse_shard_map(self.fetch_ctl_routing())
        role_to_wrapper = {
            TenDBClusterSpiderRole.SPIDER_MASTER.value: "mysql",
            TenDBClusterSpiderRole.SPIDER_SLAVE.value: "mysql_slave",
        }
        for spider in self._online_spiders(list(role_to_wrapper.keys())):
            if ips and spider.machine.ip not in set(ips):
                continue

            node = self._endpoint(spider)
            wrapper = role_to_wrapper[spider.tendbclusterspiderext.spider_role]
            role = "master" if wrapper == "mysql" else "slave"

            # ctl primary 权威集按角色过滤
            expected_map = {key: value for key, value in ctl_shard_map.items() if key[1] == role}

            try:
                local_entries = [self._parse_entry(row) for row in self._query_servers(node)]
            except NormalSpiderFlowException as e:
                issues.append(
                    RoutingIssue(
                        RoutingCheckType.LOCAL_ROUTING,
                        _("节点 {} 本地路由查询失败, 跳过该节点: {}".format(node, e.message)),
                    )
                )
                continue

            local_map = {key: value for key, value in self._parse_shard_map(local_entries).items() if key[1] == role}
            scope = _("节点 {} 本地路由(Wrapper={})".format(node, wrapper))
            issues.extend(self._diff_shard_map(RoutingCheckType.LOCAL_ROUTING, str(scope), expected_map, local_map))
        return issues

    def check_routing_nodes_connectivity(
        self, wrappers: Optional[List[str]] = None, ips: Optional[List[str]] = None
    ) -> List[RoutingIssue]:
        """
        路由节点连通性探活: 通过 ctl primary 对路由表条目逐个执行转发命令
        TDBCTL CONNECT NODE '{server_name}' EXECUTE 'select 1';
        实测 DRS 多命令请求遇到错误命令会中止后续命令, 因此每个节点独立发一次 DRS 调用,
        并用线程池并发控制整体耗时(单节点一次调用约 0.3s)
        @param wrappers: 只探活指定 Wrapper 的条目(如 ["mysql", "mysql_slave"])
        @param ips: 只探活 Host 命中指定 ip 的条目
        两个参数都为空时, 默认探活全部条目
        @return: 异常节点问题列表, 空列表表示全部路由节点连通正常
        """
        entries = self.fetch_ctl_routing()
        if wrappers:
            wrapper_set = set(wrappers)
            entries = [entry for entry in entries if entry.wrapper in wrapper_set]
        if ips:
            ip_set = set(ips)
            entries = [entry for entry in entries if entry.host in ip_set]
        if not entries:
            return []

        issues: List[RoutingIssue] = []
        with ThreadPoolExecutor(max_workers=_CONNECTIVITY_PROBE_WORKERS) as pool:
            # 按 entries 顺序收集结果, 保证输出顺序稳定
            futures = [pool.submit(self._probe_node_connectivity, entry) for entry in entries]
            for future in futures:
                issue = future.result()
                if issue is not None:
                    issues.append(issue)
        return issues

    def _probe_node_connectivity(self, entry: RoutingEntry) -> Optional[RoutingIssue]:
        """
        对单个路由节点执行转发探活
        说明: 基础设施连通性已由 fetch_ctl_routing 阶段验证, 此处单节点调用失败
        (含 DRS 调用异常)均按该节点连通性问题处理, 报错原文带 host#port 或 server_name 可人工定位
        """
        try:
            res = DRSApi.v2_short_rpc(
                {
                    "addresses": [self._ctl_primary_address],
                    "cmds": [
                        "set tc_admin=1",
                        "TDBCTL CONNECT NODE '{}' EXECUTE 'select 1';".format(entry.server_name),
                    ],
                    "force": False,
                    "bk_cloud_id": self.cluster.bk_cloud_id,
                    "skip_set_names": True,
                }
            )
        except Exception as e:  # noqa
            return self._build_connectivity_issue(entry, str(e))

        error_msg = res[0].get("error_msg") or ""
        cmd_results = res[0].get("cmd_results") or []
        if not error_msg:
            # cmd_results 逐条判错(正常应含 tc_admin 与探活两条结果, 每条结果回显 cmd 原文)
            for cmd_result in cmd_results:
                if cmd_result.get("error_msg"):
                    error_msg = cmd_result["error_msg"]
                    break
        if not error_msg and len(cmd_results) < 2:
            # 返回结果条数与下发命令数不符(协议异常), 无法确认探活结果, 按节点异常处理
            error_msg = _("探活命令返回结果不完整, cmd_results 长度为 {}".format(len(cmd_results)))
        if not error_msg:
            return None
        return self._build_connectivity_issue(entry, error_msg)

    @staticmethod
    def _build_connectivity_issue(entry: RoutingEntry, error_msg: str) -> RoutingIssue:
        return RoutingIssue(
            RoutingCheckType.NODE_CONNECTIVITY,
            _("路由节点 {}({} {}) 通过中控转发访问异常: {}".format(entry.server_name, entry.wrapper, entry.endpoint, error_msg)),
        )

    # ==================== 组合入口 ====================

    def validate_all_routing(
        self,
        include_local_routing: bool = True,
        ips: Optional[List[str]] = None,
    ) -> List[RoutingIssue]:
        """
        执行全部路由一致性校验
        @param include_local_routing: 是否包含节点本地路由比对(需对每个 spider 节点各发一次 DRS 查询,
                                      提单同步链路可按需关闭)
        @param ips: 精准校验的 ip 列表, 透传给各校验方法; 不传则全量比对
        @return: 问题列表, 空列表表示全部通过
        """
        issues: List[RoutingIssue] = []
        issues.extend(self.check_spider_nodes_routing(ips=ips))
        issues.extend(self.check_storage_shard_routing(ips=ips))
        issues.extend(self.check_ctl_nodes_routing(ips=ips))
        issues.extend(self.check_duplicate_endpoint_routing(ips=ips))
        if include_local_routing:
            issues.extend(self.check_spider_local_routing(ips=ips))
        return issues
