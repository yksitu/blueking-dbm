"""
TencentBlueKing is pleased to support the open source community by making 蓝鲸智云-DB管理系统(BlueKing-BK-DBM) available.
Copyright (C) 2017-2023 THL A29 Limited, a Tencent company. All rights reserved.
Licensed under the MIT License (the "License"); you may not use this file except in compliance with the License.
You may obtain a copy of the License at https://opensource.org/licenses/MIT
Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
specific language governing permissions and limitations under the License.
"""

import copy
import logging.config
from dataclasses import asdict
from typing import Any, Dict, List, Optional

from django.utils.translation import gettext as _

from backend.constants import IP_PORT_DIVIDER
from backend.db_meta.api.db_module.version import get_layer_package
from backend.db_meta.enums import AccessLayer, TenDBClusterSpiderRole
from backend.db_meta.exceptions import ClusterNotExistException
from backend.db_meta.models import Cluster, ProxyInstance
from backend.flow.engine.bamboo.scene.common.builder import Builder, SubBuilder
from backend.flow.engine.bamboo.scene.mysql.deploy_peripheraltools.subflow import standardize_mysql_cluster_subflow
from backend.flow.engine.bamboo.scene.spider.common.common_sub_flow import (
    add_spider_masters_sub_flow,
    add_spider_slaves_sub_flow,
)
from backend.flow.engine.bamboo.scene.spider.common.exceptions import NormalSpiderFlowException
from backend.flow.engine.validate.base_validate import BaseValidator
from backend.flow.engine.validate.exceptions import CheckDisasterToleranceException
from backend.flow.plugins.components.collections.mysql.flow_output_summary import MysqlFlowOutputSummaryComponent
from backend.flow.plugins.components.collections.spider.spider_db_meta import SpiderDBMetaComponent
from backend.flow.utils.mysql.flow_output_presets.instance_change import InstanceChangeAction
from backend.flow.utils.mysql.mysql_act_dataclass import DBMetaOPKwargs
from backend.flow.utils.mysql.mysql_context_dataclass import SystemInfoContext
from backend.flow.utils.spider.spider_db_meta import SpiderDBMeta

logger = logging.getLogger("flow")


class TenDBClusterAddNodesFlow(object):
    """
    构建TenDB Cluster 添加 spider 节点；添加不同角色的spider，处理方式不一样
    目前只支持spider_master/spider_slave 角色的添加
    支持不同云区域的合并操作
    ticket_data参数：
        {
          "uid": "1",
          "created_by": "xxx",
          "bk_biz_id": "1",
          "ticket_type": "TENDBCLUSTER_SPIDER_ADD_NODES",
          "infos": [
                      {
                        "cluster_id": 1,
                        "add_spider_role": "spider_master"
                        "spider_ip_list":  [
                          {"ip":"x","bk_cloud_id": 0,"bk_host_id":1},
                          {"ip":"x","bk_cloud_id": 0,"bk_host_id":2}
                        ],
                        "resource_spec": {"spider":{'id':1,'xxx':'xxx'}}
                      }
                ]

        }
    """

    def __init__(self, root_id: str, data: Optional[Dict]):
        """
        @param root_id : 任务流程定义的root_id
        @param data : 单据传递参数
        """
        self.root_id = root_id
        self.data = data

    @staticmethod
    def get_spider_pkg_id_for_module(db_module_id: int) -> int:
        """按 DB 模块接入层绑定的版本，获取待添加 spider 节点的介质包 ID。

        新增 spider 的版本跟随模块绑定版本，不再参考集群内已有 spider 的版本。

        :param db_module_id: 集群所属的 DB 模块 ID，必填
        :return: int，spider 介质包 ID

        边界 / 异常：
          - 模块接入层未绑定版本      -> 抛 DBModuleVersionNotSetException，提示需要先添加版本
          - 绑定版本下没有介质包      -> 抛 DBModuleVersionException
        """
        return get_layer_package(db_module_id, AccessLayer.PROXY).id

    @staticmethod
    def _build_add_items(
        cluster: Cluster,
        add_spider_role: TenDBClusterSpiderRole,
        add_spider_hosts: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """按调用方持有的 cluster 对象直接装配"spider 扩容摘要" items（对齐 :class:`InstanceChangeSummarySerializer`）。

        设计要点 / 怎么做：
          - 调用方（:meth:`add_spider_master_notes` / :meth:`add_spider_slave_notes`）已持有
            :class:`Cluster` model 实例，本方法直接复用，**不再重复反查 db_meta**。
          - 端口按角色反查：spider_master / spider_slave 端口通常不同，须精确到角色；
            扩容语义下该角色至少应有一个存量 spider（否则应走"部署"单据而非"扩容"）。
          - `.value` 显式取字符串，用于 QuerySet 过滤与出参 extra 展示；避免依赖
            :class:`StrStructuredEnum` 的隐式 ``__str__`` 序列化行为。
          - db_meta 约束下同业务同 IP:Port 唯一归属一个集群，`instance` 单键即可承载幂等；
            集群归属通过一等字段 `cluster_domain` 表达。

        :param cluster: 集群 model 实例；调用方已持有，直接复用避免二次反查
        :param add_spider_role: 待接入的 spider 角色枚举，必须是
                                :class:`TenDBClusterSpiderRole.SPIDER_MASTER` 或
                                :class:`TenDBClusterSpiderRole.SPIDER_SLAVE`
        :param add_spider_hosts: 待接入的 spider 机器列表；每项至少含 ``ip`` 字段
        :return: 摘要行列表；结构严格对齐 InstanceChangeSummarySerializer 字段契约；
                 ``add_spider_hosts`` 为空或该角色下无存量 spider 时返回空列表，
                 由外层调用方走 "items 空 → no-op" 分支，不阻塞流程。

        边界 / 异常：
          - ``add_spider_hosts`` 为空 -> 返回空列表（属兜底防御，主流程更早的容灾校验
            会先失败）；
          - 目标角色下无存量 spider -> 返回空列表（属兜底防御，扩容语义下不应发生）。
        """
        if not add_spider_hosts:
            return []

        # 按角色精确反查端口：spider_master / spider_slave 端口通常不同
        proxy_ref: Optional[ProxyInstance] = cluster.proxyinstance_set.filter(
            tendbclusterspiderext__spider_role=add_spider_role.value,
        ).first()
        if proxy_ref is None:
            return []
        port: int = int(proxy_ref.port)

        return [
            {
                "cluster_domain": cluster.immute_domain,
                "instance": f"{new_spider['ip']}{IP_PORT_DIVIDER}{port}",
                "action": InstanceChangeAction.ADD.value,
                "status": "success",
                "related_instance": "",
                "message": "",
                # 扩展信息承载 spider 角色语义，供前端区分 spider_master / spider_slave
                "extra": _("操作角色{}").format(add_spider_role.value),
            }
            for new_spider in add_spider_hosts
        ]

    def add_spider_nodes(self):
        """
        定义TenDB Cluster扩容接入层的后端流程
        增加单据临时ADMIN账号的添加和删除逻辑
        """
        pipeline = Builder(root_id=self.root_id, data=self.data)
        sub_pipelines = []
        for info in self.data["infos"]:
            # spider 版本跟随集群所属 DB 模块绑定的版本
            db_module_id: int = Cluster.objects.get(id=int(info["cluster_id"])).db_module_id
            spider_pkg_id: int = self.get_spider_pkg_id_for_module(db_module_id)
            sub_pipelines.append(
                self.add_spider_nodes_with_cluster(
                    cluster_id=info["cluster_id"],
                    add_spider_role=info["add_spider_role"],
                    add_spider_hosts=info["spider_ip_list"],
                    global_pkg_id=spider_pkg_id,
                    # 仅"扩容"单据顶层入口开启摘要写入；衍生 flow（Rebuild / Switch /
                    # DisasterRecover）不传该参数，走默认 False，天然不会误落 ADD 摘要行。
                    is_print_summary=True,
                )
            )

        pipeline.add_parallel_sub_pipeline(sub_flow_list=sub_pipelines)
        # 启动接入单据值守监听
        pipeline.run_pipeline_with_sidecar(
            check_ai_monitor_cluster_list=[int(info["cluster_id"]) for info in self.data["infos"]],
            init_trans_data_class=SystemInfoContext(),
        )

    def add_spider_nodes_with_cluster(
        self,
        cluster_id: int,
        add_spider_role: TenDBClusterSpiderRole,
        add_spider_hosts: list,
        new_db_module_id: int = 0,
        global_pkg_id: int = 0,
        is_check_disaster_tolerance_level: bool = True,
        is_rebuild: bool = False,
        is_print_summary: bool = False,
        is_autofix: bool = False,
    ):
        """
        定义添加spider节点的通用子流程
        @param cluster_id: 集群id
        @param add_spider_role: 添加spider角色
        @param add_spider_hosts: 添加spider机器列表
        @param new_db_module_id: 新的db_module_id
        @param global_pkg_id: 全局包id
        @param is_check_disaster_tolerance_level: 是否检查容灾级别
        @param is_rebuild: 是否是重建场景, 默认False, 代表非重建场景
        @param disable_manual_confirm: 是否禁用人工确认，默认是不禁用的。但特殊情况可以禁用，比如自愈所产生的替换单据
        @param is_print_summary: 是否在本子流程尾部写入"spider 变更摘要"节点，默认False；
            - True：仅供 "spider 扩容顶层入口"（:meth:`add_spider_nodes`）调用；开关会向下透传至
              :meth:`add_spider_master_notes` / :meth:`add_spider_slave_notes`，由分支方法就地
              调用 :meth:`_build_add_items_for_info` 装配 ADD 语义的 InstanceChangeSummary 行。
            - False：保持内部方法纯净；供衍生 flow（Rebuild / Switch / DisasterRecover）复用时
              避免误落"扩容"语义摘要。本方法自身不装配 items，只做开关的透传。
        @param is_autofix: 是否自动修复场景，默认是False, 自愈复用需要True
        """

        # 获取对应集群相关对象
        try:
            cluster = Cluster.objects.get(id=cluster_id, bk_biz_id=int(self.data["bk_biz_id"]))
        except Cluster.DoesNotExist:
            raise ClusterNotExistException(
                cluster_id=cluster_id, bk_biz_id=int(self.data["bk_biz_id"]), message=_("集群不存在")
            )

        # 在做一下容灾级别检查，因为flow validator 只能做前置检验，这是没有申请到机器，所以只能在flow构建时判断
        # 查询出集群已经存在的spider信息
        # spider_slave角色不做容灾检查
        if add_spider_role == TenDBClusterSpiderRole.SPIDER_MASTER:
            exists_hosts = [
                {"ip": i.machine.ip, "sub_zone_id": i.machine.bk_sub_zone_id, "rack_id": i.machine.bk_rack_id}
                for i in cluster.proxyinstance_set.filter(tendbclusterspiderext__spider_role=add_spider_role)
            ]
            if is_check_disaster_tolerance_level and not BaseValidator.check_disaster_tolerance_level(
                cluster, add_spider_hosts + exists_hosts
            ):
                raise CheckDisasterToleranceException(
                    message=_(
                        "[{}]集群spider节点不满足容灾要求[{}]，请检查，添加后预期节点信息:{}".format(
                            cluster.immute_domain, cluster.disaster_tolerance_level, add_spider_hosts + exists_hosts
                        )
                    )
                )

        # 补充这次单据需要的隐形参数，spider版本以及字符集
        sub_flow_context = {
            "uid": self.data["uid"],
            "bk_biz_id": cluster.bk_biz_id,
            "cluster_id": cluster.id,
            "created_by": self.data["created_by"],
            "ticket_type": self.data["ticket_type"],
            "spider_ip_list": add_spider_hosts,
            "new_db_module_id": new_db_module_id,
            "global_pkg_id": global_pkg_id,
        }

        if add_spider_role == TenDBClusterSpiderRole.SPIDER_MASTER:

            # 加入spider-master 子流程
            return self.add_spider_master_notes(
                sub_flow_context=sub_flow_context,
                cluster=cluster,
                new_db_module_id=new_db_module_id,
                global_pkg_id=global_pkg_id,
                is_rebuild=is_rebuild,
                is_print_summary=is_print_summary,
                is_autofix=is_autofix,
            )

        elif add_spider_role == TenDBClusterSpiderRole.SPIDER_SLAVE:

            # 加入spider-slave 子流程
            return self.add_spider_slave_notes(
                sub_flow_context=sub_flow_context,
                cluster=cluster,
                new_db_module_id=new_db_module_id,
                global_pkg_id=global_pkg_id,
                is_rebuild=is_rebuild,
                is_print_summary=is_print_summary,
                is_autofix=is_autofix,
            )

        else:
            # 理论上不会出现，出现就中断这次流程构造
            raise NormalSpiderFlowException(
                message=_("[{}]This type of role addition is not supported".format(add_spider_role))
            )

    def add_spider_master_notes(
        self,
        sub_flow_context: dict,
        cluster: Cluster,
        new_db_module_id: int = 0,
        global_pkg_id: int = 0,
        is_rebuild: bool = False,
        is_print_summary: bool = False,
        is_autofix: bool = False,
    ):
        """
        定义spider master集群部署子流程
        目前产品形态 spider专属一套集群，所以流程只支持spider单机单实例安装
        @param sub_flow_context: 子流程上下文, 一般是基础上流程的上下文
        @param cluster: 集群对象
        @param new_db_module_id: 新的db_module_id，默认是0, 表示不指定， 则使用当前集群的db_module_id
        @param global_pkg_id: spider介质包id， 默认是0, 表示不指定，获取版本最新介质包部署
        @param is_rebuild: 是否是重建场景, 默认False, 代表非重建场景
        @param is_print_summary: 是否在子流程尾部追加"写入spider变更摘要"act，默认False；
            - True：本方法调用 :meth:`_build_add_items_for_info` 就地装配 ADD 语义的
              InstanceChangeSummary 行（角色固定 spider_master）并挂到 sub_pipeline 尾部；
            - False：不挂载摘要节点，供衍生 flow（Rebuild / Switch / DisasterRecover）
              复用时避免误落"扩容"语义摘要。
        @param is_autofix: 是否自动修复场景，默认是False, 自愈复用需要True
        """

        # 启动子流程
        sub_pipeline = SubBuilder(root_id=self.root_id, data=copy.deepcopy(sub_flow_context))

        # 阶段1 根据场景执行添加spider-master子流程
        sub_pipeline.add_sub_pipeline(
            sub_flow=add_spider_masters_sub_flow(
                cluster=cluster,
                add_spider_masters=sub_flow_context["spider_ip_list"],
                root_id=self.root_id,
                uid=sub_flow_context["uid"],
                parent_global_data=sub_flow_context,
                is_add_spider_mnt=False,
                new_db_module_id=new_db_module_id,
                global_pkg_id=global_pkg_id,
                is_rebuild=is_rebuild,
                is_autofix=is_autofix,
            )
        )

        # 阶段2 变更db_meta数据
        # 如果是重建场景，不需要再对db_meta进行变更
        if not is_rebuild:
            sub_pipeline.add_act(
                act_name=_("更新DBMeta元信息"),
                act_component_code=SpiderDBMetaComponent.code,
                kwargs=asdict(DBMetaOPKwargs(db_meta_class_func=SpiderDBMeta.add_spider_master_nodes_apply.__name__)),
            )

        # 阶段3 安装周边程序
        sub_pipeline.add_sub_pipeline(
            sub_flow=standardize_mysql_cluster_subflow(
                bk_cloud_id=cluster.bk_cloud_id,
                bk_biz_id=cluster.bk_biz_id,
                instances=[
                    "{}:{}".format(spider["ip"], cluster.proxyinstance_set.first().port)
                    for spider in sub_flow_context["spider_ip_list"]
                ],
                root_id=self.root_id,
                data=copy.deepcopy(sub_flow_context),
                with_actuator=False,
            )
        )

        # 阶段4（可选）写入spider变更摘要：必须放在 build_sub_process 之前才能追加进 pipeline。
        # 幂等由 InstanceChangeSummarySerializer.table_primary_key = "instance" 保证：
        # 同 IP:Port 重复写入 → 后写覆盖前写。
        if is_print_summary:
            sub_pipeline.add_act(
                act_name=_("写入spider变更摘要"),
                act_component_code=MysqlFlowOutputSummaryComponent.code,
                kwargs={
                    "preset": "instance_change",
                    "items": self._build_add_items(
                        cluster,
                        TenDBClusterSpiderRole.SPIDER_MASTER,
                        sub_flow_context["spider_ip_list"],
                    ),
                },
            )

        return sub_pipeline.build_sub_process(sub_name=_("[{}]添加spider-master节点流程".format(cluster.name)))

    def add_spider_slave_notes(
        self,
        sub_flow_context: dict,
        cluster: Cluster,
        new_db_module_id: int = 0,
        global_pkg_id: int = 0,
        is_rebuild: bool = False,
        is_print_summary: bool = False,
        is_autofix: bool = False,
    ):
        """
        添加spider-slave节点的子流程流程逻辑
        必须集群存在从集群，才能添加
        @param sub_flow_context: 子流程上下文, 一般是基础上流程的上下文
        @param cluster: 集群对象
        @param new_db_module_id: 新的db_module_id，默认是0, 表示不指定， 则使用当前集群的db_module_id
        @param global_pkg_id: spider介质包id， 默认是0, 表示不指定，获取版本最新介质包部署
        @param is_rebuild: 是否是重建场景, 默认False, 代表非重建场景
        @param is_print_summary: 是否在子流程尾部追加"写入spider变更摘要"act，默认False；
            - True：本方法调用 :meth:`_build_add_items_for_info` 就地装配 ADD 语义的
              InstanceChangeSummary 行（角色固定 spider_slave）并挂到 sub_pipeline 尾部；
            - False：不挂载摘要节点，供衍生 flow（Rebuild / Switch / DisasterRecover）
              复用时避免误落"扩容"语义摘要。
        @param is_autofix: 是否自动修复场景，默认是False, 自愈复用需要True
        """

        sub_pipeline = SubBuilder(root_id=self.root_id, data=copy.deepcopy(sub_flow_context))

        # 阶段1 根据场景执行添加spider-slave子流程
        sub_pipeline.add_sub_pipeline(
            sub_flow=add_spider_slaves_sub_flow(
                cluster=cluster,
                add_spider_slaves=sub_flow_context["spider_ip_list"],
                root_id=self.root_id,
                uid=sub_flow_context["uid"],
                parent_global_data=copy.deepcopy(sub_flow_context),
                new_db_module_id=new_db_module_id,
                global_pkg_id=global_pkg_id,
                is_rebuild=is_rebuild,
                is_autofix=is_autofix,
            )
        )
        # 阶段2 变更db_meta数据
        # 如果是重建场景，不需要再对db_meta进行变更
        if not is_rebuild:
            sub_pipeline.add_act(
                act_name=_("更新DBMeta元信息"),
                act_component_code=SpiderDBMetaComponent.code,
                kwargs=asdict(DBMetaOPKwargs(db_meta_class_func=SpiderDBMeta.add_spider_slave_nodes_apply.__name__)),
            )

        # 阶段3 安装周边程序
        sub_pipeline.add_sub_pipeline(
            sub_flow=standardize_mysql_cluster_subflow(
                bk_cloud_id=cluster.bk_cloud_id,
                bk_biz_id=cluster.bk_biz_id,
                instances=[
                    "{}:{}".format(spider["ip"], cluster.proxyinstance_set.first().port)
                    for spider in sub_flow_context["spider_ip_list"]
                ],
                root_id=self.root_id,
                data=copy.deepcopy(sub_flow_context),
                with_actuator=False,
                with_bk_plugin=False,
                with_instance_standardize=False,
                with_collect_sysinfo=False,
            )
        )

        # 阶段4（可选）写入spider变更摘要：必须放在 build_sub_process 之前才能追加进 pipeline。
        # 幂等由 InstanceChangeSummarySerializer.table_primary_key = "instance" 保证。
        if is_print_summary:
            sub_pipeline.add_act(
                act_name=_("写入spider变更摘要"),
                act_component_code=MysqlFlowOutputSummaryComponent.code,
                kwargs={
                    "preset": "instance_change",
                    "items": self._build_add_items(
                        cluster,
                        TenDBClusterSpiderRole.SPIDER_SLAVE,
                        sub_flow_context["spider_ip_list"],
                    ),
                },
            )

        return sub_pipeline.build_sub_process(sub_name=_("[{}]添加spider-slave节点流程".format(cluster.name)))
