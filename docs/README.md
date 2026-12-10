# 项目文档

根目录 [README](../README.md) 是安装、配置和日常使用入口；本目录只保留需要长期查阅的深度说明。

| 文档 | 内容 |
| --- | --- |
| [php2shell-review.md](php2shell-review.md) | PHP2Shell 判据复核、社区误判边界、离线六规则、五类链路矩阵与报告对比 |
| [java4shell-review.md](java4shell-review.md) | Java4Shell / CVE-2026-114938 的官方来源、适用条件、主机与软件包证据 |
| [capability-comparison.md](capability-comparison.md) | 与参考实现及社区项目的逐项能力对照、安全边界与取舍 |
| [validation-history.md](validation-history.md) | 按版本记录的本地验证、发布回执与环境限制（历史归档） |

其他位置：

- [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) 与 [licenses/](../licenses/)：第三方来源、固定快照与许可。
- [scripts/CVE-2026-142748/](../scripts/CVE-2026-142748/)：参考实现与候选表的只读快照，不参与 Rust 构建；其中的 `README.md`、`poc.py-readme` 保留原始出处，不是本项目文档。

维护约定：使用流程写 README，判据与来源写本目录；同一主题只保留一份深度说明，历史验证按版本追加，不复制到 README。
