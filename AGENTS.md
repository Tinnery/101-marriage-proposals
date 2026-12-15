# AGENTS.md

> **101-marriage-proposals 仓库的 Agent 入口。**
> 本文件只放规则与路由，不堆知识正文。

---

## 仓库定位

**Public 基础设施探针仓库**，用于验证 NooShare 矩阵的 Warehouse 结构完整性。

仓库名称 `101-marriage-proposals` 是用户有意选择的伪装名称，不代表实际内容。内部技术职责是 PostgreSQL Inventory Probe。

---

## .github/ — Probe Infrastructure

### Pro Infrastructure Probe

`.github/workflows/pro-infrastructure.yml` 通过 stunnel SNI 隧道连接 pro 主机 PostgreSQL，执行只读结构探针：

- **SNI 路由**：`pg.noos.com:27002` → PostgreSQL 18.1
- **Secret**：`PROPOSAL`（包含 stunnel PSK 和连接参数）
- **探针脚本**：`.github/scripts/pro_infrastructure_probe.py`
- **测试套件**：`.github/scripts/test_probe.py`（40 个单元测试）
- **Artifact 策略**：仅 `workflow_dispatch` 手动触发时上传，保留 1 天

### 探针能力

- **Layer 1（必需）**：Database Info, Schemas
- **Layer 2（必需）**：Relations, Columns, Constraints, Indexes
- **Layer 3（可选）**：Data Statistics（reltuples, pg_stat_user_tables）

### 安全特性

- **事务隔离**：`autocommit=True` + 显式独立事务，失败不影响后续查询
- **脱敏诊断**：日志和 Artifact 仅包含 SQLSTATE 和异常类名，不含原始错误消息
- **只读约束**：`SET TRANSACTION READ ONLY` + `statement_timeout`，禁止任何写入
- **必需/可选语义**：缺失必需项判为 FAIL，缺失可选项判为 PARTIAL

---

## 文档路由

| 内容 | 位置 |
|------|------|
| 设计文档 | `../nooshare-design/implementation-docs/warehouse-probe/` |
| 矩阵架构 | `../nooshare-design/architecture/matrix.md` |
| 工程不变量 | `../nooshare-noos/knowledge/` |
| Workenv 操作规则 | `../nooshare-workenv/AGENTS.md` |

---

## 结构纪律

1. **平铺结构**：禁止按认知类型预建子目录。
2. **按需建目录**：有真实资产时才建。
3. **Git 是唯一记录**：禁止旁置台账。
4. **公共仓库文档禁令**：文字材料存于 design 仓，本仓只做入口。
5. **AGENTS.md 职责**：只放规则与路由。
