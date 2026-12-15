# NooShare Warehouse Probe

PostgreSQL 结构探针，用于验证 NooShare 矩阵的 Warehouse 完整性。

## 功能

- **分层采集**：Layer 1（Database/Schemas）→ Layer 2（Relations/Columns/Constraints/Indexes）→ Layer 3（Statistics）
- **事务隔离**：`autocommit=True` + 显式独立事务，失败不影响后续查询
- **脱敏诊断**：日志和 Artifact 仅包含 SQLSTATE 和异常类名，不含原始错误消息
- **只读约束**：`SET TRANSACTION READ ONLY` + `statement_timeout`，禁止任何写入
- **必需/可选语义**：缺失必需项判为 FAIL，缺失可选项判为 PARTIAL

## 运行方式

### 手动触发（推荐）

在 GitHub 仓库页面：Actions → Pro Infrastructure Probe → Run workflow

### 本地运行

```bash
# 配置 stunnel 隧道（需要 PROPOSAL secret）
export PROPOSAL='<stunnel-psk-and-connection-params>'

# 运行探针
uv run .github/scripts/pro_infrastructure_probe.py

# 运行测试
uv run pytest .github/scripts/test_probe.py -v
```

## 输出

探针生成 JSON 格式的 Warehouse 清单，包含：
- 数据库基本信息（名称、版本）
- Schema 列表及状态
- 表、列、约束、索引的完整清单
- 可选的统计信息（行数估计）

## 仓库结构

| 路径 | 说明 |
|------|------|
| `.github/scripts/` | 探针脚本和测试套件 |
| `.github/workflows/` | CI/CD 工作流定义 |

## 文档

- 设计文档：`../nooshare-design/implementation-docs/warehouse-probe/`
- 矩阵架构：`../nooshare-design/architecture/matrix.md`
- 工程不变量：`../nooshare-noos/knowledge/`

## License

MIT
