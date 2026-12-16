# AGENTS.md

> **Agent 执行约束。修改前先读此文件。**

---

## A. 修改边界

- 不得擅自修改、删除或重写 `chapters/`、`her-perspective/`、`assets/`、`data/`、`research/` 下的创作内容。
- 不得为技术维护清理与当前任务无关的文件。
- 不得新增 `ARCHITECTURE.md`、`OPERATIONS.md`、`DEPLOYMENT.md` 等技术文档。

## B. 脚本与测试入口

| 文件 | 路径 |
|------|------|
| 基础设施探针 | `.github/scripts/pro_infrastructure_probe.py` |
| 探针测试 | `.github/scripts/test_probe.py` |
| 探针工作流 | `.github/workflows/pro-infrastructure.yml` |
| 只读查询程序 | `.github/scripts/db_reader.py` |
| 只读查询测试 | `.github/scripts/test_db_reader.py` |
| 只读查询工作流 | `.github/workflows/db-read.yml` |
| 请求加密公钥 | `.github/scripts/db_reader_request_public.pem` |

测试执行：

```bash
cd .github/scripts && python -m pytest test_probe.py test_db_reader.py -v
```

## C. 数据库安全

- PostgreSQL 凭据只能从现有 GitHub Environment Secret `PROPOSAL` 注入，不得硬编码；解密私钥使用独立 Secret `DB_READER_REQUEST_PRIVATE_KEY`。
- 只读查询复用现有 `PROPOSAL` 连接 Secret；该 Secret 中的 PostgreSQL 登录角色必须是独立的最小权限只读账号。查询程序会在每次连接后检查数据库角色权限，发现写入、建库、建表或提权能力时拒绝执行。不得为同一套连接配置重复维护 `DB_READER_PROPOSAL` Secret。
- 不得在日志、终端输出、测试报告和提交中泄露凭据、连接信息或业务记录。
- 数据库访问必须设置连接级只读，并在每个事务执行 `SET TRANSACTION READ ONLY`。
- 禁止探针和只读查询程序执行 DDL、DML、任意 SQL 或任何写入操作。
- Public 仓库的查询请求必须加密；查询结果必须使用单次请求接收方公钥加密后才能上传 Artifact。
- 不得将明文查询结果写入日志、Artifact、Issue、PR 或仓库文件。
- 查询必须限定授权 Schema、已验证字段、最大行数、最大输出大小和 statement timeout。

## D. 验证原则

- 修改探针或只读查询程序后必须运行对应测试。
- 测试报告必须区分实际通过、跳过和真实数据库集成验证。
- 不得将空实现或占位测试描述为已完成的集成测试。
