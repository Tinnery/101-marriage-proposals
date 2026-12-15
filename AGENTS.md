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
| 探针脚本 | `.github/scripts/pro_infrastructure_probe.py` |
| 测试套件 | `.github/scripts/test_probe.py` |
| 工作流 | `.github/workflows/pro-infrastructure.yml` |

测试执行：

```bash
cd .github/scripts && python -m pytest test_probe.py -v
```

## C. 数据库安全

- PostgreSQL 凭据只能从 GitHub Secrets 注入，不得硬编码。
- 不得在日志、终端输出、测试报告和提交中泄露凭据或连接信息。
- 数据库访问必须保持只读（`SET TRANSACTION READ ONLY`）。
- 禁止通过探针执行 DDL、DML 或任何写入操作。

## D. 验证原则

- 修改探针代码后必须运行测试。
- 测试报告必须区分实际通过、跳过和真实数据库集成验证。
- 不得将空实现或占位测试描述为已完成的集成测试。
