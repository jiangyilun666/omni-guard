# Security Self-Assessment — `omni-guard`

> **日期**：2026-12-21（UTC 基线） · **分支**：`main` · **扫描时提交**：`800ac159f9c0`（短哈希）
> **工具**：semgrep 1.190.0 · gitleaks 8.30.1 · trivy 0.77.0 · osv-scanner 2.8.0 · pip-audit 2.10.1（适用时）
> **性质**：自动化自检，**不是第三方审计、渗透测试、认证或 LLM 红队**。聚合报告（14 个仓库）：https://github.com/jiangyilun666/jiangyilun666/blob/main/SECURITY-REPORT.md

## 结果摘要

| 检查 | 结果 |
| --- | --- |
| semgrep（`p/security-audit`） | 0 |
| gitleaks（完整历史 + 工作区，redacted） | 0 条（复扫）；初次原始命中 1 条，全部审阅为测试材料 |
| trivy（vuln + misconfig） | 0 漏洞 / 0 配置错误 |
| osv-scanner（lockfile/manifest） | N/A——未发现 OSV 支持的 lockfile/manifest（exit 128） |
| pip-audit（Python，隔离 venv） | N/A（无 pyproject.toml） |

## 发现与处置

- gitleaks 初次 1 条命中：`test/redlines.test.ts` 里故意构造的 secret-shaped query token 测试输入；已加 `.gitleaks.toml` 精确允许该测试文件；复扫 0 条。报告正文不再重复该字面量（历史提交中仍含测试串，由 `.gitleaks.toml` 的精确规则覆盖）。
- semgrep 0 / trivy 0。没有 lockfile，OSV 找不到包源（exit 128）；npm 依赖审计覆盖有限（不声称依赖干净）。

- **0.5.0 深挖（2026-12-22）**：tag/session taint（`ActionDef.tags`、`SequenceAppliesTo.tags`、`TaintTracker.setSessionLabels`/`sessionLabels`；`match` 返回 session∪value；上限 64 可清空），让 TrustGate 的 tag taint 由同一 guard sequence 引擎重算；88 tests；报告 contentDigest 更新为 `b62ab9d2…`；policy/approval 形式化结果不变。**自定义 tag 规则与 session labels 只由测试覆盖、不在符号模型中**（VERIFICATION.md 已写明）。
- **0.4.0 深挖（2026-12-22）**：新增资源状态绑定审批（TOCTOU v2：`GuardContext.stateDigest`；过期/缺失 → `APPR_STATE_CHANGED`，非法 → `GUARD_INVALID_STATE_DIGEST`）；新增零依赖 MCP stdio server（`bin/omni-guard-mcp.mjs`，暴露 `guard_evaluate` 与 `guard_verify`）；审批状态机形式化扩展到 **3 场景 / 12,592 sequences / 50,368 transitions / 9 invariants / 3 negative controls**（原 11,296 / 8 / 2），新增 `state-binding` 场景与 `state-binding-prevents-stale-execute` 不变量；84 tests；报告 contentDigest 更新为 `36bbdbb5…`。**范围仍是有限域上的有界验证，不是通用证明**；0.4.0 仍是 preview、未经第三方审计。
- 2026-12-22 复扫：semgrep 0、gitleaks **0**（修复了 2026-12-22 发现的历史误报：报告正文引用测试 token 导致 1 条 generic-api-key；已从正文移除，`.gitleaks.toml` 只对审阅过的测试字面量加精确 allowlist，历史中的测试串由该规则覆盖）、trivy 0、OSV N/A（无 lockfile，exit 128）。

## 覆盖范围与限制

- 覆盖范围：semgrep（`p/security-audit` 规则）、gitleaks（完整 Git 历史 + 工作区，redacted）、trivy（依赖漏洞 + 配置错误；未启用 secret 扫描器，避免与 gitleaks 重复）、osv-scanner（lockfile/manifest）、pip-audit（仅 Python 项目、隔离 venv）。
- **没有做**：DAST、模糊测试、LLM/prompt-injection 红队、人工逐行审计、依赖升级的运行时回归；**不是第三方审计、不是认证、不是渗透测试**。
- 依赖覆盖受 lockfile 限制：仅 `omni` 提交了锁文件；Python 仓库只有 `pyproject.toml`（`pip-audit` 审计隔离环境里解析出的依赖）；多个 JS 仓库没有 lockfile，OSV/Trivy 可能找不到包源——"扫描无发现"不等于"依赖干净"。
- 规则库/漏洞库（semgrep registry、OSV、Trivy DB）会随时间变化，工具版本固定而**漏洞库快照不固定**，重跑结果可能变化。
- gitleaks 历史扫描包含测试夹具/生成物；已审阅的 `.gitleaks.toml` 允许项仅限测试材料（不得加入真实密钥）。
- trivy 没有复现 `omni` 的 pnpm 依赖告警，而 OSV-Scanner 复现了——不同工具对 lockfile 的覆盖不同；本报告以 OSV 结果为准。


## 复现

```bash
# Linux x86_64：安装固定版本工具（SHA-256 校验）并复扫
bash security/reproduce.sh --install

# 其他系统：按 security/README.md 安装相同版本后
bash security/reproduce.sh
```

输出在 `security/out/`（gitignored）；CI 工作流 `.github/workflows/security.yml` 每周与 push 时运行同一脚本，原始结果保留 14 天。更细的工具矩阵与聚合结论见 [aggregate report](https://github.com/jiangyilun666/jiangyilun666/blob/main/SECURITY-REPORT.md)。

---

*本报告由扫描结果 + 人工 triage 生成；如果数字、路径或处置有误，请开 issue 或发邮件到 3688079239@qq.com。安全漏洞请按 [SECURITY.md](SECURITY.md) 私下报告，不要在公开 issue 贴利用细节。*
