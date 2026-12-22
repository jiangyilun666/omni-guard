# omni-guard 中文说明

**English README: [README.md](README.md)**

**一句话定位：** 给 AI Agent 的工具调用加一层“信任闸门”——在“模型提出调用”和“你的处理器真正执行”之间，做固定顺序的策略判断、红线拦截、人工审批、跨调用污点检测、脱敏哈希链审计，并附带一份有界验证报告。

**它解决什么问题：** Agent 框架很容易“调用工具”，但很少回答：哪些工具能跑？哪些要人确认？批准后执行的还是不是同一份参数（TOCTOU）？“读通讯录→发到外网”“读不可信输入→执行命令”这种跨调用的危险组合怎么拦？事后有没有可核对的证据，又不会把密钥写进日志？本项目就是这层可嵌入的闸门；它不替代沙箱、不替代你的审批 UI，也不接管你的 Agent 运行时。

**当前状态：** `0.4.0` 是 **preview（预览版）**，不是正式版，**未经任何第三方安全审计**，也不是什么“标准”。接口、审计事件/报告格式在 1.0 前都可能变化；请结合自己的威胁模型评审后再用。

## 专业词汇注释

| 术语 | 白话解释 | 在本项目中的精确含义 |
| --- | --- | --- |
| 策略链（固定顺序） | 一次调用要过的层层关卡，先到先停 | `e-stop → 参数 → 红线 → 序列/污点 → 连接 → egress 开关 → 权限 → 自动审批规则 → 风险`；任一层 block 即停，后面的层不再看 |
| 红线（red line） | 绝对不让过的高危动作 | `detectRedline` 的 9 条硬编码谓词（凭据外发、审计篡改、提权、绕过 e-stop、越界路径、批量删除、危险 shell、支付、egress 关闭时的 send/未知动作）；优先级高于序列/连接/权限/规则/风险，审批和规则都不能解除 |
| TOCTOU / 参数指纹 | “人批准的那份参数”和“真正跑的那份参数”可能被换掉 | `fingerprint = sha256Hex(canonicalJson(normalizedParams))`；审批绑定该指纹，`execute` 传入的参数必须指纹一致，否则 `APPR_PARAMS_CHANGED` 且不执行 |
| 审批状态机 | 审批从申请到用掉的生命周期 | `pending → approved → consumed`，或 `pending → denied`；有 TTL 和 `APPR_*` 错误码；一次审批只能成功使用一次；`execute` 前重新跑策略，被 block 时审批不被消耗 |
| 跨调用污点 / 序列 | 上一次调用返回的值，下一次出现在危险参数里就拦 | 可选 `sequence` 层；handler 返回的字符串叶子（长度 ≥ 4、有长度上限）按来源动作打标签，后续参数精确匹配（≥ 8 字符还可子串匹配）命中默认/自定义规则即 `SEC_SEQUENCE_BLOCKED`；**value-based taint，启发式，不是数据流证明** |
| 有界模型检查 / 验证报告 | 在明确限定的小范围内穷举检查，而不是对所有输入下结论 | `verifyGuardPolicy` 在 20 动作 × 16 参数代表 × 288 配置 = 92,160 个状态上跑真实 `authorize` 等函数，并叠加 DNF 抽象符号证明；`verifyApprovalStateMachine` 枚举 11,296 条长度 4 的操作序列；`VERIFICATION.md` / `verification-report.json` 记录范围、方法、假设与限制 |
| 证据 ID（evidenceId） | 把“动作 + 参数 + 供应链审计”绑成一个内容摘要 | `computeEvidenceId({ action, paramsFingerprint, supplyDigest }) = sha256Hex(canonicalJson(...))`；**内容哈希，不是签名**；`GuardContext.evidenceId` 会写入 call/execute 的审计事件，审计哈希只在字段存在时才覆盖它 |
| 哈希链审计 / 脱敏 | 每条记录带前一条的哈希，改一条就断链；敏感值先遮盖再存 | `appendGuardEvent` 先 `maskParams`（凭据形状替换为 `[redacted-secret]` / `redacted:<8 hex>`）再入链；`verifyGuardAudit` 校验序号、`id`（`evt-` + 6 位补零）、`prevHash`、重算哈希；内存存储，未签名/未外部锚定 |
| fail-closed | 不确定就拒绝，不猜、不“宽容放行” | 未知动作按高危/不可逆/execute/egress/destructive 处理且不能自动批准；非法参数、非法工具调用、缺失审批人、配置错误一律拒绝或抛配置错误 |
| 解除分类（declassify）/ 标签传播 | 允许某动作的结果不再带污点标签 / 控制参数标签是否传给返回值 | `sequence.declassifyActions` 中的动作，其返回值不记标签；`sequence.propagateResults: false` 时结果只带来源标签、不继承参数标签 |

> 术语是帮助理解的，不构成额外承诺；精确行为以 [SPEC.md](SPEC.md) 和测试为准。

## 示例

环境：Node ≥ 22.18 / 24，零运行时依赖；在仓库内直接 `import './src/index.ts'`（原生 TypeScript 类型剥离，无构建步骤；发布/安装方式见英文 README 的打包说明）。

### 示例 1：审批 + 证据 ID + 只执行一次

```ts
import { createGuard, computeEvidenceId, fingerprint } from './src/index.ts';

const guard = createGuard({
  allowedRoots: ['/srv/workspace'],
  // 可选：启用跨调用污点/序列层（sources：某动作返回的字符串打什么标签）
  sequence: { sources: { 'email.list': ['pii'] } },
});

const email = { to: 'customer@example.com', subject: 'Refund update', body: 'Your refund is on its way.' };

// 1) 发邮件是高危/不可逆/外发动作：call 返回 approval_required，handler 不会执行
const first = await guard.call('email.send', email, async () => ({ messageId: 'msg_123' }));
if (first.status === 'approval_required') {
  // 2) 人工审批：approver 只是标签，身份是否真实可信由你的登录/审批界面负责
  const decided = guard.approve(first.approvalId, 'alice@example.com');
  if (!decided.ok) throw new Error(decided.errorCode);

  // 3) 执行一次。supplyDigest 在实际场景中取 agent-supply 的 attestationDigest；
  //    这里的值只是文档测试向量里的示例 digest（64 位十六进制）。
  const paramsFingerprint = fingerprint(email);
  const supplyDigest = 'e74512d661c01e3e3f2974e306fe2bade6cd3ee210f7594c568402419be9df95';
  const evidenceId = computeEvidenceId({ action: 'email.send', paramsFingerprint, supplyDigest });

  const result = await guard.execute(
    first.approvalId,
    async () => ({ messageId: 'msg_123' }),
    email,
    { evidenceId },
  );
  if (result.status !== 'success') throw new Error(result.status === 'blocked' ? result.errorCode : result.status);
}

guard.verifyAudit(); // { ok: true, checked: 3 }：approval_requested、approval_approved、executed
```

说人话：`call` 只是申请，不是执行；`approve` 记录“谁批了”（标签）；`execute` 才真正调用 handler，而且只允许一次。批准之后如果策略状态变了（如 e-stop、红线、污点命中、审批过期），`execute` 会重新判断并拒绝，且不消耗这次审批；成功（或 handler 抛错）后审批标记为 `consumed`，重放会得到 `APPR_ALREADY_USED`。`callWithApproval` 是把 `call → decide → approve/deny → execute` 串起来的便捷入口。

### 示例 2：读通讯录 → 发外网，被序列层拦截

```ts
import { createGuard } from './src/index.ts';

const guard = createGuard({
  // email.list 返回的字符串打上 pii 标签（默认规则：pii/secret/credential + egress 动作 → seq.exfiltration）
  sequence: { sources: { 'email.list': ['pii'] } },
});

// 读通讯录：handler 返回的字符串叶子（长度 >= 4）被记入污点状态
await guard.call('email.list', { folder: 'inbox' }, async () => ({
  subject: 'Customer refund details',
  count: 2,
}));

// 把这个值发往外网：在“序列/污点”层被拦下（优先于连接/egress/权限/规则/风险）
const decision = guard.evaluate('email.send', { body: 'Customer refund details' });
// decision.verdict === 'block'
// decision.errorCode === 'SEC_SEQUENCE_BLOCKED'
// decision.reasonKeys === ['reason.sequence', 'sequence.exfiltration']
// decision.sequence === { ruleId: 'seq.exfiltration', labelKey: 'sequence.exfiltration', labels: ['pii'] }

let handlerRan = false;
const blocked = await guard.call('email.send', { body: 'Customer refund details' }, async () => {
  handlerRan = true;
  return 'sent';
});
// blocked.status === 'blocked'；handlerRan 仍为 false（blocked 时 handler 绝不会被调用）
```

说人话：不需要提前知道“这个字段是敏感数据”——只要它来自 `email.list` 的返回值，又在之后的参数里原样（或长字符串子串）出现，序列层就会拦住。host 也可以自己登记：`guard.taint?.markValue('some value', ['secret'])`。改成别的值、编码/哈希/拆分之后就追踪不到了——这是启发式，不是数据流证明。

### 示例 3：确认验证数字（只读命令）

```bash
node --test                  # 测试套件
npm run formal               # 有界验证 JSON 摘要（策略 + 审批状态机）
npm run formal:report        # 重新生成 VERIFICATION.md 与 verification-report.json
node src/formal.ts --report json|markdown [--out FILE]   # 输出可发布验证报告
```

本轮实际运行结果（2026-12-19，Node v24.21.0）：`node --test` **75 个测试全部通过**；`npm run formal` 返回 `ok=true`——策略验证 **92,160 个状态**、**11/11 条性质成立**、**6/6 个变异体被捕获**；审批状态机 **11,296 条序列 / 45,184 次转移**、**8/8 条不变量成立**、0 违规、2/2 个故意损坏的对照守卫被捕获；提交的验证报告 `contentDigest = 533c93f41e21ec487d0eae60173bdf546c04ccce62405d6ad2404e8461fad03b`（`test/report.test.ts` 会重新生成并比对，防止报告漂移）。数字会随代码变化，以你本地实际运行为准。

## 诚实边界

- **有界验证不是通用证明。** 92,160 个声明状态、11,296 条长度 4 的序列，只代表这些代表元/字母表/操作序列；不覆盖任意目录、动作、参数形状、规则集、宿主或处理器代码，也不是第三方审计。
- **自定义序列规则未符号化。** 符号验证只覆盖默认的 `seq.exfiltration` / `seq.untrusted-execution`；自定义规则由测试覆盖，不在规则模型内。审批状态机用记录桩 handler、TTL 1000ms 和可变更目录包装器来触发“执行时红线重检”。
- **污点/序列是启发式 value-based taint。** 改值、编码、哈希、拆分、超长截断或非字符串返回都会丢失/隐藏污点；相似数据可能误报；不是数据流证明，“没有序列拦截”不等于“不可能外泄”。
- **evidenceId 是内容哈希，不是签名。** 任何人都能重算；`GuardContext.evidenceId` 接受任意 ≤128 字符的宿主标签，是否可信取决于宿主、回执/签名层以及审计根锚定在哪里。
- **审批人是未认证标签。** `approve` / `deny` / `execute` 是普通进程内函数，`approver` 字符串只做记录；必须由你的可信登录/审批路径调用，绝不要暴露给模型或不可信调用方。
- **审计链在内存中，未签名、未加密、未外部锚定。** 能重写整条链的人可以重算出一条新的合法链；`verifyGuardAudit` 能发现中段编辑/删除/重排和错误 `id`（`id-mismatch`），但删尾或从头伪造需靠外部锚定（如 `auditRoot()` 上链/签名）发现。
- **红线、路径与规则都是启发式。** 危险 shell 可被混淆绕过；路径只做词法检查（不解析符号链接/短名/URL 编码）；自动审批规则是静态白名单，无运行时条件；目录的风险声明由你负责。
- **preview 只是脱敏摘要。** `evaluate` / `preview` 不写审计，也不能凭 preview 文本做安全决策；审批绑定的是完整参数指纹。
- **不是沙箱、不持久化、不联网、不管理密钥。** 绕过 guard 直接调 handler 的代码不受约束；0.3.0 仍是 preview，**未经第三方安全审计**。

## 相关项目

- [omni](https://github.com/jiangyilun666/omni)：自托管的“可信数字员工”项目（omni-guard 的原始来源之一）
- [omni-trust](https://github.com/jiangyilun666/omni-trust)：策略/审批/审计/SSRF/凭据内核（本项目多处改编自它，Apache-2.0）
- [omni-receipt](https://github.com/jiangyilun666/omni-receipt)：可携带、双签名的 Agent Action Receipt（回执）与证据包
- [agent-supply](https://github.com/jiangyilun666/agent-supply)：技能/供应链静态审计与签名 attestation（`supplyDigest` 的来源）
- [omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo)：把 omni-guard、agent-supply、omni-receipt 串成一个端到端证据故事的演示
- [omni-connector-contract](https://github.com/jiangyilun666/omni-connector-contract)：连接器协议与审批指纹约定
- [omni-model-sign](https://github.com/jiangyilun666/omni-model-sign)：本地模型文件的来源签名

本项目改编自 Omni 及其 `omni-trust` 内核（Apache-2.0），与 The Omni Group 无关联。许可证见 [LICENSE](LICENSE)；完整行为规范见 [SPEC.md](SPEC.md)；英文版请读 [README.md](README.md)。
