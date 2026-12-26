> **架构宪法（最高约束 / Architecture Constitution）**：动手改代码或拆任务前，必读 `../aiapp-specs/ARCHITECTURE-CONSTITUTION.md`（中文：`../aiapp-specs/zh-CN/ARCHITECTURE-CONSTITUTION.md`，在线：https://github.com/aiapp-run/aiapp-specs/blob/main/ARCHITECTURE-CONSTITUTION.md）。
> 任何实现不得违反其中的插件交付、DSH 双向兼容、共享后端边界与测试卫生棘轮。

# Engineering Principles & Standards (`aiapp-auth`)

- **Repository Role**: Brand-neutral open identity & OAuth2/PKCE SSO issuer for the AI App ecosystem (`@aiapp-run/auth-worker`, `@aiapp-run/auth-ui`, `@aiapp-run/auth-verify`, `@aiapp-run/dsh-auth`).
- **Neutrality & Public Hygiene**: Zero commercial/Domon branding, zero hardcoded secrets or credentials, and zero machine-local absolute paths.
- **Boundary & Type Discipline**: Validate all external inputs (HTTP payloads, tokens, OAuth2 parameters, env config) at the boundary into explicit domain types; fail closed on invalid auth state or unverified tokens.
- **Verification**: Prove changes against real tests and builds before committing.
