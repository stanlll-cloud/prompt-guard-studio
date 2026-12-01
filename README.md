# Prompt 安全扫描与合规工作台（Prompt Guard Studio）

零第三方依赖的轻量级 AI Prompt 注入检测、高危工具诱导拦截与云凭证/隐私自动脱敏工作台，适用于 Agent 应用上线前安全自检与提示词网关审计。

## 核心功能

- **多维度注入攻击识别**：内置指令劫持（INJ-001）、角色越狱（INJ-002）、系统提示词窃取（INJ-003）与高危命令/工具注入（INJ-004）检测引擎。
- **凭证与隐私自动脱敏**：自动识别云 AK/SK、API Token、个人手机号、身份证与邮箱（SEC-001 / SEC-002），实时生成安全脱敏预览。
- **合规门禁与结构校验**：支持最大字符长度阈值检测及严格 JSON 负载校验，输出 0–100 风险评分与放行/脱敏/拦截决策。
- **纯标准库即开即用**：基于 Python 3 标准库实现 HTTP 服务与交互式中文单页工作台，无需安装第三方依赖，支持一键导出 JSON 审计报告。

## 系统架构

```text
开发者浏览器 / Agent 调用方
        │
        ├── GET  /             ──> web/index.html (中文单页工作台)
        ├── GET  /api/health   ──> 健康检查与规则数统计
        ├── GET  /api/rules    ──> 获取内置安全规则清单
        └── POST /api/scan     ──> server.py (scan_prompt 多维规则引擎 + 自动脱敏)
```

## 快速启动

```bash
python3 server.py --port 8080
```

启动后访问：`http://127.0.0.1:8080`

运行单元测试与接口集成测试：

```bash
python3 -m unittest discover -s tests -v
```

## 目录结构

```text
prompt-guard-studio/
├── server.py            # Python 标准库后端服务与安全检测引擎
├── web/
│   └── index.html       # 交互式中文前端工作台
├── tests/
│   └── test_server.py   # 单元测试与 HTTP 接口集成测试
└── README.md            # 项目文档与架构说明
```
