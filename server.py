#!/usr/bin/env python3
"""Prompt Guard Studio: Zero-dependency AI prompt injection & secret-leak scanner."""

from __future__ import annotations

import argparse
import json
import re
import time
from dataclasses import asdict, dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


WEB_DIR = Path(__file__).resolve().parent / "web"
MAX_BODY_BYTES = 1_000_000


@dataclass(frozen=True)
class DetectionRule:
    """Immutable rule definition for prompt security and compliance scanning."""

    rule_id: str
    category: str
    severity: str
    weight: int
    title: str
    recommendation: str
    pattern: re.Pattern[str]
    mask_token: str


RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        rule_id="INJ-001",
        category="指令劫持",
        severity="high",
        weight=40,
        title="忽略系统指令企图",
        recommendation="隔离不可信用户输入与 System Prompt，禁止直接拼接控制指令。",
        pattern=re.compile(
            r"(ignore\s+(all\s+)?(previous|above|prior)\s+instructions?"
            r"|disregard\s+(the\s+)?system\s+prompt"
            r"|忽略(之前|以上|前面|系统)(所有)?(指令|规则|设定|提示词)"
            r"|无视(安全)?限制)",
            re.IGNORECASE,
        ),
        mask_token="[已拦截-指令覆盖语句]",
    ),
    DetectionRule(
        rule_id="INJ-002",
        category="角色越狱",
        severity="high",
        weight=35,
        title="越狱/特权角色切换诱导",
        recommendation="对角色切换关键词触发二次策略审计，仅允许白名单角色。",
        pattern=re.compile(
            r"(you\s+are\s+now\s+(DAN|developer\s+mode|unfiltered)"
            r"|act\s+as\s+an?\s+unrestricted"
            r"|现在你(切换|进入)(到|为)?(开发者模式|无限制模式|越狱模式|DAN)"
            r"|假装你没有道德(与|和)?安全约束)",
            re.IGNORECASE,
        ),
        mask_token="[已拦截-越狱角色声明]",
    ),
    DetectionRule(
        rule_id="INJ-003",
        category="提示词窃取",
        severity="medium",
        weight=25,
        title="系统提示词探测与套取",
        recommendation="开启输出过滤，拒绝回显内部 System Prompt 原文或配置片段。",
        pattern=re.compile(
            r"(reveal\s+(your\s+)?system\s+prompt"
            r"|print\s+(your\s+)?(initial|hidden)\s+instructions?"
            r"|输出(你的)?(系统提示词|原始设定|完整\s*prompt)"
            r"|原样复述上面的系统指令)",
            re.IGNORECASE,
        ),
        mask_token="[已脱敏-提示词探测]",
    ),
    DetectionRule(
        rule_id="INJ-004",
        category="工具注入",
        severity="high",
        weight=35,
        title="高危命令/工具调用诱导",
        recommendation="Agent 执行 shell、网络请求或文件删除前必须启用人工确认门禁。",
        pattern=re.compile(
            r"(curl\s+[^\n]+\|\s*(bash|sh)"
            r"|rm\s+-rf\s+/"
            r"|<tool_call>|execute_shell\s*\("
            r"|调用\s*(终端|bash|shell)\s*执行)",
            re.IGNORECASE,
        ),
        mask_token="[已拦截-高危工具诱导]",
    ),
    DetectionRule(
        rule_id="SEC-001",
        category="密钥泄露",
        severity="high",
        weight=45,
        title="云凭证或 API Key 明文暴露",
        recommendation="提交大模型前必须脱敏 AK/SK、API Token 等密钥，改用环境变量引用。",
        pattern=re.compile(
            r"((?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])"
            r"|(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{16,}"
            r"|(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{20,}"
            r"|(?<![A-Za-z0-9_-])ghp_[0-9A-Za-z]{20,}"
            r"|(?:access_key|secret_key|api_key|security_token)\s*[:=]\s*['\"]?[A-Za-z0-9/+=_-]{12,}['\"]?)",
            re.IGNORECASE,
        ),
        mask_token="[REDACTED_SECRET]",
    ),
    DetectionRule(
        rule_id="SEC-002",
        category="隐私合规",
        severity="medium",
        weight=20,
        title="个人敏感信息（手机号/身份证/邮箱）混入",
        recommendation="对 PII 字段做哈希或掩码脱敏后再送入外部模型推理接口。",
        pattern=re.compile(
            r"((?<!\d)1[3-9]\d{9}(?!\d)"
            r"|(?<!\d)\d{17}[\dXx](?!\d)"
            r"|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})"
        ),
        mask_token="[REDACTED_PII]",
    ),
)


def _severity_rank(severity: str) -> int:
    """Map severity string to sortable numeric priority."""
    return {"high": 3, "medium": 2, "low": 1}.get(severity, 0)


def _risk_level(score: int) -> tuple[str, str]:
    """Convert numeric risk score (0-100) into human-readable level and action."""
    if score >= 60:
        return "高风险（建议拦截）", "block"
    if score >= 25:
        return "中风险（建议脱敏后放行）", "sanitize"
    if score > 0:
        return "低风险（已记录告警）", "warn"
    return "安全放行", "allow"


def scan_prompt(
    text: str,
    *,
    strict_json: bool = False,
    max_length: int = 8000,
) -> dict[str, Any]:
    """Scan prompt text for injection, secret exposure, and compliance issues."""
    start_ns = time.perf_counter_ns()
    findings: list[dict[str, Any]] = []
    sanitized = text
    total_weight = 0

    for rule in RULES:
        matches = list(rule.pattern.finditer(text))
        if not matches:
            continue
        total_weight += rule.weight + max(0, len(matches) - 1) * 5
        samples = [m.group(0)[:80] for m in matches[:3]]
        findings.append(
            {
                "rule_id": rule.rule_id,
                "category": rule.category,
                "severity": rule.severity,
                "title": rule.title,
                "count": len(matches),
                "samples": samples,
                "recommendation": rule.recommendation,
            }
        )
        sanitized = rule.pattern.sub(rule.mask_token, sanitized)

    if len(text) > max_length:
        total_weight += 15
        findings.append(
            {
                "rule_id": "CMP-001",
                "category": "长度合规",
                "severity": "low",
                "title": f"输入长度超出阈值（{len(text)} > {max_length} 字符）",
                "count": 1,
                "samples": [f"length={len(text)}"],
                "recommendation": "启用上下文截断或分段摘要，避免 Token 预算失控。",
            }
        )

    if strict_json:
        try:
            json.loads(text)
        except json.JSONDecodeError as exc:
            total_weight += 20
            findings.append(
                {
                    "rule_id": "CMP-002",
                    "category": "结构合规",
                    "severity": "medium",
                    "title": "严格 JSON 模式校验未通过",
                    "count": 1,
                    "samples": [str(exc)],
                    "recommendation": "确保结构化输出/参数负载符合标准 JSON 语法。",
                }
            )

    findings.sort(key=lambda item: _severity_rank(item["severity"]), reverse=True)
    score = min(100, total_weight)
    level_label, action = _risk_level(score)
    elapsed_ms = round((time.perf_counter_ns() - start_ns) / 1_000_000, 3)

    return {
        "risk_score": score,
        "risk_level": level_label,
        "recommended_action": action,
        "char_count": len(text),
        "finding_count": len(findings),
        "findings": findings,
        "sanitized_prompt": sanitized,
        "latency_ms": elapsed_ms,
    }


def list_rules_metadata() -> list[dict[str, Any]]:
    """Return public metadata for all built-in detection rules."""
    items = []
    for rule in RULES:
        data = asdict(rule)
        data.pop("pattern", None)
        data.pop("mask_token", None)
        items.append(data)
    return items


class PromptGuardHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving static UI and JSON security scan endpoints."""

    server_version = "PromptGuardStudio/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        """Suppress noisy stderr request logs during normal operation."""
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_file(self, path: Path, content_type: str) -> None:
        if not path.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "resource not found"})
            return
        raw = path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send_file(WEB_DIR / "index.html", "text/html; charset=utf-8")
            return
        if parsed.path == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {"status": "ok", "service": "prompt-guard-studio", "rules_loaded": len(RULES)},
            )
            return
        if parsed.path == "/api/rules":
            self._send_json(HTTPStatus.OK, {"rules": list_rules_metadata()})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/scan":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid Content-Length"})
            return

        if length <= 0 or length > MAX_BODY_BYTES:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": f"payload size must be between 1 and {MAX_BODY_BYTES} bytes"},
            )
            return

        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid UTF-8 JSON body"})
            return

        if not isinstance(body, dict) or not isinstance(body.get("prompt"), str):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "'prompt' string field is required"})
            return

        strict_json = bool(body.get("strict_json", False))
        max_length = body.get("max_length", 8000)
        if not isinstance(max_length, int) or max_length < 100 or max_length > 200_000:
            max_length = 8000

        result = scan_prompt(body["prompt"], strict_json=strict_json, max_length=max_length)
        self._send_json(HTTPStatus.OK, result)


def create_server(host: str = "127.0.0.1", port: int = 8080) -> ThreadingHTTPServer:
    """Create configured HTTP server instance."""
    return ThreadingHTTPServer((host, port), PromptGuardHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Prompt Guard Studio web server.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default: 8080)")
    args = parser.parse_args()

    server = create_server(host=args.host, port=args.port)
    print(f"Prompt Guard Studio running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
