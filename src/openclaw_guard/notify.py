from __future__ import annotations

import json
import os
import queue
import re
import smtplib
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

from . import __version__
from .rules import SEVERITIES, Alert

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_WEBHOOK_FORMATS = {"generic", "slack", "dingtalk", "wecom"}
_SEVERITY_INDEX = {name: index for index, name in enumerate(SEVERITIES)}


class NotifyConfigError(ValueError):
    """告警外发配置无效。"""


@dataclass(frozen=True)
class DeliveryResult:
    channel: str
    ok: bool
    detail: str


def _severity_rank(value: Any, *, field_name: str = "min_severity") -> int:
    text = str(value or "").strip().lower()
    if text not in _SEVERITY_INDEX:
        raise NotifyConfigError(
            f"{field_name} 必须是 {', '.join(SEVERITIES)} 之一，当前为 {value!r}"
        )
    return _SEVERITY_INDEX[text]


def _expand_env(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _expand_env(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_expand_env(item) for item in value]
    if not isinstance(value, str):
        return value

    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in os.environ:
            raise NotifyConfigError(f"环境变量未设置: {name}")
        return os.environ[name]

    return _ENV_RE.sub(replace, value)


def _as_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    raise NotifyConfigError(f"无效布尔值: {value!r}")


def _as_timeout(value: Any, default: float) -> float:
    if value is None:
        return default
    try:
        timeout = float(value)
    except (TypeError, ValueError) as exc:
        raise NotifyConfigError(f"无效超时时间: {value!r}") from exc
    if not 1 <= timeout <= 60:
        raise NotifyConfigError("timeout_seconds 必须在 1 到 60 之间")
    return timeout


def _text(value: Any) -> str:
    return " ".join(str(value or "").split())


def format_alert_text(alert: Alert) -> str:
    tags = ", ".join(alert.tags) if alert.tags else "-"
    return "\n".join(
        [
            f"[{alert.severity.upper()}] {alert.rule_id} {alert.rule_name}",
            f"会话: {alert.session_id}",
            f"时间: {alert.timestamp or '-'}",
            f"工具: {alert.tool or '-'}",
            f"命令: {_text(alert.command) or '-'}",
            f"路径: {_text(alert.path) or '-'}",
            f"证据: {_text(alert.evidence) or '-'}",
            f"标签: {tags}",
        ]
    )


def _webhook_payload(fmt: str, alert: Alert) -> dict[str, Any]:
    text = format_alert_text(alert)
    if fmt == "slack":
        return {"text": text}
    if fmt in {"dingtalk", "wecom"}:
        return {"msgtype": "text", "text": {"content": text}}
    payload = alert.to_dict()
    payload["text"] = text
    return payload


@dataclass
class WebhookChannel:
    name: str
    url: str
    fmt: str = "generic"
    headers: dict[str, str] = field(default_factory=dict)
    timeout: float = 8.0
    min_rank: int = len(SEVERITIES) - 1

    def send(self, alert: Alert) -> DeliveryResult:
        if _SEVERITY_INDEX.get(alert.severity, 99) > self.min_rank:
            return DeliveryResult(self.name, True, "skipped")
        body = json.dumps(
            _webhook_payload(self.fmt, alert), ensure_ascii=False
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": f"openclaw-guard/{__version__}",
            **self.headers,
        }
        request = urllib.request.Request(
            self.url, data=body, headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                status = getattr(response, "status", None) or response.getcode()
                response.read(2048)
        except urllib.error.HTTPError as exc:
            return DeliveryResult(self.name, False, f"HTTP {exc.code}")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return DeliveryResult(self.name, False, type(exc).__name__)
        if 200 <= int(status) < 300:
            return DeliveryResult(self.name, True, f"HTTP {status}")
        return DeliveryResult(self.name, False, f"HTTP {status}")


@dataclass
class EmailChannel:
    name: str
    host: str
    sender: str
    recipients: tuple[str, ...]
    port: int = 587
    username: str | None = None
    password_env: str | None = None
    use_tls: bool = True
    use_ssl: bool = False
    timeout: float = 10.0
    subject_prefix: str = "[OpenClaw Guard]"
    min_rank: int = len(SEVERITIES) - 1

    def send(self, alert: Alert) -> DeliveryResult:
        if _SEVERITY_INDEX.get(alert.severity, 99) > self.min_rank:
            return DeliveryResult(self.name, True, "skipped")
        password = None
        if self.password_env:
            password = os.environ.get(self.password_env)
            if not password:
                return DeliveryResult(
                    self.name, False, f"环境变量未设置: {self.password_env}"
                )

        message = EmailMessage()
        message["Subject"] = (
            f"{self.subject_prefix} [{alert.severity.upper()}] "
            f"{alert.rule_id} {alert.rule_name}"
        )
        message["From"] = self.sender
        message["To"] = ", ".join(self.recipients)
        message.set_content(format_alert_text(alert))

        context = ssl.create_default_context()
        try:
            if self.use_ssl:
                client: smtplib.SMTP = smtplib.SMTP_SSL(
                    self.host, self.port, timeout=self.timeout, context=context
                )
            else:
                client = smtplib.SMTP(
                    self.host, self.port, timeout=self.timeout
                )
            with client:
                if self.use_tls and not self.use_ssl:
                    client.starttls(context=context)
                if self.username:
                    client.login(self.username, password or "")
                client.send_message(
                    message, from_addr=self.sender, to_addrs=list(self.recipients)
                )
        except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
            return DeliveryResult(self.name, False, type(exc).__name__)
        return DeliveryResult(self.name, True, "sent")


class Notifier:
    def __init__(
        self,
        channels: Sequence[WebhookChannel | EmailChannel],
        *,
        min_rank: int = len(SEVERITIES) - 1,
    ) -> None:
        self.channels = list(channels)
        self.min_rank = min_rank

    @property
    def enabled(self) -> bool:
        return bool(self.channels)

    def dispatch(self, alert: Alert) -> list[DeliveryResult]:
        alert_rank = _SEVERITY_INDEX.get(alert.severity, 99)
        if alert_rank > self.min_rank:
            return []
        results = []
        for channel in self.channels:
            results.append(channel.send(alert))
        return results


def _webhook_channel(name: str, config: Mapping[str, Any], timeout: float, min_rank: int) -> WebhookChannel:
    url = str(_expand_env(config.get("url") or "")).strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise NotifyConfigError(f"{name}.url 必须是有效的 http/https 地址")
    fmt = str(config.get("format") or "generic").strip().lower()
    if fmt not in _WEBHOOK_FORMATS:
        raise NotifyConfigError(
            f"{name}.format 必须是 {', '.join(sorted(_WEBHOOK_FORMATS))} 之一"
        )
    raw_headers = _expand_env(config.get("headers") or {})
    if not isinstance(raw_headers, Mapping):
        raise NotifyConfigError(f"{name}.headers 必须是键值映射")
    headers = {str(key): str(value) for key, value in raw_headers.items()}
    channel_min_rank = min_rank
    if "min_severity" in config:
        channel_min_rank = min(
            min_rank, _severity_rank(config["min_severity"], field_name=f"{name}.min_severity")
        )
    return WebhookChannel(
        name=name,
        url=url,
        fmt=fmt,
        headers=headers,
        timeout=_as_timeout(config.get("timeout_seconds"), timeout),
        min_rank=channel_min_rank,
    )


def _email_channel(name: str, config: Mapping[str, Any], timeout: float, min_rank: int) -> EmailChannel:
    if "password" in config:
        raise NotifyConfigError(
            f"{name}.password 不允许明文，请改用 password_env 指定环境变量"
        )
    host = str(_expand_env(config.get("host") or "")).strip()
    sender = str(_expand_env(config.get("sender") or "")).strip()
    if not host or not sender:
        raise NotifyConfigError(f"{name}.host 和 {name}.sender 不能为空")

    raw_recipients = _expand_env(config.get("recipients") or [])
    if isinstance(raw_recipients, str):
        raw_recipients = [raw_recipients]
    if not isinstance(raw_recipients, list) or not raw_recipients:
        raise NotifyConfigError(f"{name}.recipients 至少需要一个收件人")
    recipients = tuple(str(item).strip() for item in raw_recipients if str(item).strip())
    if not recipients:
        raise NotifyConfigError(f"{name}.recipients 至少需要一个收件人")

    use_ssl = _as_bool(config.get("use_ssl"), False)
    use_tls = _as_bool(config.get("use_tls"), not use_ssl)
    if use_ssl and use_tls:
        raise NotifyConfigError(f"{name} 不能同时启用 use_ssl 与 use_tls")
    try:
        port = int(config.get("port") or (465 if use_ssl else 587))
    except (TypeError, ValueError) as exc:
        raise NotifyConfigError(f"{name}.port 无效") from exc
    if not 1 <= port <= 65535:
        raise NotifyConfigError(f"{name}.port 超出范围")

    username = str(_expand_env(config.get("username") or "")).strip() or None
    password_env = str(config.get("password_env") or "").strip() or None
    if password_env and not _ENV_NAME_RE.fullmatch(password_env):
        raise NotifyConfigError(f"{name}.password_env 不是有效的环境变量名")
    if username and not password_env:
        raise NotifyConfigError(f"{name} 配置了 username 时必须提供 password_env")

    channel_min_rank = min_rank
    if "min_severity" in config:
        channel_min_rank = min(
            min_rank, _severity_rank(config["min_severity"], field_name=f"{name}.min_severity")
        )
    return EmailChannel(
        name=name,
        host=host,
        sender=sender,
        recipients=recipients,
        port=port,
        username=username,
        password_env=password_env,
        use_tls=use_tls,
        use_ssl=use_ssl,
        timeout=_as_timeout(config.get("timeout_seconds"), timeout),
        subject_prefix=str(config.get("subject_prefix") or "[OpenClaw Guard]"),
        min_rank=channel_min_rank,
    )


def load_notifier(path: str | Path) -> Notifier:
    config_path = Path(path).expanduser()
    try:
        raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise NotifyConfigError(f"无法读取通知配置: {exc}") from exc
    except yaml.YAMLError as exc:
        raise NotifyConfigError(f"通知配置 YAML 无效: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise NotifyConfigError("通知配置根节点必须是映射")

    version = raw.get("version", 1)
    if version != 1:
        raise NotifyConfigError(f"不支持的通知配置版本: {version!r}")
    global_min_rank = _severity_rank(
        raw.get("min_severity", "info"), field_name="min_severity"
    )
    timeout = _as_timeout(raw.get("timeout_seconds"), 8.0)

    raw_channels = raw.get("channels") or {}
    if not isinstance(raw_channels, Mapping):
        raise NotifyConfigError("channels 必须是映射")
    channels: list[WebhookChannel | EmailChannel] = []
    for raw_name, raw_config in raw_channels.items():
        name = str(raw_name)
        if not isinstance(raw_config, Mapping):
            raise NotifyConfigError(f"channels.{name} 必须是映射")
        if not _as_bool(raw_config.get("enabled"), True):
            continue
        config = _expand_env(raw_config)
        channel_type = str(config.get("type") or name).strip().lower()
        if channel_type == "webhook":
            channels.append(
                _webhook_channel(f"channels.{name}", config, timeout, global_min_rank)
            )
        elif channel_type == "email":
            channels.append(
                _email_channel(f"channels.{name}", config, timeout, global_min_rank)
            )
        else:
            raise NotifyConfigError(
                f"channels.{name}.type 不支持: {channel_type!r}"
            )
    return Notifier(channels, min_rank=global_min_rank)


def deliver_alert(notifier: Notifier, alert: Alert) -> list[DeliveryResult]:
    results = notifier.dispatch(alert)
    for result in results:
        if not result.ok:
            print(
                f"[notify] {result.channel} 发送失败: {result.detail}",
                file=sys.stderr,
                flush=True,
            )
    return results


class NotifierWorker:
    """后台发送告警，避免慢速 Webhook/SMTP 阻塞热通道读取。"""

    def __init__(self, notifier: Notifier, *, max_queue: int = 1024) -> None:
        self.notifier = notifier
        self._queue: queue.Queue[Alert] = queue.Queue(maxsize=max_queue)
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._run,
            name="openclaw-guard-notify",
            daemon=True,
        )
        self._thread.start()

    def submit(self, alert: Alert) -> bool:
        if self._stop.is_set():
            return False
        try:
            self._queue.put_nowait(alert)
        except queue.Full:
            print(
                f"[notify] 队列已满，丢弃外发 {alert.rule_id} session={alert.session_id}",
                file=sys.stderr,
                flush=True,
            )
            return False
        return True

    def _run(self) -> None:
        while not self._stop.is_set() or not self._queue.empty():
            try:
                alert = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                deliver_alert(self.notifier, alert)
            except Exception as exc:
                print(
                    f"[notify] 外发异常: {type(exc).__name__}",
                    file=sys.stderr,
                    flush=True,
                )

    def close(self, timeout: float = 15.0) -> None:
        self._stop.set()
        self._thread.join(timeout)
        if self._thread.is_alive():
            print(
                "[notify] 关闭时仍有外发任务未完成",
                file=sys.stderr,
                flush=True,
            )
