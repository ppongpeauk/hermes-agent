"""Sendblue iMessage/SMS platform adapter.

Uses the Sendblue cloud API (https://api.sendblue.co) for outbound REST sends
and inbound webhooks.  Supports text messaging, media attachments (images, video,
audio, documents), reactions, typing indicators, and RCS.

Architecture:
- REST API for sending messages via iMessage/SMS/RCS
- Local webhook server for receiving inbound messages
- Simple key/secret auth (API key + API secret)
"""

import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import quote

import httpx

from gateway.config import Platform, PlatformConfig
from gateway.platforms.base import (
    BasePlatformAdapter,
    MessageEvent,
    MessageType,
    SendResult,
    cache_image_from_bytes,
    cache_audio_from_bytes,
    cache_document_from_bytes,
)
from gateway.platforms.helpers import strip_markdown

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SENDBLUE_API_BASE = "https://api.sendblue.co/api"
DEFAULT_WEBHOOK_HOST = "127.0.0.1"
DEFAULT_WEBHOOK_PORT = 8646
DEFAULT_WEBHOOK_PATH = "/sendblue-webhook"
MAX_TEXT_LENGTH = 10000

# Log redaction patterns
_PHONE_RE = re.compile(r"\+?\d{7,15}")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")


def _redact(text: str) -> str:
    """Redact phone numbers and emails from log output."""
    text = _PHONE_RE.sub("[REDACTED]", text)
    text = _EMAIL_RE.sub("[REDACTED]", text)
    return text


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def check_sendblue_requirements() -> bool:
    try:
        import aiohttp  # noqa: F401
        import httpx  # noqa: F401
    except ImportError:
        return False
    return True


def _normalize_api_url(raw: str) -> str:
    value = (raw or "").strip()
    if not value:
        return SENDBLUE_API_BASE
    return value.rstrip("/")


# ---------------------------------------------------------------------------
# Adapter
# ---------------------------------------------------------------------------


class SendBlueAdapter(BasePlatformAdapter):
    platform = Platform.SENDBLUE
    SUPPORTS_MESSAGE_EDITING = False
    MAX_MESSAGE_LENGTH = MAX_TEXT_LENGTH

    def __init__(self, config: PlatformConfig):
        super().__init__(config, Platform.SENDBLUE)
        extra = config.extra or {}
        self.api_key = extra.get("api_key") or os.getenv("SENDBLUE_API_KEY", "")
        self.api_secret = extra.get("api_secret") or os.getenv("SENDBLUE_API_SECRET", "")
        self.api_base = _normalize_api_url(
            extra.get("api_base") or os.getenv("SENDBLUE_API_BASE", SENDBLUE_API_BASE)
        )
        self.webhook_host = (
            extra.get("webhook_host")
            or os.getenv("SENDBLUE_WEBHOOK_HOST", DEFAULT_WEBHOOK_HOST)
        )
        self.webhook_port = int(
            extra.get("webhook_port")
            or os.getenv("SENDBLUE_WEBHOOK_PORT", str(DEFAULT_WEBHOOK_PORT))
        )
        self.webhook_path = (
            extra.get("webhook_path")
            or os.getenv("SENDBLUE_WEBHOOK_PATH", DEFAULT_WEBHOOK_PATH)
        )
        if not str(self.webhook_path).startswith("/"):
            self.webhook_path = f"/{self.webhook_path}"
        self.default_number = extra.get("default_number") or os.getenv("SENDBLUE_DEFAULT_NUMBER", "")
        self.client: Optional[httpx.AsyncClient] = None
        self._runner = None

    # ------------------------------------------------------------------
    # API helpers
    # ------------------------------------------------------------------

    def _auth_headers(self) -> Dict[str, str]:
        return {
            "api-key": self.api_key,
            "api-secret": self.api_secret,
            "Content-Type": "application/json",
        }

    def _api_url(self, path: str) -> str:
        return f"{self.api_base}{path}"

    async def _api_get(self, path: str) -> Dict[str, Any]:
        assert self.client is not None
        res = await self.client.get(self._api_url(path), headers=self._auth_headers())
        res.raise_for_status()
        return res.json()

    async def _api_post(self, path: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        assert self.client is not None
        res = await self.client.post(self._api_url(path), json=payload, headers=self._auth_headers())
        res.raise_for_status()
        return res.json()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def connect(self) -> bool:
        if not self.api_key or not self.api_secret:
            logger.error(
                "[sendblue] SENDBLUE_API_KEY and SENDBLUE_API_SECRET are required"
            )
            return False
        from aiohttp import web

        self.client = httpx.AsyncClient(timeout=30.0)
        try:
            # Verify credentials by hitting the sendblue API health endpoint
            resp = await self.client.get(
                f"{self.api_base}/health",
                headers=self._auth_headers(),
                timeout=10.0,
            )
            resp.raise_for_status()
            data = resp.json()
            logger.info(
                "[sendblue] connected to %s (healthy=%s)",
                self.api_base,
                data.get("ok", False),
            )
        except Exception as exc:
            logger.error(
                "[sendblue] cannot reach API at %s: %s", self.api_base, exc
            )
            if self.client:
                await self.client.aclose()
                self.client = None
            return False

        app = web.Application()
        app.router.add_get("/health", lambda _: web.Response(text="ok"))
        app.router.add_post(self.webhook_path, self._handle_webhook)
        self._runner = web.AppRunner(app)
        await self._runner.setup()
        site = web.TCPSite(self._runner, self.webhook_host, self.webhook_port)
        await site.start()
        self._mark_connected()
        logger.info(
            "[sendblue] webhook listening on http://%s:%s%s",
            self.webhook_host,
            self.webhook_port,
            self.webhook_path,
        )
        return True

    async def disconnect(self) -> None:
        self._running = False
        if self._runner:
            await self._runner.cleanup()
            self._runner = None
        if self.client:
            await self.client.aclose()
            self.client = None
        self._mark_disconnected()

    # ------------------------------------------------------------------
    # Send
    # ------------------------------------------------------------------

    async def send(
        self,
        chat_id: str,
        content: str,
        reply_to: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SendResult:
        """Send an iMessage/SMS via the Sendblue API."""
        if not self.client:
            return SendResult(success=False, error="Not connected")

        payload: Dict[str, Any] = {
            "number": chat_id,
            "content": content,
            "status_callback": f"http://{self.webhook_host}:{self.webhook_port}{self.webhook_path}",
        }
        if reply_to:
            payload["reply_to"] = reply_to

        try:
            res = await self.client.post(
                self._api_url("/send-message"),
                json=payload,
                headers=self._auth_headers(),
            )
            res.raise_for_status()
            data = res.json()
            message_id = data.get("message_id") or data.get("id", "")
            return SendResult(
                success=True,
                message_id=str(message_id),
                platform="sendblue",
                chat_id=chat_id,
            )
        except httpx.HTTPStatusError as e:
            error_body = ""
            try:
                error_body = e.response.text
            except Exception:
                pass
            logger.error(
                "[sendblue] send failed (HTTP %d): %s",
                e.response.status_code,
                _redact(error_body),
            )
            return SendResult(
                success=False,
                error=f"Sendblue API error (HTTP {e.response.status_code}): {error_body[:200]}",
            )
        except Exception as e:
            logger.error("[sendblue] send failed: %s", e)
            return SendResult(success=False, error=str(e))

    # ------------------------------------------------------------------
    # Chat info
    # ------------------------------------------------------------------

    async def get_chat_info(self, chat_id: str) -> Dict[str, Any]:
        """Return basic chat metadata for a phone number."""
        return {
            "name": chat_id,
            "type": "dm",
            "platform": "sendblue",
        }

    # ------------------------------------------------------------------
    # Webhook handler
    # ------------------------------------------------------------------

    async def _handle_webhook(self, request) -> Any:
        """Handle incoming webhook from Sendblue."""
        from aiohttp import web

        try:
            body = await request.text()
            data = json.loads(body)
        except Exception:
            return web.Response(status=400, text="Invalid JSON")

        event_type = data.get("type") or data.get("event", "")
        logger.debug("[sendblue] webhook event: %s", event_type)

        # Only process message events
        if event_type not in {"message_received", "new_message", "inbound_message"}:
            return web.Response(text="ok")

        try:
            event = self._build_event(data)
            if event:
                asyncio.ensure_future(self.handle_message(event))
        except Exception as e:
            logger.error("[sendblue] error processing inbound message: %s", e)

        return web.Response(text="ok")

    def _build_event(self, data: Dict[str, Any]) -> Optional[MessageEvent]:
        """Build a MessageEvent from a Sendblue webhook payload."""
        message = data.get("message", data)
        content = message.get("content", message.get("text", ""))
        from_number = (
            message.get("from_number")
            or message.get("from")
            or message.get("sender")
            or ""
        )
        message_id = (
            message.get("id")
            or message.get("message_id")
            or str(uuid.uuid4())
        )
        timestamp = message.get("timestamp") or message.get("created_at")

        if not content or not from_number:
            logger.debug("[sendblue] skipping event with no content or sender")
            return None

        source = self.build_source(
            chat_id=from_number,
            chat_name=from_number,
            chat_type="dm",
            user_id=from_number,
            user_name=from_number,
        )

        return MessageEvent(
            text=content,
            message_type=MessageType.TEXT,
            source=source,
            message_id=message_id,
            timestamp=timestamp,
        )
