"""Sendblue iMessage/SMS platform adapter.

Uses the Sendblue cloud API (https://api.sendblue.co) for outbound REST sends
and inbound webhooks.  Supports text messaging, media attachments (images, video,
audio, documents), tapback reactions, typing indicators, and RCS.

Architecture:
- REST API for sending messages via iMessage/SMS/RCS
- REST API for sending tapback reactions and typing indicators
- Local webhook server for receiving inbound messages and events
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
DEFAULT_WEBHOOK_HOST = "0.0.0.0"
DEFAULT_WEBHOOK_PORT = 8646
DEFAULT_WEBHOOK_PATH = "/sendblue-webhook"
MAX_TEXT_LENGTH = 10000

# ---------------------------------------------------------------------------
# Reaction (tapback) and typing indicator constants
# ---------------------------------------------------------------------------

# Valid Sendblue reaction types
SENDBLUE_REACTION_TYPES = frozenset({
    "love",
    "like",
    "dislike",
    "laugh",
    "emphasize",
    "question",
})

# Emoji -> Sendblue reaction type mapping (common platforms)
EMOJI_TO_SENDBLUE_REACTION = {
    # Heart / love
    "\u2764\ufe0f": "love",
    "\u2764": "love",
    "\u2665\ufe0f": "love",
    "\u2665": "love",
    "\U0001f496": "love",
    "\U0001f49c": "love",
    "\U0001f90d": "love",
    "\U0001f90e": "love",
    # Thumbs up / like
    "\U0001f44d": "like",
    "\U0001f44d\U0001f3fb": "like",
    "\U0001f44d\U0001f3fc": "like",
    "\U0001f44d\U0001f3fd": "like",
    "\U0001f44d\U0001f3fe": "like",
    "\U0001f44d\U0001f3ff": "like",
    # Thumbs down / dislike
    "\U0001f44e": "dislike",
    "\U0001f44e\U0001f3fb": "dislike",
    "\U0001f44e\U0001f3fc": "dislike",
    "\U0001f44e\U0001f3fd": "dislike",
    "\U0001f44e\U0001f3fe": "dislike",
    "\U0001f44e\U0001f3ff": "dislike",
    # Laugh
    "\U0001f602": "laugh",
    "\U0001f923": "laugh",
    "\U0001f606": "laugh",
    "\U0001f604": "laugh",
    # Emphasize
    "\u203c\ufe0f": "emphasize",
    "\u203c": "emphasize",
    "\u2757": "emphasize",
    # Question
    "\u2753": "question",
    "\u2754": "question",
    "\U0001f937": "question",
}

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
        self.webhook_secret = extra.get("webhook_secret") or os.getenv("SENDBLUE_WEBHOOK_SECRET", "")
        self.default_number = extra.get("default_number") or os.getenv("SENDBLUE_DEFAULT_NUMBER", "")
        self.client: Optional[httpx.AsyncClient] = None
        self._runner = None

    # ------------------------------------------------------------------
    # API helpers
    # ------------------------------------------------------------------

    def _auth_headers(self) -> Dict[str, str]:
        return {
            "sb-api-key-id": self.api_key,
            "sb-api-secret-key": self.api_secret,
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
        # Soft health check — don't block webhook startup if it fails
        try:
            resp = await self.client.get(
                "https://api.sendblue.co/health",
                timeout=5.0,
            )
            resp.raise_for_status()
            logger.info("[sendblue] API health check passed")
        except Exception:
            logger.warning(
                "[sendblue] API health check failed (non-blocking), "
                "webhook listener will still start"
            )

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
            "from_number": self.default_number or os.getenv("SENDBLUE_FROM_NUMBER", ""),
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
    # Typing indicators
    # ------------------------------------------------------------------

    async def send_typing(self, chat_id: str, metadata=None) -> None:
        """Send a one-shot typing indicator (the \"...\" bubble) to a recipient.

        Sendblue uses a best-effort one-shot API call — the typing indicator
        shows for a few seconds on the recipient's device.  Not supported
        in group chats.  May not deliver if no recent messages were exchanged.

        Args:
            chat_id: The recipient's phone number (E.164 format).
            metadata: Optional dict (unused, for API compatibility).
        """
        if not self.client:
            return

        payload: Dict[str, str] = {
            "number": chat_id,
            "from_number": self.default_number or os.getenv("SENDBLUE_FROM_NUMBER", ""),
        }

        try:
            res = await self.client.post(
                self._api_url("/send-typing-indicator"),
                json=payload,
                headers=self._auth_headers(),
            )
            res.raise_for_status()
        except httpx.HTTPStatusError as e:
            logger.debug(
                "[sendblue] send_typing failed (HTTP %d): %s",
                e.response.status_code,
                _redact(e.response.text[:200]),
            )
        except Exception as e:
            logger.debug("[sendblue] send_typing failed: %s", e)

    # ------------------------------------------------------------------
    # Reactions (tapbacks)
    # ------------------------------------------------------------------

    async def send_reaction(
        self,
        chat_id: str,
        message_id: str,
        reaction: str,
        from_number: Optional[str] = None,
        part_index: int = 0,
    ) -> SendResult:
        """Send an iMessage tapback reaction to a message.

        Supported reaction types (emoji or name):
          - ``\u2764\ufe0f`` / ``love``  - Heart
          - ``\U0001f44d`` / ``like``  - Thumbs up
          - ``\U0001f44e`` / ``dislike``  - Thumbs down
          - ``\U0001f602`` / ``laugh``  - Ha ha
          - ``\u203c\ufe0f`` / ``emphasize``  - Double exclamation
          - ``\u2753`` / ``question``  - Question mark

        Args:
            chat_id: The recipient's phone number (E.164 format).
            message_id: The message handle/GUID to react to (from outbound
                send result or inbound webhook).
            reaction: An emoji or reaction type name (e.g. "love", "\U0001f44d").
            from_number: Optional override for the sender's line number.
            part_index: For multi-part messages (default: 0).

        Returns:
            SendResult with success status and optional message_id.
        """
        if not self.client:
            return SendResult(success=False, error="Not connected")

        reaction_type = self._resolve_reaction(reaction)

        payload: Dict[str, Any] = {
            "from_number": from_number or self.default_number or os.getenv("SENDBLUE_FROM_NUMBER", ""),
            "message_handle": message_id,
            "reaction": reaction_type,
        }
        if part_index != 0:
            payload["part_index"] = part_index

        try:
            res = await self.client.post(
                self._api_url("/send-reaction"),
                json=payload,
                headers=self._auth_headers(),
            )
            res.raise_for_status()
            data = res.json()
            return SendResult(
                success=True,
                message_id=str(data.get("message_id") or data.get("id", "")),
            )
        except httpx.HTTPStatusError as e:
            error_body = ""
            try:
                error_body = e.response.text
            except Exception:
                pass
            logger.error(
                "[sendblue] send_reaction failed (HTTP %d): %s",
                e.response.status_code,
                _redact(error_body),
            )
            return SendResult(
                success=False,
                error=f"Sendblue reaction API error (HTTP {e.response.status_code}): {error_body[:200]}",
            )
        except Exception as e:
            logger.error("[sendblue] send_reaction failed: %s", e)
            return SendResult(success=False, error=str(e))

    def _resolve_reaction(self, reaction: str) -> str:
        """Resolve an emoji or reaction name to a Sendblue reaction type.

        Accepts emoji characters, common names (e.g. "heart", "+1"),
        or direct Sendblue type names ("love", "like", ...).
        Falls back to the raw input if no mapping is found.
        """
        # Direct emoji lookup
        mapped = EMOJI_TO_SENDBLUE_REACTION.get(reaction)
        if mapped:
            return mapped

        clean = reaction.strip().lower()

        # Already a valid Sendblue reaction type
        if clean in SENDBLUE_REACTION_TYPES:
            return clean

        # Common aliases
        ALIASES = {
            "heart": "love",
            "+1": "like",
            "thumbsup": "like",
            "thumbs_up": "like",
            "upvote": "like",
            "-1": "dislike",
            "thumbsdown": "dislike",
            "thumbs_down": "dislike",
            "downvote": "dislike",
            "haha": "laugh",
            "lol": "laugh",
            "lmao": "laugh",
            "rofl": "laugh",
            "!!": "emphasize",
            "??": "question",
            "???": "question",
        }
        alias = ALIASES.get(clean)
        if alias:
            return alias

        # Fallback: let the API validate
        return reaction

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

        # Verify HMAC signature if a webhook secret is configured
        if self.webhook_secret:
            sig = request.headers.get("X-Sendblue-Signature", "")
            if sig:
                expected = hmac.new(
                    self.webhook_secret.encode("utf-8"),
                    body.encode("utf-8"),
                    hashlib.sha256,
                ).hexdigest()
                if not hmac.compare_digest(expected, sig):
                    logger.warning("[sendblue] webhook HMAC signature mismatch")
                    return web.Response(status=401, text="Invalid signature")
            else:
                logger.warning("[sendblue] webhook has no signature header")

        # Sendblue sends different payload shapes depending on webhook type.
        # - Message events: flat JSON with status=RECEIVED, is_outbound=false
        # - Typing indicator events: message_type="typing_indicator", is_typing=true/false
        # - Other events: various shapes (call_log, line_blocked, etc.)
        message_type = data.get("message_type", "")

        # Handle typing indicator events
        if message_type == "typing_indicator":
            is_typing = data.get("is_typing", False)
            from_number = data.get("from_number") or data.get("from", "") or data.get("number", "")
            to_number = data.get("to_number") or data.get("to", "") or data.get("sendblue_number", "")
            logger.debug(
                "[sendblue] typing_indicator webhook: from=%s to=%s is_typing=%s",
                _redact(from_number),
                _redact(to_number),
                is_typing,
            )
            return web.Response(text="ok")

        # Handle message events
        is_inbound = (
            data.get("status") == "RECEIVED"
            and data.get("is_outbound") is False
        )

        logger.debug("[sendblue] webhook received (is_inbound=%s)", is_inbound)

        if not is_inbound:
            return web.Response(text="ok")

        try:
            event = self._build_event(data)
            if event:
                asyncio.ensure_future(self.handle_message(event))
        except Exception as e:
            logger.error("[sendblue] error processing inbound message: %s", e)

        return web.Response(text="ok")

    def _build_event(self, data: Dict[str, Any]) -> Optional[MessageEvent]:
        """Build a MessageEvent from a Sendblue webhook payload.

        Sendblue sends the message object directly — flat JSON with fields
        like content, from_number, message_handle, date_sent, etc.
        """
        content = data.get("content") or data.get("body") or data.get("text", "")
        from_number = (
            data.get("from_number")
            or data.get("from")
            or data.get("sender")
            or ""
        )
        message_id = (
            data.get("message_handle")
            or data.get("id")
            or data.get("message_id")
            or str(uuid.uuid4())
        )
        timestamp = data.get("date_sent") or data.get("date_updated") or data.get("timestamp") or data.get("created_at")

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
