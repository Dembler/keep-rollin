"""An opt-in k-anonymous Pwned Passwords range lookup."""

import asyncio
import hashlib
import re

from aiohttp import ClientError, ClientSession, ClientTimeout
from prometheus_client import Counter

from src.domain.entities.user_account import AuthBusyError

RANGE_URL = "https://api.pwnedpasswords.com/range/"
MAX_RESPONSE_BYTES = 1024 * 1024
RANGE_ENTRY = re.compile(rb"([A-F0-9]{35}):([0-9]{1,12})")

LOOKUP_UNAVAILABLE = Counter(
    "password_range_unavailable",
    "Password range checks affected by upstream failures or local capacity",
    ("reason",),
)


class PwnedPasswords:
    def __init__(self, *, timeout_seconds: float) -> None:
        self._timeout = ClientTimeout(total=timeout_seconds)
        self._slots = asyncio.Semaphore(4)

    async def contains(self, password: str) -> bool:
        try:
            async with asyncio.timeout(0.25):
                await self._slots.acquire()
        except TimeoutError as exc:
            LOOKUP_UNAVAILABLE.labels("busy").inc()
            raise AuthBusyError("password range capacity is saturated") from exc
        try:
            return await self._lookup(password)
        finally:
            self._slots.release()

    async def _lookup(self, password: str) -> bool:
        digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        prefix, suffix = digest[:5], digest[5:].encode("ascii")
        try:
            async with (
                ClientSession(timeout=self._timeout) as client,
                client.get(
                    RANGE_URL + prefix,
                    headers={"Add-Padding": "true", "User-Agent": "Keep-Rollin-Password-Policy"},
                    allow_redirects=False,
                ) as response,
            ):
                if response.status != 200:
                    LOOKUP_UNAVAILABLE.labels("unavailable").inc()
                    return False
                body = bytearray()
                async for chunk in response.content.iter_chunked(16 * 1024):
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        LOOKUP_UNAVAILABLE.labels("invalid_response").inc()
                        return False
        except (ClientError, TimeoutError):
            LOOKUP_UNAVAILABLE.labels("unavailable").inc()
            return False

        found = False
        entries = bytes(body).splitlines()
        if not entries:
            LOOKUP_UNAVAILABLE.labels("invalid_response").inc()
            return False
        for entry in entries:
            match = RANGE_ENTRY.fullmatch(entry)
            if match is None:
                LOOKUP_UNAVAILABLE.labels("invalid_response").inc()
                return False
            if match[1] == suffix and int(match[2]) > 0:
                found = True
        return found
