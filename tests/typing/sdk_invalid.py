"""Negative fixture: these API misuses must be rejected statically."""

from quantumx.core import Client, Session


async def invalid(session: Session, client: Client) -> None:
    await session.send("str is not an application byte frame")
    await client.refresh(tls=object())
    Client("not a validated ClientConfig")
