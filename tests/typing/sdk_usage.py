"""Strictly checked consumer examples, without accessing SDK internals."""

from quantumx.core import (
    Client,
    ClientConfig,
    ConnectionHandler,
    NegotiatedSecurity,
    ServerConfig,
    ShutdownResult,
    TLSConfig,
    serve,
)


async def exchange(config: ClientConfig) -> tuple[NegotiatedSecurity, bytes | None]:
    client = Client(config)
    async with client.session() as session:
        security = session.security
        await session.send(b"typed request")
        response = await session.receive()
    return security, response


async def rotate(client: Client, replacement: TLSConfig) -> None:
    await client.refresh(tls=replacement)


async def scoped_server(config: ServerConfig, handler: ConnectionHandler) -> ShutdownResult:
    async with serve(config, handler) as listener:
        await listener.close()
    result = listener.shutdown_result
    if result is None:
        raise RuntimeError("Shutdown did not complete")
    return result
