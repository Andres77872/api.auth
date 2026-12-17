"""Expose two fixed services from the private Compose network on host loopback.

The relay gets no credentials, logs no request data and accepts no target name
from a client. The API, worker and Mailpit stay on the internal-only network.
"""

import asyncio
from contextlib import suppress

SLOTS = asyncio.Semaphore(64)


async def copy(reader, writer):
    while chunk := await reader.read(65_536):
        writer.write(chunk)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


async def relay(reader, client, host, port):
    upstream = None
    try:
        async with asyncio.timeout(180), SLOTS:
            source, upstream = await asyncio.open_connection(host, port)
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(copy(reader, upstream))
                tasks.create_task(copy(source, client))
    except* (OSError, TimeoutError):
        pass
    finally:
        for writer in (client, upstream):
            if writer is not None:
                writer.close()
                with suppress(OSError):
                    await writer.wait_closed()


async def main():
    api = await asyncio.start_server(lambda r, w: relay(r, w, "api", 8000), "0.0.0.0", 8000)
    ui = await asyncio.start_server(lambda r, w: relay(r, w, "mailpit", 8025), "0.0.0.0", 8025)
    async with api, ui:
        await asyncio.gather(api.serve_forever(), ui.serve_forever())


if __name__ == "__main__":
    asyncio.run(main())
