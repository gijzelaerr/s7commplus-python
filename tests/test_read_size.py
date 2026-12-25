"""A read whose answer is not the size that was asked for raises, in both clients."""

import asyncio
from collections.abc import Iterator

import pytest

from s7commplus import AsyncClient, Client, Server
from s7commplus.error import S7RequestError
from s7commplus.server import DataBlock

from .conftest import get_free_tcp_port


class ShortDataBlock(DataBlock):
    """A data block that answers with one byte less than asked for."""

    def read(self, offset: int, size: int) -> bytes:
        return super().read(offset, size)[:-1]


@pytest.fixture
def port() -> Iterator[int]:
    server = Server()
    server.register_raw_db(1, bytearray(range(16)))
    server.register_raw_db(2, bytearray(range(16)))
    server._data_blocks[2].__class__ = ShortDataBlock
    port = get_free_tcp_port()
    server.start(port=port)
    try:
        yield port
    finally:
        server.stop()


def test_sync_read_of_the_wrong_size_raises(port: int) -> None:
    with Client() as client:
        client.connect("127.0.0.1", port=port)
        with pytest.raises(S7RequestError, match="returned 3 bytes for a read of 4"):
            client.db_read(2, 0, 4)
        with pytest.raises(S7RequestError, match="returned 3 bytes for a read of 4"):
            client.db_read_multi([(1, 0, 4), (2, 0, 4)])
        assert client.db_read_multi([(1, 0, 4), (9, 0, 4)]) == [bytes(range(4)), b""]
        assert client.db_read(1, 0, 4) == bytes(range(4))


def test_async_read_of_the_wrong_size_raises(port: int) -> None:
    async def run() -> None:
        async with AsyncClient() as client:
            await client.connect("127.0.0.1", port=port)
            with pytest.raises(S7RequestError, match="returned 3 bytes for a read of 4"):
                await client.db_read(2, 0, 4)
            with pytest.raises(S7RequestError, match="returned 3 bytes for a read of 4"):
                await client.db_read_multi([(1, 0, 4), (2, 0, 4)])
            assert await client.db_read(1, 0, 4) == bytes(range(4))

    asyncio.run(run())
