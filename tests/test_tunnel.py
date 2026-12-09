"""
End-to-end integration tests for UmbraServer and UmbraClient.
"""

import asyncio
import unittest

from umbra.tunnel import UmbraServer, UmbraClient


class TestUmbraTunnelEndToEnd(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        async def echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            try:
                while True:
                    data = await reader.read(4096)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        self.echo_server = await asyncio.start_server(echo_handler, "127.0.0.1", 0)
        self.echo_port = self.echo_server.sockets[0].getsockname()[1]

        self.psk = "integration_test_pre_shared_key_0123456789"
        self.umbra_server = UmbraServer(
            bind_host="127.0.0.1",
            bind_port=0,
            target_host="127.0.0.1",
            target_port=self.echo_port,
            pre_shared_key=self.psk,
            enable_tls_mimic=True,
        )
        await self.umbra_server.start()
        self.tunnel_port = self.umbra_server._server.sockets[0].getsockname()[1]

        self.umbra_client = UmbraClient(
            local_listen_host="127.0.0.1",
            local_listen_port=0,
            server_host="127.0.0.1",
            server_port=self.tunnel_port,
            pre_shared_key=self.psk,
            enable_tls_mimic=True,
        )
        await self.umbra_client.start()
        self.client_port = self.umbra_client._server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        await self.umbra_client.stop()
        await self.umbra_server.stop()
        self.echo_server.close()
        await self.echo_server.wait_closed()

    async def test_handshake_and_bidirectional_echo(self):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.client_port)
        try:
            payload = b"HELLO_UMBRA_TUNNEL_END_TO_END_TEST_PAYLOAD"
            writer.write(payload)
            await writer.drain()

            echoed = await asyncio.wait_for(reader.readexactly(len(payload)), timeout=5.0)
            self.assertEqual(echoed, payload)
        finally:
            writer.close()
            await writer.wait_closed()

    async def test_wrong_psk_rejected(self):
        bad_client = UmbraClient(
            local_listen_host="127.0.0.1",
            local_listen_port=0,
            server_host="127.0.0.1",
            server_port=self.tunnel_port,
            pre_shared_key="wrong_psk_value",
            enable_tls_mimic=True,
        )
        await bad_client.start()
        bad_port = bad_client._server.sockets[0].getsockname()[1]
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", bad_port)
            try:
                writer.write(b"SHOULD_NOT_ECHO")
                await writer.drain()
                data = await asyncio.wait_for(reader.read(1024), timeout=5.0)
                self.assertEqual(data, b"")
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            await bad_client.stop()


if __name__ == "__main__":
    unittest.main()
