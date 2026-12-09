"""
Asyncio Tunnel Engine for Umbra Tunnel.
Handles full-duplex proxying, ephemeral session negotiation, and strict FSM lifecycle enforcement.
"""

import asyncio
import hmac
import logging
import os
import time
import uuid
from typing import Optional, Set

from .fsm import TunnelSessionFSM, SessionState
from .crypto import (
    ReplayCache,
    derive_master_key,
    derive_session_key,
    seal_frame,
    open_frame,
    sanitize_fingerprint,
    zeroize_buffer,
    HEADER_SIZE,
    MAX_FRAME_SIZE,
)
from .protocol import (
    FRAME_HANDSHAKE_INIT,
    FRAME_HANDSHAKE_RESP,
    FRAME_DATA,
    FRAME_DISCONNECT,
    ProtocolError,
    wrap_obfuscated_envelope,
    unwrap_obfuscated_envelope,
)

logger = logging.getLogger("umbra.tunnel")

HANDSHAKE_TIMEOUT = 10.0
CONNECT_TIMEOUT = 10.0
MAX_HANDSHAKE_BUFFER = 4096
MAX_STREAM_BUFFER_SIZE = MAX_FRAME_SIZE + HEADER_SIZE + 5
DEFAULT_MAX_SESSIONS = 1024


async def _read_handshake_frame(
    reader: asyncio.StreamReader,
    timeout: float = HANDSHAKE_TIMEOUT,
    max_bytes: int = MAX_HANDSHAKE_BUFFER,
) -> Optional[bytes]:
    """Read a single obfuscated handshake frame from a stream with bounded size and timeout."""
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise asyncio.TimeoutError("Handshake timed out")
        chunk = await asyncio.wait_for(reader.read(4096), timeout=remaining)
        if not chunk:
            return None
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ProtocolError("Handshake frame exceeds maximum allowed size")
        unwrapped, consumed = unwrap_obfuscated_envelope(buf)
        if consumed > 0:
            return unwrapped


async def _run_bidirectional(
    coro_a, coro_b, fsm: TunnelSessionFSM
) -> None:
    """Run two forwarding coroutines concurrently; when either ends, drain and cancel the other."""
    task_a = asyncio.create_task(coro_a)
    task_b = asyncio.create_task(coro_b)
    try:
        done, pending = await asyncio.wait(
            {task_a, task_b}, return_when=asyncio.FIRST_COMPLETED
        )
        if fsm.current_state == SessionState.ESTABLISHED:
            fsm.transition_to(SessionState.DRAINING, "Peer direction closed")
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            # Consume any exception so it is not logged as unhandled
            if not task.cancelled():
                task.exception()
    except asyncio.CancelledError:
        for task in (task_a, task_b):
            if not task.done():
                task.cancel()
        await asyncio.gather(task_a, task_b, return_exceptions=True)
        raise


class UmbraServer:
    """Server that terminates encrypted tunnels and forwards plaintext to local target service."""

    def __init__(
        self,
        bind_host: str,
        bind_port: int,
        target_host: str,
        target_port: int,
        pre_shared_key: str,
        enable_tls_mimic: bool = True,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
    ):
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.target_host = target_host
        self.target_port = target_port
        self.master_key = derive_master_key(pre_shared_key)
        self.enable_tls_mimic = enable_tls_mimic
        self.max_sessions = max_sessions
        self._server: Optional[asyncio.Server] = None
        self.active_sessions: Set[asyncio.Task] = set()
        self._handshake_replay_cache = ReplayCache()

    async def start(self):
        self._server = await asyncio.start_server(
            self._handle_client, self.bind_host, self.bind_port
        )
        print(f"[+] Umbra Server active on {self.bind_host}:{self.bind_port}")
        print(f"[+] Forwarding decrypted traffic to {self.target_host}:{self.target_port}")

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self.active_sessions:
            for task in list(self.active_sessions):
                task.cancel()
            await asyncio.gather(*list(self.active_sessions), return_exceptions=True)
            self.active_sessions.clear()
        print("[*] Umbra Server stopped.")

    async def _handle_client(
        self, tunnel_reader: asyncio.StreamReader, tunnel_writer: asyncio.StreamWriter
    ):
        if len(self.active_sessions) >= self.max_sessions:
            logger.warning("Maximum concurrent sessions reached; rejecting connection")
            try:
                tunnel_writer.close()
                await tunnel_writer.wait_closed()
            except Exception:
                pass
            return

        current_task = asyncio.current_task()
        if current_task is not None:
            self.active_sessions.add(current_task)

        session_id = str(uuid.uuid4())[:8]
        fsm = TunnelSessionFSM(session_id)
        fsm.transition_to(SessionState.HANDSHAKING, "Inbound tunnel connection")

        session_key_buf = bytearray(32)
        target_writer = None

        try:
            # 1. Handshake Phase
            unwrapped = await _read_handshake_frame(tunnel_reader)
            if not unwrapped:
                return

            frame_type, client_nonce, err = open_frame(
                self.master_key, unwrapped, replay_cache=self._handshake_replay_cache
            )
            if err or frame_type != FRAME_HANDSHAKE_INIT or client_nonce is None or len(client_nonce) != 16:
                logger.warning(f"[{session_id}] Handshake init rejected: {err}")
                return

            # Generate server nonce and derive ephemeral session key
            server_nonce = os.urandom(16)
            session_key = derive_session_key(self.master_key, client_nonce, server_nonce)
            session_key_buf[:] = session_key

            # Reply with Handshake Response authenticated by master_key, binding both nonces
            resp_frame = seal_frame(
                self.master_key, FRAME_HANDSHAKE_RESP, server_nonce + client_nonce
            )
            tunnel_writer.write(wrap_obfuscated_envelope(resp_frame, self.enable_tls_mimic))
            await tunnel_writer.drain()

            fsm.transition_to(SessionState.ESTABLISHED, "Handshake completed")
            print(f"[+] Tunnel session [{session_id}] established (fingerprint: {sanitize_fingerprint(session_key)})")

            # 2. Connect to local target service
            try:
                target_reader, target_writer = await asyncio.wait_for(
                    asyncio.open_connection(self.target_host, self.target_port),
                    timeout=CONNECT_TIMEOUT,
                )
            except Exception as e:
                logger.error(f"[{session_id}] Failed to connect to target {self.target_host}:{self.target_port}: {e}")
                return

            session_replay_cache = ReplayCache()

            # 3. Bi-Directional Full-Duplex Forwarding
            async def tunnel_to_target():
                stream_buf = bytearray()
                while fsm.current_state == SessionState.ESTABLISHED:
                    chunk = await tunnel_reader.read(16384)
                    if not chunk:
                        break
                    stream_buf.extend(chunk)
                    if len(stream_buf) > MAX_STREAM_BUFFER_SIZE:
                        logger.warning(f"[{session_id}] Stream buffer exceeded limit; closing session")
                        return

                    while True:
                        payload, n_consumed = unwrap_obfuscated_envelope(stream_buf)
                        if n_consumed == 0:
                            break
                        del stream_buf[:n_consumed]

                        ftype, data, ferr = open_frame(
                            session_key, payload, replay_cache=session_replay_cache
                        )
                        if ferr:
                            logger.warning(f"[{session_id}] Corrupt or replayed frame: {ferr}")
                            return
                        if ftype == FRAME_DATA and data:
                            target_writer.write(data)
                            await target_writer.drain()
                        elif ftype == FRAME_DISCONNECT:
                            return

            async def target_to_tunnel():
                while fsm.current_state == SessionState.ESTABLISHED:
                    data = await target_reader.read(16384)
                    if not data:
                        break
                    frame = seal_frame(session_key, FRAME_DATA, data)
                    tunnel_writer.write(wrap_obfuscated_envelope(frame, self.enable_tls_mimic))
                    await tunnel_writer.drain()

            await _run_bidirectional(tunnel_to_target(), target_to_tunnel(), fsm)

        except (asyncio.TimeoutError, ProtocolError) as e:
            logger.warning(f"[{session_id}] Protocol/timeout error: {e}")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.debug(f"[{session_id}] Session error: {e}")
        finally:
            if current_task is not None:
                self.active_sessions.discard(current_task)

            try:
                fsm.transition_to(SessionState.TERMINATED, "Closing session")
            except Exception:
                pass

            if target_writer:
                try:
                    target_writer.close()
                    await target_writer.wait_closed()
                except Exception:
                    pass

            try:
                tunnel_writer.close()
                await tunnel_writer.wait_closed()
            except Exception:
                pass

            # Zeroize sensitive ephemeral session key
            zeroize_buffer(session_key_buf)
            print(f"[*] Tunnel session [{session_id}] terminated and memory zeroized.")


class UmbraClient:
    """Client that accepts local application connections and tunnels them to UmbraServer."""

    def __init__(
        self,
        local_listen_host: str,
        local_listen_port: int,
        server_host: str,
        server_port: int,
        pre_shared_key: str,
        enable_tls_mimic: bool = True,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
    ):
        self.local_host = local_listen_host
        self.local_port = local_listen_port
        self.server_host = server_host
        self.server_port = server_port
        self.master_key = derive_master_key(pre_shared_key)
        self.enable_tls_mimic = enable_tls_mimic
        self.max_sessions = max_sessions
        self._server: Optional[asyncio.Server] = None
        self.active_sessions: Set[asyncio.Task] = set()

    async def start(self):
        self._server = await asyncio.start_server(
            self._handle_local_app, self.local_host, self.local_port
        )
        print(f"[+] Umbra Client listening locally on {self.local_host}:{self.local_port}")
        print(f"[+] Tunneling encrypted traffic to Umbra Server at {self.server_host}:{self.server_port}")

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self.active_sessions:
            for task in list(self.active_sessions):
                task.cancel()
            await asyncio.gather(*list(self.active_sessions), return_exceptions=True)
            self.active_sessions.clear()
        print("[*] Umbra Client stopped.")

    async def _handle_local_app(
        self, app_reader: asyncio.StreamReader, app_writer: asyncio.StreamWriter
    ):
        if len(self.active_sessions) >= self.max_sessions:
            logger.warning("Maximum concurrent client sessions reached; rejecting connection")
            try:
                app_writer.close()
                await app_writer.wait_closed()
            except Exception:
                pass
            return

        current_task = asyncio.current_task()
        if current_task is not None:
            self.active_sessions.add(current_task)

        session_id = str(uuid.uuid4())[:8]
        fsm = TunnelSessionFSM(session_id)
        fsm.transition_to(SessionState.HANDSHAKING, "Local app connected")

        session_key_buf = bytearray(32)
        tunnel_writer = None

        try:
            # 1. Connect to remote UmbraServer
            try:
                tunnel_reader, tunnel_writer = await asyncio.wait_for(
                    asyncio.open_connection(self.server_host, self.server_port),
                    timeout=CONNECT_TIMEOUT,
                )
            except Exception as e:
                logger.error(f"[{session_id}] Failed to connect to Umbra Server {self.server_host}:{self.server_port}: {e}")
                return

            # 2. Handshake Phase
            client_nonce = os.urandom(16)
            init_frame = seal_frame(self.master_key, FRAME_HANDSHAKE_INIT, client_nonce)
            tunnel_writer.write(wrap_obfuscated_envelope(init_frame, self.enable_tls_mimic))
            await tunnel_writer.drain()

            unwrapped = await _read_handshake_frame(tunnel_reader)
            if not unwrapped:
                return

            ftype, resp_payload, err = open_frame(self.master_key, unwrapped)
            if (
                err
                or ftype != FRAME_HANDSHAKE_RESP
                or resp_payload is None
                or len(resp_payload) != 32
                or not hmac.compare_digest(resp_payload[16:32], client_nonce)
            ):
                logger.warning(f"[{session_id}] Server handshake rejected: {err}")
                return

            server_nonce = resp_payload[:16]
            session_key = derive_session_key(self.master_key, client_nonce, server_nonce)
            session_key_buf[:] = session_key

            fsm.transition_to(SessionState.ESTABLISHED, "Tunnel handshake verified")
            print(f"[+] Tunnel session [{session_id}] established (fingerprint: {sanitize_fingerprint(session_key)})")

            session_replay_cache = ReplayCache()

            # 3. Bi-Directional Proxying
            async def app_to_tunnel():
                while fsm.current_state == SessionState.ESTABLISHED:
                    data = await app_reader.read(16384)
                    if not data:
                        break
                    frame = seal_frame(session_key, FRAME_DATA, data)
                    tunnel_writer.write(wrap_obfuscated_envelope(frame, self.enable_tls_mimic))
                    await tunnel_writer.drain()

            async def tunnel_to_app():
                stream_buf = bytearray()
                while fsm.current_state == SessionState.ESTABLISHED:
                    chunk = await tunnel_reader.read(16384)
                    if not chunk:
                        break
                    stream_buf.extend(chunk)
                    if len(stream_buf) > MAX_STREAM_BUFFER_SIZE:
                        logger.warning(f"[{session_id}] Stream buffer exceeded limit; closing session")
                        return

                    while True:
                        payload, n_consumed = unwrap_obfuscated_envelope(stream_buf)
                        if n_consumed == 0:
                            break
                        del stream_buf[:n_consumed]

                        ftype, data, ferr = open_frame(
                            session_key, payload, replay_cache=session_replay_cache
                        )
                        if ferr:
                            logger.warning(f"[{session_id}] Corrupt or replayed frame: {ferr}")
                            return
                        if ftype == FRAME_DATA and data:
                            app_writer.write(data)
                            await app_writer.drain()
                        elif ftype == FRAME_DISCONNECT:
                            return

            await _run_bidirectional(app_to_tunnel(), tunnel_to_app(), fsm)

        except (asyncio.TimeoutError, ProtocolError) as e:
            logger.warning(f"[{session_id}] Client protocol/timeout error: {e}")
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.debug(f"[{session_id}] Client session error: {e}")
        finally:
            if current_task is not None:
                self.active_sessions.discard(current_task)

            try:
                fsm.transition_to(SessionState.TERMINATED, "Terminating client session")
            except Exception:
                pass

            if tunnel_writer:
                try:
                    tunnel_writer.close()
                    await tunnel_writer.wait_closed()
                except Exception:
                    pass

            try:
                app_writer.close()
                await app_writer.wait_closed()
            except Exception:
                pass

            zeroize_buffer(session_key_buf)
            print(f"[*] Client session [{session_id}] terminated and memory zeroized.")
