#!/usr/bin/env python3
"""
WebSocket Server Framework - RFC 6455
纯Python标准库实现，无需安装任何第三方包
"""

import socket
import struct
import hashlib
import base64
import threading
import time
import re
import logging
import json
from typing import Dict, List, Optional, Callable, Set, Any

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)
logger = logging.getLogger('WebSocketServer')

WEBSOCKET_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

OPCODE_CONTINUATION = 0x0
OPCODE_TEXT = 0x1
OPCODE_BINARY = 0x2
OPCODE_CLOSE = 0x8
OPCODE_PING = 0x9
OPCODE_PONG = 0xA

CLOSE_STATUS_NORMAL = 1000
CLOSE_STATUS_GOING_AWAY = 1001
CLOSE_STATUS_PROTOCOL_ERROR = 1002
CLOSE_STATUS_UNSUPPORTED = 1003
CLOSE_STATUS_NO_STATUS = 1005
CLOSE_STATUS_ABNORMAL = 1006
CLOSE_STATUS_UNSUPPORTED_PAYLOAD = 1007
CLOSE_STATUS_POLICY_VIOLATION = 1008
CLOSE_STATUS_MESSAGE_TOO_BIG = 1009
CLOSE_STATUS_MANDATORY_EXTENSION = 1010
CLOSE_STATUS_SERVER_ERROR = 1011
CLOSE_STATUS_TLS_HANDSHAKE = 1015


class WebSocketFrame:
    """WebSocket 帧结构"""

    def __init__(self, fin: bool = True, opcode: int = OPCODE_TEXT,
                 masked: bool = False, payload: bytes = b'',
                 rsv1: bool = False, rsv2: bool = False, rsv3: bool = False):
        self.fin = fin
        self.rsv1 = rsv1
        self.rsv2 = rsv2
        self.rsv3 = rsv3
        self.opcode = opcode
        self.masked = masked
        self.payload_length = len(payload)
        self.masking_key = None
        self.payload = payload

    def __repr__(self):
        opcodes = {
            0x0: 'CONTINUATION', 0x1: 'TEXT', 0x2: 'BINARY',
            0x8: 'CLOSE', 0x9: 'PING', 0xA: 'PONG'
        }
        return (f"Frame(FIN={self.fin}, OPCODE={opcodes.get(self.opcode, 'UNKNOWN')}, "
                f"MASKED={self.masked}, LEN={self.payload_length})")

    @staticmethod
    def parse(data: bytes) -> Optional['WebSocketFrame']:
        """解析接收到的 WebSocket 帧"""
        try:
            if len(data) < 2:
                return None

            byte1 = data[0]
            byte2 = data[1]

            fin = bool(byte1 & 0x80)
            rsv1 = bool(byte1 & 0x40)
            rsv2 = bool(byte1 & 0x20)
            rsv3 = bool(byte1 & 0x10)
            opcode = byte1 & 0x0F

            masked = bool(byte2 & 0x80)
            payload_length = byte2 & 0x7F

            offset = 2

            if payload_length == 126:
                if len(data) < offset + 2:
                    return None
                payload_length = struct.unpack('>H', data[offset:offset + 2])[0]
                offset += 2
            elif payload_length == 127:
                if len(data) < 10:
                    return None
                payload_length = struct.unpack('>Q', data[2:10])[0]
                offset += 8

            masking_key = None
            if masked:
                if len(data) < offset + 4:
                    return None
                masking_key = data[offset:offset + 4]
                offset += 4

            if len(data) < offset + payload_length:
                return None

            payload = data[offset:offset + payload_length]

            if masked and masking_key:
                mask_repeated = masking_key * (len(payload) // 4 + 1)
                payload = bytes(a ^ b for a, b in zip(payload, mask_repeated))

            frame = WebSocketFrame(
                fin=fin, opcode=opcode, masked=masked, payload=payload,
                rsv1=rsv1, rsv2=rsv2, rsv3=rsv3
            )
            frame.masking_key = masking_key
            return frame

        except Exception as e:
            logger.error(f"Frame parse error: {e}")
            return None

    @staticmethod
    def parse_from_stream(sock: socket.socket) -> Optional['WebSocketFrame']:
        """从 socket 流中解析完整帧"""
        try:
            header = b''
            while len(header) < 2:
                chunk = sock.recv(2 - len(header))
                if not chunk:
                    return None
                header += chunk

            byte1 = header[0]
            byte2 = header[1]

            fin = bool(byte1 & 0x80)
            rsv1 = bool(byte1 & 0x40)
            rsv2 = bool(byte1 & 0x20)
            rsv3 = bool(byte1 & 0x10)
            opcode = byte1 & 0x0F

            masked = bool(byte2 & 0x80)
            payload_length = byte2 & 0x7F

            if payload_length == 126:
                ext_len = b''
                while len(ext_len) < 2:
                    chunk = sock.recv(2 - len(ext_len))
                    if not chunk:
                        return None
                    ext_len += chunk
                payload_length = struct.unpack('>H', ext_len)[0]
            elif payload_length == 127:
                ext_len = b''
                while len(ext_len) < 8:
                    chunk = sock.recv(8 - len(ext_len))
                    if not chunk:
                        return None
                    ext_len += chunk
                payload_length = struct.unpack('>Q', ext_len)[0]

            masking_key = None
            if masked:
                masking_key = b''
                while len(masking_key) < 4:
                    chunk = sock.recv(4 - len(masking_key))
                    if not chunk:
                        return None
                    masking_key += chunk

            payload = b''
            while len(payload) < payload_length:
                chunk_size = min(4096, payload_length - len(payload))
                chunk = sock.recv(chunk_size)
                if not chunk:
                    return None
                payload += chunk

            if masked and masking_key:
                mask_repeated = masking_key * (len(payload) // 4 + 1)
                payload = bytes(a ^ b for a, b in zip(payload, mask_repeated))

            frame = WebSocketFrame(
                fin=fin, opcode=opcode, masked=masked, payload=payload,
                rsv1=rsv1, rsv2=rsv2, rsv3=rsv3
            )
            frame.masking_key = masking_key
            return frame

        except socket.timeout:
            return None
        except Exception as e:
            logger.error(f"Stream parse error: {e}")
            return None

    def to_bytes(self) -> bytes:
        """构造 WebSocket 帧（服务端发送不掩码）"""
        byte1 = 0x00
        if self.fin:
            byte1 |= 0x80
        if self.rsv1:
            byte1 |= 0x40
        if self.rsv2:
            byte1 |= 0x20
        if self.rsv3:
            byte1 |= 0x10
        byte1 |= (self.opcode & 0x0F)

        payload_length = len(self.payload)
        if payload_length < 126:
            frame = bytes([byte1, payload_length])
        elif payload_length < 65536:
            frame = bytes([byte1, 126]) + struct.pack('>H', payload_length)
        else:
            frame = bytes([byte1, 127]) + struct.pack('>Q', payload_length)

        frame += self.payload
        return frame


class WebSocketConnection:
    """单个 WebSocket 连接"""

    def __init__(self, sock: socket.socket, addr: tuple, server: 'WebSocketServer'):
        self.sock = sock
        self.addr = addr
        self.server = server
        self.connected = False
        self.handshake_completed = False
        self.client_id = id(self)

        self.fragmented_opcode = None
        self.fragmented_data = b''

        self.last_pong_time = time.time()
        self.ping_timer = None
        self.ping_interval = 30
        self.pong_timeout = 10

        self.rooms: Set[str] = set()

        self.send_lock = threading.Lock()

    def start(self):
        """启动连接处理"""
        try:
            self.connected = True
            self._handle_handshake()
            if self.handshake_completed:
                self.server._on_connect(self)
                self._start_heartbeat()
                self._receive_loop()
        except Exception as e:
            logger.error(f"Connection error from {self.addr}: {e}")
        finally:
            self._cleanup()

    def _handle_handshake(self):
        """处理 HTTP Upgrade 握手"""
        try:
            self.sock.settimeout(10)
            data = b''
            while b'\r\n\r\n' not in data:
                chunk = self.sock.recv(4096)
                if not chunk:
                    return
                data += chunk
                if len(data) > 8192:
                    return

            request = data.decode('utf-8', errors='ignore')

            if 'GET' not in request and 'Upgrade' not in request.lower():
                return

            key_match = re.search(r'Sec-WebSocket-Key:\s*(\S+)', request, re.IGNORECASE)
            if not key_match:
                return

            client_key = key_match.group(1).strip()
            accept_key = self._compute_accept_key(client_key)

            response = (
                'HTTP/1.1 101 Switching Protocols\r\n'
                'Upgrade: websocket\r\n'
                'Connection: Upgrade\r\n'
                f'Sec-WebSocket-Accept: {accept_key}\r\n'
                '\r\n'
            )
            self.sock.sendall(response.encode('utf-8'))
            self.handshake_completed = True
            self.sock.settimeout(None)
            logger.info(f"Handshake completed with {self.addr}")

        except Exception as e:
            logger.error(f"Handshake error: {e}")

    @staticmethod
    def _compute_accept_key(client_key: str) -> str:
        """计算 Sec-WebSocket-Accept 值"""
        sha1 = hashlib.sha1((client_key + WEBSOCKET_GUID).encode('utf-8'))
        return base64.b64encode(sha1.digest()).decode('utf-8')

    def _start_heartbeat(self):
        """启动心跳检测"""
        self.ping_timer = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self.ping_timer.start()

    def _heartbeat_loop(self):
        """心跳循环 - 定时发送 Ping"""
        while self.connected:
            time.sleep(self.ping_interval)
            if not self.connected:
                break

            try:
                self.send_ping()
                time.sleep(self.pong_timeout)
                if time.time() - self.last_pong_time > self.ping_interval + self.pong_timeout:
                    logger.warning(f"No pong from {self.addr}, closing connection")
                    self.close(CLOSE_STATUS_NORMAL, "No pong response")
                    break
            except Exception as e:
                logger.error(f"Heartbeat error: {e}")
                break

    def _receive_loop(self):
        """主接收循环"""
        try:
            while self.connected:
                self.sock.settimeout(None)
                frame = WebSocketFrame.parse_from_stream(self.sock)

                if frame is None:
                    break

                self._handle_frame(frame)

        except socket.timeout:
            pass
        except ConnectionResetError:
            logger.info(f"Connection reset by {self.addr}")
        except Exception as e:
            logger.error(f"Receive loop error: {e}")

    def _handle_frame(self, frame: WebSocketFrame):
        """处理接收到的帧"""
        if frame.opcode == OPCODE_TEXT:
            self._handle_text_frame(frame)
        elif frame.opcode == OPCODE_BINARY:
            self._handle_binary_frame(frame)
        elif frame.opcode == OPCODE_CONTINUATION:
            self._handle_continuation_frame(frame)
        elif frame.opcode == OPCODE_CLOSE:
            self._handle_close_frame(frame)
        elif frame.opcode == OPCODE_PING:
            self._handle_ping_frame(frame)
        elif frame.opcode == OPCODE_PONG:
            self._handle_pong_frame(frame)
        else:
            logger.warning(f"Unknown opcode: {frame.opcode}")

    def _handle_text_frame(self, frame: WebSocketFrame):
        """处理文本帧"""
        if frame.fin:
            try:
                text = frame.payload.decode('utf-8')
                self.server._on_message(self, text)
            except UnicodeDecodeError:
                self.close(CLOSE_STATUS_UNSUPPORTED_PAYLOAD, "Invalid UTF-8")
        else:
            self.fragmented_opcode = OPCODE_TEXT
            self.fragmented_data = frame.payload

    def _handle_binary_frame(self, frame: WebSocketFrame):
        """处理二进制帧"""
        if frame.fin:
            self.server._on_binary_message(self, frame.payload)
        else:
            self.fragmented_opcode = OPCODE_BINARY
            self.fragmented_data = frame.payload

    def _handle_continuation_frame(self, frame: WebSocketFrame):
        """处理延续帧（分片消息）"""
        self.fragmented_data += frame.payload
        if frame.fin:
            if self.fragmented_opcode == OPCODE_TEXT:
                try:
                    text = self.fragmented_data.decode('utf-8')
                    self.server._on_message(self, text)
                except UnicodeDecodeError:
                    self.close(CLOSE_STATUS_UNSUPPORTED_PAYLOAD, "Invalid UTF-8")
            elif self.fragmented_opcode == OPCODE_BINARY:
                self.server._on_binary_message(self, self.fragmented_data)
            self.fragmented_opcode = None
            self.fragmented_data = b''

    def _handle_close_frame(self, frame: WebSocketFrame):
        """处理关闭帧"""
        status_code = CLOSE_STATUS_NORMAL
        reason = ""

        if len(frame.payload) >= 2:
            status_code = struct.unpack('>H', frame.payload[:2])[0]
            if len(frame.payload) > 2:
                try:
                    reason = frame.payload[2:].decode('utf-8')
                except UnicodeDecodeError:
                    pass

        logger.info(f"Received close from {self.addr}: {status_code} {reason}")

        close_frame = self._create_close_frame(CLOSE_STATUS_NORMAL, "")
        self._send_frame(close_frame)
        self.connected = False

    def _handle_ping_frame(self, frame: WebSocketFrame):
        """处理 Ping 帧 - 回复 Pong"""
        pong_frame = WebSocketFrame(
            fin=True, opcode=OPCODE_PONG, payload=frame.payload
        )
        self._send_frame(pong_frame)

    def _handle_pong_frame(self, frame: WebSocketFrame):
        """处理 Pong 帧"""
        self.last_pong_time = time.time()
        logger.debug(f"Received pong from {self.addr}")

    def _send_frame(self, frame: WebSocketFrame):
        """发送帧（线程安全）"""
        with self.send_lock:
            try:
                self.sock.sendall(frame.to_bytes())
            except Exception as e:
                logger.error(f"Send error to {self.addr}: {e}")
                self.connected = False

    def send(self, message: str):
        """发送文本消息"""
        frame = WebSocketFrame(fin=True, opcode=OPCODE_TEXT, payload=message.encode('utf-8'))
        self._send_frame(frame)

    def send_binary(self, data: bytes):
        """发送二进制消息"""
        frame = WebSocketFrame(fin=True, opcode=OPCODE_BINARY, payload=data)
        self._send_frame(frame)

    def send_ping(self, payload: bytes = b''):
        """发送 Ping 帧"""
        frame = WebSocketFrame(fin=True, opcode=OPCODE_PING, payload=payload)
        self._send_frame(frame)

    def send_pong(self, payload: bytes = b''):
        """发送 Pong 帧"""
        frame = WebSocketFrame(fin=True, opcode=OPCODE_PONG, payload=payload)
        self._send_frame(frame)

    def close(self, status_code: int = CLOSE_STATUS_NORMAL, reason: str = ""):
        """优雅关闭连接"""
        if not self.connected:
            return

        logger.info(f"Closing connection to {self.addr}: {status_code} {reason}")

        close_frame = self._create_close_frame(status_code, reason)
        self._send_frame(close_frame)

        try:
            self.sock.settimeout(5.0)
            while self.connected:
                frame = WebSocketFrame.parse_from_stream(self.sock)
                if frame is None:
                    break
                if frame.opcode == OPCODE_CLOSE:
                    logger.info(f"Received close response from {self.addr}")
                    break
        except socket.timeout:
            logger.warning(f"Close response timeout from {self.addr}, forcing close")
        except Exception as e:
            logger.error(f"Error waiting close response: {e}")
        finally:
            try:
                self.sock.close()
            except Exception:
                pass
            self.connected = False

    @staticmethod
    def _create_close_frame(status_code: int, reason: str) -> WebSocketFrame:
        """创建关闭帧"""
        payload = struct.pack('>H', status_code)
        if reason:
            payload += reason.encode('utf-8')
        return WebSocketFrame(fin=True, opcode=OPCODE_CLOSE, payload=payload)

    def _cleanup(self):
        """清理资源"""
        self.connected = False
        self.server._on_disconnect(self)

        for room in list(self.rooms):
            self.server.leave_room(self, room)

        try:
            self.sock.close()
        except Exception:
            pass

        logger.info(f"Connection cleaned up for {self.addr}")


class WebSocketServer:
    """WebSocket 服务器"""

    def __init__(self, host: str = '0.0.0.0', port: int = 8765):
        self.host = host
        self.port = port
        self.server_socket = None
        self.running = False

        self.clients: Dict[int, WebSocketConnection] = {}
        self.clients_lock = threading.Lock()

        self.rooms: Dict[str, Set[int]] = {}
        self.rooms_lock = threading.Lock()

        self._on_connect_callback: Optional[Callable] = None
        self._on_message_callback: Optional[Callable] = None
        self._on_binary_message_callback: Optional[Callable] = None
        self._on_disconnect_callback: Optional[Callable] = None

    def on_connect(self, callback: Callable):
        """注册连接回调"""
        self._on_connect_callback = callback
        return self

    def on_message(self, callback: Callable):
        """注册消息回调"""
        self._on_message_callback = callback
        return self

    def on_binary_message(self, callback: Callable):
        """注册二进制消息回调"""
        self._on_binary_message_callback = callback
        return self

    def on_disconnect(self, callback: Callable):
        """注册断开回调"""
        self._on_disconnect_callback = callback
        return self

    def _on_connect(self, client: WebSocketConnection):
        """内部连接处理"""
        with self.clients_lock:
            self.clients[client.client_id] = client
        logger.info(f"Client connected: {client.addr}, total: {len(self.clients)}")
        if self._on_connect_callback:
            try:
                self._on_connect_callback(client)
            except Exception as e:
                logger.error(f"Connect callback error: {e}")

    def _on_message(self, client: WebSocketConnection, message: str):
        """内部消息处理"""
        logger.debug(f"Message from {client.addr}: {message}")
        if self._on_message_callback:
            try:
                self._on_message_callback(client, message)
            except Exception as e:
                logger.error(f"Message callback error: {e}")

    def _on_binary_message(self, client: WebSocketConnection, data: bytes):
        """内部二进制消息处理"""
        logger.debug(f"Binary message from {client.addr}: {len(data)} bytes")
        if self._on_binary_message_callback:
            try:
                self._on_binary_message_callback(client, data)
            except Exception as e:
                logger.error(f"Binary message callback error: {e}")

    def _on_disconnect(self, client: WebSocketConnection):
        """内部断开处理"""
        with self.clients_lock:
            self.clients.pop(client.client_id, None)
        logger.info(f"Client disconnected: {client.addr}, total: {len(self.clients)}")
        if self._on_disconnect_callback:
            try:
                self._on_disconnect_callback(client)
            except Exception as e:
                logger.error(f"Disconnect callback error: {e}")

    def broadcast(self, message: str, exclude: Optional[WebSocketConnection] = None):
        """向所有客户端广播文本消息"""
        with self.clients_lock:
            clients = list(self.clients.values())

        for client in clients:
            if client != exclude and client.connected:
                try:
                    client.send(message)
                except Exception as e:
                    logger.error(f"Broadcast error to {client.addr}: {e}")

    def broadcast_binary(self, data: bytes, exclude: Optional[WebSocketConnection] = None):
        """向所有客户端广播二进制消息"""
        with self.clients_lock:
            clients = list(self.clients.values())

        for client in clients:
            if client != exclude and client.connected:
                try:
                    client.send_binary(data)
                except Exception as e:
                    logger.error(f"Broadcast binary error to {client.addr}: {e}")

    def join_room(self, client: WebSocketConnection, room: str):
        """加入房间"""
        with self.rooms_lock:
            if room not in self.rooms:
                self.rooms[room] = set()
            self.rooms[room].add(client.client_id)
            client.rooms.add(room)
            logger.info(f"Client {client.addr} joined room: {room}")

    def leave_room(self, client: WebSocketConnection, room: str):
        """离开房间"""
        with self.rooms_lock:
            if room in self.rooms:
                self.rooms[room].discard(client.client_id)
                if not self.rooms[room]:
                    del self.rooms[room]
            client.rooms.discard(room)
            logger.info(f"Client {client.addr} left room: {room}")

    def broadcast_to_room(self, room: str, message: str,
                          exclude: Optional[WebSocketConnection] = None):
        """向指定房间广播消息"""
        with self.rooms_lock:
            client_ids = list(self.rooms.get(room, set()))

        with self.clients_lock:
            clients = [self.clients[cid] for cid in client_ids
                       if cid in self.clients]

        for client in clients:
            if client != exclude and client.connected:
                try:
                    client.send(message)
                except Exception as e:
                    logger.error(f"Room broadcast error to {client.addr}: {e}")

    def get_room_clients(self, room: str) -> List[WebSocketConnection]:
        """获取房间内所有客户端"""
        with self.rooms_lock:
            client_ids = list(self.rooms.get(room, set()))

        with self.clients_lock:
            return [self.clients[cid] for cid in client_ids
                    if cid in self.clients]

    def get_all_clients(self) -> List[WebSocketConnection]:
        """获取所有客户端"""
        with self.clients_lock:
            return list(self.clients.values())

    def start(self):
        """启动服务器"""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(50)
        self.server_socket.settimeout(1)
        self.running = True

        logger.info(f"WebSocket server started on {self.host}:{self.port}")

        try:
            while self.running:
                try:
                    client_sock, client_addr = self.server_socket.accept()
                    logger.info(f"New connection from {client_addr}")

                    client = WebSocketConnection(client_sock, client_addr, self)
                    client_thread = threading.Thread(
                        target=client.start, daemon=True
                    )
                    client_thread.start()

                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        logger.error(f"Accept error: {e}")
        except KeyboardInterrupt:
            logger.info("Server interrupted by user")
        finally:
            self.stop()

    def stop(self):
        """停止服务器"""
        self.running = False

        with self.clients_lock:
            clients = list(self.clients.values())

        for client in clients:
            try:
                client.close(CLOSE_STATUS_GOING_AWAY, "Server shutting down")
            except Exception:
                pass

        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass

        logger.info("Server stopped")


# ============================================================
# 群聊示例应用
# ============================================================

class ChatApp:
    """基于 WebSocket 框架的群聊应用"""

    def __init__(self):
        self.server = WebSocketServer(host='0.0.0.0', port=8765)
        self.usernames: Dict[int, str] = {}
        self.server.on_connect(self.on_connect)
        self.server.on_message(self.on_message)
        self.server.on_disconnect(self.on_disconnect)

    def on_connect(self, client: WebSocketConnection):
        """客户端连接回调"""
        welcome = {
            'type': 'system',
            'message': 'Welcome to WebSocket Chat! Please enter your username.',
            'online_count': len(self.server.get_all_clients())
        }
        client.send(json.dumps(welcome, ensure_ascii=False))

    def on_message(self, client: WebSocketConnection, message: str):
        """消息回调"""
        try:
            data = json.loads(message)
            msg_type = data.get('type', 'chat')

            if msg_type == 'login':
                username = data.get('username', '').strip()
                if not username:
                    response = {'type': 'error', 'message': 'Username cannot be empty'}
                    client.send(json.dumps(response, ensure_ascii=False))
                    return

                if username in self.usernames.values():
                    response = {'type': 'error', 'message': 'Username already taken'}
                    client.send(json.dumps(response, ensure_ascii=False))
                    return

                self.usernames[client.client_id] = username
                client.usernames = self.usernames

                login_response = {
                    'type': 'login_success',
                    'username': username,
                    'online_count': len(self.server.get_all_clients())
                }
                client.send(json.dumps(login_response, ensure_ascii=False))

                announce = {
                    'type': 'system',
                    'message': f'{username} joined the chat',
                    'online_count': len(self.server.get_all_clients())
                }
                self.server.broadcast(json.dumps(announce, ensure_ascii=False),
                                      exclude=client)

            elif msg_type == 'chat':
                username = self.usernames.get(client.client_id, 'Anonymous')
                content = data.get('message', '').strip()
                if content:
                    chat_msg = {
                        'type': 'chat',
                        'username': username,
                        'message': content,
                        'timestamp': time.strftime('%H:%M:%S')
                    }
                    self.server.broadcast(json.dumps(chat_msg, ensure_ascii=False))

            elif msg_type == 'join_room':
                room = data.get('room', 'default')
                self.server.join_room(client, room)
                room_msg = {
                    'type': 'system',
                    'message': f'Joined room: {room}'
                }
                client.send(json.dumps(room_msg, ensure_ascii=False))

            elif msg_type == 'leave_room':
                room = data.get('room', 'default')
                self.server.leave_room(client, room)
                room_msg = {
                    'type': 'system',
                    'message': f'Left room: {room}'
                }
                client.send(json.dumps(room_msg, ensure_ascii=False))

            elif msg_type == 'room_chat':
                username = self.usernames.get(client.client_id, 'Anonymous')
                room = data.get('room', 'default')
                content = data.get('message', '').strip()
                if content:
                    room_msg = {
                        'type': 'room_chat',
                        'room': room,
                        'username': username,
                        'message': content,
                        'timestamp': time.strftime('%H:%M:%S')
                    }
                    self.server.broadcast_to_room(
                        room, json.dumps(room_msg, ensure_ascii=False), exclude=client
                    )
                    client.send(json.dumps(room_msg, ensure_ascii=False))

        except json.JSONDecodeError:
            username = self.usernames.get(client.client_id, 'Anonymous')
            chat_msg = {
                'type': 'chat',
                'username': username,
                'message': message,
                'timestamp': time.strftime('%H:%M:%S')
            }
            self.server.broadcast(json.dumps(chat_msg, ensure_ascii=False))

    def on_disconnect(self, client: WebSocketConnection):
        """断开连接回调"""
        username = self.usernames.pop(client.client_id, 'Anonymous')
        announce = {
            'type': 'system',
            'message': f'{username} left the chat',
            'online_count': len(self.server.get_all_clients())
        }
        self.server.broadcast(json.dumps(announce, ensure_ascii=False))

    def run(self):
        """启动应用"""
        logger.info("=" * 50)
        logger.info("  WebSocket Chat Server")
        logger.info(f"  Listening on {self.server.host}:{self.server.port}")
        logger.info("  Press Ctrl+C to stop")
        logger.info("=" * 50)
        self.server.start()


if __name__ == '__main__':
    app = ChatApp()
    app.run()
