#!/usr/bin/env python3
"""
HTTPS MITM proxy with full request/response logging.

Run:
  sudo python3 https_mitm_proxy_log_http.py --port 3129 --proxy-to-host api.fizikal.co.il --cert api.crt --key api.key --verbose

Caution: logs may contain sensitive data. Use locally for debugging only.
"""
from __future__ import annotations

import argparse
import logging
import select
import socket
import ssl
import sys
import threading
import time
from typing import Optional

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")


def parse_args():
    p = argparse.ArgumentParser(description="HTTPS MITM proxy for a fixed upstream host (with full HTTP logging)")
    p.add_argument("--port", type=int, default=3129, help="Local port to listen on")
    p.add_argument("--proxy-to-host", required=True, help="Upstream host to forward to (hostname)")
    p.add_argument("--cert", required=True, help="Path to certificate (PEM) used to present to client")
    p.add_argument("--key", required=True, help="Path to private key (PEM) for the certificate")
    p.add_argument("--listen-host", default="0.0.0.0", help="Local interface to bind (default 0.0.0.0)")
    p.add_argument("--verify-upstream", action="store_true", help="Verify upstream certificate (default: no verification)")
    p.add_argument("--proxy-through-host", help="Optional intermediate proxy (format: host:port, e.g., 127.0.0.1:8888)")
    p.add_argument("--force-header", action="append", help="Force header in requests to server (format: key=value, can be used multiple times)")
    p.add_argument("--verbose", "-v", action="store_true", help="Verbose logging (also enables payload logs)")
    return p.parse_args()


# ---- SSL context helpers (same as before) ----
def create_server_ssl_context(certfile: str, keyfile: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception:
        ctx.options |= ssl.OP_NO_SSLv2 | ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    try:
        ctx.set_alpn_protocols(["h2", "http/1.1"])
    except Exception:
        pass

    def _sni_callback(sock: socket.socket, server_name: Optional[str], ctx_inner: ssl.SSLContext):
        logging.debug(f"SNI callback: client requested server_name={server_name}")

    try:
        ctx.set_servername_callback(_sni_callback)
    except Exception:
        pass
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def create_client_ssl_context(verify_upstream: bool) -> ssl.SSLContext:
    if verify_upstream:
        ctx = ssl.create_default_context(purpose=ssl.Purpose.SERVER_AUTH)
    else:
        ctx = ssl._create_unverified_context()  # type: ignore
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    except Exception:
        ctx.options |= ssl.OP_NO_SSLv2 | ctx.options | ssl.OP_NO_SSLv3 | ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1
    try:
        # Force HTTP/1.1 to match what the client is using (since we're doing byte-for-byte forwarding)
        # If we advertised h2, the server would negotiate HTTP/2 and send HTTP/2 frames,
        # which the HTTP/1.1 client cannot parse.
        ctx.set_alpn_protocols(["http/1.1"])
    except Exception:
        pass
    return ctx


def safe_close(sock: Optional[socket.socket]):
    if not sock:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        sock.close()
    except Exception:
        pass


def connect_through_proxy(proxy_host: str, proxy_port: int, target_host: str, target_port: int, timeout: float = 10.0) -> socket.socket:
    """
    Connect to target_host:target_port through an HTTP proxy using CONNECT method.
    Returns the connected socket ready for use (after successful CONNECT response).
    Raises exception on failure.
    """
    # Connect to the proxy
    proxy_sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)

    try:
        # Send CONNECT request
        connect_req = f"CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n"
        proxy_sock.sendall(connect_req.encode('utf-8'))

        # Read response
        proxy_sock.settimeout(timeout)
        response = b""
        while b"\r\n\r\n" not in response and len(response) < 64 * 1024:
            chunk = proxy_sock.recv(8192)
            if not chunk:
                raise Exception("Proxy closed connection before sending full response")
            response += chunk

        # Parse response status line
        response_str = response.decode('utf-8', errors='replace')
        lines = response_str.split('\r\n')
        if not lines:
            raise Exception("Empty response from proxy")

        status_line = lines[0]
        # Expected: "HTTP/1.1 200 Connection established" or similar
        parts = status_line.split(' ', 2)
        if len(parts) < 2:
            raise Exception(f"Invalid proxy response: {status_line}")

        status_code = parts[1]
        if status_code != "200":
            raise Exception(f"Proxy returned non-200 status: {status_line}")

        # Success - return the socket ready for use
        proxy_sock.settimeout(None)
        return proxy_sock

    except Exception as e:
        safe_close(proxy_sock)
        raise Exception(f"Failed to CONNECT through proxy {proxy_host}:{proxy_port} to {target_host}:{target_port}: {e}")


# ---- logging helpers ----
MAX_LOG_BYTES = 1024 * 1024  # 1MB per direction max logged (adjust if you want more)
TRUNCATE_HEAD = 512
TRUNCATE_TAIL = 256


def _format_payload_for_log(b: bytes) -> str:
    if not b:
        return "<EMPTY>"
    # try text
    try:
        text = b.decode("utf-8")
        # keep printable length manageable
        if len(text) > MAX_LOG_BYTES:
            return f"(text, {len(text)} bytes) " + repr(text[:TRUNCATE_HEAD]) + "...(truncated)..." + repr(text[-TRUNCATE_TAIL:])
        return f"(text, {len(text)} bytes) " + text
    except Exception:
        # binary: show first/last bytes as hex, don't dump everything
        if len(b) > MAX_LOG_BYTES:
            head = b[:TRUNCATE_HEAD].hex()
            tail = b[-TRUNCATE_TAIL:].hex()
            return f"(binary, {len(b)} bytes) {head} ...(truncated)... {tail}"
        return f"(binary, {len(b)} bytes) " + b.hex()


def log_payload(conn_id: str, direction: str, data: bytes):
    # direction: "C->S" or "S->C"
    formatted = _format_payload_for_log(data)
    logging.info(f"[{conn_id}] {direction} {formatted}")


def inject_headers(data: bytes, headers_to_inject: dict[str, str], conn_id: str) -> bytes:
    """
    Parse HTTP request and inject/override headers.
    Returns modified request data.
    """
    if not headers_to_inject:
        return data

    try:
        # Decode the request
        request_str = data.decode('utf-8', errors='replace')

        # Split into lines
        lines = request_str.split('\r\n')
        if not lines:
            return data

        # First line is the request line (e.g., "GET / HTTP/1.1")
        request_line = lines[0]

        # Find where headers end (empty line)
        header_end_idx = -1
        for i in range(1, len(lines)):
            if lines[i] == '':
                header_end_idx = i
                break

        if header_end_idx == -1:
            # No complete headers yet, return as-is
            return data

        # Parse existing headers into a dict (case-insensitive keys)
        existing_headers = {}
        header_lines = []
        for i in range(1, header_end_idx):
            line = lines[i]
            if ':' in line:
                key, value = line.split(':', 1)
                key = key.strip()
                value = value.strip()
                # Store with lowercase key for case-insensitive comparison
                existing_headers[key.lower()] = (key, value)
                header_lines.append((key, value))

        # Inject/override headers
        for inject_key, inject_value in headers_to_inject.items():
            inject_key_lower = inject_key.lower()
            if inject_key_lower in existing_headers:
                # Override existing header
                old_key, old_value = existing_headers[inject_key_lower]
                logging.info(f"[{conn_id}] Overriding header {old_key}: {old_value} -> {inject_value}")
                # Update in the list
                for idx, (k, v) in enumerate(header_lines):
                    if k.lower() == inject_key_lower:
                        header_lines[idx] = (inject_key, inject_value)
                        break
                existing_headers[inject_key_lower] = (inject_key, inject_value)
            else:
                # Add new header
                logging.info(f"[{conn_id}] Adding header {inject_key}: {inject_value}")
                header_lines.append((inject_key, inject_value))
                existing_headers[inject_key_lower] = (inject_key, inject_value)

        # Reconstruct the request
        new_lines = [request_line]
        for key, value in header_lines:
            new_lines.append(f"{key}: {value}")

        # Add the rest (empty line + body)
        new_lines.extend(lines[header_end_idx:])

        new_request = '\r\n'.join(new_lines)
        return new_request.encode('utf-8')

    except Exception as e:
        logging.warning(f"[{conn_id}] Failed to inject headers: {e}, passing data as-is")
        return data


# ---- handshake helper ----
def do_explicit_server_handshake(ssl_sock: ssl.SSLSocket, timeout: float = 5.0) -> bool:
    ssl_sock.settimeout(timeout)
    try:
        ssl_sock.do_handshake()
        return True
    except ssl.SSLError as e:
        logging.error(f"SSL handshake failed (SSLError): {e}")
        return False
    except socket.timeout:
        logging.error("SSL handshake timed out")
        return False
    except Exception as e:
        logging.error(f"Unexpected exception during SSL handshake: {e}")
        return False
    finally:
        try:
            ssl_sock.settimeout(None)
        except Exception:
            pass


# ---- modified forwarders that log everything ----
def forward_and_log(src_sock: socket.socket, dst_sock: socket.socket, conn_id: str, direction: str, stop_event: threading.Event,
                   force_headers: Optional[dict[str, str]] = None):
    """
    Read from src_sock, send to dst_sock, and log the payload. Stops when EOF or error.
    direction is a label for logs, e.g. "C->S" or "S->C".
    stop_event is set to True to notify the other thread to finish.
    force_headers: if provided and direction is "C->S", inject these headers into HTTP requests.
    """
    try:
        while not stop_event.is_set():
            r, _, _ = select.select([src_sock], [], [], 1.0)
            if not r:
                continue
            try:
                data = src_sock.recv(16 * 1024)
            except (ssl.SSLError, OSError) as e:
                logging.debug(f"[{conn_id}] recv error ({direction}): {e}")
                break
            if not data:
                break
            # Log the payload
            log_payload(conn_id, direction, data)

            # Inject headers if this is client->server traffic and we have headers to inject
            if direction == "C->S" and force_headers:
                data = inject_headers(data, force_headers, conn_id)

            try:
                dst_sock.sendall(data)
            except (ssl.SSLError, OSError) as e:
                logging.debug(f"[{conn_id}] send error ({direction}): {e}")
                break
    finally:
        stop_event.set()
        # don't close here - the owner will close sockets


# ---- main connection handler ----
def handle_client(client_sock: socket.socket, remote_host: str, server_ssl_ctx: ssl.SSLContext, client_ssl_ctx: ssl.SSLContext,
                  proxy_through: Optional[tuple[str, int]] = None, force_headers: Optional[dict[str, str]] = None):
    try:
        addr = client_sock.getpeername()
    except Exception:
        addr = ("unknown", 0)
    conn_id = f"{addr[0]}:{addr[1]}-{int(time.time() * 1000)}"
    logging.info(f"[{conn_id}] Accepted raw connection")

    # Peek to detect CONNECT or TLS data
    initial_peek = b""
    try:
        client_sock.settimeout(1.0)
        try:
            initial_peek = client_sock.recv(4096, socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            initial_peek = b""
        except Exception:
            initial_peek = b""
    finally:
        try:
            client_sock.settimeout(None)
        except Exception:
            pass

    if initial_peek:
        logging.debug(f"[{conn_id}] initial peek: {initial_peek[:256]!r}")

    is_connect = initial_peek.lower().startswith(b"connect ")

    if is_connect:
        logging.info(f"[{conn_id}] Detected HTTP CONNECT (proxy) - reading full CONNECT")
        # Read full CONNECT request
        req = b""
        try:
            client_sock.settimeout(3.0)
            while b"\r\n\r\n" not in req and len(req) < 64 * 1024:
                chunk = client_sock.recv(8192)
                if not chunk:
                    break
                req += chunk
        except Exception as e:
            logging.warning(f"[{conn_id}] error reading CONNECT: {e}")
        finally:
            try:
                client_sock.settimeout(None)
            except Exception:
                pass
        logging.info(f"[{conn_id}] CONNECT request:\n{req.decode('utf-8', errors='replace')[:2000]}")
        try:
            client_sock.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except Exception as e:
            logging.error(f"[{conn_id}] failed sending CONNECT 200: {e}")
            safe_close(client_sock)
            return
        try:
            ssl_client_sock = server_ssl_ctx.wrap_socket(client_sock, server_side=True, do_handshake_on_connect=False)
        except Exception as e:
            logging.error(f"[{conn_id}] wrap_socket after CONNECT failed: {e}")
            safe_close(client_sock)
            return
    else:
        # direct TLS
        try:
            ssl_client_sock = server_ssl_ctx.wrap_socket(client_sock, server_side=True, do_handshake_on_connect=False)
        except Exception as e:
            logging.error(f"[{conn_id}] wrap_socket (direct TLS) failed: {e}")
            safe_close(client_sock)
            return

    # handshake
    if not do_explicit_server_handshake(ssl_client_sock, timeout=6.0):
        logging.error(f"[{conn_id}] TLS handshake with client failed or timed out; closing")
        safe_close(ssl_client_sock)
        return

    try:
        try:
            logging.info(f"[{conn_id}] TLS with client established; cipher={ssl_client_sock.cipher()}, alpn={ssl_client_sock.selected_alpn_protocol()}")
        except Exception:
            logging.info(f"[{conn_id}] TLS with client established")

        # Read any client bytes immediately after handshake (some clients pipeline)
        initial_from_client = b""
        try:
            ssl_client_sock.settimeout(1.0)
            while True:
                try:
                    chunk = ssl_client_sock.recv(8192)
                except socket.timeout:
                    break
                except Exception:
                    break
                if not chunk:
                    break
                initial_from_client += chunk
                if len(initial_from_client) > 128 * 1024:
                    break
        finally:
            try:
                ssl_client_sock.settimeout(None)
            except Exception:
                pass

        if initial_from_client:
            logging.info(f"[{conn_id}] initial bytes from client after handshake (truncated):")
            log_payload(conn_id, "C->S", initial_from_client)
        else:
            logging.debug(f"[{conn_id}] no immediate post-handshake client bytes")

        # Connect upstream (optionally through proxy)
        upstream_sock = None
        upstream_ssl = None
        try:
            if proxy_through:
                proxy_host, proxy_port = proxy_through
                logging.info(f"[{conn_id}] Connecting to {remote_host}:443 through proxy {proxy_host}:{proxy_port}")
                upstream_sock = connect_through_proxy(proxy_host, proxy_port, remote_host, 443, timeout=10.0)
                logging.info(f"[{conn_id}] Successfully connected through proxy")
            else:
                upstream_sock = socket.create_connection((remote_host, 443), timeout=10.0)
            upstream_ssl = client_ssl_ctx.wrap_socket(upstream_sock, server_hostname=remote_host)
        except Exception as e:
            logging.error(f"[{conn_id}] failed to connect/wrap upstream {remote_host}:443: {e}")
            safe_close(upstream_ssl or upstream_sock)
            safe_close(ssl_client_sock)
            return

        try:
            logging.info(f"[{conn_id}] Upstream TLS established; cipher={upstream_ssl.cipher()}, alpn={upstream_ssl.selected_alpn_protocol()}")
        except Exception:
            logging.info(f"[{conn_id}] Upstream TLS established")

        # If we already read initial bytes from client, forward them and log
        if initial_from_client:
            try:
                log_payload(conn_id, "C->S", initial_from_client)
                # Inject headers if configured
                if force_headers:
                    initial_from_client = inject_headers(initial_from_client, force_headers, conn_id)
                upstream_ssl.sendall(initial_from_client)
            except Exception as e:
                logging.error(f"[{conn_id}] failed sending initial client data to upstream: {e}")
                safe_close(upstream_ssl or upstream_sock)
                safe_close(ssl_client_sock)
                return

        # Now start two threads: client->upstream and upstream->client, both logging payloads
        stop_event = threading.Event()
        t_c2s = threading.Thread(target=forward_and_log, args=(ssl_client_sock, upstream_ssl, conn_id, "C->S", stop_event, force_headers), daemon=True)
        t_s2c = threading.Thread(target=forward_and_log, args=(upstream_ssl, ssl_client_sock, conn_id, "S->C", stop_event), daemon=True)
        t_c2s.start()
        t_s2c.start()

        # Wait until both threads report stop_event
        while not stop_event.is_set():
            time.sleep(0.1)
        # make sure threads finished
        t_c2s.join(timeout=2.0)
        t_s2c.join(timeout=2.0)
        logging.info(f"[{conn_id}] finished proxying connection")
    finally:
        safe_close(upstream_ssl or upstream_sock)
        safe_close(ssl_client_sock)


def serve(listen_host: str, port: int, remote_host: str, cert: str, key: str, verify_upstream: bool,
          proxy_through: Optional[tuple[str, int]] = None, force_headers: Optional[dict[str, str]] = None):
    server_ssl_ctx = create_server_ssl_context(cert, key)
    client_ssl_ctx = create_client_ssl_context(verify_upstream)

    bind_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    bind_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    bind_sock.bind((listen_host, port))
    bind_sock.listen(128)

    proxy_info = f" through proxy {proxy_through[0]}:{proxy_through[1]}" if proxy_through else ""
    headers_info = f" with {len(force_headers)} forced header(s)" if force_headers else ""
    logging.info(f"Listening on {listen_host}:{port} and proxying to {remote_host}:443{proxy_info}{headers_info}")

    try:
        while True:
            try:
                client_sock, client_addr = bind_sock.accept()
            except KeyboardInterrupt:
                logging.info("Interrupted; exiting")
                break
            except Exception as e:
                logging.error(f"Accept failed: {e}")
                continue
            th = threading.Thread(target=handle_client,
                                  args=(client_sock, remote_host, server_ssl_ctx, client_ssl_ctx, proxy_through, force_headers),
                                  daemon=True)
            th.start()
    finally:
        safe_close(bind_sock)


def main():
    """Main entry point for the proxy."""
    args = parse_args()
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Parse proxy-through-host if provided
    proxy_through = None
    if args.proxy_through_host:
        try:
            parts = args.proxy_through_host.split(':')
            if len(parts) != 2:
                raise ValueError("proxy-through-host must be in format host:port")
            proxy_host = parts[0]
            proxy_port = int(parts[1])
            proxy_through = (proxy_host, proxy_port)
            logging.info(f"Will route traffic through proxy {proxy_host}:{proxy_port}")
        except Exception as e:
            logging.error(f"Invalid --proxy-through-host format: {e}")
            sys.exit(1)

    # Parse force-header if provided
    force_headers = {}
    if args.force_header:
        for header_spec in args.force_header:
            try:
                if '=' not in header_spec:
                    raise ValueError("force-header must be in format key=value")
                key, value = header_spec.split('=', 1)
                key = key.strip()
                value = value.strip()
                if not key:
                    raise ValueError("header key cannot be empty")
                force_headers[key] = value
                logging.info(f"Will force header: {key}: {value}")
            except Exception as e:
                logging.error(f"Invalid --force-header format '{header_spec}': {e}")
                sys.exit(1)

    logging.info(f"Starting HTTPS MITM proxy on {args.listen_host}:{args.port}, proxy-to {args.proxy_to_host}")
    try:
        serve(args.listen_host, args.port, args.proxy_to_host, args.cert, args.key, args.verify_upstream, proxy_through, force_headers or None)
    except Exception:
        logging.exception("Fatal error in main server loop")
        sys.exit(1)


if __name__ == "__main__":
    main()
