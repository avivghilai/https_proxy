# HTTPS MITM Proxy

A powerful HTTPS Man-in-the-Middle (MITM) proxy tool with full request/response logging capabilities. This tool allows you to intercept, log, and modify HTTPS traffic between clients and servers for debugging and analysis purposes.

## Features

- **Full HTTP/HTTPS Logging**: Logs all request and response payloads (text and binary)
- **Header Injection**: Inject or override HTTP headers in requests
- **Proxy Chaining**: Route traffic through an intermediate HTTP proxy
- **SSL/TLS Support**: Handles both direct TLS connections and HTTP CONNECT method
- **Verbose Logging**: Detailed connection and payload logging for debugging
- **Connection Tracking**: Unique connection IDs for tracking individual sessions

## Installation

### Using pip

```bash
pip install httpsproxy
```

### From source

```bash
git clone https://github.com/yourusername/httpsproxy.git
cd httpsproxy
pip install .
```

## Requirements

- Python 3.7+
- SSL certificate and private key for the MITM proxy

## Usage

### Basic Usage

```bash
sudo python3 https_proxy.py \
  --port 3129 \
  --proxy-to-host api.example.com \
  --cert server.crt \
  --key server.key
```

### Advanced Usage

```bash
sudo python3 https_proxy.py \
  --port 3129 \
  --proxy-to-host api.example.com \
  --cert server.crt \
  --key server.key \
  --listen-host 0.0.0.0 \
  --verify-upstream \
  --proxy-through-host 127.0.0.1:8888 \
  --force-header "X-Custom-Header=value" \
  --force-header "Authorization=Bearer token123" \
  --verbose
```

## Command Line Options

| Option | Description | Default |
|--------|-------------|---------|
| `--port` | Local port to listen on | `3129` |
| `--proxy-to-host` | Upstream hostname to forward to (required) | - |
| `--cert` | Path to SSL certificate (PEM) for MITM (required) | - |
| `--key` | Path to SSL private key (PEM) for MITM (required) | - |
| `--listen-host` | Local interface to bind to | `0.0.0.0` |
| `--verify-upstream` | Verify upstream server certificate | Disabled |
| `--proxy-through-host` | Intermediate proxy (format: `host:port`) | None |
| `--force-header` | Inject/override header (format: `key=value`, can be used multiple times) | None |
| `--verbose`, `-v` | Enable verbose logging and payload logs | Disabled |

## Generating SSL Certificates

You'll need to generate a self-signed certificate for the MITM proxy. Here's how:

```bash
# Generate private key
openssl genrsa -out server.key 2048

# Generate certificate
openssl req -new -x509 -key server.key -out server.crt -days 365
```

**Note**: Clients will need to trust this certificate or disable certificate verification to connect through the proxy.

## Examples

### Example 1: Basic Proxy with Logging

```bash
sudo python3 https_proxy.py \
  --port 8080 \
  --proxy-to-host api.example.com \
  --cert server.crt \
  --key server.key \
  --verbose
```

### Example 2: Inject Custom Headers

```bash
sudo python3 https_proxy.py \
  --port 8080 \
  --proxy-to-host api.example.com \
  --cert server.crt \
  --key server.key \
  --force-header "X-API-Key=your-key-here" \
  --force-header "X-Forwarded-For=192.168.1.1"
```

### Example 3: Proxy Through Another Proxy

```bash
sudo python3 https_proxy.py \
  --port 8080 \
  --proxy-to-host api.example.com \
  --cert server.crt \
  --key server.key \
  --proxy-through-host proxy.company.com:3128
```

### Example 4: Using with curl

```bash
# Start the proxy
sudo python3 https_proxy.py \
  --port 3129 \
  --proxy-to-host api.example.com \
  --cert server.crt \
  --key server.key \
  --verbose

# In another terminal, use curl with the proxy
curl -x https://localhost:3129 \
  --cacert server.crt \
  https://api.example.com/endpoint
```

## Security Warning

⚠️ **IMPORTANT**: This tool logs all HTTP/HTTPS traffic, including potentially sensitive data such as:
- Authentication tokens
- Passwords
- Personal information
- API keys

**Use this tool only:**
- In local/development environments
- With proper authorization
- In compliance with applicable laws and regulations
- With awareness of data privacy implications

Never use this tool in production environments or on networks where you don't have explicit permission to intercept traffic.

## How It Works

1. The proxy listens on a specified port for incoming HTTPS connections
2. It performs a TLS handshake with the client using the provided certificate
3. It establishes a TLS connection to the upstream server
4. It forwards traffic bidirectionally between client and server
5. All traffic is logged with connection IDs for tracking
6. Headers can be injected/modified in client-to-server requests

## Logging Format

The tool logs:
- Connection establishment and TLS handshake details
- All request/response payloads (truncated for large payloads)
- Header modifications
- Connection lifecycle events

Example log output:
```
2024-01-01 12:00:00 [INFO] Listening on 0.0.0.0:3129 and proxying to api.example.com:443
2024-01-01 12:00:05 [INFO] [192.168.1.100:54321-1234567890] Accepted raw connection
2024-01-01 12:00:05 [INFO] [192.168.1.100:54321-1234567890] TLS with client established
2024-01-01 12:00:05 [INFO] [192.168.1.100:54321-1234567890] C->S (text, 256 bytes) GET /api/endpoint HTTP/1.1...
```

## Troubleshooting

### Permission Denied Error
The proxy needs to bind to ports below 1024. Use `sudo` or run with appropriate permissions.

### Certificate Errors
- Ensure your certificate and key files are valid PEM format
- Make sure clients trust the certificate or disable verification
- Check file permissions on certificate and key files

### Connection Issues
- Verify the upstream host is reachable
- Check firewall rules
- Ensure the upstream host accepts connections on port 443

## License

This project is provided as-is for educational and debugging purposes.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Disclaimer

This tool is intended for legitimate debugging, development, and security testing purposes only. Users are responsible for ensuring they have proper authorization before intercepting network traffic. The authors are not responsible for any misuse of this tool.

