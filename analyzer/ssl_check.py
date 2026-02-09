import ssl
import socket
from urllib.parse import urlparse

def check_ssl_certificate(url):
    parsed = urlparse(url)

    if parsed.scheme != "https":
        return {
            "https": False,
            "ssl_valid": False
        }

    try:
        context = ssl.create_default_context()

        with socket.create_connection((parsed.hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=parsed.hostname):
                return {
                    "https": True,
                    "ssl_valid": True
                }

    except Exception as e:
        print("SSL check failed:", e)
        return {
            "https": True,
            "ssl_valid": False
        }
