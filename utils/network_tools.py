import socket
import ipaddress


def get_default_interface_ipv4(addr="8.8.8.8") -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((addr, 53))
    except OSError:
        return ""
    else:
        return s.getsockname()[0]
    finally:
        s.close()


def get_default_interface_ipv6(addr="2001:4860:4860::8888") -> str:
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    try:
        s.connect((addr, 53))
    except OSError:
        return ""
    else:
        return s.getsockname()[0]
    finally:
        s.close()


# Pre-calculate Cloudflare networks for faster lookup
CF_IPV4_NETWORKS = [
    ipaddress.ip_network(net) for net in [
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "108.162.192.0/18",
        "131.0.72.0/22",
        "141.101.64.0/18",
        "162.158.0.0/15",
        "172.64.0.0/13",
        "173.245.48.0/20",
        "188.114.96.0/20",
        "190.93.240.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17"
    ]
]


def is_cloudflare_ip(ip: str) -> bool:
    """Checks if an IP address belongs to Cloudflare's known ranges."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        for network in CF_IPV4_NETWORKS:
            if ip_obj in network:
                return True
    except ValueError:
        pass
    return False
