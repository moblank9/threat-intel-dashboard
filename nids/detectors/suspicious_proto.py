from nids.utils import Alert, logger

SUSPICIOUS_PORTS = {
    23: "Telnet (cleartext)",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    139: "NetBIOS-SSN",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    6379: "Redis",
    27017: "MongoDB",
    11211: "Memcached",
}

UNUSUAL_PROTOCOLS = {
    "GRE": 47,
    "ESP": 50,
    "AH": 51,
}


class SuspiciousProtocolDetector:
    def __init__(self):
        self._seen_ports: dict[str, set[int]] = {}

    def analyze(self, packet) -> Alert | None:
        if not packet.haslayer("IP"):
            return None

        ip = packet["IP"]
        proto = ip.proto
        src = ip.src
        dst = ip.dst

        if proto in UNUSUAL_PROTOCOLS.values():
            proto_name = next(
                n for n, v in UNUSUAL_PROTOCOLS.items() if v == proto
            )
            logger.info("Unusual protocol %s detected: %s -> %s", proto_name, src, dst)
            return Alert(
                alert_type="SUSPICIOUS_PROTOCOL",
                severity="MEDIUM",
                src_ip=src,
                dst_ip=dst,
                detail=f"Unusual IP protocol {proto_name} (proto {proto})",
            )

        if packet.haslayer("TCP"):
            dport = packet["TCP"].dport
            sport = packet["TCP"].sport
        elif packet.haslayer("UDP"):
            dport = packet["UDP"].dport
            sport = packet["UDP"].sport
        else:
            return None

        for port, service in SUSPICIOUS_PORTS.items():
            if dport == port or sport == port:
                return Alert(
                    alert_type="SUSPICIOUS_PROTOCOL",
                    severity="LOW",
                    src_ip=src,
                    dst_ip=dst,
                    detail=f"Connection involving {service} (port {port})",
                )

        return None
