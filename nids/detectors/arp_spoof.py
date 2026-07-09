from nids.utils import Alert, logger


class ArpSpoofDetector:
    def __init__(self):
        self._ip_to_mac: dict[str, str] = {}

    def analyze(self, packet) -> Alert | None:
        if not packet.haslayer("ARP"):
            return None
        arp = packet["ARP"]

        if arp.op != 2:
            return None

        sender_ip = arp.psrc
        sender_mac = arp.hwsrc

        if sender_ip == "0.0.0.0":
            return None

        if sender_ip in self._ip_to_mac:
            known_mac = self._ip_to_mac[sender_ip]
            if known_mac.lower() != sender_mac.lower():
                logger.warning(
                    "ARP spoof detected: IP %s changed from %s to %s",
                    sender_ip, known_mac, sender_mac,
                )
                alert = Alert(
                    alert_type="ARP_SPOOF",
                    severity="HIGH",
                    src_ip=sender_ip,
                    dst_ip=arp.pdst,
                    detail=(
                        f"IP {sender_ip} claimed by both "
                        f"{known_mac} and {sender_mac}"
                    ),
                )
                self._ip_to_mac[sender_ip] = sender_mac
                return alert
        else:
            self._ip_to_mac[sender_ip] = sender_mac

        return None
