"""IP adresleri için ortak yardımcılar."""

from ipaddress import ip_address
from typing import Optional


def normalize_ip(value: object) -> Optional[str]:
    """IPv4/IPv6 adresini standart metne çevirir; geçersiz girdide None döndürür."""
    # Loglarda IP bulunamayınca değer None gelir; ip_address'e yalnızca metin verilir.
    if not isinstance(value, str):
        return None
    try:
        # ip_address geçersiz adreste ValueError verir. Geri metne çevirmek, aynı
        # IPv6 adresinin farklı yazımlarını tek biçime indirir.
        return str(ip_address(value.strip()))
    except ValueError:
        return None


def is_public_ip(value: object) -> bool:
    """Adres internette yönlendirilebilir mi? (iç ağ, loopback vb. için False)"""
    normalized = normalize_ip(value)
    # is_global; 10.x, 192.168.x ve 127.x gibi iç adreslerde False olur.
    return normalized is not None and ip_address(normalized).is_global


def is_bannable_ip(value: object) -> bool:
    """Loopback, 0.0.0.0 ve multicast gibi banlanması anlamsız adresleri eler."""
    normalized = normalize_ip(value)
    if normalized is None:
        return False
    address = ip_address(normalized)
    return not (address.is_loopback or address.is_unspecified or address.is_multicast)
