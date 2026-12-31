"""Log satırlarını ayrıştırmak için kullanılan tüm düzenli ifadeler."""

import re

# --- Satır biçimleri ---
# Kısa hatırlatma: (?P<ad>...) eşleşen parçaya isim verir, (?:...) yalnızca gruplar,
# \d rakam, \s boşluk, \S boşluk olmayan karakterdir; "?" önceki parçayı isteğe bağlı yapar.
# Örnek: Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 173.234.31.186
# OpenSSH ve Linux logları aynı syslog biçimini kullanır.
SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<process>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)
# journalctl --output=short-iso-precise
JOURNAL_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<process>[^\s:\[]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s+(?P<message>.*)$"
)
# Apache 2.2 "[error]", Apache 2.4 ise "[core:error]" yazar.
APACHE_PATTERN = re.compile(
    r"^\[(?P<timestamp>[^\]]+)\]\s+\[(?:(?P<module>\w*):)?(?P<level>\w+)\]\s+(?P<message>.*)$"
)
# Apache/Nginx combined access log (combined-log suffix fields are optional).
APACHE_ACCESS_PATTERN = re.compile(
    r'^(?P<client>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<uri>\S+)(?:\s+HTTP/(?P<protocol>[\d.]+))?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\d+|-)(?:\s+".*")?(?:\s+".*")?$'
)
# Örnek: 081109 203615 148 INFO dfs.DataNode$PacketResponder: PacketResponder 1 ...
# (yılAyGün saatDakikaSaniye süreçNo seviye bileşen: mesaj)
HDFS_PATTERN = re.compile(
    r"^(?P<date>\d{6})\s+(?P<time>\d{6})\s+(?P<pid>\d+)\s+(?P<level>[A-Z]+)\s+"
    r"(?P<component>[^:]+):\s+(?P<message>.*)$"
)
# Örnek: 2016-09-28 04:30:30, Info    CBS    Loaded Servicing Stack ...
WINDOWS_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\s+"
    r"(?P<level>\w+)\s+(?P<component>\S+)\s+(?P<message>.*)$"
)
# Android logcat satırı: "03-17 16:13:38.811  1702  2395 D Tag: mesaj"
ANDROID_PATTERN = re.compile(
    r"^(?P<timestamp>\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d{3})\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<level>[VDIWEF])\s+"
    r"(?P<component>[^:\s]+):\s+(?P<message>.*)$"
)
# BlueGene/L satırı; ilk alan hata özetlerinde "-" veya olay türü olabilir.
BGL_PATTERN = re.compile(
    r"^(?:APPREAD\s+|-\s+)?"
    r"(?P<epoch>\d+)\s+(?P<date>\d{4}\.\d{2}\.\d{2})\s+"
    r"(?P<node>\S+)\s+(?P<timestamp>\d{4}-\d{2}-\d{2}-\d{2}\.\d{2}\.\d{2}\.\d+)\s+"
    r"(?P<source_node>\S+)\s+(?P<facility>\S+)\s+(?P<component>\S+)\s+"
    r"(?P<level>INFO|WARN|WARNING|ERROR|SEVERE|FATAL)\s+(?P<message>.*)$",
    re.IGNORECASE,
)

# --- Syslog mesajları ---
# Syslog aynı satırı tekrar yazmak yerine "message repeated 5 times: [ ... ]" der.
REPEATED_PATTERN = re.compile(r"^message repeated (?P<count>\d{1,4}) times: \[ ?(?P<message>.*?)\s*\]$")
# rhost = bağlanan uzak makine (IP ya da alan adı).
RHOST_PATTERN = re.compile(r"\brhost=(?P<source>\S+)")
# \b sayesinde "ruser=" alanı yanlışlıkla "user=" olarak okunmaz.
PAM_USER_PATTERN = re.compile(r"\buser=(?P<username>\S+)")
FROM_PATTERN = re.compile(r"\bfrom\s+(?P<source>\S+)")

# --- SSH mesajları ---
# Kullanıcı adını saldırgan belirler ve içinde boşluk ya da "from" olabilir.
# Açgözlü ".*" sayesinde her zaman satırdaki son "from <ip>" esas alınır.
SSH_FAILED_PATTERN = re.compile(
    r"^Failed (?:password|keyboard-interactive/pam) for (?:invalid user )?"
    r"(?P<username>.*) from (?P<source>\S+) port (?P<port>\d+)"
)
# Başarılı giriş: "Accepted password for root from 1.2.3.4 port 22 ssh2"
SSH_ACCEPTED_PATTERN = re.compile(
    r"^Accepted \S+ for (?P<username>.*) from (?P<source>\S+) port (?P<port>\d+)"
)
# Sistemde olmayan bir kullanıcı adıyla deneme.
SSH_INVALID_USER_PATTERN = re.compile(
    r"^Invalid user (?P<username>.*) from (?P<source>\S+)(?: port (?P<port>\d+))?"
)
# Bağlantının kapanması; araya "invalid user <ad>" girmiş olabilir. Kaynak kısmındaki
# ilk seçenek IPv4, ikincisi (iki nokta içeren) IPv6 adresidir.
SSH_CLOSED_PATTERN = re.compile(
    r"^(?:error: )?(?:Connection (?:closed|reset) by|(?:Received disconnect|Disconnected) from)\s+"
    r"(?:(?:invalid user|authenticating user|user)\s+(?P<username>.*)\s+)?"
    r"(?P<source>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]*[0-9a-fA-F])(?=[:\s]|$)"
    r"(?: port (?P<port>\d+))?"
)
# IP'nin ters ve ileri DNS kayıtları uyuşmadığında yazılır. Sondaki "POSSIBLE BREAK-IN
# ATTEMPT!" yalnızca eski OpenSSH sürümlerinde vardır ve sızma kanıtı değildir.
SSH_REVERSE_DNS_PATTERN = re.compile(
    r"^(?:reverse mapping checking getaddrinfo for (?P<reverse_host>\S+)"
    r"(?: \[(?P<reverse_source>[^\]]+)\])? failed\b"
    r"|Address (?P<address_source>\S+) maps to (?P<address_host>\S+?),? "
    r"but this does not map back to the address\b)",
    re.IGNORECASE,
)

# --- Apache mesajları ---
APACHE_CLIENT_PATTERN = re.compile(r"\[client\s+(?P<client>[^\]\s]+)\]")
# "1.2.3.4" veya "1.2.3.4:55" biçimi; port isteğe bağlıdır.
IPV4_WITH_PORT_PATTERN = re.compile(r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<port>\d+))?$")
# Yalın "404" bir süreç numarası olabilir; durum kodu bağlamı aranır.
HTTP_STATUS_PATTERN = re.compile(
    r"(?:\b(?:status|response|error)(?:\s+code)?[\s:=]+|\bhttp/\d(?:\.\d)?\"?\s+)(?P<status>[1-5]\d{2})\b",
    re.IGNORECASE,
)

# --- IP adresleri ---
# Baştaki ve sondaki kontroller, "6.1.7601.23505.1" gibi daha uzun sayı dizilerinin
# bir parçasının IP sanılmasını önler.
IPV4_PATTERN = re.compile(r"(?<![\d.])(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?::(?P<port>\d+))?(?![\d.]*\d)")
# Windows loglarında "6.1.1.0" gibi sürüm numaraları IP'ye benzer; bu yüzden
# yalnızca adres olduğu açıkça belirtilen değerler alınır.
WINDOWS_IP_PATTERN = re.compile(
    r"(?:\b(?:ip|address|client|host)\b[\s:=]*|\bconnect(?:ion|ed)?\s+(?:from|to)\s+|\\\\)"
    r"(?:::ffff:)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?![\d.]*\d)",
    re.IGNORECASE,
)
