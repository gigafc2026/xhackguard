"""Map stage-1 service detections to CVE product keys."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from ..models import CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM, ServiceInfo


@dataclass(frozen=True)
class ProductRef:
    """One CPE product used for NVD queries and card matching."""

    key: str
    vendor: str
    product: str
    display: str
    vendor_source: str = ""
    part: str = "a"


OPENSSH = ProductRef(
    key="openbsd:openssh", vendor="openbsd", product="openssh",
    display="OpenSSH")
NGINX = ProductRef(
    key="f5:nginx", vendor="f5", product="nginx", display="nginx",
    vendor_source="nginx")
APACHE_HTTPD = ProductRef(
    key="apache:http_server", vendor="apache", product="http_server",
    display="Apache HTTP Server", vendor_source="apache_httpd")
IIS = ProductRef(
    key="microsoft:internet_information_services",
    vendor="microsoft", product="internet_information_services",
    display="Microsoft IIS")
LIGHTTPD = ProductRef(
    key="lighttpd:lighttpd", vendor="lighttpd", product="lighttpd",
    display="lighttpd")
CADDY = ProductRef(
    key="caddyserver:caddy", vendor="caddyserver", product="caddy",
    display="Caddy")
TOMCAT = ProductRef(
    key="apache:tomcat", vendor="apache", product="tomcat",
    display="Apache Tomcat")
JETTY_ECLIPSE = ProductRef(
    key="eclipse:jetty", vendor="eclipse", product="jetty",
    display="Eclipse Jetty")
JETTY_LEGACY = ProductRef(
    key="mortbay:jetty", vendor="mortbay", product="jetty",
    display="Jetty (legacy CPE)")
OPENRESTY = ProductRef(
    key="openresty:openresty", vendor="openresty", product="openresty",
    display="OpenResty")
WERKZEUG = ProductRef(
    key="palletsprojects:werkzeug", vendor="palletsprojects",
    product="werkzeug", display="Werkzeug")
GUNICORN = ProductRef(
    key="gunicorn:gunicorn", vendor="gunicorn", product="gunicorn",
    display="Gunicorn")
TORNADO = ProductRef(
    key="tornadoweb:tornado", vendor="tornadoweb", product="tornado",
    display="Tornado")
MYSQL = ProductRef(
    key="oracle:mysql", vendor="oracle", product="mysql", display="MySQL")
MYSQL_LEGACY = ProductRef(
    key="mysql:mysql", vendor="mysql", product="mysql",
    display="MySQL (legacy CPE)")
MARIADB = ProductRef(
    key="mariadb:mariadb", vendor="mariadb", product="mariadb",
    display="MariaDB")
POSTGRESQL = ProductRef(
    key="postgresql:postgresql", vendor="postgresql", product="postgresql",
    display="PostgreSQL")
REDIS = ProductRef(
    key="redis:redis", vendor="redis", product="redis", display="Redis")
MONGODB = ProductRef(
    key="mongodb:mongodb", vendor="mongodb", product="mongodb",
    display="MongoDB")
VSFTPD = ProductRef(
    key="vsftpd_project:vsftpd", vendor="vsftpd_project",
    product="vsftpd", display="vsftpd")
PROFTPD = ProductRef(
    key="proftpd:proftpd", vendor="proftpd", product="proftpd",
    display="ProFTPD")
PUREFTPD = ProductRef(
    key="pureftpd:pure-ftpd", vendor="pureftpd", product="pure-ftpd",
    display="Pure-FTPd")
FILEZILLA_SERVER = ProductRef(
    key="filezilla-project:filezilla_server", vendor="filezilla-project",
    product="filezilla_server", display="FileZilla Server")
POSTFIX = ProductRef(
    key="postfix:postfix", vendor="postfix", product="postfix",
    display="Postfix")
EXIM = ProductRef(
    key="exim:exim", vendor="exim", product="exim", display="Exim")
SENDMAIL = ProductRef(
    key="sendmail:sendmail", vendor="sendmail", product="sendmail",
    display="Sendmail")
DOVECOT = ProductRef(
    key="dovecot:dovecot", vendor="dovecot", product="dovecot",
    display="Dovecot")
CYRUS_IMAP = ProductRef(
    key="cmu:cyrus_imap_server", vendor="cmu", product="cyrus_imap_server",
    display="Cyrus IMAP")
BIND = ProductRef(
    key="isc:bind", vendor="isc", product="bind", display="BIND")
DNSMASQ = ProductRef(
    key="thekelleys:dnsmasq", vendor="thekelleys", product="dnsmasq",
    display="dnsmasq")
UNBOUND = ProductRef(
    key="nlnetlabs:unbound", vendor="nlnetlabs", product="unbound",
    display="Unbound")
MEMCACHED = ProductRef(
    key="memcached:memcached", vendor="memcached", product="memcached",
    display="Memcached")
ELASTICSEARCH = ProductRef(
    key="elastic:elasticsearch", vendor="elastic", product="elasticsearch",
    display="Elasticsearch")
MICROSOFT_SQL_SERVER = ProductRef(
    key="microsoft:sql_server", vendor="microsoft", product="sql_server",
    display="Microsoft SQL Server")

_DISTRO_HINTS = (
    "ubuntu", "debian", "centos", "rhel", "red hat", "redhat", "fedora",
    "alpine", "suse", "amazon", "freebsd", "openbsd", "netbsd", "mageia",
    "gentoo", "win32", "win64", "unix",
)


def products_for(service: ServiceInfo) -> List[ProductRef]:
    """Return CVE product candidates for a detected service."""
    if service is None:
        return []
    if service.confidence not in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM):
        return []
    if service.version_confidence not in (CONFIDENCE_HIGH, CONFIDENCE_MEDIUM):
        return []
    version = str(service.version or "").strip()
    if not version:
        return []
    name = str(service.name or "").strip().lower()
    product = str(service.product or "").strip().lower()
    if name == "ssh" and product == "openssh":
        return [OPENSSH]
    if name == "mysql":
        if product == "mysql":
            return [MYSQL, MYSQL_LEGACY]
        if product == "mariadb":
            return [MARIADB]
        return []
    if name == "postgresql" and product in ("postgresql", "postgres"):
        return [POSTGRESQL]
    if name == "redis" and product == "redis":
        return [REDIS]
    if name == "mongodb" and product == "mongodb":
        return [MONGODB]
    if name == "ftp":
        if product == "vsftpd":
            return [VSFTPD]
        if product == "proftpd":
            return [PROFTPD]
        if product == "pure-ftpd":
            return [PUREFTPD]
        if product == "filezilla server":
            return [FILEZILLA_SERVER]
        return []
    if name == "smtp":
        if product == "postfix":
            return [POSTFIX]
        if product == "exim":
            return [EXIM]
        if product == "sendmail":
            return [SENDMAIL]
        return []
    if name == "pop3" and product == "dovecot":
        return [DOVECOT]
    if name == "imap":
        if product == "dovecot":
            return [DOVECOT]
        if product == "cyrus imap":
            return [CYRUS_IMAP]
        return []
    if name == "dns":
        if product == "bind":
            return [BIND]
        if product == "dnsmasq":
            return [DNSMASQ]
        if product == "unbound":
            return [UNBOUND]
        return []
    if name == "memcached" and product == "memcached":
        return [MEMCACHED]
    if name == "elasticsearch" and product == "elasticsearch":
        return [ELASTICSEARCH]
    if name == "mssql" and product in ("microsoft sql server",
                                        "microsoft sql server express"):
        return [MICROSOFT_SQL_SERVER]
    if name not in ("http", "https"):
        return []
    if product == "nginx":
        return [NGINX]
    if product == "apache":
        return [APACHE_HTTPD]
    if product == "microsoft-iis":
        return [IIS]
    if product == "lighttpd":
        return [LIGHTTPD]
    if product == "caddy":
        return [CADDY]
    if product in ("tomcat", "apache tomcat", "apache-tomcat"):
        return [TOMCAT]
    if product == "jetty":
        return [JETTY_ECLIPSE, JETTY_LEGACY]
    if product == "openresty":
        return [OPENRESTY]
    if product == "werkzeug":
        return [WERKZEUG]
    if product == "gunicorn":
        return [GUNICORN]
    if product in ("tornadoserver", "tornado"):
        return [TORNADO]
    return []


def has_distro_suffix(service: ServiceInfo) -> bool:
    """True when the banner carries a distribution/build suffix.

    Distros often backport fixes without changing the upstream version that
    appears in a banner, so such matches stay medium confidence.
    """
    details = service.details if isinstance(service.details, dict) else {}
    parts = []
    comment = str(details.get("comment") or "")
    if comment:
        parts.append(comment)
    header = str(details.get("server_header") or "")
    if "(" in header and ")" in header:
        parts.append(header[header.find("(") + 1:header.rfind(")")])
    text = " ".join(parts).lower()
    return any(hint in text for hint in _DISTRO_HINTS)


def unmatchable_reason(service: ServiceInfo) -> str:
    """Human-readable reason why a service was not matched."""
    if service is None:
        return "no service detected"
    label = service.label or "unknown"
    name = str(service.name or "").lower()
    product = str(service.product or "").lower()
    if name in ("smb", "rdp"):
        return (f"{label}: {name} probe only discloses a protocol or "
                "negotiation value, not a software build version; "
                "version-based CVE matching skipped")
    if name == "vnc":
        return (f"{label}: vnc probe only discloses the RFB protocol "
                "version, not a server software version; version-based CVE "
                "matching skipped")
    if name == "telnet":
        return (f"{label}: telnet probe only reads IAC option negotiation, "
                "not a software version; version-based CVE matching skipped")
    if product == "microsoft-httpapi":
        return (f"{label}: Microsoft-HTTPAPI version is not a Windows "
                "build version; version-based CVE matching skipped")
    if not service.version or service.version_confidence == "none":
        return (f"{label}: no software version was disclosed; "
                "version-based CVE matching skipped")
    if service.confidence == CONFIDENCE_LOW:
        return (f"{label}: service identity is only a low-confidence port "
                "hint; version-based CVE matching skipped")
    if service.version_confidence == CONFIDENCE_LOW:
        return (f"{label}: version confidence is low; version-based CVE "
                "matching skipped")
    return (f"{label}: product is not in the stage-2 product map; "
            "version-based CVE matching skipped")
