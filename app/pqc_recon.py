"""Recon service integration. Supports Built-in Native Recon (CT Logs + Smart DNS + TLS SAN) and HeyHack BYOK."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, build_opener, HTTPRedirectHandler

from . import pqc_db
from . import database as wss_db
from . import recon_crypto

ACTIVE = ('queued', 'starting', 'running', 'deleting')
WAKE_EVENT = threading.Event()

DUPLICATE_ASSET_MSG = (
    'This domain already exists in the Discovery service. '
    'Would you like to Rescan now or Import previous scan results?'
)

COMMON_SUBDOMAIN_WORDLIST = (
    'www', 'api', 'portal', 'mail', 'webmail', 'vpn', 'sso', 'auth', 'id', 'login',
    'admin', 'app', 'apps', 'mobile', 'dev', 'uat', 'staging', 'stage', 'test', 'qa',
    'edoc', 'esaraban', 'saraban', 'hr', 'hrm', 'hris', 'mis', 'intra', 'intranet',
    'data', 'opendata', 'open', 'catalog', 'gis', 'map', 'maps', 'gateway', 'gw',
    'ws', 'service', 'services', 'eservice', 'eservices', 'e-service', 'payment',
    'epayment', 'pay', 'status', 'docs', 'doc', 'document', 'documents', 'cms',
    'erp', 'crm', 'bi', 'report', 'reports', 'dashboard', 'console', 'manage',
    'mgmt', 'cloud', 'drive', 'files', 'file', 'share', 'meet', 'chat', 'help',
    'helpdesk', 'support', 'ticket', 'learning', 'elearning', 'lms', 'training',
    'reg', 'register', 'registration', 'admission', 'student', 'staff', 'alumni',
    'library', 'lib', 'research', 'journal', 'news', 'pr', 'media', 'video',
    'live', 'stream', 'cdn', 'static', 'assets', 'img', 'images', 'upload',
    'download', 'ftp', 'sftp', 'git', 'gitlab', 'jenkins', 'ci', 'sonar',
    'grafana', 'prometheus', 'kibana', 'monitor', 'monitoring', 'log', 'logs',
    'vault', 'key', 'keys', 'cert', 'certs', 'ca', 'pki', 'ocsp', 'crl',
    'idp', 'oauth', 'oidc', 'saml', 'adfs', 'sts', 'cas', 'ldap', 'radius',
    'mfa', 'otp', 'pam', 'jump', 'bastion', 'proxy', 'waf', 'fw', 'firewall',
    'ns1', 'ns2', 'mx', 'mx1', 'mx2', 'smtp', 'imap', 'pop', 'autodiscover',
    'owa', 'exchange', 'teams', 'zoom', 'webex', 'ops', 'sec', 'security',
    'soc', 'csirt', 'pdpa', 'privacy', 'dpo', 'compliance', 'audit', 'risk',
    'gov', 'egov', 'smart', 'digital', 'one', 'my', 'me', 'member', 'members',
    'partner', 'partners', 'vendor', 'supplier', 'procurement', 'ebidding',
    'bidding', 'tender', 'finance', 'account', 'accounting', 'billing', 'invoice',
    'tax', 'etax', 'shop', 'store', 'booking', 'queue', 'appointment', 'survey',
    'form', 'forms', 'vote', 'poll', 'iot', 'ai', 'ml', 'analytics', 'bigdata',
    'db', 'sql', 'redis', 'elastic', 'k8s', 'kube', 'rancher', 'openshift',
    'docker', 'registry', 'harbor', 'nexus', 'backup', 'dr', 'hq', 'branch',
    'bkk', 'th', 'en', 'v1', 'v2', 'v3', 'beta', 'alpha', 'demo', 'sandbox',
    'lab', 'labs', 'poc', 'preprod', 'prod', 'production', 'internal', 'ext',
    'external', 'public', 'private', 'secure', 'ssl', 'tls', 'pqc', 'crypto',
    'cbom', 'wss', 'connect', 'remote', 'citrix', 'vdi', ' horizon', ' verify',
)


class ReconError(Exception):
    def __init__(self, message, status=400, code=''):
        super().__init__(message)
        self.status = status
        self.code = code


def api_key():
    env_key = os.getenv('HEYHACK_API_KEY', '').strip()
    if env_key:
        return env_key
    path = os.getenv('HEYHACK_API_KEY_FILE', '/run/heyhack/api_key')
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ''


def user_byok_info(user_id: int) -> dict:
    """Return {'configured': bool, 'updated_at': str|None, 'key': str} for a user's BYOK HeyHack key."""
    info = wss_db.get_user_recon_key(user_id)
    enc = info.get('encrypted_recon_key')
    updated_at = info.get('recon_key_updated_at')
    if not enc:
        return {'configured': False, 'updated_at': None, 'key': ''}
    if updated_at:
        try:
            dt = datetime.fromisoformat(updated_at)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            if datetime.now(timezone.utc) - dt > timedelta(days=30):
                return {'configured': False, 'updated_at': updated_at, 'key': ''}
        except ValueError:
            pass
    plaintext = recon_crypto.decrypt_key(enc)
    if not plaintext:
        return {'configured': False, 'updated_at': updated_at, 'key': ''}
    return {'configured': True, 'updated_at': updated_at, 'key': plaintext}


def effective_heyhack_key(user_id: int) -> str:
    """Resolve user's own BYOK HeyHack API key (users must provide their own key)."""
    byok = user_byok_info(user_id)
    if byok['configured'] and byok['key']:
        return byok['key']
    return ''


def normalize_domain(value):
    if not isinstance(value, str) or len(value) > 253:
        raise ReconError('Please enter a valid domain name (e.g., example.go.th) without URL or IP address.')
    cleaned = value.strip()
    cleaned = re.sub(r'^https?://', '', cleaned, flags=re.IGNORECASE)
    cleaned = cleaned.split('/')[0].split('?')[0].split('#')[0]
    cleaned = re.sub(r':\d+$', '', cleaned).rstrip('.')
    try:
        domain = cleaned.encode('idna').decode('ascii').lower()
    except UnicodeError:
        raise ReconError('Invalid domain format.')
    labels = domain.split('.')
    if len(domain) > 253 or len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', s) for s in labels) or labels[-1].isdigit():
        raise ReconError('Please enter a valid domain name (e.g., example.go.th) without URL or IP address.')
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ReconError('IP addresses are not supported. Please enter a domain name.')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def call(method, path, key, payload=None, allow_not_found=False):
    if not key:
        raise ReconError('F5 Recon API key (BYOK) is not configured or has expired.', 401, 'missing_byok_key')
    data = json.dumps(payload).encode() if payload is not None else None
    request = Request('https://app.heyhack.com/api/recon/' + path, data=data, method=method,
                      headers={'Authorization': 'WAS ' + key, 'Content-Type': 'application/json', 'Accept': 'application/json'})
    try:
        with build_opener(NoRedirect).open(request, timeout=25) as response:
            raw = response.read(4_194_305)
            if len(raw) > 4_194_304:
                raise ReconError('Discovery service response exceeded maximum supported size.', 502)
            return json.loads(raw) if raw else None
    except HTTPError as exc:
        if exc.code == 404 and allow_not_found:
            return None
        messages = {
            401: 'XC Recon API key is invalid or unauthorized.',
            403: 'XC Recon API access denied.',
            409: DUPLICATE_ASSET_MSG,
        }
        code = 'asset_exists' if exc.code == 409 else ''
        raise ReconError(messages.get(exc.code, 'Discovery service API returned HTTP ' + str(exc.code)), 502, code)
    except (URLError, TimeoutError, OSError, ValueError):
        raise ReconError('Failed to connect to XC Recon service. Please try again later.', 502)


def normalize_ports(raw_ports) -> list[int]:
    """Parse and validate target TCP ports (1..65535), defaulting to [443]."""
    if raw_ports is None or raw_ports == '' or raw_ports == []:
        return [443]
    tokens: list[str] = []
    if isinstance(raw_ports, (list, tuple)):
        for item in raw_ports:
            tokens.extend(re.split(r'[\s,;]+', str(item).strip()))
    else:
        tokens = re.split(r'[\s,;]+', str(raw_ports).strip())
    ports: list[int] = []
    seen: set[int] = set()
    for tok in tokens:
        if not tok:
            continue
        if not tok.isdigit():
            raise ReconError(f'Invalid port "{tok}". Ports must be numbers between 1 and 65535.')
        num = int(tok)
        if num < 1 or num > 65535:
            raise ReconError(f'Port {num} is out of range (1–65535).')
        if num not in seen:
            seen.add(num)
            ports.append(num)
            if len(ports) >= 20:
                break
    return ports or [443]


def _job_ports(row) -> list[int]:
    row_keys = row.keys() if hasattr(row, 'keys') else row
    raw = row['ports_json'] if 'ports_json' in row_keys and row['ports_json'] else '[443]'
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list) and parsed:
            clean = [int(p) for p in parsed if isinstance(p, int) or str(p).isdigit()]
            clean = [p for p in clean if 1 <= p <= 65535]
            if clean:
                return clean
    except Exception:
        pass
    return [443]


# ============================================================================
# Built-in 4-Stage Native Recon Engine (CT Logs + Smart DNS + Port 443 + SAN)
# ============================================================================

def _is_public_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    except ValueError:
        return False


def _clean_candidate_hostname(raw: str, root_domain: str) -> str | None:
    if not raw or not isinstance(raw, str):
        return None
    cand = raw.strip().lower()
    while cand.startswith('*.'):
        cand = cand[2:]
    cand = cand.strip('.')
    if not cand or (cand != root_domain and not cand.endswith('.' + root_domain)):
        return None
    try:
        return normalize_domain(cand)
    except ReconError:
        return None


def _ct_fetch_crtsh(domain: str) -> set[str]:
    found: set[str] = set()
    url = f'https://crt.sh/?q=%25.{quote(domain)}&output=json'
    req = Request(url, headers={'User-Agent': 'Mozilla/5.0 PQC-CBOM-Recon/1.0', 'Accept': 'application/json'})
    try:
        with build_opener().open(req, timeout=12) as resp:
            raw = resp.read(5_242_880)
            items = json.loads(raw.decode('utf-8', errors='ignore'))
            if isinstance(items, list):
                for entry in items:
                    if not isinstance(entry, dict):
                        continue
                    for field in ('name_value', 'common_name'):
                        val = entry.get(field)
                        if not isinstance(val, str):
                            continue
                        for part in re.split(r'[\r\n,\s]+', val):
                            h = _clean_candidate_hostname(part, domain)
                            if h:
                                found.add(h)
    except Exception:
        pass
    return found


def _ct_fetch_certspotter(domain: str) -> set[str]:
    found: set[str] = set()
    url = f'https://api.certspotter.com/v1/issuances?domain={quote(domain)}&include_subdomains=true&expand=dns_names'
    req = Request(url, headers={'User-Agent': 'Mozilla/5.0 PQC-CBOM-Recon/1.0', 'Accept': 'application/json'})
    try:
        with build_opener().open(req, timeout=10) as resp:
            raw = resp.read(4_194_304)
            items = json.loads(raw.decode('utf-8', errors='ignore'))
            if isinstance(items, list):
                for entry in items:
                    if not isinstance(entry, dict):
                        continue
                    dns_names = entry.get('dns_names') or []
                    if isinstance(dns_names, list):
                        for name in dns_names:
                            h = _clean_candidate_hostname(name, domain)
                            if h:
                                found.add(h)
    except Exception:
        pass
    return found


def _ct_fetch_hackertarget(domain: str) -> set[str]:
    found: set[str] = set()
    url = f'https://api.hackertarget.com/hostsearch/?q={quote(domain)}'
    req = Request(url, headers={'User-Agent': 'Mozilla/5.0 PQC-CBOM-Recon/1.0'})
    try:
        with build_opener().open(req, timeout=8) as resp:
            text = resp.read(2_097_152).decode('utf-8', errors='ignore')
            for line in text.splitlines():
                if ',' in line and 'API count exceeded' not in line:
                    host_part = line.split(',', 1)[0].strip()
                    h = _clean_candidate_hostname(host_part, domain)
                    if h:
                        found.add(h)
    except Exception:
        pass
    return found


def _ct_fetch_rapiddns(domain: str) -> set[str]:
    found: set[str] = set()
    url = f'https://rapiddns.io/subdomain/{quote(domain)}?full=1'
    req = Request(url, headers={'User-Agent': 'Mozilla/5.0 PQC-CBOM-Recon/1.0'})
    try:
        with build_opener().open(req, timeout=8) as resp:
            text = resp.read(3_145_728).decode('utf-8', errors='ignore')
            pattern = re.compile(r'([a-zA-Z0-9._-]+\.' + re.escape(domain) + r')\b', re.IGNORECASE)
            for match in pattern.findall(text):
                h = _clean_candidate_hostname(match, domain)
                if h:
                    found.add(h)
    except Exception:
        pass
    return found


def _discover_passive_subdomains(domain: str) -> set[str]:
    """Stage 1: Aggregate subdomains from CT logs and passive DNS databases concurrently."""
    passive: set[str] = {domain, f'www.{domain}'}
    fetchers = (_ct_fetch_crtsh, _ct_fetch_certspotter, _ct_fetch_hackertarget, _ct_fetch_rapiddns)
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(fn, domain) for fn in fetchers]
        for fut in as_completed(futures):
            try:
                passive.update(fut.result())
            except Exception:
                pass
    return passive


def _resolve_public_ips(hostname: str) -> list[str]:
    """Resolve hostname to unique public IPs (IPv4 sorted first)."""
    ips: set[str] = set()
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0]
            if _is_public_ip(addr):
                ips.add(addr)
    except OSError:
        return []
    return sorted(ips, key=lambda x: (':' in x, x))


def _detect_wildcard_ips(domain: str) -> set[str]:
    wildcard_ips: set[str] = set()
    for _ in range(2):
        probe_host = f'pqc-wc-{uuid.uuid4().hex[:10]}.{domain}'
        for ip in _resolve_public_ips(probe_host):
            wildcard_ips.add(ip)
    return wildcard_ips


def _extract_san_domains_from_der(der_bytes: bytes, root_domain: str) -> set[str]:
    found: set[str] = set()
    if not der_bytes:
        return found
    try:
        from cryptography import x509
        from cryptography.hazmat.backends import default_backend
        cert = x509.load_der_x509_certificate(der_bytes, default_backend())
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            for name in ext.value.get_values_for_type(x509.DNSName):
                h = _clean_candidate_hostname(name, root_domain)
                if h:
                    found.add(h)
        except x509.ExtensionNotFound:
            pass
    except Exception:
        pass
    return found


def _probe_https_endpoint(hostname: str, ip: str, root_domain: str, port: int = 443) -> tuple[bool, set[str]]:
    """Stage 3 & 4: Check target TLS port liveness and extract SAN dNSNames."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    san_hosts: set[str] = set()
    try:
        with socket.create_connection((ip, int(port)), timeout=3.5) as sock:
            try:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    der = ssock.getpeercert(binary_form=True)
                    if der:
                        san_hosts = _extract_san_domains_from_der(der, root_domain)
                    return True, san_hosts
            except ssl.SSLError:
                # Server accepted TCP port and responded at TLS layer (e.g., PQC-only or strict cipher/SNI)
                return True, san_hosts
    except OSError:
        return False, san_hosts


def run_native_recon(domain: str, target_ports: list[int] | None = None) -> tuple[list[dict], list[str], str]:
    """Execute 4-stage Built-in Fast Recon (CT Logs + Smart DNS + TLS Port Probe + TLS SAN)."""
    domain = normalize_domain(domain)
    ports = [int(p) for p in (target_ports or [443]) if 1 <= int(p) <= 65535] or [443]

    # Stage 1: Passive CT Logs & Aggregators
    passive_hosts = _discover_passive_subdomains(domain)

    # Stage 2: Wildcard-aware Smart DNS Resolution
    wildcard_ips = _detect_wildcard_ips(domain)

    wordlist_hosts: set[str] = set()
    for word in COMMON_SUBDOMAIN_WORDLIST:
        w = word.strip().lower()
        if w:
            h = _clean_candidate_hostname(f'{w}.{domain}', domain)
            if h:
                wordlist_hosts.add(h)

    # Prioritize passive hosts (up to 450) + wordlist hosts
    sorted_passive = sorted(passive_hosts)[:450]
    all_candidates = list(dict.fromkeys([domain, f'www.{domain}'] + sorted_passive + sorted(wordlist_hosts)))

    resolved_map: dict[str, str] = {}

    def resolve_task(host: str) -> tuple[str, list[str]]:
        return host, _resolve_public_ips(host)

    with ThreadPoolExecutor(max_workers=32) as pool:
        futures = [pool.submit(resolve_task, h) for h in all_candidates]
        for fut in as_completed(futures):
            try:
                host, ips = fut.result()
                if not ips:
                    continue
                is_passive_or_root = (host == domain or host == f'www.{domain}' or host in passive_hosts)
                if not is_passive_or_root and wildcard_ips and all(ip in wildcard_ips for ip in ips):
                    # Skip pure brute-force hit that only resolves to wildcard DNS IPs
                    continue
                resolved_map[host] = ips[0]
            except Exception:
                pass

    # Stage 3 & 4: Target TLS Port(s) Liveness + SAN Expansion
    live_services: dict[tuple[str, int], dict] = {}
    discovered_san_hosts: set[str] = set()

    def probe_task(host: str, ip: str, port: int) -> tuple[str, str, int, bool, set[str]]:
        ok, sans = _probe_https_endpoint(host, ip, domain, port=port)
        return host, ip, port, ok, sans

    with ThreadPoolExecutor(max_workers=24) as pool:
        futures = [pool.submit(probe_task, h, ip, p) for h, ip in resolved_map.items() for p in ports]
        for fut in as_completed(futures):
            try:
                host, ip, port, ok, sans = fut.result()
                if ok:
                    live_services[(host, port)] = {
                        'hostname': host,
                        'port': port,
                        'ip': ip[:100],
                        'service': 'https',
                    }
                    for sh in sans:
                        if sh not in resolved_map:
                            discovered_san_hosts.add(sh)
            except Exception:
                pass

    # Second pass for any new subdomains discovered inside TLS SAN extensions
    if discovered_san_hosts:
        san_candidates = sorted(discovered_san_hosts)[:100]
        san_resolved: dict[str, str] = {}
        with ThreadPoolExecutor(max_workers=20) as pool:
            futures = [pool.submit(resolve_task, h) for h in san_candidates]
            for fut in as_completed(futures):
                try:
                    host, ips = fut.result()
                    if ips:
                        san_resolved[host] = ips[0]
                except Exception:
                    pass
        if san_resolved:
            with ThreadPoolExecutor(max_workers=20) as pool:
                futures = [pool.submit(probe_task, h, ip, p) for h, ip in san_resolved.items() for p in ports]
                for fut in as_completed(futures):
                    try:
                        host, ip, port, ok, _ = fut.result()
                        if ok:
                            live_services[(host, port)] = {
                                'hostname': host,
                                'port': port,
                                'ip': ip[:100],
                                'service': 'https',
                            }
                    except Exception:
                        pass

    services = sorted(live_services.values(), key=lambda r: (r['hostname'], r['port']))[:10000]
    hostnames = sorted({r['hostname'] for r in services})
    port_list_str = ', '.join(str(p) for p in ports)
    note = (
        f'Discovered via Built-in Fast Recon (CT Logs + Smart DNS + TLS SAN): '
        f'{len(services)} active HTTPS endpoint(s) across port(s) {port_list_str}.'
    )
    return services, hostnames, note


def initialise():
    with pqc_db.connect() as db:
        db.executescript('''
            CREATE TABLE IF NOT EXISTS pqc_recon_jobs (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                domain TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                asset_id TEXT,
                remote_job_id TEXT,
                previous_job_id TEXT,
                services_json TEXT NOT NULL DEFAULT '[]',
                hostnames_json TEXT NOT NULL DEFAULT '[]',
                error TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS recon_user_idx ON pqc_recon_jobs(user_id, created_at DESC);
            CREATE UNIQUE INDEX IF NOT EXISTS recon_active_domain_idx ON pqc_recon_jobs(domain)
                WHERE status IN ('queued','starting','running');
        ''')
        columns = {r['name'] for r in db.execute('PRAGMA table_info(pqc_recon_jobs)')}
        if 'hostnames_json' not in columns:
            db.execute("ALTER TABLE pqc_recon_jobs ADD COLUMN hostnames_json TEXT NOT NULL DEFAULT '[]'")
        for name, definition in [
            ('import_existing', 'INTEGER NOT NULL DEFAULT 0'),
            ('note', "TEXT NOT NULL DEFAULT ''"),
            ('error_code', "TEXT NOT NULL DEFAULT ''"),
            ('mode', "TEXT NOT NULL DEFAULT 'native'"),
            ('ports_json', "TEXT NOT NULL DEFAULT '[443]'"),
        ]:
            if name not in columns:
                db.execute('ALTER TABLE pqc_recon_jobs ADD COLUMN ' + name + ' ' + definition)
        # Migrate legacy Thai duplicate-asset error messages to English with asset_exists code
        db.execute(
            "UPDATE pqc_recon_jobs SET error=?, error_code='asset_exists' WHERE error LIKE '%มี asset ของ domain นี้ใน Recon service อยู่แล้ว%'",
            (DUPLICATE_ASSET_MSG,)
        )
        # Deduplicate rows per (user_id, LOWER(domain)), keeping active or most recently updated row
        db.execute('''
            DELETE FROM pqc_recon_jobs
            WHERE id NOT IN (
                SELECT id FROM (
                    SELECT id,
                           ROW_NUMBER() OVER (
                               PARTITION BY user_id, LOWER(domain)
                               ORDER BY CASE WHEN status IN ('queued','starting','running','deleting') THEN 0 ELSE 1 END,
                                        updated_at DESC,
                                        created_at DESC
                           ) AS rn
                    FROM pqc_recon_jobs
                ) WHERE rn = 1
            )
        ''')
        # A crashed POST may have reached the Recon service. Do not automatically repeat it.
        db.execute("UPDATE pqc_recon_jobs SET status='error', error=?, updated_at=? WHERE status='starting' AND asset_id IS NULL",
                   ('Discovery job was interrupted while sending to the service. Please Rescan or Import previous results.', pqc_db.utc_now()))


def public_job(row):
    row_keys = row.keys() if hasattr(row, 'keys') else row
    mode_val = row['mode'] if 'mode' in row_keys and row['mode'] else ('heyhack' if row['asset_id'] else 'native')
    data = {k: row[k] for k in (
        'id', 'domain', 'status', 'created_at', 'updated_at', 'error', 'error_code', 'note'
    )} | {
        'mode': mode_val,
        'ports': _job_ports(row),
        'has_remote_asset': bool(row['asset_id'] or mode_val == 'heyhack'),
        'services': json.loads(row['services_json']),
        'hostnames': json.loads(row['hostnames_json']),
    }
    if data.get('error') and 'มี asset ของ domain นี้ใน Recon service อยู่แล้ว' in data['error']:
        data['error'] = DUPLICATE_ASSET_MSG
        data['error_code'] = 'asset_exists'
    return data


def jobs(user_id):
    with pqc_db.connect() as db:
        rows = db.execute('''
            SELECT * FROM (
                SELECT *,
                       ROW_NUMBER() OVER (
                           PARTITION BY user_id, LOWER(domain)
                           ORDER BY CASE WHEN status IN ('queued','starting','running','deleting') THEN 0 ELSE 1 END,
                                    updated_at DESC,
                                    created_at DESC
                       ) AS rn
                FROM pqc_recon_jobs
                WHERE user_id=?
            )
            WHERE rn = 1
            ORDER BY created_at DESC
            LIMIT 100
        ''', (user_id,)).fetchall()
        return [public_job(r) for r in rows]


def all_jobs(limit=500):
    limit = max(1, min(int(limit), 2000))
    with pqc_db.connect() as db:
        rows = db.execute('''
            SELECT * FROM (
                SELECT *,
                       ROW_NUMBER() OVER (
                           PARTITION BY user_id, LOWER(domain)
                           ORDER BY CASE WHEN status IN ('queued','starting','running','deleting') THEN 0 ELSE 1 END,
                                    updated_at DESC,
                                    created_at DESC
                       ) AS rn
                FROM pqc_recon_jobs
            )
            WHERE rn = 1
            ORDER BY updated_at DESC, created_at DESC
            LIMIT ?
        ''', (limit,)).fetchall()
        result = []
        for r in rows:
            item = public_job(r)
            item['user_id'] = r['user_id']
            result.append(item)
        return result


def submit(user_id, domain, authorized, import_existing=False, mode='heyhack', ports=None):
    domain = normalize_domain(domain)
    target_ports = normalize_ports(ports)
    if authorized is not True:
        raise ReconError('Please confirm that you are authorized to assess this domain.')
    norm_mode = 'heyhack' if (import_existing or str(mode or '').strip().lower() == 'heyhack') else 'native'
    if norm_mode == 'heyhack' and not effective_heyhack_key(user_id):
        raise ReconError(
            'Please configure your XC Recon API Key (BYOK) before running XC Recon Discovery.',
            400,
            'missing_byok_key'
        )
    now = datetime.now(timezone.utc)
    hour = (now - timedelta(hours=1)).isoformat(timespec='seconds')
    day = (now - timedelta(days=1)).isoformat(timespec='seconds')
    with pqc_db.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        existing = db.execute(
            'SELECT * FROM pqc_recon_jobs WHERE user_id=? AND LOWER(domain)=LOWER(?) ORDER BY updated_at DESC, created_at DESC LIMIT 1',
            (user_id, domain)
        ).fetchone()
        if existing:
            if not import_existing or existing['status'] == 'completed':
                raise ReconError(
                    f'Domain "{domain}" has already been discovered. You can Rescan this domain from the existing job below.',
                    409,
                    'already_discovered'
                )
            if existing['status'] in ('queued', 'starting', 'running', 'deleting'):
                return public_job(existing), True

        active = db.execute("SELECT * FROM pqc_recon_jobs WHERE domain=? AND status IN ('queued','starting','running','deleting')", (domain,)).fetchone()
        if active:
            if active['user_id'] == user_id:
                return public_job(active), True
            raise ReconError('A discovery job for this domain is already in progress. Please try again later.', 409)

        if norm_mode == 'heyhack':
            if not import_existing and db.execute("SELECT COUNT(*) FROM pqc_recon_jobs WHERE domain=? AND mode='heyhack' AND status<>'error' AND created_at>?", (domain, hour)).fetchone()[0]:
                raise ReconError('Please wait 1 hour before submitting the same domain to F5 Recon again, or click Rescan / Import on the existing job.', 429)
            counts = db.execute("SELECT COUNT(*), SUM(created_at>?) FROM pqc_recon_jobs WHERE user_id=? AND mode='heyhack' AND status<>'error' AND created_at>?", (hour, user_id, day)).fetchone()
            if counts[0] >= 15 or (counts[1] or 0) >= 5:
                raise ReconError('F5 Recon rate limit exceeded: maximum 5 jobs per hour / 15 jobs per day.', 429)
        else:
            counts = db.execute("SELECT COUNT(*) FROM pqc_recon_jobs WHERE user_id=? AND mode='native' AND status<>'error' AND created_at>?", (user_id, hour)).fetchone()
            if (counts[0] or 0) >= 30:
                raise ReconError('Rate limit exceeded: maximum 30 Built-in Native Recon jobs per hour.', 429)

        if db.execute("SELECT COUNT(*) FROM pqc_recon_jobs WHERE status IN ('queued','starting','running','deleting')").fetchone()[0] >= 5 or db.execute("SELECT 1 FROM pqc_recon_jobs WHERE user_id=? AND status IN ('queued','starting','running','deleting')", (user_id,)).fetchone():
            raise ReconError('Another discovery job is currently in progress. Please wait for it to finish.', 429)

        previous = db.execute('SELECT * FROM pqc_recon_jobs WHERE user_id=? AND domain=? AND asset_id IS NOT NULL AND import_existing=0 ORDER BY created_at DESC LIMIT 1', (user_id, domain)).fetchone()
        now_str = pqc_db.utc_now()
        ports_str = json.dumps(target_ports)
        if existing:
            job_id_val = existing['id']
            db.execute(
                "UPDATE pqc_recon_jobs SET status='queued', mode=?, ports_json=?, created_at=?, updated_at=?, asset_id=?, previous_job_id=?, import_existing=?, error='', error_code='', note='' WHERE id=?",
                (norm_mode, ports_str, now_str, now_str, previous['asset_id'] if previous else existing['asset_id'], previous['remote_job_id'] if previous else existing['remote_job_id'], int(import_existing), job_id_val)
            )
        else:
            job_id_val = str(uuid.uuid4())
            db.execute('INSERT INTO pqc_recon_jobs(id,user_id,domain,status,mode,ports_json,created_at,updated_at,asset_id,previous_job_id,import_existing) VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                       (job_id_val, user_id, domain, 'queued', norm_mode, ports_str, now_str, now_str, previous['asset_id'] if previous else None, previous['remote_job_id'] if previous else None, int(import_existing)))
        result = public_job(db.execute('SELECT * FROM pqc_recon_jobs WHERE id=? AND user_id=?', (job_id_val, user_id)).fetchone())
    WAKE_EVENT.set()
    return result, False


def job_id(value):
    try:
        return str(uuid.UUID(value))
    except (ValueError, TypeError, AttributeError):
        raise ReconError('Invalid Discovery job ID.')


def rescan(user_id, value, mode=None):
    """Queue a fresh run for an owned job, updating the existing row in place."""
    value = job_id(value)
    now = datetime.now(timezone.utc)
    hour = (now - timedelta(hours=1)).isoformat(timespec='seconds')
    day = (now - timedelta(days=1)).isoformat(timespec='seconds')
    with pqc_db.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        source = db.execute('SELECT * FROM pqc_recon_jobs WHERE id=? AND user_id=?', (value, user_id)).fetchone()
        if not source:
            raise ReconError('Discovery job not found.', 404)
        source_keys = source.keys() if hasattr(source, 'keys') else source
        existing_mode = source['mode'] if 'mode' in source_keys and source['mode'] else ('heyhack' if source['asset_id'] else 'native')
        norm_mode = existing_mode if not mode else ('heyhack' if str(mode).strip().lower() == 'heyhack' else 'native')
        if norm_mode == 'heyhack' and not effective_heyhack_key(user_id):
            raise ReconError(
                'Please configure your F5 Recon API Key (BYOK) before running F5 Recon Rescan, or switch to Built-in Native Recon.',
                400,
                'missing_byok_key'
            )
        if db.execute("SELECT 1 FROM pqc_recon_jobs WHERE user_id=? AND status IN ('queued','starting','running','deleting')", (user_id,)).fetchone():
            raise ReconError('Another discovery job is currently in progress. Please wait for it to finish.', 429)
        if db.execute("SELECT COUNT(*) FROM pqc_recon_jobs WHERE status IN ('queued','starting','running','deleting')").fetchone()[0] >= 5:
            raise ReconError('Another discovery job is currently in progress. Please wait for it to finish.', 429)
        if db.execute("SELECT 1 FROM pqc_recon_jobs WHERE domain=? AND status IN ('queued','starting','running','deleting')", (source['domain'],)).fetchone():
            raise ReconError('A discovery job for this domain is already in progress. Please try again later.', 409)
        if norm_mode == 'heyhack':
            counts = db.execute("SELECT COUNT(*), SUM(created_at>?) FROM pqc_recon_jobs WHERE user_id=? AND mode='heyhack' AND status<>'error' AND created_at>?", (hour, user_id, day)).fetchone()
            if counts[0] >= 15 or (counts[1] or 0) >= 5:
                raise ReconError('F5 Recon rate limit exceeded: maximum 5 jobs per hour / 15 jobs per day.', 429)

        asset_id_to_use = source['asset_id']
        prev_job_id_to_use = source['remote_job_id']
        if not asset_id_to_use and norm_mode == 'heyhack':
            existing_asset_row = db.execute(
                'SELECT asset_id, remote_job_id FROM pqc_recon_jobs WHERE user_id=? AND domain=? AND asset_id IS NOT NULL ORDER BY updated_at DESC LIMIT 1',
                (user_id, source['domain'])
            ).fetchone()
            if existing_asset_row:
                asset_id_to_use = existing_asset_row['asset_id']
                prev_job_id_to_use = existing_asset_row['remote_job_id']

        now_str = pqc_db.utc_now()
        db.execute(
            "UPDATE pqc_recon_jobs SET status='queued', mode=?, import_existing=0, asset_id=?, previous_job_id=?, error='', error_code='rescan_lookup', note='', created_at=?, updated_at=? WHERE id=? AND user_id=?",
            (norm_mode, asset_id_to_use, prev_job_id_to_use, now_str, now_str, value, user_id)
        )
        db.execute(
            'DELETE FROM pqc_recon_jobs WHERE user_id=? AND LOWER(domain)=LOWER(?) AND id<>?',
            (user_id, source['domain'], value)
        )
        result = public_job(db.execute('SELECT * FROM pqc_recon_jobs WHERE id=?', (value,)).fetchone())
    WAKE_EVENT.set()
    return result


def delete_job(user_id, value, delete_remote=True):
    """Delete an owned job; delete its XC Recon remote asset only when delete_remote=True."""
    value = job_id(value)
    with pqc_db.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT * FROM pqc_recon_jobs WHERE id=? AND user_id=?', (value, user_id)).fetchone()
        if not row:
            raise ReconError('Discovery job not found.', 404)
        if row['status'] == 'deleting':
            raise ReconError('This Discovery job is already being deleted.', 409)
        asset_id = row['asset_id']
        domain_val = row['domain']
        shared_asset = False
        if asset_id and db.execute(
            'SELECT 1 FROM pqc_recon_jobs WHERE asset_id=? AND user_id<>? LIMIT 1', (asset_id, user_id)
        ).fetchone():
            shared_asset = True
        previous_status = row['status']
        db.execute("UPDATE pqc_recon_jobs SET status='deleting', updated_at=? WHERE id=? AND user_id=?", (
            pqc_db.utc_now(), value, user_id,
        ))
    provider_deleted = False
    if delete_remote and not shared_asset:
        key = effective_heyhack_key(user_id)
        if key:
            target_asset_id = asset_id
            if not target_asset_id:
                try:
                    found = _find_existing_asset_in_provider(domain_val, key)
                    if found and found.get('id'):
                        target_asset_id = str(uuid.UUID(found['id']))
                except Exception:
                    target_asset_id = None
            if target_asset_id:
                try:
                    call('DELETE', 'assets/' + str(uuid.UUID(target_asset_id)), key, allow_not_found=True)
                    provider_deleted = True
                except ReconError as exc:
                    # If key is invalid/expired (401/403), still allow deleting the local job record
                    if exc.status not in (401, 403):
                        with pqc_db.connect() as db:
                            db.execute("UPDATE pqc_recon_jobs SET status=?, updated_at=? WHERE id=? AND user_id=? AND status='deleting'", (
                                previous_status, pqc_db.utc_now(), value, user_id,
                            ))
                        raise
                except Exception:
                    with pqc_db.connect() as db:
                        db.execute("UPDATE pqc_recon_jobs SET status=?, updated_at=? WHERE id=? AND user_id=? AND status='deleting'", (
                            previous_status, pqc_db.utc_now(), value, user_id,
                        ))
                    raise
    with pqc_db.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        deleted = db.execute('DELETE FROM pqc_recon_jobs WHERE id=? AND user_id=?', (value, user_id)).rowcount
        if not deleted:
            raise ReconError('Discovery job not found.', 404)
        if asset_id and provider_deleted:
            db.execute("UPDATE pqc_recon_jobs SET asset_id=NULL, previous_job_id=NULL, note=? WHERE asset_id=? AND user_id=?", (
                'XC Recon asset was deleted. Click Rescan to create a new asset if you wish to scan again.', asset_id, user_id,
            ))
    return {'deleted': True, 'provider_deleted': provider_deleted}


def update(job_id, **fields):
    fields['updated_at'] = pqc_db.utc_now()
    with pqc_db.connect() as db:
        db.execute('UPDATE pqc_recon_jobs SET ' + ','.join(k+'=?' for k in fields) + ' WHERE id=?', (*fields.values(),job_id))


def clean_services(items, domain, allowed_ports=None):
    if not isinstance(items, list):
        raise ReconError('Invalid response format from Discovery service.', 502)
    allowed_set = set(allowed_ports) if allowed_ports else {443}
    result = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        try:
            host = normalize_domain(item.get('host', ''))
        except ReconError:
            continue
        if host != domain and not host.endswith('.' + domain):
            continue
        raw_port = item.get('port')
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            continue
        if port not in allowed_set:
            continue
        service = item.get('services') or [item.get('service') or '']
        if not isinstance(service, list):
            service = [str(service)]
        result[(host, port)] = {'hostname': host, 'port': port, 'ip': str(item.get('ipAddress') or '')[:100], 'service': ', '.join(str(s)[:100] for s in service[:10])}
    return sorted(result.values(), key=lambda r:(r['hostname'],r['port']))[:10000]


def _find_existing_asset_in_provider(domain, key):
    assets = call('GET', 'assets', key)
    if not isinstance(assets, list):
        return None
    for a in assets:
        if isinstance(a, dict) and a.get('isRoot', True) and a.get('name', '').lower().rstrip('.') == domain:
            return a
    for a in assets:
        if isinstance(a, dict) and a.get('name', '').lower().rstrip('.') == domain:
            return a
    return None


def _schedule_rescan_on_asset(row_id, target_asset_id, key):
    asset = call('GET', 'assets/' + target_asset_id, key, allow_not_found=True)
    if not asset:
        return False
    latest = asset.get('latestJob') or {}
    if latest.get('status') in (0, 1):
        # A job is already queued or running on the provider; track it directly instead of ignoring it
        update(row_id, asset_id=target_asset_id, previous_job_id=None, error='', error_code='')
        return True
    previous = latest.get('id')
    update(row_id, asset_id=target_asset_id, previous_job_id=previous, error='', error_code='')
    now_utc = datetime.now(timezone.utc)
    delta_mins = 1 if now_utc.second < 45 else 2
    scheduled = now_utc + timedelta(minutes=delta_mins)
    call('PUT', 'assets/' + target_asset_id + '/schedule', key, {
        'type': 0,
        'frequency': 0,
        'timeOfDay': scheduled.strftime('%H:%M'),
        'timeZoneId': 'UTC',
        'scheduledDate': scheduled.strftime('%Y-%m-%d'),
    })
    return True


def process(row):
    try:
        if datetime.now(timezone.utc) - datetime.fromisoformat(row['created_at']) > timedelta(hours=2):
            update(row['id'], status='error', error='Discovery job timed out after 2 hours. Please try rescanning.')
            return

        with wss_db.connect() as wdb:
            user = wdb.execute('SELECT status,company,encrypted_recon_key,recon_key_updated_at FROM users WHERE id=?', (row['user_id'],)).fetchone()

        if not user or user['status'] != 'allowed' or not user['company']:
            update(row['id'], status='error', error='Your account is not authorized to run Discovery jobs.')
            return

        target_ports = _job_ports(row)
        job_mode = row.get('mode') or ('heyhack' if row.get('asset_id') else 'native')
        if job_mode == 'native' and not row.get('import_existing'):
            port_label = ', '.join(str(p) for p in target_ports)
            update(row['id'], status='running', error='', error_code='', note=f'Running Built-in Fast Recon (CT Logs + Smart DNS + Port {port_label} + TLS SAN)...')
            services, hostnames, summary_note = run_native_recon(row['domain'], target_ports=target_ports)
            update(
                row['id'],
                status='completed',
                services_json=json.dumps(services),
                hostnames_json=json.dumps(hostnames),
                note=summary_note,
                error='',
                error_code='',
            )
            return

        key = effective_heyhack_key(row['user_id'])
        if not key:
            update(
                row['id'],
                status='error',
                error='XC Recon API Key (BYOK) is not configured or has expired. Please configure your key or Rescan with Built-in Fast Recon.',
                error_code='missing_byok_key',
            )
            return

        if row['status'] == 'queued':
            is_rescan_lookup = (row.get('error_code') == 'rescan_lookup')
            update(row['id'], status='starting')
            if row['import_existing']:
                asset = _find_existing_asset_in_provider(row['domain'], key)
                if not asset:
                    raise ReconError('Domain asset not found in the XC Recon service. Please start a new scan.', 404, 'asset_not_found')
                note = '' if asset.get('discoverDomains') else 'Subdomain discovery was disabled on this asset, so some subdomains may not be listed.'
                found_asset_id = str(uuid.UUID(asset['id']))
                update(row['id'], asset_id=found_asset_id, previous_job_id=None, status='running', note=note, error='', error_code='')
                row = dict(row)
                row['asset_id'] = found_asset_id
                row['previous_job_id'] = None
                row['status'] = 'running'
                # Fall through immediately to inspect latestJob in the same cycle!
            else:
                target_asset_id = row['asset_id']
                if not target_asset_id and is_rescan_lookup:
                    existing_asset = _find_existing_asset_in_provider(row['domain'], key)
                    if existing_asset:
                        target_asset_id = str(uuid.UUID(existing_asset['id']))
                scheduled_ok = False
                if target_asset_id:
                    scheduled_ok = _schedule_rescan_on_asset(row['id'], target_asset_id, key)
                if not scheduled_ok:
                    try:
                        asset = call('POST', 'assets?startScan=true', key, {'name': row['domain'], 'ports': target_ports, 'discoverDomains': True, 'autoCreateAppsInScan': False})
                        asset_id = str(uuid.UUID(asset['id']))
                        update(row['id'], asset_id=asset_id, previous_job_id=None, error='', error_code='')
                    except ReconError as exc:
                        if exc.code == 'asset_exists' and is_rescan_lookup:
                            existing_asset = _find_existing_asset_in_provider(row['domain'], key)
                            if existing_asset:
                                target_asset_id = str(uuid.UUID(existing_asset['id']))
                                if _schedule_rescan_on_asset(row['id'], target_asset_id, key):
                                    update(row['id'], status='running')
                                    return
                        raise
                update(row['id'], status='running')
                return

        asset = call('GET', 'assets/' + row['asset_id'], key)
        latest = asset.get('latestJob') or {}
        remote_id = latest.get('id')
        if not remote_id or remote_id == row['previous_job_id']:
            return
        remote_id = str(uuid.UUID(remote_id))
        update(row['id'], remote_job_id=remote_id)
        if latest.get('status') == 3:
            update(row['id'], status='error', error='Discovery scan failed on the F5 Recon service.')
        elif latest.get('status') == 2:
            items = call('GET', remote_id + '/services/key', key)
            # Domain discovery can create child assets with separate jobs.
            # Include only hostnames under the requested domain, never all account results.
            assets = call('GET', 'assets', key)
            children = []
            for child in assets:
                if not isinstance(child, dict) or child.get('isRoot', True):
                    continue
                try:
                    name = normalize_domain(child.get('name'))
                except ReconError:
                    continue
                if not name.endswith('.' + row['domain']):
                    continue
                children.append(child)
            if len(children) > 50:
                raise ReconError('More than 50 child assets found. Please contact the administrator.', 502)
            for child in children:
                child_job = child.get('latestJob') or {}
                if child_job.get('status') in (0, 1):
                    return  # Keep polling until discovered children finish.
                if child_job.get('status') == 2:
                    child_id = str(uuid.UUID(child_job['id']))
                    items.extend(call('GET', child_id + '/services/key', key))
            services = clean_services(items, row['domain'], allowed_ports=target_ports)
            hostnames = sorted({s['hostname'] for s in services} | {normalize_domain(c['name']) for c in children})
            ports_lbl = ', '.join(str(p) for p in target_ports)
            update(row['id'], status='completed', services_json=json.dumps(services), hostnames_json=json.dumps(hostnames), note=f'Discovered via XC Recon BYOK (Port(s): {ports_lbl}).', error='', error_code='')
        else:
            update(row['id'], error='', error_code='')
    except ReconError as exc:
        if row['status'] in ('running','starting') and row.get('asset_id') and row.get('mode') == 'heyhack':
            update(row['id'], error=str(exc), error_code=exc.code)  # polling retries; never repeat asset creation
        else:
            update(row['id'], status='error', error=str(exc), error_code=exc.code)
    except Exception:
        update(row['id'], status='error', error='Failed to process Discovery job. Please try again or contact the administrator.')


def worker():
    while True:
        try:
            with pqc_db.connect() as db:
                rows = [dict(r) for r in db.execute("SELECT * FROM pqc_recon_jobs WHERE status IN ('queued','starting','running') ORDER BY created_at")]
            for row in rows:
                process(row)
        except Exception:
            print('Recon worker cycle failed')  # never log API headers or bodies
        WAKE_EVENT.wait(timeout=15)
        WAKE_EVENT.clear()


def start_worker():
    initialise()
    threading.Thread(target=worker, name='recon-service', daemon=True).start()
