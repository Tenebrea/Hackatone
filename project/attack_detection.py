import re
from urllib.parse import unquote

SQLI = "SQL-инъекции"
PATH_TRAVERSAL = "Path traversal"
COMMAND_INJECTION = "Командные инъекции"
XSS = "Межсайтовый скриптинг"
BRUTEFORCE = "Подбор паролей или DOS-атака"
SCANNING = "Сканирование известных ресурсов и уязвимостей"

ATTACK_CATEGORIES = [
    SQLI,
    PATH_TRAVERSAL,
    COMMAND_INJECTION,
    XSS,
    BRUTEFORCE,
    SCANNING,
]

RULES = [
    (
        SQLI,
        re.compile(
            r"(?i)("
            r"union\s+select|"
            r"select\s+.{0,80}\s+from\s+|"
            r"insert\s+into\s+|"
            r"information_schema|"
            r"sleep\s*\(|"
            r"benchmark\s*\(|"
            r"waitfor\s+delay|"
            r"xp_cmdshell|"
            r"or\s+['\"]?1['\"]?\s*=\s*['\"]?1|"
            r"'\s*or\s*'|"
            r"%27|"
            r"load_file\s*\(|"
            r"into\s+outfile|"
            r"concat\s*\("
            r")"
        ),
    ),
    (
        PATH_TRAVERSAL,
        re.compile(
            r"(?i)("
            r"\.\./|"
            r"\.\.\\|"
            r"%2e%2e|"
            r"%252e|"
            r"/etc/passwd|"
            r"/etc/shadow|"
            r"/proc/self|"
            r"win\.ini|"
            r"boot\.ini|"
            r"php://filter|"
            r"file://|"
            r"%c0%ae"
            r")"
        ),
    ),
    (
        COMMAND_INJECTION,
        re.compile(
            r"(?i)("
            r";\s*(?:cat|ls|id|whoami|uname|wget|curl|bash|sh|nc|ping|python|perl|rm|mkdir|chmod)\b|"
            r"\|\s*(?:cat|ls|id|whoami|uname|wget|curl|bash|sh|nc|ping|python|perl)\b|"
            r"&&\s*(?:cat|ls|id|whoami|wget|curl|bash|sh|nc|ping)\b|"
            r"\$\(|"
            r"`[^`]+`|"
            r"/bin/(?:ba)?sh|"
            r"cmd\.exe|"
            r"powershell|"
            r"\bwget\s+http|"
            r"\bcurl\s+http"
            r")"
        ),
    ),
    (
        XSS,
        re.compile(
            r"(?i)("
            r"<script|"
            r"%3cscript|"
            r"</script|"
            r"javascript:|"
            r"onerror\s*=|"
            r"onload\s*=|"
            r"alert\s*\(|"
            r"document\.cookie|"
            r"<img[^>]+onerror|"
            r"<svg|"
            r"srcdoc\s*=|"
            r"prompt\s*\(|"
            r"confirm\s*\(|"
            r"<iframe|"
            r"%3cimg|"
            r"%3csvg"
            r")"
        ),
    ),
]

LOGIN_RE = re.compile(
    r"(?i)("
    r"/wp-login\.php|"
    r"/wp-admin|"
    r"/login|"
    r"/signin|"
    r"/sign-in|"
    r"/logon|"
    r"/authenticate|"
    r"/auth/|"
    r"/administrator|"
    r"/admin/login|"
    r"/user/login|"
    r"/session|"
    r"/password|"
    r"/passwd"
    r")"
)

SCAN_RE = re.compile(
    r"(?i)("
    r"/wp-(?:admin|login|content|includes|json|xmlrpc)|"
    r"/phpmyadmin|"
    r"/pma\b|"
    r"/myadmin|"
    r"/\.env|"
    r"/\.git|"
    r"/\.svn|"
    r"/\.htaccess|"
    r"/\.htpasswd|"
    r"/config(?:\.|/)|"
    r"/backup|"
    r"/shell|"
    r"/vendor/phpunit|"
    r"/server-status|"
    r"/actuator|"
    r"/console|"
    r"/solr|"
    r"/jenkins|"
    r"/manager/html|"
    r"/boaform|"
    r"/hnap1|"
    r"/gponform|"
    r"/setup\.cgi|"
    r"/login\.cgi|"
    r"/xmlrpc\.php|"
    r"/autodiscover|"
    r"/owa/|"
    r"/ecp/|"
    r"/remote/login|"
    r"/druid/|"
    r"/nacos/|"
    r"/geoserver|"
    r"/jolokia|"
    r"/phpinfo|"
    r"/cgi-bin/(?:printenv|test-cgi|php|bash|sh)\b|"
    r"/(?:admin|administrator)(?:[./?]|$)"
    r")"
)


def classify_attack(method, path, status):
    text = (path or "").lower()
    if "%" in text:
        decoded = unquote(text)
        if decoded != text:
            text = f"{text} {decoded}"

    for category, pattern in RULES:
        if pattern.search(text):
            return category

    if status in (401, 403, 429) and LOGIN_RE.search(text):
        return BRUTEFORCE

    if status == 429 or SCAN_RE.search(text):
        return SCANNING if status != 429 else BRUTEFORCE

    return None
