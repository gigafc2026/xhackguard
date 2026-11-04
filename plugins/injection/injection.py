"""
Plugin: Injection & dangerous data flows
========================================

A pattern/taint heuristic engine. Each rule pairs a *sink* (a dangerous API)
with the *source* shapes that carry user input in that language, and only fires
when both appear close together. That keeps precision high enough to be useful
on a real codebase.

Covered classes
---------------
* SQL injection          (string-built queries from request data)
* OS command injection   (system/exec/popen with concatenation)
* Template injection     (SSTI: user data rendered as a template)
* Code injection         (eval / Function / create_function)
* Deserialisation        (unsafe object deserialisers on untrusted input)
* Path traversal         (user-controlled path into file read/send)
* SSRF                   (user-controlled URL into an HTTP client)
* Open redirect          (user-controlled redirect target)
* Unsafe file upload     (no extension/type validation marker)

Extending
---------
Add an entry to ``SQL_RULES`` / ``GENERIC_RULES``. The engine is generic, so a
new rule needs no code change. That is intentional: this plugin is the one most
likely to grow.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Sequence, Tuple

from core.plugin_api import Finding, Plugin, ScanContext, Severity

# --------------------------------------------------------------------------- #
# User-input sources per language family
# --------------------------------------------------------------------------- #
SOURCE_PHP = r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b"
SOURCE_JS = (r"(?:\breq(?:uest)?\.(?:query|body|params|cookies|headers|files)\b|"
             r"\bevent\.target\b|\blocation\.(?:search|hash|href)\b|"
             r"\bdocument\.(?:URL|documentURI|referrer)\b|"
             r"\bsearchParams\b|\bctx\.request\.body\b|\bbody\.\w+)")
SOURCE_PY = (r"(?:\brequest\.(?:args|form|values|json|data|files|headers|cookies|GET|POST|get_json)\b|"
             r"\bflask\.request\b|\binput\s*\(|\bsys\.argv\b|\bos\.environ\b|"
             r"\bkwargs\.get\b|\bself\.request\.(?:GET|POST|body)\b)")
SOURCE_JAVA = (r"(?:\bgetParameter\s*\(|\bgetHeader\s*\(|@RequestParam|@PathVariable|"
               r"@RequestBody|\brequest\.getReader\s*\()")
SOURCE_CS = r"(?:\bRequest\.(?:QueryString|Form|Params|Headers|Cookies)|\bHttpContext\.Request)"
SOURCE_RUBY = r"(?:\bparams\s*\[|\brequest\.(?:params|query_string|body)\b)"
SOURCE_GO = r"(?:\br\.(?:URL\.Query|FormValue|PostFormValue|Body)|\bc\.(?:Query|Param|PostForm))"
SOURCE_RS = r"(?:\brequest\.(?:query|body|params)\b|\bweb::(?:Query|Json|Form)\b|\bextract\b)"

LANG_SOURCE = {
    "php": SOURCE_PHP,
    "javascript": SOURCE_JS,
    "typescript": SOURCE_JS,
    "python": SOURCE_PY,
    "java": SOURCE_JAVA,
    "kotlin": SOURCE_JAVA,
    "csharp": SOURCE_CS,
    "vbnet": SOURCE_CS,
    "ruby": SOURCE_RUBY,
    "go": SOURCE_GO,
    "rust": SOURCE_RS,
}

LANG_GROUP = {
    "php": {"php"}, "blade": {"php"},
    "javascript": {"js"}, "typescript": {"js"}, "vue": {"js"}, "svelte": {"js"},
    "html": {"js", "php"},
    "python": {"python"}, "jinja": {"python"}, "twig": {"php"},
    "java": {"java"}, "kotlin": {"java"}, "csharp": {"dotnet"}, "vbnet": {"dotnet"},
    "ruby": {"ruby"}, "go": {"go"}, "rust": {"rust"},
}


# --------------------------------------------------------------------------- #
@dataclass
class SinkRule:
    key: str
    title: str
    category: str
    severity: Severity
    cwe: str
    owasp: str
    sink: str                        # regex: the dangerous call/assignment
    langs: Tuple[str, ...]           # language groups this rule applies to
    description: str
    impact: str
    remediation: str
    need_source: bool = True         # must a tainted source appear nearby?
    window: int = 2                  # lines of look-back / look-around
    confidence: str = "medium"
    negative: Optional[str] = None   # if this matches the line, skip
    max_hits: int = 60


def _sql_rules() -> List[SinkRule]:
    common_desc = (
        "A database query is assembled by concatenating or interpolating a value "
        "that originates from an HTTP request. The database receives the user's "
        "text as part of the SQL grammar instead of as data, so quoted strings "
        "can terminate the literal and inject new statements."
    )
    common_impact = (
        "An attacker can read arbitrary tables (users, password hashes, tokens), "
        "modify or delete rows, and on many stacks escalate to file read/write or "
        "OS command execution. This is a full database compromise."
    )
    return [
        SinkRule(
            key="sqli.php",
            title="SQL injection - request data concatenated into a query",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
            owasp="A03:2021",
            sink=(r"(?:mysqli?_query|mysql_query|pg_query|sqlite_query|"
                  r"\bPDO\s*::\s*query|->query\s*\(|->exec\s*\(|"
                  r"mysqli_real_query|db->query)"),
            langs=("php",),
            window=3,
            confidence="high",
            description=common_desc + " In PHP, string interpolation such as "
                        "\"... WHERE id = $id\" inside a query call is the classic form.",
            impact=common_impact,
            remediation=(
                "Use prepared statements with bound parameters (PDO with "
                "ATTR_EMULATE_PREPARES=false, or mysqli::prepare). Never place a "
                "variable inside the SQL string. Cast numeric identifiers to int "
                "and allow-list sort/column names."
            ),
            negative=r"\bprepare\s*\(|\bbindParam\b|\bbindValue\b|\bexecute\s*\(\s*\[",
        ),
        SinkRule(
            key="sqli.js",
            title="SQL injection - query built from request data (Node.js)",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
            owasp="A03:2021",
            sink=(r"(?:\.query\s*\(|\.execute\s*\(|\.raw\s*\(|sequelize\.query|"
                  r"knex\.raw|\.whereRaw\s*\()"),
            langs=("js",),
            window=3,
            confidence="high",
            description=common_desc + " In Node.js this shows up with template "
                        "literals (``... ${req.query.x}``) or string concatenation.",
            impact=common_impact,
            remediation=(
                "Use parameterised queries: pool.query('... WHERE id = ?', [id]) "
                "for mysql2, $1 placeholders for pg, or the ORM's bound-parameter "
                "API. Never interpolate request data into a SQL string."
            ),
            negative=r"\?\s*[,)]|\$\d\s*[,)]|:\w+\s*[,)]",
        ),
        SinkRule(
            key="sqli.python",
            title="SQL injection - query built from request data (Python)",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
            owasp="A03:2021",
            sink=r"\.execute\s*\(",
            langs=("python",),
            window=3,
            confidence="high",
            description=common_desc + " Python's DB-API accepts bound parameters, "
                        "so an f-string, .format() or % inside execute() is always a "
                        "defect.",
            impact=common_impact,
            remediation=(
                "Pass parameters out-of-band: cur.execute('... WHERE id = %s', (id,)). "
                "Same for SQLAlchemy text() with bindparams. Never use f-strings or "
                "concatenation for SQL."
            ),
            negative=r"\.execute\s*\(\s*(?:[\"'][^\"']*[\"']\s*,\s*[\w().,\[\]-]+|[\"'][^\"']*[\"']\s*$)",
        ),
        SinkRule(
            key="sqli.java",
            title="SQL injection - statement built from request parameter (Java)",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
            owasp="A03:2021",
            sink=r"\.(?:executeQuery|executeUpdate|execute)\s*\(",
            langs=("java",),
            window=3,
            confidence="high",
            description=common_desc + " In JDBC, Statement + string concatenation "
                        "is injectable; PreparedStatement with '?' is not.",
            impact=common_impact,
            remediation=(
                "Use PreparedStatement with '?' placeholders and setString()/setInt(). "
                "For dynamic identifiers, allow-list the permitted values."
            ),
            negative=r"prepareStatement|createNativeQuery",
        ),
        SinkRule(
            key="sqli.dotnet",
            title="SQL injection - command text built from request data (.NET)",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
            owasp="A03:2021",
            sink=r"(?:new\s+SqlCommand|new\s+OleDbCommand|new\s+MySqlCommand|\.ExecuteNonQuery|\.ExecuteReader)",
            langs=("dotnet",),
            window=3,
            confidence="high",
            description=common_desc,
            impact=common_impact,
            remediation="Use SqlParameter / command.Parameters.AddWithValue with a parameterised CommandText.",
        ),
        SinkRule(
            key="sqli.go",
            title="SQL injection - query formatted from request data (Go)",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-89",
            owasp="A03:2021",
            sink=r"(?:db\.(?:Query|QueryRow|Exec)|tx\.(?:Query|QueryRow|Exec))\s*\(\s*fmt\.Sprintf|Sprintf\s*\([^)]*SELECT",
            langs=("go",),
            window=3,
            confidence="high",
            description=common_desc,
            impact=common_impact,
            remediation="Use placeholders: db.Query(\"SELECT ... WHERE id = $1\", id) ($1 for Postgres, ? for MySQL).",
        ),
    ]


def _command_rules() -> List[SinkRule]:
    return [
        SinkRule(
            key="cmdi.php",
            title="OS command injection - request data reaches a shell call",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-78",
            owasp="A03:2021",
            sink=(r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|"
                  r"pcntl_exec|`[^`]*`)\s*\("),
            langs=("php",),
            window=3,
            confidence="high",
            description=(
                "User-controlled data flows into a PHP function that spawns a "
                "shell process. No quoting scheme makes this safe, because shell "
                "metacharacters (; | & $() `) are interpreted before the command "
                "runs."
            ),
            impact=(
                "Arbitrary command execution as the web-server user: read files, "
                "dump the database, pivot to internal services, install a "
                "persistent backdoor. Full host compromise in most deployments."
            ),
            remediation=(
                "Avoid shell calls. Use the native PHP API for the task (e.g. "
                "mail, image processing libraries). If a shell is unavoidable, use "
                "escapeshellarg() on every argument and escapeshellcmd() on the "
                "binary, and allow-list the permitted commands."
            ),
        ),
        SinkRule(
            key="cmdi.python",
            title="OS command injection - request data reaches a shell call (Python)",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-78",
            owasp="A03:2021",
            sink=(r"(?:\bos\.(?:system|popen|spawn\w*)\s*\(|"
                  r"\bsubprocess\.(?:run|call|check_output|check_call|Popen)\s*\([^)]*shell\s*=\s*True|"
                  r"\bcommands\.getoutput\s*\(|\bpty\.spawn\s*\()"),
            langs=("python",),
            window=3,
            confidence="high",
            description=(
                "Request data is passed to a process-spawning API, and either "
                "shell=True is set or the whole command line is one interpolated "
                "string. Both let an attacker append commands."
            ),
            impact=(
                "Arbitrary command execution on the application server, i.e. read "
                "secrets, talk to the internal network, deploy persistence."
            ),
            remediation=(
                "Call subprocess with a list of arguments and shell=False, and "
                "validate each argument against an allow-list. Prefer a native "
                "Python library over shelling out."
            ),
        ),
        SinkRule(
            key="cmdi.js",
            title="OS command injection - request data reaches child_process",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-78",
            owasp="A03:2021",
            sink=r"(?:child_process\.)?\b(?:exec|execSync|spawn|spawnSync|execFile)\s*\(",
            langs=("js",),
            window=3,
            confidence="high",
            description=(
                "Request data is interpolated into a child_process call. exec() "
                "always runs through a shell; spawn() is safe only with an argument "
                "array and no shell:true."
            ),
            impact="Arbitrary command execution on the Node host (often container escape-adjacent).",
            remediation=(
                "Use spawn(cmd, [args], {shell:false}) with allow-listed arguments. "
                "Never build a command string from request data."
            ),
            negative=r"execFile\s*\([^,]+,\s*\[",
        ),
        SinkRule(
            key="cmdi.java",
            title="OS command injection - Runtime.exec with request data",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-78",
            owasp="A03:2021",
            sink=r"(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\(",
            langs=("java",),
            window=3,
            confidence="high",
            description="A request parameter reaches Runtime.exec()/ProcessBuilder.",
            impact="Remote command execution as the JVM user.",
            remediation="Split the command into a String[] with no shell, and validate arguments against an allow-list.",
        ),
        SinkRule(
            key="cmdi.ruby",
            title="OS command injection - backticks/system with request data",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-78",
            owasp="A03:2021",
            sink=r"(?:\bsystem\s*\(|\bexec\s*\(|\bspawn\s*\(|%x\{|\bIO\.popen|`[^`]+`)",
            langs=("ruby",),
            window=3,
            confidence="high",
            description="Request data reaches a Ruby command execution sink.",
            impact="Remote command execution.",
            remediation="Use the array form: system('cmd', arg) — never a single interpolated string.",
        ),
    ]


def _deser_rules() -> List[SinkRule]:
    return [
        SinkRule(
            key="deser.python",
            title="Unsafe deserialisation - pickle / marshal / dill on untrusted data",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-502",
            owasp="A08:2021",
            sink=r"\b(?:pickle|cPickle|dill|marshal|shelve)\.loads?\s*\(",
            langs=("python",),
            window=2,
            confidence="high",
            need_source=False,
            description=(
                "pickle and marshal rebuild arbitrary Python objects and can call "
                "__reduce__ during loading, which is direct code execution. If the "
                "bytes are ever attacker-influenced (cookie, cache, message queue, "
                "uploaded file) this is RCE."
            ),
            impact="Arbitrary Python code execution in the application process.",
            remediation=(
                "Never unpickle untrusted data. Use JSON, MessagePack or protobuf "
                "with a schema. If pickle is unavoidable, sign the payload with "
                "HMAC and verify before loading."
            ),
        ),
        SinkRule(
            key="deser.yaml",
            title="Unsafe YAML load - full loader allows object instantiation",
            category="injection",
            severity=Severity.HIGH,
            cwe="CWE-502",
            owasp="A08:2021",
            sink=r"\byaml\.load\s*\(",
            langs=("python",),
            window=1,
            confidence="high",
            need_source=False,
            description=(
                "yaml.load() with the default/full Loader can instantiate arbitrary "
                "Python objects via !!python/object tags, and can therefore execute "
                "code during parsing."
            ),
            impact="Code execution when attacker-supplied YAML is parsed (config upload, API body).",
            remediation="Use yaml.safe_load() (or SafeLoader explicitly) for all untrusted YAML.",
            negative=r"SafeLoader|safe_load|Loader\s*=\s*yaml\.(?:CSafeLoader|SafeLoader)",
        ),
        SinkRule(
            key="deser.php",
            title="Unsafe deserialisation - unserialize() on request data",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-502",
            owasp="A08:2021",
            sink=r"(?:\bunserialize\s*\(|\bsession_decode\s*\(|\bwddx_deserialize\s*\()",
            langs=("php",),
            window=3,
            confidence="high",
            description=(
                "PHP unserialize() on attacker-controlled input allows object "
                "injection. Any class with a useful __destruct/__wakeup becomes a "
                "gadget, which frequently ends in file write or RCE."
            ),
            impact="Object injection leading to file write, SSRF or RCE depending on loaded classes.",
            remediation=(
                "Use json_decode() for data exchange. If PHP serialisation is "
                "mandatory, pass ['allowed_classes' => false] as the second argument."
            ),
            negative=r"allowed_classes",
        ),
        SinkRule(
            key="deser.java",
            title="Unsafe Java deserialisation - ObjectInputStream.readObject()",
            category="injection",
            severity=Severity.HIGH,
            cwe="CWE-502",
            owasp="A08:2021",
            sink=r"(?:ObjectInputStream[^;]*readObject\s*\(|\.readObject\s*\(\s*\))",
            langs=("java",),
            window=4,
            confidence="medium",
            need_source=False,
            description=(
                "readObject() on a stream that may carry untrusted bytes enables "
                "gadget-chain deserialisation attacks (commons-collections, "
                "Spring, JDK-only chains)."
            ),
            impact="Remote code execution in the JVM.",
            remediation=(
                "Do not deserialise untrusted data. Use JSON. If unavoidable, "
                "install an ObjectInputFilter allow-list (JEP 290) and keep gadget "
                "libraries off the classpath."
            ),
        ),
        SinkRule(
            key="deser.js",
            title="Dangerous dynamic evaluation - eval / Function constructor",
            category="injection",
            severity=Severity.HIGH,
            cwe="CWE-95",
            owasp="A03:2021",
            sink=r"(?:\beval\s*\(|new\s+Function\s*\(|vm\.runIn\w*Context\s*\(|setTimeout\s*\(\s*[\"'`])",
            langs=("js",),
            window=2,
            confidence="medium",
            need_source=False,
            description=(
                "Code is compiled from a string at runtime. If any part of that "
                "string is attacker-influenced, the attacker runs JavaScript with "
                "the privileges of the process (server-side exec() in Node)."
            ),
            impact="Server-side code execution (Node) or client-side XSS/DOM clobbering (browser).",
            remediation=(
                "Replace string evaluation with data structures or a vetted "
                "expression parser (e.g. jsep + explicit operators). Never pass "
                "request data to eval/new Function."
            ),
        ),
    ]


def _path_rules() -> List[SinkRule]:
    return [
        SinkRule(
            key="pathtraversal",
            title="Path traversal - user-controlled path into a file operation",
            category="injection",
            severity=Severity.HIGH,
            cwe="CWE-22",
            owasp="A01:2021",
            sink=(r"(?:\bopen\s*\(|\bfile_get_contents\s*\(|\breadfile\s*\(|"
                  r"\bsendFile\s*\(|\bsend_file\s*\(|\bFile\s*\(|\breadFileSync\s*\(|"
                  r"\bcreateReadStream\s*\(|\bFileInputStream\s*\(|"
                  r"\bos\.(?:path\.)?join\s*\()"),
            langs=("php", "js", "python", "java", "dotnet", "ruby", "go"),
            window=3,
            confidence="medium",
            description=(
                "A request-derived value is used to build a filesystem path with no "
                "visible containment check. '../' sequences (and absolute paths, and "
                "on Windows '..\\' or drive letters) escape the intended directory."
            ),
            impact=(
                "Read of arbitrary files the service account can access: .env with "
                "credentials, source code, /etc/passwd, cloud metadata tokens, SSH "
                "keys. Writes reachable this way can become RCE."
            ),
            remediation=(
                "Resolve the path (os.path.realpath / Path.resolve) and verify it "
                "still starts with the intended base directory. Better: map an "
                "opaque ID to a filename server-side and never accept a path at all."
            ),
        ),
        SinkRule(
            key="ssrf",
            title="SSRF - request data used as an outbound URL",
            category="injection",
            severity=Severity.HIGH,
            cwe="CWE-918",
            owasp="A10:2021",
            sink=(r"(?:\brequests\.(?:get|post|put|head|request)\s*\(|"
                  r"\bhttpx\.(?:get|post|request)\s*\(|"
                  r"\burlopen\s*\(|\bcurl_exec\s*\(|\bfile_get_contents\s*\(\s*\$|"
                  r"\bfetch\s*\(|\baxios\.(?:get|post)\s*\(|\bnode-fetch\b|"
                  r"\bRestTemplate\b\.|WebClient\.|HttpClient\.(?:GetAsync|PostAsync))"),
            langs=("php", "js", "python", "java", "dotnet", "go", "ruby"),
            window=3,
            confidence="medium",
            description=(
                "A URL taken from the request is fetched by the server. The server "
                "can reach internal addresses the attacker cannot, so this turns "
                "into a proxy into the private network and the cloud metadata "
                "endpoint (169.254.169.254)."
            ),
            impact=(
                "Access to internal-only services (Redis, Elasticsearch, admin "
                "panels), cloud instance credentials via metadata, and internal "
                "port scanning. Often chains into full cloud account takeover."
            ),
            remediation=(
                "Allow-list destination hosts and schemes. Resolve the hostname and "
                "reject private/loopback/link-local ranges AFTER resolution, and "
                "re-check on redirects. Block 169.254.169.254 explicitly and prefer "
                "IMDSv2 with a hop limit of 1."
            ),
        ),
        SinkRule(
            key="open-redirect",
            title="Open redirect - request data used as a redirect target",
            category="injection",
            severity=Severity.MEDIUM,
            cwe="CWE-601",
            owasp="A01:2021",
            sink=(r"(?:\bheader\s*\(\s*[\"']Location:|\bredirect\s*\(|"
                  r"\bres\.redirect\s*\(|HttpResponseRedirect\s*\(|"
                  r"\bLocation\.\s*=|sendRedirect\s*\()"),
            langs=("php", "js", "python", "java", "dotnet", "ruby", "go"),
            window=3,
            confidence="medium",
            description=(
                "The redirect target comes from the request without an allow-list. "
                "Attackers use the trusted domain as a launch pad for phishing and "
                "OAuth token theft."
            ),
            impact=(
                "Credential phishing on the victim's own domain, and theft of OAuth "
                "codes/tokens when the redirect_uri is not strictly validated."
            ),
            remediation=(
                "Redirect only to a server-side allow-list of relative paths. If an "
                "external URL is needed, look it up by key instead of accepting it."
            ),
        ),
    ]


def _ssti_rules() -> List[SinkRule]:
    return [
        SinkRule(
            key="ssti.python",
            title="Server-side template injection - user data rendered as a template",
            category="injection",
            severity=Severity.CRITICAL,
            cwe="CWE-1336",
            owasp="A03:2021",
            sink=(r"\brender_template_string\s*\(|\bTemplate\s*\([^)]*\)\.render\s*\(|"
                  r"\bjinja2\.Template\s*\(|\bEnvironment\s*\([^)]*\)\.from_string\s*\("),
            langs=("python",),
            window=3,
            confidence="high",
            description=(
                "A template is compiled from user-supplied text. Jinja2 then "
                "evaluates expressions inside {{ }} and {% %}, giving expression "
                "evaluation and, through Python object traversal, code execution."
            ),
            impact=(
                "Arbitrary code execution on the server via Jinja2 gadget chains "
                "(e.g. config.__class__.__init__.__globals__)."
            ),
            remediation=(
                "Keep templates in files controlled by developers and pass user "
                "input only as variables. Use render_template(), never "
                "render_template_string() with request data. Sandbox with "
                "jinja2.sandbox.SandboxedEnvironment if user templates are a product "
                "requirement."
            ),
        ),
        SinkRule(
            key="ssti.php",
            title="Template injection - request data compiled as a template (PHP)",
            category="injection",
            severity=Severity.HIGH,
            cwe="CWE-1336",
            owasp="A03:2021",
            sink=r"(?:\bcreate_function\s*\(|\beval\s*\(\s*[\"']?\s*(?:\\?['\"]\s*\.)*\s*\$|preg_replace\s*\(\s*[\"'][^\"']*/e)",
            langs=("php",),
            window=2,
            confidence="medium",
            description="User data is compiled as PHP/Twig source instead of being passed as a parameter.",
            impact="Code execution in the PHP process.",
            remediation="Render templates from disk and pass data as variables. Never eval request data.",
        ),
    ]


def _upload_rules() -> List[SinkRule]:
    return [
        SinkRule(
            key="upload.php",
            title="Unrestricted file upload - extension/type not validated before move",
            category="injection",
            severity=Severity.HIGH,
            cwe="CWE-434",
            owasp="A04:2021",
            sink=r"\bmove_uploaded_file\s*\(|\bcopy\s*\(\s*\$_FILES",
            langs=("php",),
            window=6,
            confidence="medium",
            need_source=True,
            description=(
                "An uploaded file is written into a web-reachable directory. With no "
                "allow-list on the extension and MIME type, an attacker can upload "
                ".php/.phtml and request it, which executes as code."
            ),
            impact="Remote code execution under the web server account.",
            remediation=(
                "Allow-list extensions and verify the real MIME type (finfo). Store "
                "uploads outside the webroot, generate the filename server-side, and "
                "serve through a handler that forces Content-Disposition: attachment."
            ),
        ),
        SinkRule(
            key="upload.js",
            title="Unrestricted file upload - original filename used for storage",
            category="injection",
            severity=Severity.MEDIUM,
            cwe="CWE-434",
            owasp="A04:2021",
            sink=r"(?:\.mv\s*\(|\.save\s*\(\s*(?:path|dest|target)|createWriteStream\s*\()",
            langs=("js",),
            window=5,
            confidence="low",
            description=(
                "An uploaded file is persisted using a name derived from the client "
                "request. Extension and path segments controlled by the client can "
                "escape the intended directory or land an executable file."
            ),
            impact="Arbitrary file write, potentially code execution if the directory is served.",
            remediation=(
                "Generate the stored filename server-side (UUID + allow-listed "
                "extension), validate MIME and magic bytes, and store outside the "
                "public directory."
            ),
        ),
    ]


RULES: List[SinkRule] = (
    _sql_rules() + _command_rules() + _deser_rules()
    + _path_rules() + _ssti_rules() + _upload_rules()
)

# --------------------------------------------------------------------------- #
COMMENT_PREFIXES = ("//", "#", "*", "/*", "--", "<!--", ";")
SKIP_EXT = {".md", ".markdown", ".rst", ".csv", ".log"}


class InjectionScanner(Plugin):
    id = "injection.flows"
    name = "Injection & Dangerous Data Flows"
    description = ("SQLi, command injection, SSTI, deserialisation, path "
                   "traversal, SSRF, open redirect and unsafe uploads - detected "
                   "by tracing request data into dangerous sinks.")
    version = "1.2.0"
    author = "XHackGuard"
    category = "injection"
    order = 20
    accepts = ("file", "directory")

    def __init__(self):
        self._compiled = []

    def setup(self, ctx: ScanContext):
        self._compiled = []
        for rule in RULES:
            self._compiled.append((
                rule,
                re.compile(rule.sink),
                re.compile(rule.negative) if rule.negative else None,
                rule.max_hits,
            ))

    def run(self, ctx: ScanContext):
        total = 0
        for sf in ctx.iter_files():
            ctx.check_cancel()
            if sf.ext in SKIP_EXT:
                continue
            lang = sf.language
            group = LANG_GROUP.get(lang)
            if not group:
                # still allow language-agnostic rules
                group = {"generic"}
            try:
                lines = sf.lines()
            except OSError:
                continue
            if not lines:
                continue
            total += self._scan_file(ctx, sf, lines, lang, group)
        ctx.log(f"injection.flows: {total} finding(s)")
        return ctx.summary()

    # ------------------------------------------------------------------ #
    def _scan_file(self, ctx: ScanContext, sf, lines: List[str],
                   lang: str, group: set) -> int:
        found = 0
        source_rx = re.compile(LANG_SOURCE.get(lang, r"$^"))
        hits_per_rule = {}

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(COMMENT_PREFIXES):
                continue
            # skip obvious string-only lines (logs, messages) to cut noise
            is_log_call = re.match(
                r"(?:console\.(?:log|info|warn|error)|log(?:ger)?\.\w+|print|echo\s+[\"'])",
                stripped)

            for rule, sink_rx, neg_rx, cap in self._compiled:
                if rule.langs and not (set(rule.langs) & group) and "generic" not in rule.langs:
                    continue
                if hits_per_rule.get(rule.key, 0) >= cap:
                    continue
                m = sink_rx.search(raw_line)
                if not m:
                    continue
                if neg_rx and neg_rx.search(raw_line):
                    continue
                if is_log_call and rule.category == "injection" and "sqli" not in rule.key:
                    continue

                # taint check: source in the window (the sink line included)
                window_text = "\n".join(
                    lines[max(0, idx - 1 - rule.window): idx + rule.window]
                )
                has_source = bool(source_rx.search(window_text))
                if rule.need_source and not has_source:
                    continue

                confidence = rule.confidence if has_source else "low"
                severity = rule.severity
                if not has_source and confidence == "high":
                    confidence = "medium"

                ctx.report(Finding(
                    title=rule.title,
                    severity=severity,
                    category=rule.category,
                    file=sf.relpath,
                    line=idx,
                    column=m.start() + 1,
                    evidence=ctx.snippet(sf, idx, span=2),
                    description=rule.description,
                    impact=rule.impact,
                    remediation=rule.remediation,
                    cwe=rule.cwe,
                    owasp=rule.owasp,
                    confidence=confidence,
                    tags=[rule.key, "taint"] + (["user-input"] if has_source else []),
                    extra={"sink": raw_line.strip()[:300]},
                ))
                hits_per_rule[rule.key] = hits_per_rule.get(rule.key, 0) + 1
                found += 1
        return found
