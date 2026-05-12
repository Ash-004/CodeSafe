"""Per-CWE few-shot templates for spec mining + structured-output schema.

Frontier models cover the taxonomy inline (RAG was dropped per plan §3.2);
only the few-shot examples + crisp instructions are needed.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

from praetor.core.models import Spec
from praetor.llm.base import ChatMessage


class MinedAPI(BaseModel):
    """One row of LLM output."""
    api: str
    kind: Literal["source", "sink", "sanitizer", "passthrough"]
    args: list[int] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)


class SpecBatchResponse(BaseModel):
    """Top-level response — only thing the LLM is asked to return."""
    specs: list[MinedAPI] = Field(default_factory=list)

    def to_specs(self, cwe: str) -> list[Spec]:
        return [
            Spec(
                api=m.api,
                kind=m.kind,
                args=m.args,
                cwe=cwe,
                confidence=m.confidence,
                source="mined",
            )
            for m in self.specs
        ]


# (cwe, description, list[(api, kind, args)] examples)
_CWE_DATA: dict[str, dict] = {
    "CWE-89": {
        "name": "SQL Injection",
        "description": (
            "User input flowing into SQL queries. "
            "Sources: HTTP params, request bodies, headers. "
            "Sinks: Statement.executeQuery / Connection.prepareStatement (untrusted SQL string), "
            "JDBC template raw query methods. "
            "Sanitizers: parameterised queries, allow-list validators, OWASP encoders."
        ),
        "examples": [
            ("java.sql.Statement.executeQuery(java.lang.String)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
            ("org.owasp.encoder.Encode.forSql(java.lang.String)", "sanitizer", [0]),
        ],
    },
    "CWE-22": {
        "name": "Path Traversal",
        "description": (
            "User-controlled file paths. Sources: HTTP params, headers, multipart filenames. "
            "Sinks: File / Files / FileInputStream / Path.resolve / RandomAccessFile constructors taking paths. "
            "Sanitizers: Path.normalize then allow-list root check, FilenameUtils.getName."
        ),
        "examples": [
            ("java.io.FileInputStream.<init>(java.lang.String)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
            ("org.apache.commons.io.FilenameUtils.getName(java.lang.String)", "sanitizer", [0]),
        ],
    },
    "CWE-78": {
        "name": "OS Command Injection",
        "description": (
            "User input concatenated into shell commands. "
            "Sources: HTTP input. "
            "Sinks: Runtime.exec(String), ProcessBuilder.command(String...) with concatenated string. "
            "Sanitizers: allow-list of args, separate arg array (not string)."
        ),
        "examples": [
            ("java.lang.Runtime.exec(java.lang.String)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
            ("java.util.regex.Pattern.matches(java.lang.String,java.lang.CharSequence)", "sanitizer", [1]),
        ],
    },
    "CWE-79": {
        "name": "Cross-Site Scripting",
        "description": (
            "User input reflected into HTML without escaping. "
            "Sources: HTTP params, headers. "
            "Sinks: PrintWriter.print/write inside a Servlet response, ResponseEntity returning text/html, "
            "ModelAndView with raw HTML. "
            "Sanitizers: HtmlUtils.htmlEscape, OWASP HTML Sanitizer, Jsoup.clean."
        ),
        "examples": [
            ("javax.servlet.jsp.JspWriter.print(java.lang.String)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
            ("org.springframework.web.util.HtmlUtils.htmlEscape(java.lang.String)", "sanitizer", [0]),
        ],
    },
    "CWE-918": {
        "name": "Server-Side Request Forgery",
        "description": (
            "User-controlled URLs fetched server-side. "
            "Sources: HTTP params. "
            "Sinks: URL constructor, HttpClient.send, RestTemplate.getForObject, OkHttpClient.newCall with user URL. "
            "Sanitizers: URL allow-list, host validation."
        ),
        "examples": [
            ("java.net.URL.<init>(java.lang.String)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
            ("java.net.InetAddress.getByName(java.lang.String)", "passthrough", [0]),
        ],
    },
    "CWE-502": {
        "name": "Untrusted Deserialization",
        "description": (
            "User-controlled bytes passed to a polymorphic deserialiser. "
            "Sinks: ObjectInputStream.readObject, Jackson ObjectMapper.readValue with default typing, "
            "XStream.fromXML, SnakeYAML Yaml.load. "
            "Sanitizers: type allow-list, Jackson safe-default-typing config."
        ),
        "examples": [
            ("java.io.ObjectInputStream.readObject()", "sink", []),
            ("com.fasterxml.jackson.databind.ObjectMapper.readValue(java.lang.String,java.lang.Class)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getInputStream()", "source", []),
        ],
    },
    "CWE-611": {
        "name": "XML External Entity",
        "description": (
            "User XML parsed by a parser that resolves external entities. "
            "Sinks: DocumentBuilder.parse, SAXParser.parse, XMLInputFactory.createXMLStreamReader without "
            "FEATURE_SECURE_PROCESSING. "
            "Sanitizers: setting disallow-doctype-decl true / external-general-entities false."
        ),
        "examples": [
            ("javax.xml.parsers.DocumentBuilder.parse(java.io.InputStream)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getInputStream()", "source", []),
            ("javax.xml.parsers.DocumentBuilderFactory.setFeature(java.lang.String,boolean)", "sanitizer", []),
        ],
    },
    "CWE-94": {
        "name": "Code Injection",
        "description": (
            "User input evaluated as code. "
            "Sinks: ScriptEngine.eval, Spring SpEL ExpressionParser.parseExpression with user string, "
            "OGNL.getValue, Velocity.evaluate. "
            "Sanitizers: SimpleEvaluationContext (Spring), allow-list of expressions."
        ),
        "examples": [
            ("javax.script.ScriptEngine.eval(java.lang.String)", "sink", [0]),
            ("org.springframework.expression.ExpressionParser.parseExpression(java.lang.String)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
        ],
    },
    "CWE-90": {
        "name": "LDAP Injection",
        "description": (
            "User input concatenated into LDAP filter strings. "
            "Sinks: DirContext.search with concatenated filter, LdapTemplate.search. "
            "Sanitizers: LDAP encoders (Spring's LdapEncoder, ESAPI encodeForLDAP)."
        ),
        "examples": [
            ("javax.naming.directory.DirContext.search(java.lang.String,java.lang.String,javax.naming.directory.SearchControls)", "sink", [1]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
            ("org.springframework.ldap.support.LdapEncoder.filterEncode(java.lang.String)", "sanitizer", [0]),
        ],
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery",
        "description": (
            "State-changing endpoint without CSRF protection. "
            "Detection is structural: a POST/PUT/DELETE controller method without "
            "@PreAuthorize / CSRF token check. Few sources/sinks; verifier handles."
        ),
        "examples": [],
    },
    "CWE-917": {
        "name": "Expression Language / JNDI Injection (Log4Shell-class)",
        "description": (
            "User input flowing into a JNDI lookup or expression-evaluator that resolves "
            "external resources. Sinks: javax.naming.Context.lookup, "
            "InitialContext.lookup, log4j Logger.* with user-controlled message string "
            "(pre-2.17), MessageBuilder using `${jndi:...}` patterns. "
            "Sanitizers: log4j formatMsgNoLookups=true, lookup allow-lists."
        ),
        "examples": [
            ("javax.naming.Context.lookup(java.lang.String)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
            ("javax.naming.InitialContext.lookup(java.lang.String)", "sink", [0]),
        ],
    },
    "CWE-643": {
        "name": "XPath Injection",
        "description": (
            "User input concatenated into an XPath expression. "
            "Sinks: javax.xml.xpath.XPath.evaluate / compile with concatenated user data, "
            "DocumentBuilder selectNodes/selectSingleNode. "
            "Sanitizers: XPath variable bindings (XPathVariableResolver), allow-list."
        ),
        "examples": [
            ("javax.xml.xpath.XPath.evaluate(java.lang.String,java.lang.Object)", "sink", [0]),
            ("javax.xml.xpath.XPath.compile(java.lang.String)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
        ],
    },
    "CWE-601": {
        "name": "Open Redirect",
        "description": (
            "User-controlled URL passed to a redirect-issuing API. "
            "Sinks: HttpServletResponse.sendRedirect, ResponseEntity with Location header "
            "set from user input, Spring 'redirect:' prefix in returned view name with "
            "user data, Tapestry Link.toRedirectURI. "
            "Sanitizers: relative-only validation, allow-list of host names."
        ),
        "examples": [
            ("javax.servlet.http.HttpServletResponse.sendRedirect(java.lang.String)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
            ("org.springframework.web.util.UriComponentsBuilder.fromUriString(java.lang.String)", "passthrough", [0]),
        ],
    },
    "CWE-93": {
        "name": "HTTP Response Splitting / Header Injection",
        "description": (
            "User input written to an HTTP header without CR/LF stripping. "
            "Sinks: HttpServletResponse.setHeader / addHeader / addCookie with user-string, "
            "URLConnection.setRequestProperty with user-controlled value. "
            "Sanitizers: explicit '\\r\\n' replacement, header value validators."
        ),
        "examples": [
            ("javax.servlet.http.HttpServletResponse.setHeader(java.lang.String,java.lang.String)", "sink", [1]),
            ("javax.servlet.http.HttpServletResponse.addHeader(java.lang.String,java.lang.String)", "sink", [1]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
        ],
    },
    "CWE-1336": {
        "name": "Server-Side Template Injection",
        "description": (
            "User input rendered as a template (not as data). "
            "Sinks: org.apache.velocity.app.Velocity.evaluate, FreeMarker "
            "Template.process with user-controlled template string, Thymeleaf "
            "TemplateEngine.process(String). "
            "Sanitizers: pre-compile fixed templates, never accept template-string from user."
        ),
        "examples": [
            ("org.apache.velocity.app.Velocity.evaluate(org.apache.velocity.context.Context,java.io.Writer,java.lang.String,java.lang.String)", "sink", [3]),
            ("freemarker.template.Template.process(java.lang.Object,java.io.Writer)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getParameter(java.lang.String)", "source", []),
        ],
    },
    "CWE-327": {
        "name": "Use of Broken or Risky Cryptographic Algorithm",
        "description": (
            "Using deprecated/insecure crypto primitives. "
            "Treat as 'sink' any factory method returning an instance configured with: "
            "MD5, SHA-1 (for new signatures), DES, 3DES, RC2, RC4, ECB mode, no padding "
            "where padding is required. "
            "Sinks: MessageDigest.getInstance, Cipher.getInstance, KeyGenerator.getInstance, "
            "Mac.getInstance, Signature.getInstance — when arg is a weak algorithm string. "
            "Set args=[0] (the algorithm name) and confidence by how risky the call site is."
        ),
        "examples": [
            ("javax.crypto.Cipher.getInstance(java.lang.String)", "sink", [0]),
            ("java.security.MessageDigest.getInstance(java.lang.String)", "sink", [0]),
            ("javax.crypto.KeyGenerator.getInstance(java.lang.String)", "sink", [0]),
        ],
    },
    "CWE-330": {
        "name": "Use of Insufficiently Random Values for Security",
        "description": (
            "Non-cryptographic RNG used in a security context (token, session id, password reset, "
            "nonce, salt, IV). Sinks: java.util.Random.next* / nextBytes / nextLong, "
            "java.lang.Math.random, java.util.UUID.randomUUID() ONLY when "
            "the result feeds an auth/token context (verifier decides). "
            "Sanitizer = java.security.SecureRandom.* (treat as 'sanitizer' for this CWE)."
        ),
        "examples": [
            ("java.util.Random.nextBytes(byte[])", "sink", []),
            ("java.lang.Math.random()", "sink", []),
            ("java.security.SecureRandom.nextBytes(byte[])", "sanitizer", []),
        ],
    },
    "CWE-798": {
        "name": "Use of Hard-coded Credentials",
        "description": (
            "Credentials baked into the source. "
            "Sinks: Connection / DataSource setUser / setPassword with literal string, "
            "BasicAuthInterceptor with literal, javax.crypto.spec.SecretKeySpec with "
            "literal byte array. "
            "(Gitleaks Phase 7 owns the wider net of secret patterns; this CWE only covers "
            "literals passed directly to credential APIs.)"
        ),
        "examples": [
            ("java.sql.DriverManager.getConnection(java.lang.String,java.lang.String,java.lang.String)", "sink", [1, 2]),
            ("javax.crypto.spec.SecretKeySpec.<init>(byte[],java.lang.String)", "sink", [0]),
            ("javax.naming.directory.InitialDirContext.<init>(java.util.Hashtable)", "sink", []),
        ],
    },
    "CWE-295": {
        "name": "Improper Certificate Validation",
        "description": (
            "TLS code that disables certificate validation. "
            "Sinks: SSLContext.init with a TrustManager that returns true unconditionally, "
            "HostnameVerifier that always returns true, OkHttp builder with .hostnameVerifier "
            "returning true. "
            "Patterns to flag: X509TrustManager.checkServerTrusted with empty body, "
            "HttpsURLConnection.setDefaultHostnameVerifier with NoopHostnameVerifier."
        ),
        "examples": [
            ("javax.net.ssl.SSLContext.init(javax.net.ssl.KeyManager[],javax.net.ssl.TrustManager[],java.security.SecureRandom)", "sink", [1]),
            ("javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier(javax.net.ssl.HostnameVerifier)", "sink", [0]),
            ("okhttp3.OkHttpClient$Builder.hostnameVerifier(javax.net.ssl.HostnameVerifier)", "sink", [0]),
        ],
    },
    "CWE-434": {
        "name": "Unrestricted Upload of File with Dangerous Type",
        "description": (
            "Multipart upload written to disk without content-type/extension allow-list. "
            "Sinks: org.springframework.web.multipart.MultipartFile.transferTo, "
            "Apache Commons FileUpload Item.write, raw java.nio.file.Files.copy from a "
            "user-controlled InputStream to a path derived from user filename. "
            "Sanitizers: extension allow-list, MIME-type sniffing on bytes."
        ),
        "examples": [
            ("org.springframework.web.multipart.MultipartFile.transferTo(java.io.File)", "sink", [0]),
            ("org.apache.commons.fileupload.FileItem.write(java.io.File)", "sink", [0]),
            ("javax.servlet.http.HttpServletRequest.getPart(java.lang.String)", "source", []),
        ],
    },
    "CWE-614": {
        "name": "Sensitive Cookie Without Secure Flag",
        "description": (
            "Session/auth cookie set without Secure (HTTPS-only) or HttpOnly attribute. "
            "Sinks: javax.servlet.http.Cookie.<init> followed by no setSecure(true), "
            "ResponseCookie.from(...) without .secure(true). "
            "Detection: flag the cookie creation; verifier confirms missing flag in same method."
        ),
        "examples": [
            ("javax.servlet.http.Cookie.<init>(java.lang.String,java.lang.String)", "sink", []),
            ("org.springframework.http.ResponseCookie.from(java.lang.String,java.lang.String)", "sink", []),
            ("javax.servlet.http.Cookie.setSecure(boolean)", "sanitizer", [0]),
        ],
    },
}


def cwe_description(cwe: str) -> str:
    data = _CWE_DATA.get(cwe)
    return data["description"] if data else f"Unknown CWE {cwe}"


def supported_cwes() -> list[str]:
    return sorted(_CWE_DATA)


def build_messages(cwe: str, apis: list[str]) -> list[ChatMessage]:
    """Construct system + user messages for one batch."""
    data = _CWE_DATA.get(cwe)
    if data is None:
        raise KeyError(f"Unsupported CWE {cwe}; supported: {supported_cwes()}")
    examples = data["examples"]
    examples_str = "\n".join(
        f"  - api: {a!r}, kind: {k!r}, args: {args}"
        for a, k, args in examples
    ) or "  (no examples — rely on the description)"

    system = (
        "You are a security expert classifying Java APIs for taint analysis. "
        f"Today's CWE: {cwe} — {data['name']}. {data['description']}\n\n"
        "For each API in the batch, decide if it is one of:\n"
        '  - "source"     : produces untrusted data\n'
        '  - "sink"       : dangerous when given untrusted data\n'
        '  - "sanitizer"  : neutralises untrusted data for this CWE\n'
        '  - "passthrough": forwards taint without changing it (e.g. trim, lowercase)\n\n'
        "Rules:\n"
        "  - SKIP APIs that are clearly unrelated to this CWE — DO NOT include them in the response.\n"
        "  - For sinks/sanitizers, `args` must list 0-indexed parameter positions of the tainted input.\n"
        "  - For sources, `args` must be empty.\n"
        "  - `confidence` is 0.0 to 1.0; use < 0.6 for uncertain calls.\n"
        "  - If the same FQN matches multiple kinds, pick the most-precise one.\n"
        "  - Do not invent APIs that are not in the batch."
    )
    user = (
        f"Few-shot examples for {cwe}:\n{examples_str}\n\n"
        f"Classify these APIs (skip the unrelated ones):\n"
        + "\n".join(f"  - {a}" for a in apis)
    )
    return [
        ChatMessage(role="system", content=system),
        ChatMessage(role="user", content=user),
    ]


__all__ = [
    "MinedAPI",
    "SpecBatchResponse",
    "build_messages",
    "supported_cwes",
    "cwe_description",
]
