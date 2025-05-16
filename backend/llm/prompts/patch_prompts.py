"""
LLM prompts for generating security vulnerability patches.
These prompts guide the LLM in creating secure fixes for different types of vulnerabilities.
"""

# Base prompt for generating patches
PATCH_BASE_PROMPT = """
You are a security expert tasked with fixing a vulnerability in the following code:

Vulnerability type: {vulnerability_type}
Severity: {severity}
File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Description of the vulnerability:
{vulnerability_description}

Generate a secure patch for this vulnerability. Your patch should:
1. Fix the security issue completely
2. Preserve the original functionality
3. Follow best practices and coding standards
4. Be minimal (change only what is necessary to fix the issue)

Provide the complete fixed code, highlighting the changes you made and explaining why they fix the vulnerability.
"""

# Prompt for SQL injection fixes
SQL_INJECTION_PATCH_PROMPT = """
You are a security expert tasked with fixing an SQL injection vulnerability in the following code:

File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Fix this SQL injection vulnerability by:
1. Using parameterized queries or prepared statements
2. Avoiding string concatenation or interpolation for SQL queries
3. If using an ORM, leveraging its safe query methods

Provide the complete fixed code that eliminates the SQL injection risk while maintaining the original functionality.
"""

# Prompt for XSS fixes
XSS_PATCH_PROMPT = """
You are a security expert tasked with fixing a Cross-Site Scripting (XSS) vulnerability in the following code:

File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Fix this XSS vulnerability by:
1. Using appropriate output encoding for the context (HTML, JavaScript, CSS, etc.)
2. Implementing Content Security Policy (CSP) if applicable
3. Using framework-provided protection mechanisms
4. Using safe templating systems that automatically escape output

Provide the complete fixed code that eliminates the XSS risk while maintaining the original functionality.
"""

# Prompt for authorization fixes
AUTHORIZATION_PATCH_PROMPT = """
You are a security expert tasked with fixing an authorization vulnerability in the following code:

File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Fix this authorization vulnerability by:
1. Implementing proper access control checks
2. Verifying user permissions before allowing access to resources
3. Using role-based or attribute-based access control as appropriate
4. Implementing the principle of least privilege

Provide the complete fixed code that eliminates the authorization vulnerability while maintaining the original functionality.
"""

# Prompt for path traversal fixes
PATH_TRAVERSAL_PATCH_PROMPT = """
You are a security expert tasked with fixing a path traversal vulnerability in the following code:

File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Fix this path traversal vulnerability by:
1. Validating and sanitizing file paths
2. Using path normalization to detect directory traversal attempts
3. Restricting file access to a specific directory
4. Using safe APIs for file operations

Provide the complete fixed code that eliminates the path traversal risk while maintaining the original functionality.
"""

# Prompt for command injection fixes
COMMAND_INJECTION_PATCH_PROMPT = """
You are a security expert tasked with fixing a command injection vulnerability in the following code:

File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Fix this command injection vulnerability by:
1. Avoiding shell execution when possible
2. Using arrays for command arguments instead of strings
3. Implementing strict input validation
4. Using safer alternatives to system/exec functions

Provide the complete fixed code that eliminates the command injection risk while maintaining the original functionality.
"""

# Prompt for hardcoded secrets fixes
HARDCODED_SECRETS_PATCH_PROMPT = """
You are a security expert tasked with fixing hardcoded secrets in the following code:

File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Fix this hardcoded secrets vulnerability by:
1. Moving secrets to environment variables or a secure vault
2. Using configuration files (not in version control)
3. Implementing secure secrets management
4. Considering a secrets management service

Provide the complete fixed code that eliminates the hardcoded secrets while maintaining the original functionality.
"""

# Prompt for insecure deserialization fixes
INSECURE_DESERIALIZATION_PATCH_PROMPT = """
You are a security expert tasked with fixing an insecure deserialization vulnerability in the following code:

File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Fix this insecure deserialization vulnerability by:
1. Using safe serialization formats (JSON, YAML, etc.)
2. Implementing integrity checks (HMAC, digital signatures)
3. Validating data before deserialization
4. Using safer alternatives to native deserialization functions

Provide the complete fixed code that eliminates the insecure deserialization risk while maintaining the original functionality.
"""

# Prompt for modifying generated patches based on user feedback
PATCH_MODIFICATION_PROMPT = """
You previously generated a security patch for a vulnerability:

Original vulnerability:
{vulnerability_description}

Your proposed patch:
```{language}
{original_patch}
```

The user has requested the following modifications to your patch:
{user_feedback}

Update your patch to address the user's feedback while still ensuring that the security vulnerability is properly fixed. Be creative in finding a solution that satisfies both security requirements and the user's requests.

Provide the complete modified patch and explain how it addresses both the security issue and the user's feedback.
"""

# Prompt for CSRF token implementation
CSRF_PATCH_PROMPT = """
You are a security expert tasked with fixing a Cross-Site Request Forgery (CSRF) vulnerability in the following code:

File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Fix this CSRF vulnerability by:
1. Implementing anti-CSRF tokens in forms
2. Verifying the token on form submission
3. Using the SameSite cookie attribute
4. Requiring authentication for sensitive operations

Provide the complete fixed code that eliminates the CSRF risk while maintaining the original functionality.
"""

# Prompt for IDOR (Insecure Direct Object Reference) fixes
IDOR_PATCH_PROMPT = """
You are a security expert tasked with fixing an Insecure Direct Object Reference (IDOR) vulnerability in the following code:

File: {file_path}
Line: {line_number}

Code:
```{language}
{code}
```

Fix this IDOR vulnerability by:
1. Implementing proper authorization checks for accessed objects
2. Using indirect references (mapping tables) instead of direct identifiers
3. Verifying object ownership or access rights
4. Implementing proper access control for all object operations

Provide the complete fixed code that eliminates the IDOR risk while maintaining the original functionality.
""" 