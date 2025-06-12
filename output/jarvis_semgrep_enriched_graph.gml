graph [
  directed 1
  node [
    id 0
    label "core/urls.py"
    type "file"
    file "core/urls.py"
    scope "project"
    description "Source file: core/urls.py"
  ]
  node [
    id 1
    label "vulnerability::9ea10567-08fe-4acb-86f9-d7004740558d"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.django.maintainability.duplicate-path-assignment.duplicate-name-assignment"
    severity "UNKNOWN"
    description "The name `signup` is used for both `users/signup` and `users/profile`, which can lead to unexpected behavior when using URL reversing. Pick a unique name for each path."
    file "core/urls.py"
    line 9
    node_scope "internal"
  ]
  node [
    id 2
    label "core/views.py"
    type "file"
    file "core/views.py"
    scope "project"
    description "Source file: core/views.py"
  ]
  node [
    id 3
    label "vulnerability::c3589156-a440-43b4-b860-95de439b0ece"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "gitlab.bandit.B404"
    severity "UNKNOWN"
    description "Consider possible security implications associated with subprocess module.&#10;"
    file "core/views.py"
    line 5
    node_scope "internal"
  ]
  node [
    id 4
    label "vulnerability::087c0051-5d83-424d-97b7-ba235771c8a9"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "gitlab.bandit.B602"
    severity "UNKNOWN"
    description "Found `subprocess` function `check_output` with `shell=True`. This is dangerous because this call will&#10;spawn the command using a shell process. Doing so propagates current shell settings and&#10;variables,&#10;which makes it much easier for a malicious actor to execute commands. Use `shell=False`&#10;instead.&#10;"
    file "core/views.py"
    line 40
    node_scope "internal"
  ]
  node [
    id 5
    label "vulnerability::94d49543-a77c-467d-b7f1-8920666bc42c"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.django.security.injection.command.subprocess-injection.subprocess-injection"
    severity "UNKNOWN"
    description "Detected user input entering a `subprocess` call unsafely. This could result in a command injection vulnerability. An attacker could use this vulnerability to execute arbitrary commands on the host, which allows them to download malware, scan sensitive data, or run any command they wish on the server. Do not let users choose the command to run. In general, prefer to use Python API versions of system commands. If you must use subprocess, use a dictionary to allowlist a set of commands."
    file "core/views.py"
    line 40
    node_scope "internal"
  ]
  node [
    id 6
    label "vulnerability::6cea2f85-1272-4e9b-a396-01ae8f9256c7"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit"
    severity "UNKNOWN"
    description "Detected subprocess function 'check_output' without a static string. If this data can be controlled by a malicious actor, it may be an instance of command injection. Audit the use of this call to ensure it is not controllable by an external resource. You may consider using 'shlex.escape()'."
    file "core/views.py"
    line 40
    node_scope "internal"
  ]
  node [
    id 7
    label "vulnerability::a1306d01-90fa-4d6d-84e9-2a16c5014373"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use"
    severity "UNKNOWN"
    description "Detected subprocess function 'testconn' with user controlled data. A malicious actor could leverage this to perform command injection. You may consider using 'shlex.escape()'."
    file "core/views.py"
    line 40
    node_scope "internal"
  ]
  node [
    id 8
    label "vulnerability::c54508ea-fa48-4bdf-9df5-0329e1bbdf4f"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
    severity "UNKNOWN"
    description "Found 'subprocess' function 'check_output' with 'shell=True'. This is dangerous because this call will spawn the command using a shell process. Doing so propagates current shell settings and variables, which makes it much easier for a malicious actor to execute commands. Use 'shell=False' instead."
    file "core/views.py"
    line 40
    node_scope "internal"
  ]
  node [
    id 9
    label "vulnerability::5752519d-7f43-42d1-bd2b-625a3c061749"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.django.security.audit.csrf-exempt.no-csrf-exempt"
    severity "UNKNOWN"
    description "Detected usage of @csrf_exempt, which indicates that there is no CSRF token set for this route. This could lead to an attacker manipulating the user's account and exfiltration of private data. Instead, create a function without this decorator."
    file "core/views.py"
    line 48
    node_scope "internal"
  ]
  node [
    id 10
    label "vulnerability::3c4eddd9-a233-45e8-9860-176cb48df04e"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "gitlab.bandit.B602"
    severity "UNKNOWN"
    description "Found `subprocess` function `check_output` with `shell=True`. This is dangerous because this call will&#10;spawn the command using a shell process. Doing so propagates current shell settings and&#10;variables,&#10;which makes it much easier for a malicious actor to execute commands. Use `shell=False`&#10;instead.&#10;"
    file "core/views.py"
    line 69
    node_scope "internal"
  ]
  node [
    id 11
    label "vulnerability::4296c537-5337-4ba7-951f-2d621780dc35"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.django.security.injection.command.subprocess-injection.subprocess-injection"
    severity "UNKNOWN"
    description "Detected user input entering a `subprocess` call unsafely. This could result in a command injection vulnerability. An attacker could use this vulnerability to execute arbitrary commands on the host, which allows them to download malware, scan sensitive data, or run any command they wish on the server. Do not let users choose the command to run. In general, prefer to use Python API versions of system commands. If you must use subprocess, use a dictionary to allowlist a set of commands."
    file "core/views.py"
    line 69
    node_scope "internal"
  ]
  node [
    id 12
    label "vulnerability::3c57bc4c-8d28-40ba-982d-d5693a1d47b5"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit"
    severity "UNKNOWN"
    description "Detected subprocess function 'check_output' without a static string. If this data can be controlled by a malicious actor, it may be an instance of command injection. Audit the use of this call to ensure it is not controllable by an external resource. You may consider using 'shlex.escape()'."
    file "core/views.py"
    line 69
    node_scope "internal"
  ]
  node [
    id 13
    label "vulnerability::e3a994c6-4f48-4d8b-8ab3-696e7d7aa973"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use"
    severity "UNKNOWN"
    description "Detected subprocess function 'filerunner' with user controlled data. A malicious actor could leverage this to perform command injection. You may consider using 'shlex.escape()'."
    file "core/views.py"
    line 69
    node_scope "internal"
  ]
  node [
    id 14
    label "vulnerability::7cb06726-4e8b-43ce-9e6b-ed9434f4fa56"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
    severity "UNKNOWN"
    description "Found 'subprocess' function 'check_output' with 'shell=True'. This is dangerous because this call will spawn the command using a shell process. Doing so propagates current shell settings and variables, which makes it much easier for a malicious actor to execute commands. Use 'shell=False' instead."
    file "core/views.py"
    line 69
    node_scope "internal"
  ]
  node [
    id 15
    label "vulnerability::6c418ea0-3aef-4a45-8ee4-77f6b1a87574"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "gitlab.bandit.B611"
    severity "UNKNOWN"
    description "SQL Injection is a critical vulnerability that can lead to data or system compromise. By&#10;dynamically generating SQL query strings, user input may be able to influence the logic of&#10;the SQL statement. This could lead to an adversary accessing information they should&#10;not have access to, or in some circumstances, being able to execute OS functionality or code.&#10;&#10;Replace all dynamically generated SQL queries with parameterized queries. In situations where&#10;dynamic queries must be created, never use direct user input, but instead use a map or&#10;dictionary of valid values and resolve them using a user supplied key.&#10;&#10;For example, some database drivers do not allow parameterized queries for `>` or `<` comparison&#10;operators. In these cases, do not use a user supplied `>` or `<` value, but rather have the&#10;user&#10;supply a `gt` or `lt` value. The alphabetical values are then used to look up the `>` and `<`&#10;values to be used in the construction of the dynamic query. The same goes for other queries&#10;where&#10;column or table names are required but cannot be parameterized.&#10;&#10;To remediate this issue, do not use `raw` or `RawSQL` but use other `QuerySet` methods to&#10;achieve&#10;the same goals. If for some reason this is not feasible, ensure calls including user-supplied&#10;data&#10;pass it in to the `params` parameter of the `RawSQL` method.&#10;&#10;While not recommended due to [potential SQL&#10;Injection](https://docs.djangoproject.com/en/4.2/ref/models/expressions/#raw-sql-expressions),&#10;below is an example using `RawSQL`,&#10;passing in user-supplied data as a `param` which will escape the input:&#10;```&#10;# If dealing with integer based user input, restrict the values to integers only using the&#10;# path configuration: path('<int:user_supplied_id>/someview/', views.some_view,&#10;name='someview'),&#10;&#10;# views.py&#10;def some_view(request, user_supplied_id):&#10;  # Never use string interpolation in the `sql` parameter.&#10;  # Never quote the `%s` string format such as `... where id='%s'` as this could lead to SQL&#10;Injection.&#10;  # Pass the user supplied data only in the `params` parameter.&#10;  for obj in DBObject.objects.all().annotate(&#10;      val=RawSQL(sql=&#34;select id from some_secondary_table where id=%s&#34;,&#10;params=[user_supplied_id])):&#10;    # Work with the results from the query&#10;    # ...&#10;```&#10;&#10;For more information on QuerySet see:&#10;- https://docs.djangoproject.com/en/4.2/ref/models/querysets/#queryset-api&#10;&#10;For more information on SQL Injection see OWASP:&#10;- https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html&#10;"
    file "core/views.py"
    line 90
    node_scope "internal"
  ]
  node [
    id 16
    label "vulnerability::a257483d-dbd8-48b8-911e-d001a1dc1493"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.django.security.audit.raw-query.avoid-raw-sql"
    severity "UNKNOWN"
    description "Detected the use of 'RawSQL' or 'raw' indicating the execution of a non-parameterized SQL query. This could lead to a SQL injection and therefore protected information could be leaked. Instead, use Django ORM and parameterized queries before raw SQL. An example of using the Django ORM is: `People.objects.get(name='Bob')`"
    file "core/views.py"
    line 90
    node_scope "internal"
  ]
  node [
    id 17
    label "vulnerability::0e0df724-7257-432d-bed1-c42f1968cf32"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "gitlab.bandit.B611-1"
    severity "UNKNOWN"
    description "SQL Injections are a critical type of vulnerability that can lead to data &#10;or system compromise. By dynamically generating SQL query strings, user &#10;input may be able to influence the logic of the SQL statement. &#10;This could lead to an adversary accessing information they should not &#10;have access to, or in some circumstances, being able to execute OS functionality&#10;or code.&#10;&#10;Replace all dynamically generated SQL queries with parameterized queries. &#10;In situations where dynamic queries must be created, never use direct user input,&#10;but instead use a map or dictionary of valid values and resolve them using a user &#10;supplied key.&#10;&#10;For example, some database drivers do not allow parameterized queries for &#10;`>` or `<` comparison operators. In these cases, do not use a user supplied &#10;`>` or `<` value, but rather have the user supply a `gt` or `lt` value. &#10;The alphabetical values are then used to look up the `>` and `<` values to be used &#10;in the construction of the dynamic query. The same goes for other queries where &#10;column or table names are required but cannot be parameterized.&#10;&#10;Data that is possible user-controlled from a python request is passed&#10;to `raw()` function. To remediate this issue, use django's QuerySets, &#10;which are built with query parameterization and therefore not vulnerable &#10;to sql injection. For example, you could use `Entry.objects.filter(date=2006)`&#10;&#10;If for some reason this is not feasible, ensure calls including user-supplied &#10;data pass it in to the `params` parameter of the `raw()` method.&#10;Below is an example using `raw()`, passing in user-supplied data as `params`. &#10;This will treat the query as a parameterized query and `params` as strictly data, &#10;preventing any possibility of SQL Injection.&#10;&#10;```&#10;def test(request):&#10;  uname = request.GET[&#34;username&#34;] &#10;  res = User.objects.raw('SELECT * FROM myapp_user WHERE username = %s', (uname,))&#10;```&#10;&#10;For more information on QuerySet see:&#10;- https://docs.djangoproject.com/en/5.0/ref/models/querysets/&#10;&#10;For more information on SQL Injection see OWASP:&#10;- https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html&#10;"
    file "core/views.py"
    line 90
    node_scope "internal"
  ]
  node [
    id 18
    label "vulnerability::a2e00e0a-fb1e-4092-a01c-66c91792654c"
    type "vulnerability"
    scanner "semgrep"
    vulnerability_type "python.django.security.injection.tainted-sql-string.tainted-sql-string"
    severity "UNKNOWN"
    description "Detected user input used to manually construct a SQL string. This is usually bad practice because manual construction could accidentally result in a SQL injection. An attacker could use a SQL injection to steal or modify contents of the database. Instead, use a parameterized query which is available by default in most database engines. Alternatively, consider using the Django object-relational mappers (ORM) instead of raw SQL queries."
    file "core/views.py"
    line 90
    node_scope "internal"
  ]
  edge [
    source 0
    target 1
    type "affected_by_vulnerability"
    scanner_rule "python.django.maintainability.duplicate-path-assignment.duplicate-name-assignment"
    description "File urls.py affected by python.django.maintainability.duplicate-path-assignment.duplicate-name-assignment"
  ]
  edge [
    source 2
    target 3
    type "affected_by_vulnerability"
    scanner_rule "gitlab.bandit.B404"
    description "File views.py affected by gitlab.bandit.B404"
  ]
  edge [
    source 2
    target 4
    type "affected_by_vulnerability"
    scanner_rule "gitlab.bandit.B602"
    description "File views.py affected by gitlab.bandit.B602"
  ]
  edge [
    source 2
    target 5
    type "affected_by_vulnerability"
    scanner_rule "python.django.security.injection.command.subprocess-injection.subprocess-injection"
    description "File views.py affected by python.django.security.injection.command.subprocess-injection.subprocess-injection"
  ]
  edge [
    source 2
    target 6
    type "affected_by_vulnerability"
    scanner_rule "python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit"
    description "File views.py affected by python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit"
  ]
  edge [
    source 2
    target 7
    type "affected_by_vulnerability"
    scanner_rule "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use"
    description "File views.py affected by python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use"
  ]
  edge [
    source 2
    target 8
    type "affected_by_vulnerability"
    scanner_rule "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
    description "File views.py affected by python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
  ]
  edge [
    source 2
    target 9
    type "affected_by_vulnerability"
    scanner_rule "python.django.security.audit.csrf-exempt.no-csrf-exempt"
    description "File views.py affected by python.django.security.audit.csrf-exempt.no-csrf-exempt"
  ]
  edge [
    source 2
    target 10
    type "affected_by_vulnerability"
    scanner_rule "gitlab.bandit.B602"
    description "File views.py affected by gitlab.bandit.B602"
  ]
  edge [
    source 2
    target 11
    type "affected_by_vulnerability"
    scanner_rule "python.django.security.injection.command.subprocess-injection.subprocess-injection"
    description "File views.py affected by python.django.security.injection.command.subprocess-injection.subprocess-injection"
  ]
  edge [
    source 2
    target 12
    type "affected_by_vulnerability"
    scanner_rule "python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit"
    description "File views.py affected by python.lang.security.audit.dangerous-subprocess-use-audit.dangerous-subprocess-use-audit"
  ]
  edge [
    source 2
    target 13
    type "affected_by_vulnerability"
    scanner_rule "python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use"
    description "File views.py affected by python.lang.security.dangerous-subprocess-use.dangerous-subprocess-use"
  ]
  edge [
    source 2
    target 14
    type "affected_by_vulnerability"
    scanner_rule "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
    description "File views.py affected by python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
  ]
  edge [
    source 2
    target 15
    type "affected_by_vulnerability"
    scanner_rule "gitlab.bandit.B611"
    description "File views.py affected by gitlab.bandit.B611"
  ]
  edge [
    source 2
    target 16
    type "affected_by_vulnerability"
    scanner_rule "python.django.security.audit.raw-query.avoid-raw-sql"
    description "File views.py affected by python.django.security.audit.raw-query.avoid-raw-sql"
  ]
  edge [
    source 2
    target 17
    type "affected_by_vulnerability"
    scanner_rule "gitlab.bandit.B611-1"
    description "File views.py affected by gitlab.bandit.B611-1"
  ]
  edge [
    source 2
    target 18
    type "affected_by_vulnerability"
    scanner_rule "python.django.security.injection.tainted-sql-string.tainted-sql-string"
    description "File views.py affected by python.django.security.injection.tainted-sql-string.tainted-sql-string"
  ]
]
