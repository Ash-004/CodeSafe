#!/usr/bin/env python3
import json
import os
import sys
import re
from collections import defaultdict

class VulnerabilityPatcher:
    def __init__(self, security_report_file):
        """Initialize the patcher with a security report file."""
        with open(security_report_file, 'r') as f:
            self.security_report = json.load(f)
        
        self.vulnerabilities = self.security_report.get('vulnerabilities', [])
        self.patches = defaultdict(list)  # file_path -> list of patches
        
    def generate_patches(self):
        """Generate patches for all vulnerabilities."""
        for vuln in self.vulnerabilities:
            self._generate_patch_for_vulnerability(vuln)
        
        return self.patches
    
    def _generate_patch_for_vulnerability(self, vuln):
        """Generate a patch for a specific vulnerability."""
        vuln_type = vuln.get('type')
        function = vuln.get('function')
        file_path = vuln.get('file')
        line = vuln.get('line')
        code = vuln.get('code')
        
        if not all([vuln_type, function, file_path, line, code]):
            print(f"Skipping incomplete vulnerability: {vuln}")
            return
        
        # Read the file content
        try:
            with open(file_path, 'r') as f:
                lines = f.readlines()
        except Exception as e:
            print(f"Error reading file {file_path}: {e}")
            return
        
        # Line numbers in the report are 1-indexed
        line_idx = line - 1
        if line_idx < 0 or line_idx >= len(lines):
            print(f"Invalid line number {line} for file {file_path}")
            return
        
        # Create patch based on vulnerability type
        if "Command Injection" in vuln_type:
            self._patch_command_injection(vuln, file_path, lines, line_idx)
        elif "SQL Injection" in vuln_type:
            self._patch_sql_injection(vuln, file_path, lines, line_idx)
        elif "XSS" in vuln_type:
            self._patch_xss(vuln, file_path, lines, line_idx)
        elif "Path Traversal" in vuln_type:
            self._patch_path_traversal(vuln, file_path, lines, line_idx)
        elif "CSRF" in vuln_type:
            self._patch_csrf(vuln, file_path, lines, line_idx)
        else:
            print(f"No patch generator for vulnerability type: {vuln_type}")
    
    def _patch_command_injection(self, vuln, file_path, lines, line_idx):
        """Patch command injection vulnerabilities."""
        if "testconn" in vuln.get('function'):
            # Find the line with the vulnerable code
            for i, line in enumerate(lines):
                if "subprocess.check_output('powershell.exe Test-Connection " in line:
                    # Replace with a safer version using a list of arguments and validate input
                    original = line
                    patched = line.replace(
                        "subprocess.check_output('powershell.exe Test-Connection ' + webAddr, shell=True)",
                        "subprocess.check_output(['powershell.exe', 'Test-Connection', re.sub(r'[^a-zA-Z0-9.-]', '', webAddr)], shell=False)"
                    )
                    
                    # Add import if needed
                    import_patch = None
                    if "import re" not in "".join(lines):
                        for j, l in enumerate(lines):
                            if "import " in l:
                                import_patch = (j, l, l + "import re\n")
                                break
                    
                    self.patches[file_path].append({
                        "vulnerability": vuln.get('type'),
                        "line": i + 1,
                        "original": original,
                        "patched": patched,
                        "description": "Replaced command injection vulnerability with a safer version using a list of arguments and input validation."
                    })
                    
                    if import_patch:
                        self.patches[file_path].append({
                            "vulnerability": vuln.get('type'),
                            "line": import_patch[0] + 1,
                            "original": import_patch[1],
                            "patched": import_patch[2],
                            "description": "Added import for re module."
                        })
                    
                    break
    
    def _patch_sql_injection(self, vuln, file_path, lines, line_idx):
        """Patch SQL injection vulnerabilities."""
        if "userlookup" in vuln.get('function'):
            # Find the line with the vulnerable code
            for i, line in enumerate(lines):
                if "User.objects.raw('SELECT * from" in line and "+ uname +" in line:
                    # Replace with a safer version using parameterized queries
                    original = line
                    patched = line.replace(
                        'User.objects.raw(\'SELECT * from "auth_user" WHERE "auth_user"."username" = "\' + uname + \'"\')',
                        'User.objects.filter(username=uname)'
                    )
                    
                    self.patches[file_path].append({
                        "vulnerability": vuln.get('type'),
                        "line": i + 1,
                        "original": original,
                        "patched": patched,
                        "description": "Replaced raw SQL query with Django ORM to prevent SQL injection."
                    })
                    break
    
    def _patch_xss(self, vuln, file_path, lines, line_idx):
        """Patch XSS vulnerabilities."""
        if "guestbook" in vuln.get('function'):
            # Find the line with the vulnerable code
            for i, line in enumerate(lines):
                if "gbook = Guestbook(" in line and "user_message=umsg" in line:
                    # Replace with a safer version that escapes user input
                    original = line
                    patched = line.replace(
                        "gbook = Guestbook(first_name=uname, user_message=umsg, pub_date=timezone.now())",
                        "gbook = Guestbook(first_name=escape(uname), user_message=escape(umsg), pub_date=timezone.now())"
                    )
                    
                    # Add import if needed
                    import_patch = None
                    if "from django.utils.html import escape" not in "".join(lines):
                        for j, l in enumerate(lines):
                            if "from django" in l:
                                import_patch = (j, l, l + "from django.utils.html import escape\n")
                                break
                    
                    self.patches[file_path].append({
                        "vulnerability": vuln.get('type'),
                        "line": i + 1,
                        "original": original,
                        "patched": patched,
                        "description": "Added HTML escaping for user input to prevent XSS."
                    })
                    
                    if import_patch:
                        self.patches[file_path].append({
                            "vulnerability": vuln.get('type'),
                            "line": import_patch[0] + 1,
                            "original": import_patch[1],
                            "patched": import_patch[2],
                            "description": "Added import for HTML escape function."
                        })
                    
                    break
    
    def _patch_path_traversal(self, vuln, file_path, lines, line_idx):
        """Patch path traversal vulnerabilities."""
        if "filerunner" in vuln.get('function'):
            # First, find the line where the file path is obtained
            file_get_line_idx = None
            for i, line in enumerate(lines):
                if "file = request.GET.get('file')" in line:
                    file_get_line_idx = i
                    break
            
            if file_get_line_idx is not None:
                # Add validation for file path
                original = lines[file_get_line_idx]
                patched = original.rstrip() + "\n            # Validate file path to prevent path traversal\n"
                patched += "            if file and not file.startswith('..') and not os.path.isabs(file):\n"
                patched += "                file = os.path.join(os.path.dirname(__file__), 'static', 'scripts', os.path.basename(file))\n"
                patched += "            else:\n"
                patched += "                file = None\n"
                
                # Add import if needed
                import_patch = None
                if "import os" not in "".join(lines):
                    for j, l in enumerate(lines):
                        if "import " in l:
                            import_patch = (j, l, l + "import os\n")
                            break
                
                self.patches[file_path].append({
                    "vulnerability": vuln.get('type'),
                    "line": file_get_line_idx + 1,
                    "original": original,
                    "patched": patched,
                    "description": "Added validation for file path to prevent path traversal."
                })
                
                if import_patch:
                    self.patches[file_path].append({
                        "vulnerability": vuln.get('type'),
                        "line": import_patch[0] + 1,
                        "original": import_patch[1],
                        "patched": import_patch[2],
                        "description": "Added import for os module."
                    })
                
                # Now find and fix the subprocess call
                for i, line in enumerate(lines):
                    if "subprocess.check_output(['python', file]" in line and "shell=True" in line:
                        original = line
                        patched = line.replace("shell=True", "shell=False")
                        
                        self.patches[file_path].append({
                            "vulnerability": "Command Execution",
                            "line": i + 1,
                            "original": original,
                            "patched": patched,
                            "description": "Removed shell=True to prevent command execution vulnerabilities."
                        })
                        break
    
    def _patch_csrf(self, vuln, file_path, lines, line_idx):
        """Patch CSRF vulnerabilities."""
        if "changepass" in vuln.get('function'):
            # Add CSRF protection to the view
            # Find the function definition
            func_start_idx = None
            for i, line in enumerate(lines):
                if "def changepass(request):" in line:
                    func_start_idx = i
                    break
            
            if func_start_idx is not None:
                # Add decorator for CSRF protection
                original = lines[func_start_idx]
                patched = "@csrf_protect\n" + original
                
                # Add import if needed
                import_patch = None
                if "from django.views.decorators.csrf import csrf_protect" not in "".join(lines):
                    for j, l in enumerate(lines):
                        if "from django" in l:
                            import_patch = (j, l, l + "from django.views.decorators.csrf import csrf_protect\n")
                            break
                
                self.patches[file_path].append({
                    "vulnerability": vuln.get('type'),
                    "line": func_start_idx + 1,
                    "original": original,
                    "patched": patched,
                    "description": "Added CSRF protection decorator to the view."
                })
                
                if import_patch:
                    self.patches[file_path].append({
                        "vulnerability": vuln.get('type'),
                        "line": import_patch[0] + 1,
                        "original": import_patch[1],
                        "patched": import_patch[2],
                        "description": "Added import for CSRF protection decorator."
                    })
    
    def apply_patches(self, backup=True):
        """Apply all generated patches to the files."""
        for file_path, file_patches in self.patches.items():
            try:
                # Read the original file
                with open(file_path, 'r') as f:
                    lines = f.readlines()
                
                # Create backup if requested
                if backup:
                    backup_path = file_path + '.bak'
                    with open(backup_path, 'w') as f:
                        f.writelines(lines)
                    print(f"Created backup at {backup_path}")
                
                # Sort patches by line number in reverse order to avoid offset issues
                file_patches.sort(key=lambda p: p['line'], reverse=True)
                
                # Apply patches
                for patch in file_patches:
                    line_idx = patch['line'] - 1
                    if line_idx < 0 or line_idx >= len(lines):
                        print(f"Invalid line number {patch['line']} for file {file_path}")
                        continue
                    
                    # Replace the line
                    lines[line_idx] = patch['patched']
                
                # Write the patched file
                with open(file_path, 'w') as f:
                    f.writelines(lines)
                
                print(f"Applied {len(file_patches)} patches to {file_path}")
                
            except Exception as e:
                print(f"Error applying patches to {file_path}: {e}")
    
    def print_patches(self):
        """Print all generated patches."""
        if not self.patches:
            print("No patches generated.")
            return
        
        print(f"\n{'=' * 80}")
        print(f"PATCH REPORT - {sum(len(patches) for patches in self.patches.values())} Patches Generated")
        print(f"{'=' * 80}\n")
        
        for file_path, file_patches in self.patches.items():
            print(f"\nFile: {file_path}")
            print(f"{'-' * 50}")
            
            for i, patch in enumerate(sorted(file_patches, key=lambda p: p['line']), 1):
                print(f"\n{i}. {patch['vulnerability']} - Line {patch['line']}")
                print(f"   Description: {patch['description']}")
                print(f"   Original: {patch['original'].strip()}")
                print(f"   Patched: {patch['patched'].strip()}")
        
        print(f"\n{'=' * 80}")
        print(f"END OF PATCH REPORT")
        print(f"{'=' * 80}\n")
    
    def generate_patch_file(self, output_file):
        """Generate a unified diff patch file."""
        if not self.patches:
            print("No patches to write.")
            return
        
        with open(output_file, 'w') as f:
            for file_path, file_patches in self.patches.items():
                f.write(f"--- {file_path}\n")
                f.write(f"+++ {file_path}\n")
                
                # Sort patches by line number
                for patch in sorted(file_patches, key=lambda p: p['line']):
                    f.write(f"@@ -{patch['line']},1 +{patch['line']},1 @@\n")
                    f.write(f"- {patch['original'].strip()}\n")
                    f.write(f"+ {patch['patched'].strip()}\n\n")
        
        print(f"Patch file saved to {output_file}")

def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <security_report.json> [--apply] [--output patch_file.diff]")
        sys.exit(1)
    
    security_report_file = sys.argv[1]
    if not os.path.exists(security_report_file):
        print(f"Error: File {security_report_file} not found.")
        sys.exit(1)
    
    patcher = VulnerabilityPatcher(security_report_file)
    patcher.generate_patches()
    patcher.print_patches()
    
    # Check for --apply flag
    if "--apply" in sys.argv:
        patcher.apply_patches()
    
    # Check for --output flag
    output_idx = sys.argv.index("--output") if "--output" in sys.argv else -1
    if output_idx != -1 and output_idx + 1 < len(sys.argv):
        output_file = sys.argv[output_idx + 1]
        patcher.generate_patch_file(output_file)

if __name__ == "__main__":
    main() 