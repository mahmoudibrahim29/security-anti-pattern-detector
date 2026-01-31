import os
import re
import ast

class AntiPatternDetector:
    def __init__(self):
        self.issues = []

    def scan_directory(self, directory):
        """
        Recursively scan files in the given directory for anti-patterns.
        """
        for root, dirs, files in os.walk(directory):
            for file in files:
                filepath = os.path.join(root, file)
                ext = file.lower().split('.')[-1]
                if ext == 'py':
                    self.scan_python_file(filepath)
                elif ext in ['js', 'jsx']:  # including jsx as it may appear
                    self.scan_js_file(filepath)
                elif ext == 'env':
                    self.scan_env_file(filepath)

        self.print_report()

    def scan_python_file(self, filepath):
        """
        Analyze Python file for anti-patterns using AST and regex.
        """
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                source = f.read()
            tree = ast.parse(source, filename=filepath)
        except Exception as e:
            self.issues.append({
                'file': filepath,
                'line': 0,
                'type': 'File Read/Parse Error',
                'message': str(e)
            })
            return

        # Check for password stored in simple variable
        self.detect_password_vars_python(tree, filepath)

        # Check for SQL string concatenation in function calls
        self.detect_sql_concat_python(tree, filepath)

        # Check for API requests without timeout using function calls
        self.detect_api_without_timeout_python(tree, source, filepath)

        # Check for direct filesystem access and parameter sanitization
        self.detect_filesystem_access_python(tree, source, filepath)

        # Detect unused functions and variables (basic detection)
        # Note: this is simplified and won't catch everything
        self.detect_dead_code_python(tree, filepath)

    def detect_password_vars_python(self, tree, filepath):
        """
        Detect password stored in simple variables in Python.
        """
        password_var_names = {'pass', 'password', 'pwd', 'passwd'}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        var_name = target.id.lower()
                        if var_name in password_var_names:
                            if isinstance(node.value, ast.Str) or (hasattr(ast, 'Constant') and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
                                line_no = node.lineno
                                self.issues.append({
                                    'file': filepath,
                                    'line': line_no,
                                    'type': 'Plain Password Variable',
                                    'message': f"Variable '{var_name}' assigned plain password string. Use environment variables instead."
                                })

    def detect_sql_concat_python(self, tree, filepath):
        """
        Detect SQL queries built by string concatenation in Python.
        Look for calls to cursor.execute or similar with concatenated strings.
        """
        for node in ast.walk(tree):
            # look for function calls
            if isinstance(node, ast.Call):
                func_name = ''
                if isinstance(node.func, ast.Attribute):
                    func_name = node.func.attr
                elif isinstance(node.func, ast.Name):
                    func_name = node.func.id
                if func_name == 'execute':
                    if len(node.args) > 0:
                        arg = node.args[0]
                        # If argument is a BinOp (string concatenation) or formatted string - flag it
                        if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Add):
                            line_no = node.lineno
                            self.issues.append({
                                'file': filepath,
                                'line': line_no,
                                'type': 'SQL Concatenation',
                                'message': "SQL query built by string concatenation. Use ORM libraries or parameterized queries."
                            })
                        elif hasattr(ast, 'JoinedStr') and isinstance(arg, ast.JoinedStr):
                            line_no = node.lineno
                            self.issues.append({
                                'file': filepath,
                                'line': line_no,
                                'type': 'SQL Concatenation',
                                'message': "SQL query built with f-string (formatted string). Use ORM libraries or parameterized queries."
                            })

    def detect_api_without_timeout_python(self, tree, source, filepath):
        """
        Detect API requests made without timeout parameter in the 'requests' library calls.
        Simplified: find requests.get/post and check if timeout specified.
        """
        # Regex pattern to find requests calls without timeout param
        pattern = re.compile(r'requests\.(get|post|put|delete|head|options)\s*\(([^)]*)\)', re.MULTILINE)
        matches = pattern.finditer(source)
        for m in matches:
            params = m.group(2)
            # If 'timeout' not in params, flag it
            if 'timeout' not in params:
                # Estimate line number from source index
                start_pos = m.start()
                line_no = source.count('\n', 0, start_pos) + 1
                self.issues.append({
                    'file': filepath,
                    'line': line_no,
                    'type': 'API Call Without Timeout',
                    'message': f"API request via requests.{m.group(1)}() missing timeout parameter. Set a timeout."
                })

    def detect_filesystem_access_python(self, tree, source, filepath):
        """
        Detect file system access such as open(), os.remove(), and check if user input may be used in file paths.
        For simplicity, flag all open calls and check if filename is a variable that might come from user input.
        Also check if there is sanitization (rudimentary).
        """
        user_input_vars = set()
        # Collect variables assigned from input() or from arguments named user input
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                if isinstance(node.value, ast.Call) and getattr(node.value.func, 'id', '') == 'input':
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            user_input_vars.add(target.id)
            if isinstance(node, ast.FunctionDef):
                # add arguments that might be user input by variable name heuristics
                for arg in node.args.args:
                    if 'user' in arg.arg or 'input' in arg.arg or 'filename' in arg.arg or 'path' in arg.arg:
                        user_input_vars.add(arg.arg)

        # Detect open() calls and if argument uses user input variable
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if (isinstance(node.func, ast.Name) and node.func.id == 'open') or \
                   (isinstance(node.func, ast.Attribute) and node.func.attr in ['open', 'remove', 'rename', 'unlink']):
                    if len(node.args) > 0:
                        arg0 = node.args[0]
                        suspicious = False
                        if isinstance(arg0, ast.Name) and arg0.id in user_input_vars:
                            suspicious = True
                        elif isinstance(arg0, ast.BinOp) and ('+' in source[arg0.lineno-1:arg0.lineno+10]):
                            suspicious = True
                        if suspicious:
                            lineno = node.lineno
                            self.issues.append({
                                'file': filepath,
                                'line': lineno,
                                'type': 'Unsafe File Path',
                                'message': "File path is built from user input without sanitization. Validate and sanitize file paths."
                            })

    def detect_dead_code_python(self, tree, filepath):
        """
        Detect unused functions and variables in Python file.
        This is a basic heuristic: collect function defs and usage counts.
        """
        func_defs = {}
        var_defs = {}
        func_calls = set()
        var_uses = set()

        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                func_defs[node.name] = node.lineno
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        var_defs[target.id] = node.lineno
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    func_calls.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    func_calls.add(node.func.attr)
            elif isinstance(node, ast.Name):
                var_uses.add(node.id)

        # Unused functions
        for func_name, lineno in func_defs.items():
            if func_name not in func_calls and not func_name.startswith('__'):
                self.issues.append({
                    'file': filepath,
                    'line': lineno,
                    'type': 'Unused Function',
                    'message': f"Function '{func_name}' defined but never used."
                })

        # Unused variables
        for var_name, lineno in var_defs.items():
            if var_name not in var_uses:
                self.issues.append({
                    'file': filepath,
                    'line': lineno,
                    'type': 'Unused Variable',
                    'message': f"Variable '{var_name}' defined but never used."
                })

    def scan_js_file(self, filepath):
        """
        Analyze JS file with regex heuristics to detect anti-patterns
        """
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                source = f.read()
        except Exception as e:
            self.issues.append({
                'file': filepath,
                'line': 0,
                'type': 'File Read Error',
                'message': str(e)
            })
            return

        lines = source.splitlines()

        # 1) Detect password variable assignments (e.g., var pass = "..."
        pass_pattern = re.compile(r'\b(var|let|const)\s+(pass|password|pwd|passwd)\s*=\s*["\'].*?["\']', re.IGNORECASE)
        for i, line in enumerate(lines, 1):
            if pass_pattern.search(line):
                self.issues.append({
                    'file': filepath,
                    'line': i,
                    'type': 'Plain Password Variable',
                    'message': "Password stored in plain variable. Use environment variables instead."
                })

        # 2) SQL built by string concatenation
        # Detect usage of + concatenation in variable assigned to SQL (simple heuristic)
        sql_pattern = re.compile(r'=\s*(["\'`].*?["\'`])\s*\+\s*', re.IGNORECASE)
        for i, line in enumerate(lines, 1):
            if sql_pattern.search(line):
                self.issues.append({
                    'file': filepath,
                    'line': i,
                    'type': 'SQL Concatenation',
                    'message': "SQL query built by string concatenation. Use ORM libraries or parameterized queries."
                })

        # 3) API requests without timeout (e.g., fetch(url) or axios without timeout)
        api_pattern = re.compile(r'\bfetch\s*\(\s*[^,]+?\)', re.IGNORECASE)
        for i, line in enumerate(lines, 1):
            if api_pattern.search(line):
                # check if options with timeout is given (try to find 'timeout' in nearby lines)
                context = ' '.join(lines[max(0, i-3):i+3]).lower()
                if 'timeout' not in context:
                    self.issues.append({
                        'file': filepath,
                        'line': i,
                        'type': 'API Call Without Timeout',
                        'message': "API request made without timeout. Set timeout to avoid hanging requests."
                    })

        # 4) Direct filesystem access (detect fs module usage unsanitized)
        fs_pattern = re.compile(r'\b(fs\.\w+)\s*\(', re.IGNORECASE)
        # track variables named like userInput
        user_input_vars = set()
        var_decl_pattern = re.compile(r'\b(var|let|const)\s+(\w+)\s*=\s*.*input.*;?', re.IGNORECASE)
        for i, line in enumerate(lines, 1):
            m = var_decl_pattern.search(line)
            if m:
                user_input_vars.add(m.group(2))
        for i, line in enumerate(lines, 1):
            m = fs_pattern.search(line)
            if m:
                # Check if user input variable used in path (simple heuristic: presence of userInput vars in line)
                if any(uvar in line for uvar in user_input_vars):
                    self.issues.append({
                        'file': filepath,
                        'line': i,
                        'type': 'Unsafe File Path',
                        'message': "File system access using user input without sanitization."
                    })

        # 5) Detect unused functions/variables in JS is complex; skip or do simple heuristics here

    def scan_env_file(self, filepath):
        """
        Scan .env file for passwords stored plainly.
        """
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                lines = f.readlines()
        except Exception as e:
            self.issues.append({
                'file': filepath,
                'line': 0,
                'type': 'File Read Error',
                'message': str(e)
            })
            return

        password_pattern = re.compile(r'(pass(word)?|pwd|passwd)\s*=\s*.+', re.IGNORECASE)
        for i, line in enumerate(lines, 1):
            if password_pattern.search(line):
                self.issues.append({
                    'file': filepath,
                    'line': i,
                    'type': 'Password in .env',
                    'message': "Potential password stored plainly in .env file."
                })

    def print_report(self):
        if not self.issues:
            print("No anti-patterns or security issues detected.")
            return

        print("\nAnti-Pattern and Security Issues Report:")
        print("="*40)
        for issue in self.issues:
            print(f"File: {issue['file']}")
            print(f"Line: {issue['line']}")
            print(f"Issue Type: {issue['type']}")
            print(f"Message: {issue['message']}")
            print("-"*40)

def scan_directory(directory):
    detector = AntiPatternDetector()
    detector.scan_directory(directory)

if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python antipattern_detector.py <directory_to_scan>")
        sys.exit(1)
    directory = sys.argv[1]
    scan_directory(directory)
