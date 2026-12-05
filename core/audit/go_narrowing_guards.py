"""Bound numeric range checks to the path reaching a Go conversion.

This only suppresses a lexical narrowing lead. It establishes neither a
target ABI nor safety: unavailable syntax and possible mutation earn no credit.
"""

import re

from .narrowing_guards import NarrowingGuardContext, _nodes, _unwrap

_MAX_SOURCE_BYTES = 65536
_MAX_NODES = 4096
_MAX_DEPTH = 64


class GoNarrowingGuardContext(NarrowingGuardContext):
    """One bounded parse, shared by all conversion sites in a source view."""

    def __init__(self, source):
        # Named source probes mask neighboring functions with whitespace while
        # preserving original line numbers. Do not spend the parser byte budget
        # on that inert padding or lose the original observation location.
        prefix = len(source) - len(source.lstrip(" \t\r\n"))
        self._line_bias = source.count("\n", 0, prefix)
        super().__init__(source.strip(" \t\r\n"), language="go")
        self._checked = False
        self._bounded_root = None
        self._condition_depth = 0

    def _load_root(self):
        if self._checked:
            return self._bounded_root
        self._checked = True
        if len(self.data) > _MAX_SOURCE_BYTES:
            return None
        root = super()._load_root()
        if root is None or root.has_error:
            return None
        for count, _ in enumerate(_nodes(root), 1):
            if count > _MAX_NODES:
                return None
        self._bounded_root = root
        return root

    def _constant(self, node, source_range):
        node = _unwrap(node)
        text = self._node_source(node)
        if not re.fullmatch(r"-?(?:0|[1-9][0-9]{0,19})", text):
            return None
        value = int(text)
        return value if source_range[0] <= value <= source_range[1] else None

    def _constrain(self, condition, truth, interval, variable, source_range):
        if self._condition_depth >= _MAX_DEPTH:
            return interval
        self._condition_depth += 1
        try:
            node = _unwrap(condition)
            if (node is not None and node.type == "unary_expression"
                    and self._node_source(node.child_by_field_name("operator")) == "!"):
                return self._constrain(node.child_by_field_name("operand"), not truth,
                                       interval, variable, source_range)
            return super()._constrain(condition, truth, interval, variable, source_range)
        finally:
            self._condition_depth -= 1

    def _effects(self, node, variable):
        if node is None:
            return False
        for item in _nodes(node):
            if item.type in {"call_expression", "func_literal"}:
                return True
            if item.type in {"short_var_declaration", "assignment_statement"}:
                left = item.child_by_field_name("left")
                if left is None:
                    return True
                for target in left.named_children:
                    if target.type != "identifier" or self._node_source(target) == variable:
                        return True
                continue
            # Unknown statement forms fail closed, including loops, jumps,
            # concurrency, channel sends, increments and future grammar forms.
            if item.type.endswith("_statement") and item.type not in {
                "if_statement", "expression_statement", "return_statement", "empty_statement",
            }:
                return True
            if (item.type == "unary_expression"
                    and self._node_source(item.child_by_field_name("operator")) == "<-"):
                return True
            if item.type in {"var_spec", "const_spec"}:
                if any(self._node_source(n) == variable
                       for n in item.children_by_field_name("name")):
                    return True
        return False

    @staticmethod
    def _statements(block):
        return [item for child in block.named_children
                for item in (child.named_children if child.type == "statement_list" else [child])
                if item.type != "comment"]

    @classmethod
    def _returns(cls, node):
        if node is None:
            return False
        if node.type == "return_statement":
            return True
        if node.type != "block":
            return False
        statements = cls._statements(node)
        return (bool(statements) and statements[-1].type == "return_statement"
                and all(item.type in {"expression_statement", "assignment_statement",
                                      "short_var_declaration", "empty_statement"}
                        for item in statements[:-1]))

    def _walk(self, block, target, interval, variable, source_range, depth=0):
        if depth >= _MAX_DEPTH:
            return None
        for child in self._statements(block):
            if child.start_byte <= target.start_byte < child.end_byte:
                if child == target:
                    return interval
                if child.type == "block":
                    return self._walk(child, target, interval, variable, source_range, depth + 1)
                if child.type == "if_statement":
                    condition = child.child_by_field_name("condition")
                    state = interval
                    if child.child_by_field_name("initializer") is not None or self._effects(condition, variable):
                        state = source_range
                    for field, truth in (("consequence", True), ("alternative", False)):
                        body = child.child_by_field_name(field)
                        if body is not None and body.start_byte <= target.start_byte < body.end_byte:
                            if state != source_range or not self._effects(condition, variable):
                                state = self._constrain(condition, truth, state, variable, source_range)
                            return self._walk(body, target, state, variable, source_range, depth + 1)
                return None
            if child.end_byte > target.start_byte:
                break
            if child.type == "if_statement":
                condition = child.child_by_field_name("condition")
                if child.child_by_field_name("initializer") is not None or self._effects(condition, variable):
                    interval = source_range
                    continue
                if (child.child_by_field_name("alternative") is None
                        and self._returns(child.child_by_field_name("consequence"))):
                    interval = self._constrain(condition, False, interval, variable, source_range)
                    continue
            if self._effects(child, variable):
                interval = source_range
        return None

    def _owns_storage(self, function, target, variable):
        declarations = []
        for node in _nodes(function):
            if node.type == "short_var_declaration":
                names = node.child_by_field_name("left")
                names = names.named_children if names is not None else ()
            elif node.type in {"var_spec", "parameter_declaration", "variadic_parameter_declaration"}:
                names = node.children_by_field_name("name")
            else:
                continue
            if any(name.type == "identifier" and self._node_source(name) == variable
                   for name in names):
                declarations.append(node)
        if len(declarations) != 1:
            return False
        declaration = declarations[0]
        if declaration.start_byte >= target.start_byte:
            return False
        scope = declaration.parent
        while scope is not None and scope.type not in {
            "block", "function_declaration", "method_declaration", "func_literal",
            "if_statement", "for_statement", "expression_switch_statement", "type_switch_statement",
        }:
            scope = scope.parent
        return scope is not None and scope.start_byte <= target.start_byte < scope.end_byte

    def protects(self, *, line, variable, destination_type, source_range, dest_range):
        root = self._load_root()
        if root is None:
            return False
        matches = []
        for node in _nodes(root):
            if node.type != "call_expression" or node.start_point[0] + self._line_bias != line:
                continue
            function, arguments = node.child_by_field_name("function"), node.child_by_field_name("arguments")
            if (self._node_source(function) == destination_type and arguments is not None
                    and len(arguments.named_children) == 1
                    and arguments.named_children[0].type == "identifier"
                    and self._node_source(arguments.named_children[0]) == variable):
                matches.append(node)
        if len(matches) != 1:
            return False
        call = matches[0]
        values = call.parent
        target = values.parent if values is not None and values.type == "expression_list" else None
        if (target is None or target.type not in {"short_var_declaration", "assignment_statement"}
                or target.child_by_field_name("right") != values or len(values.named_children) != 1):
            return False
        function = target.parent
        while function is not None and function.type not in {"function_declaration", "method_declaration", "func_literal"}:
            function = function.parent
        if function is None:
            return False
        if not self._owns_storage(function, target, variable):
            return False
        for item in _nodes(function):
            if item.type in {"go_statement", "defer_statement"}:
                return False
            if item.type == "func_literal" and item != function:
                if any(n.type == "identifier" and self._node_source(n) == variable
                       for n in _nodes(item)):
                    return False
            if (item.type == "unary_expression"
                    and self._node_source(item.child_by_field_name("operator")) == "&"
                    and self._node_source(_unwrap(item.child_by_field_name("operand"))) == variable):
                return False
        body = function.child_by_field_name("body")
        interval = self._walk(body, target, source_range, variable, source_range) if body is not None else None
        return (interval is not None and interval[0] <= interval[1]
                and dest_range[0] <= interval[0] and interval[1] <= dest_range[1])

    def _return_root(self):
        """The new discovery path also bounds structural nesting."""
        root = self._load_root()
        if root is None:
            return None
        stack = [(root, 0)]
        while stack:
            node, depth = stack.pop()
            if depth >= _MAX_DEPTH:
                return None
            stack.extend((child, depth + 1) for child in node.named_children)
        return root

    def _binding_names(self, node):
        if node.type in {"short_var_declaration", "range_clause"}:
            left = node.child_by_field_name("left")
            return left.named_children if left is not None else ()
        if node.type in {
            "var_spec", "const_spec", "parameter_declaration",
            "variadic_parameter_declaration", "type_parameter_declaration",
            "type_spec", "type_alias", "function_declaration",
        }:
            return node.children_by_field_name("name")
        return ()

    def _private_return_storage(self, function, variable):
        # Inspect the unmasked function, including closures after the return.
        for item in _nodes(function):
            if item.type in {"go_statement", "defer_statement"}:
                return False
            if item.type == "func_literal":
                if any(n.type == "identifier" and self._node_source(n) == variable
                       for n in _nodes(item)):
                    return False
            if (item.type == "unary_expression"
                    and self._node_source(item.child_by_field_name("operator")) == "&"
                    and self._node_source(_unwrap(item.child_by_field_name("operand"))) == variable):
                return False
        return True

    def _return_provenance(self, block, target, origin, variable, seen=False):
        """Follow only supported paths; effects invalidate the Atoi identity."""
        for statement in self._statements(block):
            if statement == origin:
                seen = True
                continue
            if statement == target:
                return seen
            if statement.start_byte <= target.start_byte < statement.end_byte:
                if not seen:
                    return False
                if statement.type == "block":
                    return self._return_provenance(statement, target, origin, variable, seen)
                if statement.type == "if_statement":
                    condition = statement.child_by_field_name("condition")
                    if (statement.child_by_field_name("initializer") is not None
                            or self._effects(condition, variable)):
                        return False
                    for field in ("consequence", "alternative"):
                        body = statement.child_by_field_name(field)
                        if body is not None and body.start_byte <= target.start_byte < body.end_byte:
                            return self._return_provenance(body, target, origin, variable, seen)
                return False
            if statement.start_byte >= target.start_byte:
                break
            if statement.type == "if_statement":
                condition = statement.child_by_field_name("condition")
                if (statement.child_by_field_name("initializer") is not None
                        or statement.child_by_field_name("alternative") is not None
                        or self._effects(condition, variable)):
                    return False
                # Effects confined to a proven exiting arm cannot change the
                # value reaching this later return on the fallthrough path.
                if self._returns(statement.child_by_field_name("consequence")):
                    continue
            if statement.type == "return_statement" or self._effects(statement, variable):
                return False
        return False

    def atoi_returns(self, function_name, widths):
        """Yield only direct returned casts with a stable imported Atoi origin.

        This is syntax-bound diagnostic discovery, not Go type checking or
        evidence of target width, library availability or safety.
        """
        root = self._return_root()
        if root is None:
            return
        imports = [node for node in _nodes(root) if node.type == "import_spec"]
        strconv = [node for node in imports
                   if self._node_source(node.child_by_field_name("path")) == '"strconv"']
        if (len(imports) != 1 or len(strconv) != 1
                or strconv[0].child_by_field_name("name") is not None):
            return
        # Any competing import name is ambiguous; no alias resolution here.
        if any(self._node_source(node.child_by_field_name("name")) == "strconv"
               for node in imports):
            return
        declarations = [name for node in _nodes(root) for name in self._binding_names(node)]
        declared = [self._node_source(name) for name in declarations]
        if "strconv" in declared:
            return
        selected = None
        if function_name is not None:
            from .probe_function_scope import select_function

            scope = select_function(root, self.data, function_name, "go")
            if scope.status != "selected":
                return
            selected = (scope.start, scope.end)
        functions = [node for node in root.named_children
                     if node.type in {"function_declaration", "method_declaration"}
                     and (selected is None or (node.start_byte, node.end_byte) == selected)]
        for function in functions:
            body = function.child_by_field_name("body")
            if body is None:
                continue
            # Only a top-level short declaration can establish dominance.
            origins = {}
            for statement in self._statements(body):
                if statement.type != "short_var_declaration":
                    continue
                left, right = statement.child_by_field_name("left"), statement.child_by_field_name("right")
                if (left is None or right is None or len(left.named_children) != 2
                        or len(right.named_children) != 1
                        or any(n.type != "identifier" for n in left.named_children)):
                    continue
                call = right.named_children[0]
                callee, args = call.child_by_field_name("function"), call.child_by_field_name("arguments")
                if (call.type != "call_expression" or callee is None
                        or callee.type != "selector_expression" or args is None
                        or len(args.named_children) != 1
                        or self._node_source(callee.child_by_field_name("operand")) != "strconv"
                        or self._node_source(callee.child_by_field_name("field")) != "Atoi"):
                    continue
                variable = self._node_source(left.named_children[0])
                if variable != "_" and declared.count(variable) == 1:
                    origins[variable] = statement
            stack = [body]
            while stack:
                target = stack.pop()
                if target.type == "func_literal":
                    continue
                stack.extend(reversed(target.named_children))
                if target.type != "return_statement" or len(target.named_children) != 1:
                    continue
                values = target.named_children[0]
                if values.type != "expression_list" or len(values.named_children) != 1:
                    continue
                call = values.named_children[0]
                callee, args = call.child_by_field_name("function"), call.child_by_field_name("arguments")
                if (call.type != "call_expression" or callee is None or callee.type != "identifier"
                        or args is None or len(args.named_children) != 1
                        or args.named_children[0].type != "identifier"):
                    continue
                destination = self._node_source(callee)
                variable = self._node_source(args.named_children[0])
                width = widths.get(destination, 64)
                origin = origins.get(variable)
                if (width >= 64 or destination in declared or origin is None
                        or not self._owns_storage(function, target, variable)
                        or not self._private_return_storage(function, variable)
                        or not self._return_provenance(body, target, origin, variable)):
                    continue
                source_range = (-(1 << 63), (1 << 63) - 1)
                unsigned = destination.startswith("uint") or destination == "byte"
                dest_range = ((0, (1 << width) - 1) if unsigned
                              else (-(1 << (width - 1)), (1 << (width - 1)) - 1))
                interval = self._walk(body, target, source_range, variable, source_range)
                protected = (interval is not None and interval[0] <= interval[1]
                             and dest_range[0] <= interval[0] and interval[1] <= dest_range[1])
                if not protected:
                    yield variable, destination, width, call.start_point[0] + self._line_bias + 1
