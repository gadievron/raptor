"""Bounded QUALITY integer and fixed-array source review obligations.

These are leads, never findings or proof receipts. The source-bound oracle
must still establish defined-prefix satisfiability and replay its witness.
Enumeration neither executes target code nor asks the solver/model provider.
"""

from hashlib import sha256
import operator
from pathlib import PurePosixPath

from .arithmetic_operation import _select_arithmetic_site, _select_comparison_site, _unwrap
from .arithmetic_types import common_integer_type, integer_type, model_for_integer_terms
from .condition_extraction import _get_parser
from .integer_abi import integer_abi_record
from .integer_comparison_types import comparison_frame, converted_interval
from .integer_literals import integer_literal_value, source_integer_atom

SEED_SOURCE = "source_arithmetic"
MAX_SEEDS_PER_GAP = 4
MAX_SEEDS_PER_RUN = 40
_MAX_NODES = 2048
_MAX_SOURCE_CHARS = 65536
_MAX_CANDIDATES = 16
_COMPARISONS = {"<": operator.lt, "<=": operator.le, ">": operator.gt, ">=": operator.ge,
                "==": operator.eq, "!=": operator.ne}

# Extensions eligible for arithmetic seeding. Deliberately narrow:
# the seeds carry an integer-ABI claim, which is C-family-specific,
# and only implementation-file suffixes are seeded today. Widening
# (headers, more languages) changes which gaps get seeded — an
# adjudication, not a drift fix (test_language_map_alignment pins it).
_EXT_LANG = {".c": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp"}


def _range_constant(atoms, op, types, abi, frame, *, bounds=None):
    """A cheap candidate filter, never an oracle receipt or intent claim."""
    if atoms[0] == atoms[1]:
        return _COMPARISONS[op](0, 0)
    ranges = []
    declared = dict(types)
    for atom in atoms:
        value = integer_literal_value(atom)
        if value is not None:
            ranges.append((value, value))
            continue
        kind = integer_type(declared.get(atom), abi)
        if kind is None:
            return None
        ranges.append((-(1 << (kind.width - 1)) if kind.signed else 0,
                       (1 << (kind.width - (1 if kind.signed else 0))) - 1))
    if bounds is not None:
        ranges = [bounds.get(atom, interval) for atom, interval in zip(atoms, ranges)]
    ranges = [converted_interval(low, high, frame) for low, high in ranges]
    if any(bounds is None for bounds in ranges):
        return None
    (al, ah), (bl, bh) = ranges
    if op in {">", ">="}:
        al, ah, bl, bh = bl, bh, al, ah
        op = "<" if op == ">" else "<="
    if op == "<":
        return True if ah < bl else False if al >= bh else None
    if op == "<=":
        return True if ah <= bl else False if al > bh else None
    if ah < bl or bh < al:
        return op == "!="
    if al == ah == bl == bh:
        return op == "=="
    return None


def _guard_range_constant(target, data, atoms, op, types, abi, frame):
    """A syntactic candidate range, never a reaching-path or SSA proof.

    Consume only simple parameter comparisons controlling a branch, or a
    preceding direct early return. The native oracle must
    independently admit every prefix, input identity and reaching predicate.
    """
    declared = dict(types)
    bounds = {}
    for atom in atoms:
        kind = integer_type(declared.get(atom), abi)
        if kind is not None:
            bounds[atom] = (-(1 << (kind.width - 1)) if kind.signed else 0,
                            (1 << (kind.width - (1 if kind.signed else 0))) - 1)
    if not bounds:
        return None

    def contains(node):
        return node is not None and node.start_byte <= target.start_byte < node.end_byte

    def text(node):
        return data[node.start_byte:node.end_byte].decode() if node is not None else ''

    facts, current, work = [], target.parent, 0
    while current is not None and current.type != 'function_definition':
        work += 1
        if work > 64:
            return None
        if current.type == 'if_statement':
            yes, no = (current.child_by_field_name(field) for field in ('consequence', 'alternative'))
            if contains(yes) or contains(no):
                facts.append((current.child_by_field_name('condition'), contains(yes)))
        if current.type == 'compound_statement':
            for child in current.named_children:
                if child.end_byte > target.start_byte:
                    break
                if (child.type == 'if_statement' and child.child_by_field_name('alternative') is None
                        and child.child_by_field_name('consequence') is not None
                        and child.child_by_field_name('consequence').type == 'return_statement'):
                    facts.append((child.child_by_field_name('condition'), False))
        if len(facts) > 8:
            return None
        current = current.parent
    used = False
    # A directly repeated operand pair shares the target's comparison
    # conversions. Track possible orderings without evaluating target code
    # or granting reaching-path credit to the syntactic guard.
    orderings = {-1, 0, 1}
    relation_used = False
    relation_truth = {'<': {-1}, '<=': {-1, 0}, '>': {1}, '>=': {0, 1},
                      '==': {0}, '!=': {-1, 1}}
    inverse = {'<': '>=', '<=': '>', '>': '<=', '>=': '<', '==': '!=', '!=': '=='}
    reverse = {'<': '>', '<=': '>=', '>': '<', '>=': '<=', '==': '==', '!=': '!='}
    for node, truth in facts:
        node = _unwrap(node)
        if node is not None and node.type == 'condition_clause':
            node = _unwrap(node.child_by_field_name('value'))
        for _ in range(8):
            if node is None or node.type != 'unary_expression' or text(node.child_by_field_name('operator')) != '!':
                break
            truth, node = not truth, _unwrap(node.child_by_field_name('argument'))
        if node is None or node.type != 'binary_expression':
            continue
        guard_op = text(node.child_by_field_name('operator'))
        if guard_op not in inverse:
            continue
        left, right = (_unwrap(node.child_by_field_name(field)) for field in ('left', 'right'))
        if left is None or right is None:
            continue
        if (left.type == right.type == 'identifier'
                and atoms[0] != atoms[1] and all(atom in bounds for atom in atoms)):
            pair = (text(left), text(right))
            if pair == atoms or pair == atoms[::-1]:
                normalized = guard_op if pair == atoms else reverse[guard_op]
                normalized = normalized if truth else inverse[normalized]
                orderings &= relation_truth[normalized]
                if not orderings:
                    return None  # contradictory controlling relations give no lead
                relation_used = True
                continue
        if left.type == 'identifier' and text(left) in bounds:
            variable, literal = text(left), source_integer_atom(right, data)
        elif right.type == 'identifier' and text(right) in bounds:
            variable, literal, guard_op = text(right), source_integer_atom(left, data), reverse[guard_op]
        else:
            continue
        value = integer_literal_value(literal)
        if value is None or common_integer_type([variable, literal], types, abi) is None:
            continue  # no guessed literal width or modular sign-change refinement
        guard_op = guard_op if truth else inverse[guard_op]
        low, high = bounds[variable]
        if guard_op == '<':
            high = min(high, value - 1)
        elif guard_op == '<=':
            high = min(high, value)
        elif guard_op == '>':
            low = max(low, value + 1)
        elif guard_op == '>=':
            low = max(low, value)
        elif guard_op == '==':
            low, high = max(low, value), min(high, value)
        else:
            continue
        if low > high:
            return None  # no vacuous constant lead from an empty candidate range
        bounds[variable], used = (low, high), True
    ranged = _range_constant(atoms, op, types, abi, frame, bounds=bounds) if used else None
    if ranged is not None:
        return ranged
    if relation_used:
        outcomes = {ordering in relation_truth[op] for ordering in orderings}
        if len(outcomes) == 1:
            return outcomes.pop()
    return None


def _range_can_wrap(atoms, op, types, abi, frame):
    """A pure storage-range candidate filter for value-preserving frames."""
    if op == "-" and atoms[0] == atoms[1]:
        return False
    ranges = []
    declared = dict(types)
    for atom in atoms:
        value = integer_literal_value(atom)
        if value is not None:
            ranges.append((value, value))
            continue
        kind = integer_type(declared.get(atom), abi)
        if kind is None:
            return False
        ranges.append((-(1 << (kind.width - 1)) if kind.signed else 0,
                       (1 << (kind.width - (1 if kind.signed else 0))) - 1))
    (al, ah), (bl, bh) = ranges
    if op == "+":
        low, high = al + bl, ah + bh
    elif op == "-":
        low, high = al - bh, ah - bl
    else:
        corners = [a * b for a in (al, ah) for b in (bl, bh)]
        low, high = min(corners), max(corners)
    minimum = -(1 << (frame.width - 1)) if frame.signed else 0
    maximum = (1 << (frame.width - (1 if frame.signed else 0))) - 1
    return low < minimum or high > maximum


def _walk_subscripts(root):
    pending = [root]
    while pending:
        node = pending.pop()
        if node.type == 'subscript_expression':
            yield node
        pending.extend(reversed(node.named_children))


def _operations(source, language, abi):
    parser = _get_parser(language)
    if parser is None:
        return []
    data = source.encode("utf-8")
    root = parser.parse(data).root_node
    if root.has_error:
        return []

    def atom(node):
        node = _unwrap(node)
        if node is not None and node.type == "identifier":
            return data[node.start_byte:node.end_byte].decode("utf-8")
        return source_integer_atom(node, data)

    pending, candidates, comparisons, accesses, wraps, visited = [root], [], [], [], [], 0
    while pending:
        node = pending.pop()
        visited += 1
        if visited > _MAX_NODES:
            return []
        if node.type == "subscript_expression" and len(accesses) < _MAX_CANDIDATES:
            array = _unwrap(node.child_by_field_name("argument"))
            index = _unwrap(node.child_by_field_name("index"))
            if language == "cpp":
                indices = node.child_by_field_name("indices")
                index = _unwrap(indices.named_children[0]) if indices is not None and len(indices.named_children) == 1 else None
            if array is not None and index is not None and array.type == index.type == "identifier":
                accesses.append((node, data[array.start_byte:array.end_byte].decode(),
                                 data[index.start_byte:index.end_byte].decode()))
        if node.type == "binary_expression":
            op_node = node.child_by_field_name("operator")
            op = data[op_node.start_byte:op_node.end_byte].decode() if op_node else ""
            if op in {"/", "%", "<<", ">>", "+", "-", "*"} or op in _COMPARISONS:
                atoms = tuple(atom(node.child_by_field_name(side))
                              for side in ("left", "right"))
                if None not in atoms:
                    if op in _COMPARISONS:
                        if len(comparisons) < _MAX_CANDIDATES:
                            comparisons.append((op, atoms))
                    elif op in {"+", "-", "*"}:
                        if len(wraps) < _MAX_CANDIDATES:
                            wraps.append((op, atoms))
                    else:
                        candidates.append((op, atoms))
                        if len(candidates) > _MAX_CANDIDATES:
                            return []
        pending.extend(reversed(node.named_children))
    result, deferred_wraps, deferred_guards = [], [], []
    # Preserve the arithmetic intake and prompt budget even when a function
    # has many ordinary comparisons. New hints cannot evict old candidates.
    for op, atoms in dict.fromkeys(candidates + comparisons + wraps):
        select = _select_comparison_site if op in _COMPARISONS else _select_arithmetic_site
        status, selected_data, _, target = select(source, atoms, op, language=language)
        if status != "bound":
            continue
        # Per-operand typing preserves shifts' independent promotions and
        # excludes C++ overloaded operators. This is not a reaching proof.
        operand_types, operand_kinds = {}, []
        for atom in atoms:
            if integer_literal_value(atom) is not None:
                kind = common_integer_type([atom], (), abi)
            else:
                model = model_for_integer_terms(target, selected_data, [atom], (), abi, language=language)
                operand_types.update(model.types)
                kind = integer_type(operand_types.get(atom), abi) if model.status == "bound" else None
            if kind is None:
                break
            operand_kinds.append(kind)
        if len(operand_kinds) != 2:
            continue
        guard_implied = False
        kinds = [("invalid-shift-count", "Potential invalid shift count")]
        if op in _COMPARISONS:
            if not operand_types:
                continue  # retain the oracle's entry-parameter fragment
            frame = comparison_frame(*operand_kinds)
            truth = _range_constant(atoms, op, operand_types, abi, frame)
            if truth is None:
                truth = _guard_range_constant(target, selected_data, atoms, op, operand_types, abi, frame)
                if truth is None:
                    continue
                guard_implied = True
            truth_text = "true" if truth else "false"
            kinds = [(f"constant-comparison-{truth_text}", f"Comparison is always {truth_text}")]
        elif op in {"+", "-", "*"}:
            model = model_for_integer_terms(target, selected_data, atoms, (), abi, language=language)
            frame = common_integer_type(atoms, model.types, abi)
            if (model.status != "bound" or frame is None
                    or not _range_can_wrap(atoms, op, model.types, abi, frame)):
                continue
            kinds = [("integer-wrap", "Potential integer overflow")]
        elif op in {"/", "%"}:
            model = model_for_integer_terms(target, selected_data, atoms, (), abi, language=language)
            frame = common_integer_type(atoms, model.types, abi)
            if model.status != "bound" or frame is None:
                continue
            divisor = integer_literal_value(atoms[1])
            kinds = [("zero-divisor", "Potential zero divisor")] if divisor is None or divisor == 0 else []
            if frame.signed:
                minimum = -(1 << (frame.width - 1))
                numerator = integer_literal_value(atoms[0])
                if numerator is None:
                    kind = operand_kinds[0]
                    low = -(1 << (kind.width - 1)) if kind.signed else 0
                    high = (1 << (kind.width - (1 if kind.signed else 0))) - 1
                    can_reach_minimum = low <= minimum <= high
                else:
                    can_reach_minimum = numerator == minimum
                # Admitted promotions preserve values. Unsigned storage
                # cannot supply -1 even when promoted to a signed int.
                can_reach_minus_one = operand_kinds[1].signed if divisor is None else divisor == -1
                if can_reach_minimum and can_reach_minus_one:
                    kinds.append(("signed-division-overflow", "Potential division overflow"))
        negated_site = None
        if op in _COMPARISONS:
            from .integer_negated_condition import negated_comparison_site
            negated_site = negated_comparison_site(target, selected_data, language=language, integer_abi=abi)
        for claim_kind, subject in kinds:
            site, site_op = target, op
            expression = f"{atoms[0]} {op} {atoms[1]}"
            if negated_site is not None:
                direction = 'false' if truth else 'true'
                subject, claim_kind = 'Condition is always ' + direction, 'constant-condition-' + direction
                expression = '!(' + expression + ')'
                site, site_op = negated_site, '!'
            mechanism = f"{subject} in `{expression}`."
            if len(mechanism) <= 300:
                destination = deferred_guards if guard_implied else deferred_wraps if op in {"+", "-", "*"} else result
                extra = {"binding_status": "candidate", "candidate_basis": "controlling-comparison-range"} if guard_implied else {}
                if negated_site is not None:
                    extra = {**extra, "binding_status": "candidate",
                             "candidate_basis": "negated-controlling-comparison-range" if guard_implied else "negated-type-comparison-range"}
                destination.append((site, site_op, atoms, claim_kind, mechanism, extra))
    for target, array, index in accesses:
        from .array_bounds import array_access_candidate
        mechanism = f"Potential out-of-bounds read at `{array}[{index}]`."
        if len(mechanism) > 300:
            continue
        access = array_access_candidate(source, mechanism, language=language, integer_abi=abi)
        if access.status == "candidate":
            result.append((target, "[]", (array, index), "fixed-array-read", mechanism,
                           {"object_extent": access.extent, "access_kind": "read", "binding_status": "candidate"}))
    # Existing source leads retain their ordering and finite prompt budget.
    result.extend(deferred_wraps)
    from .integer_conversion import conversion_candidates
    for conversion in conversion_candidates(source, language=language, integer_abi=abi):
        incoming, destination = conversion["incoming"], conversion["destination"]
        mechanism = f"Potential non-representable unsigned conversion in `{destination} = {incoming}`."
        if len(mechanism) <= 300:
            result.append((conversion["target"], "=", (destination, incoming), "unsigned-conversion-loss", mechanism,
                           {"binding_status": "candidate", "source_type": conversion["source_type"],
                            "destination_type": conversion["destination_type"]}))
    # Affine array leads follow all previous candidate classes. The full
    # binder still owns prefix definedness, source identity and typed replay.
    from .array_index import source_index
    from .array_bounds import array_access_candidate
    affine_candidates, remainder_candidates, mask_candidates = [], [], []
    for target in list(_walk_subscripts(root))[:16]:
        array = _unwrap(target.child_by_field_name('argument'))
        index = target.child_by_field_name('index')
        if language == 'cpp':
            indices = target.child_by_field_name('indices')
            index = indices.named_children[0] if indices is not None and len(indices.named_children) == 1 else None
        shape = source_index(index, data)
        if array is None or array.type != 'identifier' or shape is None or not shape[1]:
            continue
        name = data[array.start_byte:array.end_byte].decode()
        parameter, operation, offset = shape
        mechanism = f"Potential out-of-bounds read at `{name}[{parameter}{operation}{offset}]`."
        if len(mechanism) > 300:
            continue
        access = array_access_candidate(source, mechanism, language=language, integer_abi=abi)
        if access.status == 'candidate':
            if operation == '%':
                storage = integer_type(dict(access.types).get(parameter), abi)
                if storage is None or not ((storage.signed and offset > 1) or offset > access.extent):
                    continue  # modulo need not admit a negative or oversized index
            if operation == '&':
                storage = integer_type(dict(access.types).get(parameter), abi)
                if storage is None:
                    continue
                # Negative signed inputs may sign-extend every promoted bit.
                # Unsigned narrow inputs have zero high bits after promotion.
                maximum = offset if storage.signed else offset & ((1 << storage.width) - 1)
                if maximum < access.extent:
                    continue
            selected = (mask_candidates if operation == '&' else
                        remainder_candidates if operation == '%' else affine_candidates)
            selected.append((target, '[]', (name, parameter), 'fixed-array-read', mechanism,
                             {'binding_status': 'candidate', 'object_extent': access.extent,
                              'access_kind': 'read', 'index_operator': operation, 'index_offset': offset}))
    from .integer_mask_comparison import mask_comparison_candidates
    for target, name, mask, value, op in mask_comparison_candidates(source, language=language, integer_abi=abi):
        truth = op == '!='
        mechanism = f"Comparison is always {'true' if truth else 'false'} in `({name} & {mask}) {op} {value}`."
        if len(mechanism) <= 300:
            deferred_guards.append((target, op, (name, str(value)),
                                    f"constant-comparison-{'true' if truth else 'false'}", mechanism,
                                    {"binding_status": "candidate", "candidate_basis": "masked-out-bits"}))
    from .integer_affine_division import affine_division_candidates
    affine_divisions = []
    for target, numerator, count, operation, offset, op, kind in affine_division_candidates(source, language=language, integer_abi=abi):
        subject = 'zero divisor' if kind == 'zero-divisor' else 'division overflow'
        mechanism = f"Potential {subject} in `{numerator} {op} ({count}{operation}{offset})`."
        if len(mechanism) <= 300:
            affine_divisions.append((target, op, (numerator, count), kind, mechanism,
                                     {'binding_status': 'candidate', 'candidate_basis': 'affine-divisor'}))
    from .integer_negation import negation_candidates
    negations = [(target, '-', (name,), 'signed-negation-overflow',
                  f"Potential signed negation overflow in `-{name}`.", {'binding_status': 'candidate'})
                 for target, name in negation_candidates(source, language=language, integer_abi=abi)]
    from .integer_update import update_candidates
    updates = [(target, op, (name,), 'signed-update-overflow',
                f"Potential signed {'increment' if op == '++' else 'decrement'} overflow in `{op + name if prefix else name + op}`.",
                {'binding_status': 'candidate'})
               for target, name, op, prefix in update_candidates(source, language=language, integer_abi=abi)]
    from .integer_update import compound_update_candidates
    compound_candidates = []
    for target, lhs, op, rhs, types, frame in compound_update_candidates(source, language=language, integer_abi=abi):
        if not _range_can_wrap((lhs, rhs), op[0], types, abi, frame):
            continue
        mechanism = f"Potential signed compound overflow in `{lhs} {op} {rhs}`."
        if len(mechanism) <= 300:
            compound_candidates.append((target, op, (lhs, rhs), 'signed-compound-overflow', mechanism,
                                        {'binding_status': 'candidate'}))
    from .integer_condition import condition_candidates
    conditions = []
    for target, name, left, op, right in condition_candidates(source, language=language, integer_abi=abi):
        mechanism = f"Condition is always false in `{name} & {left} {op} {right}`."
        if len(mechanism) <= 300:
            conditions.append((target, '&', (name, left, right), 'constant-condition-false', mechanism,
                               {'binding_status': 'candidate', 'candidate_basis': 'actual-bitwise-condition'}))
    from .integer_conjunction import conjunction_candidates
    conjunctions = []
    for target, leaves in conjunction_candidates(source, language=language, integer_abi=abi):
        expression = ' && '.join(' '.join(leaf) for leaf in leaves)
        mechanism = f"Condition is always false in `{expression}`."
        if len(mechanism) <= 300:
            conjunctions.append((target, '&&', tuple(atom for leaf in leaves for atom in (leaf[0], leaf[2])),
                                 'constant-condition-false', mechanism,
                                 {'binding_status': 'candidate', 'candidate_basis': 'disjoint-comparison-relations'}))
    from .integer_conjunction import disjunction_candidates
    disjunctions = []
    for target, leaves in disjunction_candidates(source, language=language, integer_abi=abi):
        expression = ' || '.join(' '.join(leaf) for leaf in leaves)
        mechanism = f"Condition is always true in `{expression}`."
        if len(mechanism) <= 300:
            disjunctions.append((target, '||', tuple(atom for leaf in leaves for atom in (leaf[0], leaf[2])),
                                 'constant-condition-true', mechanism,
                                 {'binding_status': 'candidate', 'candidate_basis': 'exhaustive-comparison-alternatives'}))
    from .integer_conjunction import range_condition_candidates
    range_conditions = []
    for target, op, leaves, truth in range_condition_candidates(source, language=language, integer_abi=abi):
        expression = (' ' + op + ' ').join(' '.join(leaf) for leaf in leaves)
        direction = 'true' if truth else 'false'
        mechanism = f"Condition is always {direction} in `{expression}`."
        if len(mechanism) <= 300:
            range_conditions.append((target, op, tuple(atom for leaf in leaves for atom in (leaf[0], leaf[2])),
                                     'constant-condition-' + direction, mechanism,
                                     {'binding_status': 'candidate', 'candidate_basis': 'literal-comparison-ranges'}))
    from .integer_chain_condition import chain_condition_candidates
    chains = []
    for target, shape, truth in chain_condition_candidates(source, language=language, integer_abi=abi):
        literal, inner_op, name, outer_op, outer_literal = shape
        expression = f'({literal} {inner_op} {name}) {outer_op} {outer_literal}'
        direction = 'true' if truth else 'false'
        mechanism = f"Condition is always {direction} in `{expression}`."
        if len(mechanism) <= 300:
            chains.append((target, outer_op, (literal, name, outer_literal), 'constant-condition-' + direction,
                           mechanism, {'binding_status': 'candidate', 'candidate_basis': 'promoted-comparison-result'}))
    from .unsigned_update import unsigned_update_candidates
    unsigned_updates = [(target, op, (name,), 'unsigned-update-wrap',
                         f"Potential unsigned {'increment' if op == '++' else 'decrement'} wrap in `{op + name if prefix else name + op}`.",
                         {'binding_status': 'candidate'})
                        for target, name, op, prefix in unsigned_update_candidates(source, language=language, integer_abi=abi)]
    writes = []
    for target, array, index in accesses:
        from .array_bounds import array_access_candidate
        mechanism = f"Potential out-of-bounds write at `{array}[{index}]`."
        if len(mechanism) > 300:
            continue
        access = array_access_candidate(source, mechanism, language=language, integer_abi=abi, access_kind="write")
        if access.status == "candidate":
            writes.append((target, "[]", (array, index), "fixed-array-write", mechanism,
                           {"object_extent": access.extent, "access_kind": "write", "binding_status": "candidate"}))
    from .integer_grouping import grouping_candidates
    grouping = []
    for target, name, left, op, right in grouping_candidates(source, language=language, integer_abi=abi):
        expression = data[target.start_byte:target.end_byte].decode()
        mechanism = f"Condition grouping changes truth in `{expression}`."
        if len(mechanism) <= 300:
            grouping.append((target, '&', (name, left, right), 'grouping-truth-difference', mechanism,
                             {'binding_status': 'candidate', 'candidate_basis': 'alternative-mask-grouping'}))
    return result + deferred_guards + affine_candidates + affine_divisions + negations + updates + remainder_candidates + mask_candidates + compound_candidates + conditions + conjunctions + disjunctions + range_conditions + chains + unsigned_updates + writes + grouping


def seed_arithmetic_hypotheses(gaps, source_texts, *, mode, integer_abi=None):
    """Attach bounded source-identity-bearing leads to live QUALITY gaps."""
    abi = integer_abi_record(integer_abi)
    if mode != "quality" or abi is None:
        return 0
    seeded = 0
    # Reserve all existing rows before discovery, including later gaps.
    # Re-entry may prepend newly inventoried gaps ahead of populated ones.
    total = sum(1 for gap in gaps
                for h in (gap.get("injected_hypotheses") or [])
                if isinstance(h, dict) and h.get("source") == SEED_SOURCE)
    file_lines = {}
    for gap in gaps:
        if gap.get("dead"):
            continue
        file = gap.get("file")
        if not isinstance(file, str):
            continue
        language = _EXT_LANG.get(PurePosixPath(file).suffix.lower())
        text = source_texts.get(file)
        lo, hi = gap.get("line_start"), gap.get("line_end")
        if (language is None or not isinstance(text, str)
                or type(lo) is not int or type(hi) is not int or lo < 1 or hi < lo):
            continue
        # Check bounds before materialising a possibly huge slice.
        if hi - lo > _MAX_SOURCE_CHARS:
            continue
        if file not in file_lines:
            file_lines[file] = text.splitlines()
        lines = file_lines[file]
        if hi > len(lines):
            continue
        source = "\n".join(lines[lo - 1:hi])
        if len(source) > _MAX_SOURCE_CHARS:
            continue
        digest = sha256(source.encode()).hexdigest()
        existing = gap.get("injected_hypotheses", [])
        if not isinstance(existing, list):
            continue
        # Re-entrant prep must not retain a lead from a different slice or
        # target layout. Other seed producers keep ownership of their rows.
        stale = [h for h in existing if isinstance(h, dict) and h.get("source") == SEED_SOURCE
                 and (not isinstance(h.get("arithmetic_site"), dict)
                      or h["arithmetic_site"].get("source_sha256") != digest
                      or h["arithmetic_site"].get("integer_abi") != abi
                      or h["arithmetic_site"].get("file") != file
                      or h["arithmetic_site"].get("function") != gap.get("name", "")
                      or h["arithmetic_site"].get("function_line_start") != lo
                      or h["arithmetic_site"].get("function_line_end") != hi)]
        if stale:
            existing[:] = [h for h in existing if not any(h is old for old in stale)]
            total -= len(stale)
        own = [h for h in existing if isinstance(h, dict) and h.get("source") == SEED_SOURCE]
        if total >= MAX_SEEDS_PER_RUN or len(own) >= MAX_SEEDS_PER_GAP:
            continue
        for target, op, atoms, claim_kind, mechanism, extra in _operations(source, language, integer_abi):
            site = {
                "file": file, "function": gap.get("name", ""),
                "function_line_start": lo, "function_line_end": hi,
                "source_sha256": digest, "line": lo + target.start_point[0],
                "column": target.start_point[1] + 1,
                "byte_start": target.start_byte, "byte_end": target.end_byte,
                "operator": op, "operands": list(atoms), "claim_kind": claim_kind,
                "integer_abi": abi,
                **extra,
            }
            if any(h.get("arithmetic_site") == site for h in own):
                continue
            if len(own) >= MAX_SEEDS_PER_GAP or total >= MAX_SEEDS_PER_RUN:
                break
            seed = {"mechanism": mechanism, "confidence": "low", "source": SEED_SOURCE,
                    "arithmetic_site": site}
            gap.setdefault("injected_hypotheses", []).append(seed)
            own.append(seed)
            seeded += 1
            total += 1
    return seeded
