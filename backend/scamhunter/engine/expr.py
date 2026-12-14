import ast
from collections.abc import Mapping

ALLOWED_CONTEXT_FIELDS = frozenset(
    {
        "evidence_hints",
        "positive_count",
        "negative_count",
        "signal_count",
        "incomplete",
        "has_enough_text",
        "has_claim",
        "has_threat",
        "has_ask",
        "has_lure",
    }
)

_ALLOWED_AST_NODES = (
    ast.Expression,
    ast.BoolOp,
    ast.And,
    ast.Or,
    ast.UnaryOp,
    ast.Not,
    ast.UAdd,
    ast.USub,
    ast.Compare,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
    ast.In,
    ast.NotIn,
    ast.Name,
    ast.Load,
    ast.Constant,
    ast.List,
    ast.Tuple,
    ast.Set,
)


class RuleConfigError(ValueError):
    """Raised when rules.yaml has invalid syntax or disallowed AST constructs."""


class UnsafeExpressionError(RuleConfigError):
    """Raised when a rule expression uses function calls, attribute access, or unsafe syntax."""


class UnknownRuleFieldError(ValueError):
    """Raised at evaluation time when a rule references an unknown context field."""


def validate_expression(expr: str) -> ast.Expression:
    """Parse and validate a rule `when` expression without allowing eval, calls, or attributes."""
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError as exc:
        raise RuleConfigError(f"Invalid rule expression syntax `{expr}`: {exc}") from exc

    for node in ast.walk(tree):
        if isinstance(node, (ast.Call, ast.Attribute)):
            raise UnsafeExpressionError(
                f"Disallowed {type(node).__name__} in rule expression `{expr}`"
            )
        if not isinstance(node, _ALLOWED_AST_NODES):
            raise UnsafeExpressionError(
                f"Disallowed AST node {type(node).__name__} in rule expression `{expr}`"
            )
    return tree


def _eval_node(node: ast.AST, context: Mapping[str, object]) -> object:
    if isinstance(node, ast.Expression):
        return _eval_node(node.body, context)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id not in ALLOWED_CONTEXT_FIELDS or node.id not in context:
            raise UnknownRuleFieldError(f"Unknown rule field `{node.id}`")
        return context[node.id]
    if isinstance(node, ast.List):
        return [_eval_node(el, context) for el in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_eval_node(el, context) for el in node.elts)
    if isinstance(node, ast.Set):
        return {_eval_node(el, context) for el in node.elts}
    if isinstance(node, ast.UnaryOp):
        operand = _eval_node(node.operand, context)
        if isinstance(node.op, ast.Not):
            return not bool(operand)
        if isinstance(node.op, ast.USub) and isinstance(operand, (int, float)):
            return -operand
        if isinstance(node.op, ast.UAdd) and isinstance(operand, (int, float)):
            return +operand
        raise UnsafeExpressionError(f"Unsupported unary op {type(node.op).__name__}")
    if isinstance(node, ast.BoolOp):
        if isinstance(node.op, ast.And):
            return all(bool(_eval_node(val, context)) for val in node.values)
        return any(bool(_eval_node(val, context)) for val in node.values)
    if isinstance(node, ast.Compare):
        left = _eval_node(node.left, context)
        for op, comparator_node in zip(node.ops, node.comparators, strict=True):
            right = _eval_node(comparator_node, context)
            if isinstance(op, ast.Eq):
                ok = left == right
            elif isinstance(op, ast.NotEq):
                ok = left != right
            elif isinstance(op, ast.Lt):
                ok = left < right  # type: ignore[operator]
            elif isinstance(op, ast.LtE):
                ok = left <= right  # type: ignore[operator]
            elif isinstance(op, ast.Gt):
                ok = left > right  # type: ignore[operator]
            elif isinstance(op, ast.GtE):
                ok = left >= right  # type: ignore[operator]
            elif isinstance(op, ast.In):
                ok = left in right  # type: ignore[operator]
            elif isinstance(op, ast.NotIn):
                ok = left not in right  # type: ignore[operator]
            else:
                raise UnsafeExpressionError(f"Unsupported comparison {type(op).__name__}")
            if not ok:
                return False
            left = right
        return True
    raise UnsafeExpressionError(f"Unsupported AST node {type(node).__name__}")


def eval_rule_expression(
    compiled: ast.Expression,
    context: Mapping[str, object],
    *,
    strict_fields: bool = False,
) -> bool:
    """Evaluate a pre-validated AST expression against a context dict."""
    if strict_fields:
        for node in ast.walk(compiled):
            if isinstance(node, ast.Name) and node.id not in ALLOWED_CONTEXT_FIELDS:
                raise UnknownRuleFieldError(f"Unknown rule field `{node.id}`")
    return bool(_eval_node(compiled, context))
