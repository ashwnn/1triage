use crate::{matching_facts, Answer, Fact, PolicyValue};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

const MAX_EXPRESSION_BYTES: usize = 4096;

/// Errors parsing or evaluating policies.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// YAML parse error.
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    /// Expression syntax or runtime type error.
    #[error("policy expression error: {0}")]
    Expression(String),
    /// Policy validation error.
    #[error("invalid policy: {0}")]
    Validation(String),
}

/// Deterministic action selected by policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyAction {
    /// Do not escalate; still record and optionally annotate back.
    Drop,
    /// Write decision metadata back without invoking an agent.
    Annotate,
    /// Deliver the case to an agent/webhook sink.
    Escalate,
}

impl fmt::Display for PolicyAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Drop => "drop",
            Self::Annotate => "annotate",
            Self::Escalate => "escalate",
        })
    }
}

/// Serializable policy configuration.
///
/// Both the original top-level `default_action` form and PLAN-style inline
/// entries (`- default: annotate`) are supported. Inline default entries win
/// over `default_action` when both are present. Rules are evaluated in order;
/// default entries are order-independent fallbacks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Shadow mode rewrites every requested non-annotate action to annotate,
    /// while preserving the requested action in the outcome.
    #[serde(default = "default_shadow")]
    pub shadow_mode: bool,
    /// Fallback action for the original configuration shape.
    #[serde(default = "default_action")]
    pub default_action: PolicyAction,
    /// Ordered rules plus at most one inline default entry.
    #[serde(default)]
    pub policies: Vec<PolicyEntry>,
}

fn default_shadow() -> bool {
    true
}

fn default_action() -> PolicyAction {
    PolicyAction::Annotate
}

/// One YAML policy list entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PolicyEntry {
    /// A conditional first-match rule.
    Rule(PolicyRule),
    /// PLAN-style fallback entry, for example `- default: annotate`.
    Default(DefaultPolicy),
}

/// Conditional policy rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyRule {
    /// Unique deterministic rule name.
    pub name: String,
    /// Safe boolean expression over answer and fact paths.
    pub when: String,
    /// Requested action when the expression evaluates true.
    pub action: PolicyAction,
    /// Optional sink for escalation delivery.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink: Option<String>,
    /// Optional operator-supplied explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Inline fallback policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DefaultPolicy {
    /// Fallback action serialized as YAML key `default`.
    #[serde(rename = "default")]
    pub action: PolicyAction,
    /// Optional fallback sink.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sink: Option<String>,
    /// Optional fallback explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Structured deterministic explanation for a policy outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyExplanation {
    /// Original matching expression, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expression: Option<String>,
    /// Boolean result for the expression, if evaluated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<bool>,
    /// Resolved scalar values for paths referenced by the expression. A fact
    /// path with several distinct values is represented as a deterministic array.
    #[serde(default)]
    pub inputs: BTreeMap<String, Value>,
    /// Referenced paths that had no value. Missing paths evaluate as false in
    /// comparisons and boolean positions; use `not <comparison>` to detect that
    /// class of uncertainty explicitly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_paths: Vec<String>,
    /// Runtime type errors encountered while evaluating earlier rules. These
    /// are data for audit/policy debugging, never instructions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// Whether this is the default/fallback outcome.
    #[serde(default)]
    pub default: bool,
}

/// Result of evaluating policies.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyOutcome {
    /// Selected action. In shadow mode this is always annotate.
    pub action: PolicyAction,
    /// Action that would have been selected outside shadow mode.
    pub requested_action: PolicyAction,
    /// Matching policy name, `default`, or `fail-open`.
    pub policy_name: String,
    /// Optional sink for escalations.
    pub sink: Option<String>,
    /// Whether shadow mode changed the enforcement action.
    pub shadowed: bool,
    /// Human/machine-readable deterministic explanation.
    pub reason: String,
    /// Structured expression explanation.
    pub explanation: PolicyExplanation,
}

impl PolicyOutcome {
    /// Alias for the matching policy name.
    pub fn policy(&self) -> &str {
        &self.policy_name
    }
}

/// Deterministic policy set loaded from YAML or serde config.
#[derive(Debug, Clone)]
pub struct PolicySet {
    shadow_mode: bool,
    default_action: PolicyAction,
    default_sink: Option<String>,
    default_reason: Option<String>,
    rules: Vec<CompiledRule>,
}

/// Backwards-compatible engine alias: a compiled `PolicySet` is the engine.
pub type PolicyEngine = PolicySet;

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    expr: Expr,
    source: String,
    action: PolicyAction,
    sink: Option<String>,
    reason: Option<String>,
}

impl PolicySet {
    /// Parse and compile a YAML policy set.
    pub fn from_yaml(yaml: &str) -> Result<Self, PolicyError> {
        let config: PolicyConfig = serde_yaml::from_str(yaml)?;
        Self::from_config(config)
    }

    /// Validate and compile a serde policy configuration.
    pub fn from_config(config: PolicyConfig) -> Result<Self, PolicyError> {
        let mut rules = Vec::new();
        let mut names = std::collections::HashSet::new();
        let mut default_action = config.default_action;
        let mut default_sink = None;
        let mut default_reason = None;
        let mut saw_inline_default = false;

        for entry in config.policies {
            match entry {
                PolicyEntry::Default(default) => {
                    if saw_inline_default {
                        return Err(PolicyError::Validation(
                            "only one inline default policy is allowed".into(),
                        ));
                    }
                    saw_inline_default = true;
                    default_action = default.action;
                    default_sink = default.sink;
                    default_reason = default.reason;
                }
                PolicyEntry::Rule(rule) => {
                    if rule.name.trim().is_empty() {
                        return Err(PolicyError::Validation(
                            "policy name must not be empty".into(),
                        ));
                    }
                    if !names.insert(rule.name.clone()) {
                        return Err(PolicyError::Validation(format!(
                            "duplicate policy {}",
                            rule.name
                        )));
                    }
                    if rule.when.trim().is_empty() {
                        return Err(PolicyError::Validation(format!(
                            "policy {} expression must not be empty",
                            rule.name
                        )));
                    }
                    let expr = Parser::parse(&rule.when)?;
                    rules.push(CompiledRule {
                        name: rule.name,
                        expr,
                        source: rule.when,
                        action: rule.action,
                        sink: rule.sink,
                        reason: rule.reason,
                    });
                }
            }
        }
        Ok(Self {
            shadow_mode: config.shadow_mode,
            default_action,
            default_sink,
            default_reason,
            rules,
        })
    }

    /// Evaluate rules in order against typed answers and facts.
    ///
    /// Missing paths evaluate as false rather than aborting evaluation. Runtime
    /// type errors skip only the offending rule and are included in audit
    /// explanation data. If any runtime error occurred and no rule matched, the
    /// outcome is fail-open escalation even when the configured fallback is
    /// annotate/drop; deterministic mistakes must not silently suppress alerts.
    /// Provider refusals are fail-open for the same reason: a missing answer
    /// must not become a chain of false comparisons and a quiet default drop.
    pub fn evaluate(
        &self,
        answers: &BTreeMap<String, Answer>,
        facts: &[Fact],
    ) -> Result<PolicyOutcome, PolicyError> {
        let refusals: Vec<String> = answers
            .iter()
            .filter_map(|(name, answer)| match answer {
                // Refusal text comes from a provider/model boundary and may be
                // attacker-controlled. The typed answer keeps it for audit;
                // policy explanations use only question names.
                Answer::Refusal { .. } => Some(name.clone()),
                _ => None,
            })
            .collect();
        if !refusals.is_empty() {
            return Ok(self.outcome(
                PolicyAction::Escalate,
                "fail-open".to_string(),
                None,
                "provider refusal; escalated fail-open".to_string(),
                PolicyExplanation {
                    expression: None,
                    result: None,
                    inputs: BTreeMap::new(),
                    missing_paths: Vec::new(),
                    errors: vec![format!(
                        "provider refusal fallback: fail-open escalation ({})",
                        refusals.join(", ")
                    )],
                    default: false,
                },
            ));
        }

        let context = Context { answers, facts };
        let mut evaluation_errors = Vec::new();

        for rule in &self.rules {
            match rule.expr.eval(&context) {
                Ok(true) => {
                    let mut explanation =
                        explanation_for(&rule.expr, Some(true), &context, &rule.source);
                    explanation.errors = evaluation_errors.clone();
                    let reason = rule.reason.clone().unwrap_or_else(|| {
                        format!("policy `{}` matched `{}`", rule.name, rule.source)
                    });
                    return Ok(self.outcome(
                        rule.action,
                        rule.name.clone(),
                        rule.sink.clone(),
                        reason,
                        explanation,
                    ));
                }
                Ok(false) => {}
                Err(error) => evaluation_errors.push(format!("{}: {}", rule.name, error)),
            }
        }

        if !evaluation_errors.is_empty() {
            let mut explanation = PolicyExplanation {
                expression: None,
                result: None,
                inputs: BTreeMap::new(),
                missing_paths: Vec::new(),
                errors: evaluation_errors,
                default: false,
            };
            explanation.errors.insert(
                0,
                "policy evaluation error fallback: fail-open escalation".to_string(),
            );
            return Ok(self.outcome(
                PolicyAction::Escalate,
                "fail-open".to_string(),
                None,
                "policy evaluation error; escalated fail-open".to_string(),
                explanation,
            ));
        }

        let reason = self
            .default_reason
            .clone()
            .unwrap_or_else(|| "no policy matched; default applied".to_string());
        Ok(self.outcome(
            self.default_action,
            "default".to_string(),
            self.default_sink.clone(),
            reason,
            PolicyExplanation {
                expression: None,
                result: None,
                inputs: BTreeMap::new(),
                missing_paths: Vec::new(),
                errors: Vec::new(),
                default: true,
            },
        ))
    }

    fn outcome(
        &self,
        requested: PolicyAction,
        policy_name: String,
        sink: Option<String>,
        reason: String,
        explanation: PolicyExplanation,
    ) -> PolicyOutcome {
        let shadowed = self.shadow_mode && requested != PolicyAction::Annotate;
        PolicyOutcome {
            action: if shadowed {
                PolicyAction::Annotate
            } else {
                requested
            },
            requested_action: requested,
            policy_name,
            sink,
            shadowed,
            reason,
            explanation,
        }
    }

    /// Whether this set runs in shadow mode.
    pub fn shadow_mode(&self) -> bool {
        self.shadow_mode
    }

    /// Return a copy with enforcement/shadow behavior explicitly selected.
    ///
    /// Packaged policies ship in shadow mode; runtime configuration may promote
    /// them only through this visible operator-controlled switch.
    pub fn with_shadow_mode(mut self, shadow_mode: bool) -> Self {
        self.shadow_mode = shadow_mode;
        self
    }

    /// Number of conditional rules in evaluation order.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

/// Public policy evaluation context.
///
/// Paths resolve first against answer names and then against fact
/// `source.key` pairs. `answers.<name>...` and `facts.<source>.<key>` are
/// accepted as explicit namespaces for rare name collisions. Fact paths are
/// multi-valued: comparisons use existential semantics, so
/// `intel.kev == true` is true when any matching fact is true, independent of
/// input ordering.
pub struct PolicyContext<'a> {
    inner: Context<'a>,
}

impl<'a> PolicyContext<'a> {
    /// Construct a context from typed answers and facts.
    pub fn new(answers: &'a BTreeMap<String, Answer>, facts: &'a [Fact]) -> Self {
        Self {
            inner: Context { answers, facts },
        }
    }

    /// Resolve all deterministic scalar values for a path.
    pub fn resolve_values(&self, path: &str) -> Vec<PolicyValue> {
        self.inner.resolve_values(path)
    }
}

/// Boolean expression evaluation result with deterministic path evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct ExpressionResult {
    /// Result value.
    pub value: bool,
    /// Resolved values for referenced paths.
    pub inputs: BTreeMap<String, Value>,
    /// Referenced paths with no value.
    pub missing_paths: Vec<String>,
}

/// Parsed safe policy expression. It is an AST evaluator only; expressions
/// have no functions, recursion, mutation, or execution of model/alert text.
#[derive(Debug, Clone)]
pub struct Expression {
    source: String,
    expr: Expr,
}

impl Expression {
    /// Parse a policy expression.
    pub fn parse(source: &str) -> Result<Self, PolicyError> {
        Ok(Self {
            source: source.to_string(),
            expr: Parser::parse(source)?,
        })
    }

    /// Original expression source.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Evaluate against a policy context. Missing paths evaluate as false.
    pub fn evaluate(&self, context: &PolicyContext<'_>) -> Result<ExpressionResult, PolicyError> {
        let value = self.expr.eval(&context.inner)?;
        Ok(result_for(&self.expr, value, &context.inner, &self.source))
    }
}

fn result_for(expr: &Expr, value: bool, context: &Context<'_>, source: &str) -> ExpressionResult {
    let explanation = explanation_for(expr, Some(value), context, source);
    ExpressionResult {
        value,
        inputs: explanation.inputs,
        missing_paths: explanation.missing_paths,
    }
}

fn explanation_for(
    expr: &Expr,
    result: Option<bool>,
    context: &Context<'_>,
    source: &str,
) -> PolicyExplanation {
    let mut inputs = BTreeMap::new();
    let mut missing_paths = Vec::new();
    for path in expr.paths() {
        let values = context.resolve_values(&path);
        if values.is_empty() {
            missing_paths.push(path);
        } else if values.len() == 1 {
            inputs.insert(path, policy_value_json(&values[0]));
        } else {
            inputs.insert(
                path,
                Value::Array(values.iter().map(policy_value_json).collect()),
            );
        }
    }
    PolicyExplanation {
        expression: Some(source.to_string()),
        result,
        inputs,
        missing_paths,
        errors: Vec::new(),
        default: false,
    }
}

#[derive(Debug, Clone)]
struct Context<'a> {
    answers: &'a BTreeMap<String, Answer>,
    facts: &'a [Fact],
}

impl Context<'_> {
    fn resolve_values(&self, path: &str) -> Vec<PolicyValue> {
        if let Some(answer_path) = path.strip_prefix("answers.") {
            return self.resolve_answer_values(answer_path);
        }
        if let Some(fact_path) = path.strip_prefix("facts.") {
            return self.resolve_fact_values(fact_path);
        }
        let first = match path.split('.').next() {
            Some(first) => first,
            None => return Vec::new(),
        };
        if self.answers.contains_key(first) {
            return self.resolve_answer_values(path);
        }
        self.resolve_fact_values(path)
    }

    fn resolve_answer_values(&self, path: &str) -> Vec<PolicyValue> {
        let first = match path.split('.').next() {
            Some(first) => first,
            None => return Vec::new(),
        };
        self.answers
            .get(first)
            .and_then(|answer| answer.path_value(path))
            .into_iter()
            .collect()
    }

    fn resolve_fact_values(&self, path: &str) -> Vec<PolicyValue> {
        let mut parts = path.splitn(2, '.');
        let Some(source) = parts.next() else {
            return Vec::new();
        };
        let Some(key) = parts.next() else {
            return Vec::new();
        };
        if key.is_empty() {
            return Vec::new();
        }
        let mut values = matching_facts(self.facts, source, key)
            .into_iter()
            .filter_map(|fact| json_scalar(&fact.value))
            .collect::<Vec<_>>();
        values.sort_by(policy_value_cmp);
        values.dedup();
        values
    }
}

fn json_scalar(value: &serde_json::Value) -> Option<PolicyValue> {
    match value {
        serde_json::Value::Number(number) => number.as_f64().map(PolicyValue::Number),
        serde_json::Value::Bool(value) => Some(PolicyValue::Bool(*value)),
        serde_json::Value::String(value) => Some(PolicyValue::String(value.clone())),
        _ => None,
    }
}

fn policy_value_cmp(left: &PolicyValue, right: &PolicyValue) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    fn rank(value: &PolicyValue) -> u8 {
        match value {
            PolicyValue::Bool(_) => 0,
            PolicyValue::Number(_) => 1,
            PolicyValue::String(_) => 2,
        }
    }
    rank(left)
        .cmp(&rank(right))
        .then_with(|| match (left, right) {
            (PolicyValue::Bool(a), PolicyValue::Bool(b)) => a.cmp(b),
            (PolicyValue::Number(a), PolicyValue::Number(b)) => {
                a.partial_cmp(b).unwrap_or(Ordering::Equal)
            }
            (PolicyValue::String(a), PolicyValue::String(b)) => a.cmp(b),
            _ => Ordering::Equal,
        })
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Compare(Box<Expr>, CompareOp, Box<Expr>),
    Literal(PolicyValue),
    Path(String),
}

impl Expr {
    fn eval(&self, context: &Context<'_>) -> Result<bool, PolicyError> {
        match self {
            Self::Or(left, right) => {
                let left = left.eval(context)?;
                if left {
                    return Ok(true);
                }
                right.eval(context)
            }
            Self::And(left, right) => {
                let left = left.eval(context)?;
                if !left {
                    return Ok(false);
                }
                right.eval(context)
            }
            Self::Not(expr) => Ok(!expr.eval(context)?),
            Self::Compare(left, op, right) => {
                let left = left.values(context)?;
                let right = right.values(context)?;
                if left.is_empty() || right.is_empty() {
                    return Ok(false);
                }
                Ok(left
                    .iter()
                    .any(|l| right.iter().any(|r| compare(l, *op, r))))
            }
            Self::Literal(value) => truthy(value),
            Self::Path(path) => {
                let values = context.resolve_values(path);
                if values.is_empty() {
                    return Ok(false);
                }
                let mut saw_truthy_error = None;
                for value in &values {
                    match truthy(value) {
                        Ok(true) => return Ok(true),
                        Ok(false) => {}
                        Err(error) => saw_truthy_error = Some(error),
                    }
                }
                if let Some(error) = saw_truthy_error {
                    Err(error)
                } else {
                    Ok(false)
                }
            }
        }
    }

    fn values(&self, context: &Context<'_>) -> Result<Vec<PolicyValue>, PolicyError> {
        match self {
            Self::Literal(value) => Ok(vec![value.clone()]),
            Self::Path(path) => Ok(context.resolve_values(path)),
            _ => Err(PolicyError::Expression(
                "boolean expression cannot be used as a comparison operand".into(),
            )),
        }
    }

    fn paths(&self) -> Vec<String> {
        let mut output = Vec::new();
        fn collect(expr: &Expr, output: &mut Vec<String>) {
            match expr {
                Expr::Or(left, right) | Expr::And(left, right) | Expr::Compare(left, _, right) => {
                    collect(left, output);
                    collect(right, output);
                }
                Expr::Not(inner) => collect(inner, output),
                Expr::Path(path) => output.push(path.clone()),
                Expr::Literal(_) => {}
            }
        }
        collect(self, &mut output);
        output.sort();
        output.dedup();
        output
    }
}

fn truthy(value: &PolicyValue) -> Result<bool, PolicyError> {
    match value {
        PolicyValue::Bool(value) => Ok(*value),
        PolicyValue::Number(value) if value.is_finite() => Ok(*value != 0.0),
        PolicyValue::Number(_) => Err(PolicyError::Expression(
            "non-finite number cannot be used as a boolean".into(),
        )),
        PolicyValue::String(_) => Err(PolicyError::Expression(
            "strings require an explicit comparison".into(),
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompareOp {
    Ge,
    Le,
    Gt,
    Lt,
    Eq,
    Ne,
}

fn compare(left: &PolicyValue, op: CompareOp, right: &PolicyValue) -> bool {
    match (left, right) {
        (PolicyValue::Number(a), PolicyValue::Number(b)) if a.is_finite() && b.is_finite() => {
            match op {
                CompareOp::Ge => a >= b,
                CompareOp::Le => a <= b,
                CompareOp::Gt => a > b,
                CompareOp::Lt => a < b,
                CompareOp::Eq => a == b,
                CompareOp::Ne => a != b,
            }
        }
        (PolicyValue::Bool(a), PolicyValue::Bool(b)) => match op {
            CompareOp::Eq => a == b,
            CompareOp::Ne => a != b,
            _ => false,
        },
        (PolicyValue::String(a), PolicyValue::String(b)) => match op {
            CompareOp::Ge => a >= b,
            CompareOp::Le => a <= b,
            CompareOp::Gt => a > b,
            CompareOp::Lt => a < b,
            CompareOp::Eq => a == b,
            CompareOp::Ne => a != b,
        },
        // Cross-type equality is false (and inequality true); ordering across
        // types is always false. This keeps evaluation total and deterministic.
        (_, _) if matches!(op, CompareOp::Eq) => false,
        (_, _) if matches!(op, CompareOp::Ne) => true,
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Ident(String),
    Number(f64),
    Str(String),
    Bool(bool),
    And,
    Or,
    Not,
    LParen,
    RParen,
    Op(CompareOp),
}

fn lex(input: &str) -> Result<Vec<Token>, PolicyError> {
    let chars: Vec<char> = input.chars().collect();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        match c {
            '(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            ')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            '>' | '<' | '=' | '!' => {
                let two = chars.get(i + 1).copied();
                let op = match (c, two) {
                    ('>', Some('=')) => Some((CompareOp::Ge, 2)),
                    ('<', Some('=')) => Some((CompareOp::Le, 2)),
                    ('=', Some('=')) => Some((CompareOp::Eq, 2)),
                    ('!', Some('=')) => Some((CompareOp::Ne, 2)),
                    ('>', _) => Some((CompareOp::Gt, 1)),
                    ('<', _) => Some((CompareOp::Lt, 1)),
                    _ => None,
                };
                let Some((op, len)) = op else {
                    return Err(PolicyError::Expression(format!(
                        "invalid operator at character {i}"
                    )));
                };
                tokens.push(Token::Op(op));
                i += len;
            }
            '\'' | '"' => {
                let quote = c;
                i += 1;
                let mut out = String::new();
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == quote {
                        closed = true;
                        i += 1;
                        break;
                    }
                    if chars[i] == '\\' {
                        i += 1;
                        if i >= chars.len() {
                            return Err(PolicyError::Expression(
                                "unterminated escape in string".into(),
                            ));
                        }
                        let escaped = match chars[i] {
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            '\\' => '\\',
                            '\'' => '\'',
                            '"' => '"',
                            other => {
                                return Err(PolicyError::Expression(format!(
                                    "unsupported string escape `\\{other}`"
                                )))
                            }
                        };
                        out.push(escaped);
                        i += 1;
                        continue;
                    }
                    out.push(chars[i]);
                    i += 1;
                }
                if !closed {
                    return Err(PolicyError::Expression("unterminated string".into()));
                }
                tokens.push(Token::Str(out));
            }
            c if c.is_ascii_digit()
                || (c == '-' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit())) =>
            {
                let start = i;
                if c == '-' {
                    i += 1;
                }
                while i < chars.len() && chars[i].is_ascii_digit() {
                    i += 1;
                }
                if i < chars.len() && chars[i] == '.' {
                    i += 1;
                    if !chars.get(i).is_some_and(|n| n.is_ascii_digit()) {
                        return Err(PolicyError::Expression(
                            "digits are required after a decimal point".into(),
                        ));
                    }
                    while i < chars.len() && chars[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < chars.len() && matches!(chars[i], 'e' | 'E') {
                    let exponent_start = i;
                    i += 1;
                    if i < chars.len() && matches!(chars[i], '+' | '-') {
                        i += 1;
                    }
                    if !chars.get(i).is_some_and(|n| n.is_ascii_digit()) {
                        i = exponent_start;
                    } else {
                        while i < chars.len() && chars[i].is_ascii_digit() {
                            i += 1;
                        }
                    }
                }
                let raw: String = chars[start..i].iter().collect();
                let number = raw
                    .parse::<f64>()
                    .map_err(|_| PolicyError::Expression(format!("invalid number `{raw}`")))?;
                if !number.is_finite() {
                    return Err(PolicyError::Expression(format!(
                        "number `{raw}` is not finite"
                    )));
                }
                tokens.push(Token::Number(number));
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let start = i;
                i += 1;
                while i < chars.len()
                    && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '_' | '-' | '.'))
                {
                    i += 1;
                }
                let ident: String = chars[start..i].iter().collect();
                match ident.to_ascii_lowercase().as_str() {
                    "and" => tokens.push(Token::And),
                    "or" => tokens.push(Token::Or),
                    "not" => tokens.push(Token::Not),
                    "true" => tokens.push(Token::Bool(true)),
                    "false" => tokens.push(Token::Bool(false)),
                    _ => {
                        if ident.starts_with('.')
                            || ident.ends_with('.')
                            || ident.contains("..")
                            || ident.split('.').any(str::is_empty)
                        {
                            return Err(PolicyError::Expression(format!(
                                "invalid dotted path `{ident}`"
                            )));
                        }
                        tokens.push(Token::Ident(ident));
                    }
                }
            }
            other => {
                return Err(PolicyError::Expression(format!(
                    "unexpected character `{other}`"
                )))
            }
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn parse(source: &str) -> Result<Expr, PolicyError> {
        if source.len() > MAX_EXPRESSION_BYTES {
            return Err(PolicyError::Expression(format!(
                "expression exceeds {MAX_EXPRESSION_BYTES} bytes"
            )));
        }
        let tokens = lex(source)?;
        if tokens.is_empty() {
            return Err(PolicyError::Expression("empty expression".into()));
        }
        let mut parser = Self { tokens, pos: 0 };
        let expr = parser.parse_or()?;
        if parser.pos != parser.tokens.len() {
            return Err(PolicyError::Expression(
                "unexpected tokens after expression".into(),
            ));
        }
        Ok(expr)
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        if token.is_some() {
            self.pos += 1;
        }
        token
    }

    fn parse_or(&mut self) -> Result<Expr, PolicyError> {
        let mut expr = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.next();
            let rhs = self.parse_and()?;
            expr = Expr::Or(Box::new(expr), Box::new(rhs));
        }
        Ok(expr)
    }

    fn parse_and(&mut self) -> Result<Expr, PolicyError> {
        let mut expr = self.parse_not()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.next();
            let rhs = self.parse_not()?;
            expr = Expr::And(Box::new(expr), Box::new(rhs));
        }
        Ok(expr)
    }

    fn parse_not(&mut self) -> Result<Expr, PolicyError> {
        if matches!(self.peek(), Some(Token::Not)) {
            self.next();
            return Ok(Expr::Not(Box::new(self.parse_not()?)));
        }
        self.parse_comparison()
    }

    fn parse_comparison(&mut self) -> Result<Expr, PolicyError> {
        let left = self.parse_primary()?;
        if let Some(&Token::Op(op)) = self.peek() {
            self.next();
            let right = self.parse_primary()?;
            if matches!(self.peek(), Some(Token::Op(_))) {
                return Err(PolicyError::Expression(
                    "chained comparisons are not supported".into(),
                ));
            }
            return Ok(Expr::Compare(Box::new(left), op, Box::new(right)));
        }
        Ok(left)
    }

    fn parse_primary(&mut self) -> Result<Expr, PolicyError> {
        match self.next() {
            Some(Token::Ident(path)) => Ok(Expr::Path(path)),
            Some(Token::Number(value)) => Ok(Expr::Literal(PolicyValue::Number(value))),
            Some(Token::Str(value)) => Ok(Expr::Literal(PolicyValue::String(value))),
            Some(Token::Bool(value)) => Ok(Expr::Literal(PolicyValue::Bool(value))),
            Some(Token::LParen) => {
                let expr = self.parse_or()?;
                if !matches!(self.next(), Some(Token::RParen)) {
                    return Err(PolicyError::Expression(
                        "missing closing parenthesis".into(),
                    ));
                }
                Ok(expr)
            }
            Some(token) => Err(PolicyError::Expression(format!(
                "unexpected token `{token:?}`"
            ))),
            None => Err(PolicyError::Expression(
                "unexpected end of expression".into(),
            )),
        }
    }
}

fn policy_value_json(value: &PolicyValue) -> Value {
    match value {
        PolicyValue::Number(v) => serde_json::json!(v),
        PolicyValue::Bool(v) => serde_json::json!(v),
        PolicyValue::String(v) => serde_json::json!(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_rejects_chained_comparison() {
        assert!(Parser::parse("1 < 2 < 3").is_err());
    }

    #[test]
    fn parser_accepts_exponents_and_escaped_strings() {
        assert!(Parser::parse("severity.score >= 3e0").is_ok());
        assert!(Parser::parse("asset.criticality == \"crown\\\"jewel\"").is_ok());
    }

    #[test]
    fn shadow_mode_annotates_instead_of_escalating() {
        let set = PolicySet::from_yaml(
            r#"
shadow_mode: true
policies:
  - name: escalate
    when: is_malicious >= 0.7
    action: escalate
"#,
        )
        .unwrap();
        let mut answers = BTreeMap::new();
        answers.insert(
            "is_malicious".to_string(),
            Answer::Noul {
                probability: 0.9,
                confidence: None,
            },
        );
        let outcome = set.evaluate(&answers, &[]).unwrap();
        assert_eq!(outcome.action, PolicyAction::Annotate);
        assert_eq!(outcome.requested_action, PolicyAction::Escalate);
        assert!(outcome.shadowed);
    }

    #[test]
    fn config_round_trips_rule_and_inline_default() {
        let yaml = r#"
shadow_mode: false
policies:
  - name: escalate
    when: is_malicious >= 0.7
    action: escalate
    sink: grok
  - default: annotate
"#;
        let config: PolicyConfig = serde_yaml::from_str(yaml).unwrap();
        let encoded = serde_yaml::to_string(&config).unwrap();
        assert!(encoded.contains("default: annotate"));
        assert!(PolicySet::from_config(config).is_ok());
    }

    #[test]
    fn provider_refusal_fails_open_instead_of_defaulting_quietly() {
        let set = PolicySet::from_yaml(
            r#"
shadow_mode: false
policies:
  - name: drop-benign
    when: verdict == "false_positive"
    action: drop
  - default: annotate
"#,
        )
        .unwrap();
        let answers = BTreeMap::from([(
            "verdict".to_string(),
            Answer::Refusal {
                reason: Some("safety".into()),
            },
        )]);
        let outcome = set.evaluate(&answers, &[]).unwrap();
        assert_eq!(outcome.action, PolicyAction::Escalate);
        assert_eq!(outcome.requested_action, PolicyAction::Escalate);
        assert_eq!(outcome.policy_name, "fail-open");
        assert!(outcome.explanation.errors[0].contains("verdict"));
        assert!(
            !outcome.explanation.errors[0].contains("safety"),
            "policy explanations do not echo provider-controlled refusal text"
        );
    }
}
