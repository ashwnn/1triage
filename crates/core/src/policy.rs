use crate::{Answer, Fact, PolicyValue};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use thiserror::Error;

/// Errors parsing or evaluating policies.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// YAML parse error.
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    /// Expression syntax error.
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

/// Result of evaluating policies.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicyOutcome {
    /// Selected action. In shadow mode this is always annotate.
    pub action: PolicyAction,
    /// Action that would have been selected outside shadow mode.
    pub requested_action: PolicyAction,
    /// Matching policy name or `default`.
    pub policy_name: String,
    /// Optional sink for escalations.
    pub sink: Option<String>,
    /// Whether shadow mode changed the enforcement action.
    pub shadowed: bool,
    /// Human/machine-readable deterministic explanation.
    pub reason: String,
}

#[derive(Debug, Clone, Deserialize)]
struct PolicyConfig {
    #[serde(default = "default_shadow")]
    shadow_mode: bool,
    #[serde(default = "default_action")]
    default_action: PolicyAction,
    #[serde(default)]
    policies: Vec<PolicyRule>,
}

fn default_shadow() -> bool {
    true
}

fn default_action() -> PolicyAction {
    PolicyAction::Annotate
}

#[derive(Debug, Clone, Deserialize)]
struct PolicyRule {
    name: String,
    when: String,
    action: PolicyAction,
    #[serde(default)]
    sink: Option<String>,
}

/// Deterministic policy set loaded from YAML.
#[derive(Debug, Clone)]
pub struct PolicySet {
    shadow_mode: bool,
    default_action: PolicyAction,
    rules: Vec<CompiledRule>,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    expr: Expr,
    source: String,
    action: PolicyAction,
    sink: Option<String>,
}

impl PolicySet {
    /// Parse and compile a YAML policy set.
    pub fn from_yaml(yaml: &str) -> Result<Self, PolicyError> {
        let config: PolicyConfig = serde_yaml::from_str(yaml)?;
        let mut rules = Vec::new();
        let mut names = std::collections::HashSet::new();
        for rule in config.policies {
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
            let expr = Parser::new(&rule.when).parse()?;
            rules.push(CompiledRule {
                name: rule.name,
                expr,
                source: rule.when,
                action: rule.action,
                sink: rule.sink,
            });
        }
        Ok(Self {
            shadow_mode: config.shadow_mode,
            default_action: config.default_action,
            rules,
        })
    }

    /// Evaluate rules in order against typed answers and facts.
    pub fn evaluate(
        &self,
        answers: &BTreeMap<String, Answer>,
        facts: &[Fact],
    ) -> Result<PolicyOutcome, PolicyError> {
        for rule in &self.rules {
            let matched = rule.expr.eval(&Context { answers, facts })?;
            if matched {
                return Ok(self.outcome(
                    rule.action,
                    rule.name.clone(),
                    rule.sink.clone(),
                    format!("matched `{}`", rule.source),
                ));
            }
        }
        Ok(self.outcome(
            self.default_action,
            "default".to_string(),
            None,
            "no policy matched".to_string(),
        ))
    }

    fn outcome(
        &self,
        requested: PolicyAction,
        policy_name: String,
        sink: Option<String>,
        reason: String,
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
        }
    }

    /// Whether this set runs in shadow mode.
    pub fn shadow_mode(&self) -> bool {
        self.shadow_mode
    }
}

struct Context<'a> {
    answers: &'a BTreeMap<String, Answer>,
    facts: &'a [Fact],
}

impl Context<'_> {
    fn resolve(&self, path: &str) -> Option<PolicyValue> {
        let first = path.split('.').next()?;
        if let Some(answer) = self.answers.get(first) {
            return answer.path_value(path);
        }
        let mut parts = path.splitn(2, '.');
        let source = parts.next()?;
        let key = parts.next()?;
        self.facts
            .iter()
            .filter(|fact| fact.source == source && fact.key == key)
            .max_by_key(|fact| fact.observed_at)
            .and_then(|fact| json_scalar(&fact.value))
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
            Self::Or(left, right) => Ok(left.eval(context)? || right.eval(context)?),
            Self::And(left, right) => Ok(left.eval(context)? && right.eval(context)?),
            Self::Not(expr) => Ok(!expr.eval(context)?),
            Self::Compare(left, op, right) => {
                let left = left.value(context)?;
                let right = right.value(context)?;
                Ok(compare(&left, *op, &right))
            }
            Self::Literal(value) => truthy(value),
            Self::Path(path) => context
                .resolve(path)
                .map(|value| truthy(&value))
                .transpose()?
                .ok_or_else(|| PolicyError::Expression(format!("missing path `{path}`"))),
        }
    }

    fn value(&self, context: &Context<'_>) -> Result<PolicyValue, PolicyError> {
        match self {
            Self::Literal(value) => Ok(value.clone()),
            Self::Path(path) => context
                .resolve(path)
                .ok_or_else(|| PolicyError::Expression(format!("missing path `{path}`"))),
            _ => Err(PolicyError::Expression(
                "boolean expression cannot be used as a comparison operand".into(),
            )),
        }
    }
}

fn truthy(value: &PolicyValue) -> Result<bool, PolicyError> {
    match value {
        PolicyValue::Bool(value) => Ok(*value),
        PolicyValue::Number(value) => Ok(*value != 0.0),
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
        (PolicyValue::Number(a), PolicyValue::Number(b)) => match op {
            CompareOp::Ge => a >= b,
            CompareOp::Le => a <= b,
            CompareOp::Gt => a > b,
            CompareOp::Lt => a < b,
            CompareOp::Eq => a == b,
            CompareOp::Ne => a != b,
        },
        (PolicyValue::Bool(a), PolicyValue::Bool(b)) => match op {
            CompareOp::Eq => a == b,
            CompareOp::Ne => a != b,
            _ => false,
        },
        (PolicyValue::String(a), PolicyValue::String(b)) => match op {
            CompareOp::Eq => a == b,
            CompareOp::Ne => a != b,
            _ => false,
        },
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
                        "invalid operator at byte {i}"
                    )));
                };
                tokens.push(Token::Op(op));
                i += len;
            }
            '\'' | '"' => {
                let quote = c;
                i += 1;
                let mut out = String::new();
                while i < chars.len() && chars[i] != quote {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                    }
                    out.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() {
                    return Err(PolicyError::Expression("unterminated string".into()));
                }
                i += 1;
                tokens.push(Token::Str(out));
            }
            c if c.is_ascii_digit()
                || (c == '-' && chars.get(i + 1).is_some_and(|n| n.is_ascii_digit())) =>
            {
                let start = i;
                i += 1;
                while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                    i += 1;
                }
                let raw: String = chars[start..i].iter().collect();
                let number = raw
                    .parse::<f64>()
                    .map_err(|_| PolicyError::Expression(format!("invalid number `{raw}`")))?;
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
                    _ => tokens.push(Token::Ident(ident)),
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

struct Parser<'a> {
    tokens: Vec<Token>,
    pos: usize,
    source: &'a str,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            tokens: lex(source).unwrap_or_default(),
            pos: 0,
            source,
        }
    }

    fn parse(mut self) -> Result<Expr, PolicyError> {
        self.tokens = lex(self.source)?;
        if self.tokens.is_empty() {
            return Err(PolicyError::Expression("empty expression".into()));
        }
        let expr = self.parse_or()?;
        if self.pos != self.tokens.len() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_rejects_chained_comparison() {
        assert!(Parser::new("1 < 2 < 3").parse().is_err());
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
}
