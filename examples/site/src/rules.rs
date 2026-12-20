//! Values, and the garde rules the simulated form and server check them with.

use crate::scan::{number, Broken, Field, Read};
use crate::wire::quote;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Text(String),
    Number(u32),
    Flag(bool),
}

impl Value {
    /// `typed`, as a field of type `ty` takes it; nothing for a number that isn't one.
    pub fn parse(ty: &str, typed: &str) -> Option<Value> {
        Some(match ty {
            "u32" => Value::Number(match typed.trim() {
                "" => 0,
                n => n.parse().ok()?,
            }),
            "bool" => Value::Flag(typed == "true"),
            _ => Value::Text(typed.to_owned()),
        })
    }

    pub fn is(&self, ty: &str) -> bool {
        matches!(
            (self, ty),
            (Value::Text(_), "String") | (Value::Number(_), "u32") | (Value::Flag(_), "bool")
        )
    }

    pub fn json(&self) -> String {
        match self {
            Value::Text(t) => quote(t),
            other => other.to_string(),
        }
    }
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Text(t) => f.write_str(t),
            Value::Number(n) => n.fmt(f),
            Value::Flag(b) => b.fmt(f),
        }
    }
}

/// One record, its fields in the struct's order.
pub type Row = Vec<(String, Value)>;

pub fn json(row: &Row) -> String {
    let fields = row
        .iter()
        .map(|(k, v)| format!("{}:{}", quote(k), v.json()))
        .collect::<Vec<_>>();
    format!("{{{}}}", fields.join(","))
}

/// A field and the bounds its rule sets.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub name: String,
    pub ty: String,
    pub min: Option<u64>,
    pub max: Option<u64>,
    pub line: usize,
}

impl Rule {
    pub fn read(f: &Field) -> Read<Rule> {
        let broken = |what: String, help: String| Err(Broken::new(f.line, what, help));
        if !["String", "u32", "bool"].contains(&f.ty.as_str()) {
            return broken(
                format!("cannot find type `{}` in this scope", f.ty),
                "here you can use String, u32 and bool".into(),
            );
        }
        let Some(rule) = &f.rule else {
            return broken(
                format!("`{}` has no rule", f.name),
                "add #[garde(skip)] if it needs none".into(),
            );
        };
        let (kind, args) = rule.split_once('(').unwrap_or((rule, ""));
        let fits = matches!(
            (kind.trim(), f.ty.as_str()),
            ("skip", _) | ("length", "String") | ("range", "u32")
        );
        if !fits {
            return broken(
                format!("`{}` isn’t a rule for {} here", kind.trim(), f.ty),
                format!("try {}", crate::edit::rule_for(&f.ty)),
            );
        }
        let args = args.trim_end_matches(')');
        Ok(Rule {
            name: f.name.clone(),
            ty: f.ty.clone(),
            min: number(args, "min"),
            max: number(args, "max"),
            line: f.line,
        })
    }

    /// garde's own words for what's wrong with `value`.
    pub fn check(&self, value: &Value) -> Result<(), String> {
        let (size, what) = match value {
            Value::Text(t) => (t.chars().count() as u64, "length is "),
            Value::Number(n) => (u64::from(*n), ""),
            Value::Flag(_) => return Ok(()),
        };
        match (self.min, self.max) {
            (Some(min), _) if size < min => Err(format!("{what}lower than {min}")),
            (_, Some(max)) if size > max => Err(format!("{what}greater than {max}")),
            _ => Ok(()),
        }
    }
}
