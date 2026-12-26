//! JSON read strictly: a name given twice is refused, not quietly dropped.

use serde::de::{Deserialize, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Whole(i64),
    Other(f64),
    Text(String),
    List(Vec<Json>),
    Named(Vec<(String, Json)>),
}

impl Json {
    pub fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Named(all) => all.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn what(&self) -> String {
        match self {
            Json::Null => "null".into(),
            Json::Bool(b) => b.to_string(),
            Json::Whole(n) => n.to_string(),
            Json::Other(n) => n.to_string(),
            Json::Text(t) => format!("“{}”", t.chars().take(40).collect::<String>()),
            Json::List(_) => "a list".into(),
            Json::Named(_) => "a box".into(),
        }
    }
}

impl From<&serde_json::Value> for Json {
    fn from(v: &serde_json::Value) -> Json {
        use serde_json::Value as V;
        match v {
            V::Null => Json::Null,
            V::Bool(b) => Json::Bool(*b),
            V::Number(n) => n
                .as_i64()
                .map(Json::Whole)
                .unwrap_or(Json::Other(n.as_f64().unwrap_or(0.0))),
            V::String(s) => Json::Text(s.clone()),
            V::Array(l) => Json::List(l.iter().map(Json::from).collect()),
            V::Object(m) => Json::Named(m.iter().map(|(k, v)| (k.clone(), v.into())).collect()),
        }
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Json, D::Error> {
        struct See;
        impl<'de> Visitor<'de> for See {
            type Value = Json;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_unit<E: Error>(self) -> Result<Json, E> {
                Ok(Json::Null)
            }
            fn visit_bool<E: Error>(self, v: bool) -> Result<Json, E> {
                Ok(Json::Bool(v))
            }
            fn visit_i64<E: Error>(self, v: i64) -> Result<Json, E> {
                Ok(Json::Whole(v))
            }
            fn visit_u64<E: Error>(self, v: u64) -> Result<Json, E> {
                Ok(i64::try_from(v)
                    .map(Json::Whole)
                    .unwrap_or(Json::Other(v as f64)))
            }
            fn visit_f64<E: Error>(self, v: f64) -> Result<Json, E> {
                Ok(Json::Other(v))
            }
            fn visit_str<E: Error>(self, v: &str) -> Result<Json, E> {
                Ok(Json::Text(v.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut all = Vec::new();
                while let Some(v) = a.next_element()? {
                    all.push(v);
                }
                Ok(Json::List(all))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Json, A::Error> {
                let mut all: Vec<(String, Json)> = Vec::new();
                while let Some((k, v)) = a.next_entry::<String, Json>()? {
                    if all.iter().any(|(had, _)| *had == k) {
                        return Err(A::Error::custom(format!("“{k}” is given twice")));
                    }
                    all.push((k, v));
                }
                Ok(Json::Named(all))
            }
        }
        d.deserialize_any(See)
    }
}
