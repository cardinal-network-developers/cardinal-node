//! Web and mail addresses and telephone numbers in what somebody wrote. A
//! window opens one when the person taps it, with the device's own program,
//! and never by itself.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    /// Where in the words it stands, in bytes of UTF-8.
    pub from: usize,
    pub to: usize,
    /// What the device opens: `https:`, `http:`, `mailto:` or `tel:`, and
    /// nothing else ever.
    pub opens: String,
}

/// Those in a text, in their order.
pub fn links(text: &str) -> Vec<Link> {
    let mut out: Vec<Link> = Vec::new();
    let mut at = 0;
    for word in text.split_inclusive(char::is_whitespace) {
        let from = at + (word.len() - word.trim_start_matches(around).len());
        let to = from + bare(word.trim_start_matches(around)).len();
        at += word.len();
        let word = &text[from..to];
        if let Some(opens) = web(word).or_else(|| mail(word)) {
            out.push(Link { from, to, opens });
        }
    }
    out.extend(phones(text, &out));
    out.sort_by_key(|l| l.from);
    out
}

/// What stands round an address and is no part of it.
fn around(c: char) -> bool {
    c.is_whitespace() || "([{<\"'“”‘’«»„".contains(c)
}

/// A word without what a sentence puts after it.
fn bare(mut w: &str) -> &str {
    loop {
        let shut = w.ends_with(')') && w.matches(')').count() > w.matches('(').count();
        let end = |c: char| c.is_whitespace() || ".,;:!?]}>\"'“”‘’«»…".contains(c);
        match w.char_indices().last() {
            Some((i, c)) if end(c) || (c == ')' && shut) => w = &w[..i],
            _ => return w,
        }
    }
}

/// Whether it is a name such as `example.org`, with a port at most.
fn is_host(h: &str) -> bool {
    let h = match h.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        Some(_) => return false,
        None => h,
    };
    let part = |p: &str| {
        !p.is_empty() && p.chars().all(|c| c.is_alphanumeric() || c == '-') && !p.starts_with('-')
    };
    h.contains('.') && h.split('.').all(part)
}

fn web(w: &str) -> Option<String> {
    let low = w.to_ascii_lowercase();
    let (all, rest) = match () {
        _ if low.starts_with("https://") => (w.to_owned(), &w[8..]),
        _ if low.starts_with("http://") => (w.to_owned(), &w[7..]),
        _ if low.starts_with("www.") => (format!("https://{w}"), w),
        _ => return None,
    };
    let host = rest.split(['/', '?', '#']).next()?;
    // `user@host` before a name is how one address is made to look like another
    (is_host(host) && !all.chars().any(char::is_control)).then_some(all)
}

fn mail(w: &str) -> Option<String> {
    let (who, host) = w.split_once('@')?;
    let may = |c: char| c.is_alphanumeric() || "._%+-".contains(c);
    let ok = !who.is_empty() && who.chars().all(may) && !host.contains(':') && is_host(host);
    // `%` and `+` would say something else in what is opened
    let who = who.replace('%', "%25").replace('+', "%2B");
    ok.then(|| format!("mailto:{who}@{host}"))
}

/// Telephone numbers: seven to fifteen digits, with a space, a dash, a dot, a
/// slash or brackets between them, that begin with `+`, `0` or a bracket, or
/// are written in threes and a four, as in America. Others may be anything.
fn phones(text: &str, taken: &[Link]) -> Vec<Link> {
    let mut out: Vec<Link> = Vec::new();
    let all: Vec<(usize, char)> = text.char_indices().collect();
    let mut i = 0;
    while i < all.len() {
        let (from, c) = all[i];
        let before = i.checked_sub(1).map(|b| all[b].1);
        let fresh = before.is_none_or(|b| !b.is_alphanumeric() && !"+-./@,".contains(b));
        if !(fresh && (c.is_ascii_digit() || c == '+' || c == '(')) {
            i += 1;
            continue;
        }
        // as far as it could go: one thing between two digits, or a bracket
        // and a space
        let (mut to, mut n, mut odd) = (i, 0, 0);
        for (k, (_, c)) in all.iter().enumerate().skip(i) {
            match c {
                '0'..='9' => (to, n, odd) = (k + 1, n + 1, 0),
                '+' if k == i => {}
                '(' | ')' | ' ' | '-' | '.' | '/' | '\u{a0}' if odd < 2 => odd += 1,
                _ => break,
            }
        }
        let end = all.get(to).map_or(text.len(), |(at, _)| *at);
        let word = &text[from..end];
        let after = all.get(to).map(|(_, c)| *c);
        let whole = after.is_none_or(|c| !c.is_alphanumeric() && c != '@');
        let free = !taken.iter().any(|l| l.from < end && from < l.to);
        if whole && free && (7..=15).contains(&n) && is_phone(word) {
            let digits: String = word
                .chars()
                .filter(|c| c.is_ascii_digit() || *c == '+')
                .collect();
            let digits = match word.contains("(0)") && digits.starts_with('+') {
                // +49 (0) 30: the nought is for those who call from there
                true => word
                    .replace("(0)", "")
                    .chars()
                    .filter(|c| c.is_ascii_digit() || *c == '+')
                    .collect(),
                false => digits,
            };
            out.push(Link {
                from,
                to: end,
                opens: format!("tel:{digits}"),
            });
        }
        i = to.max(i + 1);
    }
    out
}

fn is_phone(w: &str) -> bool {
    let parts: Vec<&str> = w
        .split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .collect();
    let long: Vec<usize> = parts.iter().map(|p| p.len()).collect();
    // 03.10.2026 and 2026/10/03 are days
    if matches!(long.as_slice(), [1 | 2, 1 | 2, 4 | 2] | [4, 1 | 2, 1 | 2])
        && !w.contains(['+', '('])
    {
        return false;
    }
    let american = matches!(long.as_slice(), [3, 3, 4] | [1, 3, 3, 4]);
    let shut = w.matches('(').count() == w.matches(')').count();
    shut && (american || w.starts_with(['+', '0', '(']))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(&str, String)> {
        let of = |l: Link| (&text[l.from..l.to], l.opens);
        links(text).into_iter().map(of).collect()
    }

    fn one(text: &str, word: &str, opens: &str) {
        assert_eq!(found(text), [(word, opens.to_owned())], "{text}");
    }

    #[test]
    fn addresses_are_found_in_what_is_written() {
        one(
            "see https://example.org/a?b=1.",
            "https://example.org/a?b=1",
            "https://example.org/a?b=1",
        );
        one(
            "(www.example.org)",
            "www.example.org",
            "https://www.example.org",
        );
        one(
            "<http://example.org/x_(y)>",
            "http://example.org/x_(y)",
            "http://example.org/x_(y)",
        );
        one(
            "Mail ana@example.org, please",
            "ana@example.org",
            "mailto:ana@example.org",
        );
        one(
            "a+b@example.org",
            "a+b@example.org",
            "mailto:a%2Bb@example.org",
        );
        assert_eq!(found("“https://bücher.example/ü”").len(), 1);
        for none in [
            "example.org",
            "https://",
            "https://bank.example@evil.example/",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "intent://x",
            "me@home",
            "@ana",
        ] {
            assert_eq!(found(none), [], "{none}");
        }
    }

    #[test]
    fn numbers_to_call_are_told_from_others() {
        one(
            "Call +1 555 010 0199 now",
            "+1 555 010 0199",
            "tel:+15550100199",
        );
        one("(555) 010-0199", "(555) 010-0199", "tel:5550100199");
        one("555-010-0199", "555-010-0199", "tel:5550100199");
        one("030/123 45 67.", "030/123 45 67", "tel:0301234567");
        one(
            "+49 (0) 30 1234567",
            "+49 (0) 30 1234567",
            "tel:+49301234567",
        );
        for none in [
            "2026-12-24",
            "03.10.2026",
            "2026 12 24",
            "1 1/2 l",
            "42 sts, 300 g",
            "Row 12345678",
            "9780306406157",
            "3,200,000",
            "12:30",
            "0.5",
            "v0.2.5-trial.4",
        ] {
            assert_eq!(found(none), [], "{none}");
        }
        assert_eq!(found("ana@example.org or 030 1234567").len(), 2);
    }
}
