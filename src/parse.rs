// SPDX-FileCopyrightText: 2026 Tobias Mueller <muelli@cryptobitch.de>
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Content-line parser shared by vCard (RFC 6350) and iCalendar (RFC 5545).

use std::borrow::Cow;
use std::ops::Range;

#[derive(Debug, Clone)]
pub struct Param {
    /// Upper-cased name; empty for a bare vCard 2.1 token such as `JPEG`.
    pub name: String,
    /// Values with quotes removed and RFC 6868 caret encoding decoded.
    pub values: Vec<String>,
    /// Byte range of `name=value` inside the unfolded line.
    pub span: Range<usize>,
}

#[derive(Debug, Clone)]
pub struct Prop {
    /// 1-based physical line where the property starts.
    pub line: usize,
    /// Source bytes of all physical lines, terminators included.
    pub raw: Range<usize>,
    /// Source bytes of the first physical line, terminator excluded.
    pub first: Range<usize>,
    pub eol: &'static [u8],
    /// True if the last physical line had a terminator.
    pub terminated: bool,
    /// The unfolded logical line.
    pub text: Vec<u8>,
    pub group: Option<String>,
    pub name: String,
    pub params: Vec<Param>,
    /// Index of the `:` that separates parameters and value in `text`.
    pub colon: usize,
}

impl Prop {
    pub fn value_bytes(&self) -> &[u8] {
        &self.text[self.colon + 1..]
    }

    pub fn value(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(self.value_bytes())
    }

    pub fn value_start(&self) -> usize {
        self.colon + 1
    }

    pub fn param(&self, name: &str) -> Option<&Param> {
        self.params.iter().find(|p| p.name == name)
    }

    pub fn has_param_value(&self, name: &str, value: &str) -> bool {
        self.param(name)
            .is_some_and(|p| p.values.iter().any(|v| v.eq_ignore_ascii_case(value)))
    }
}

#[derive(Debug, Clone)]
pub struct Component {
    pub name: String,
    pub begin: usize,
    pub end: usize,
    /// Indices into `Document::props`, BEGIN/END and children excluded.
    pub props: Vec<usize>,
    pub children: Vec<Component>,
}

#[derive(Debug)]
pub struct Document {
    pub src: Vec<u8>,
    pub props: Vec<Prop>,
    pub roots: Vec<Component>,
    /// Syntax problems as (line, message).
    pub errors: Vec<(usize, String)>,
}

impl Document {
    pub fn comp_raw(&self, c: &Component) -> Range<usize> {
        self.props[c.begin].raw.start..self.props[c.end].raw.end
    }

    pub fn find<'a>(&'a self, c: &Component, name: &str) -> Option<&'a Prop> {
        c.props
            .iter()
            .map(|&i| &self.props[i])
            .find(|p| p.name == name)
    }
}

struct Physical {
    content: Range<usize>,
    eol: &'static [u8],
}

fn physical_lines(src: &[u8]) -> Vec<Physical> {
    let mut out = Vec::new();
    let mut start = 0;
    while start < src.len() {
        let nl = src[start..].iter().position(|&b| b == b'\n');
        let (end, next, eol): (usize, usize, &'static [u8]) = match nl {
            Some(off) if off > 0 && src[start + off - 1] == b'\r' => {
                (start + off - 1, start + off + 1, b"\r\n")
            }
            Some(off) => (start + off, start + off + 1, b"\n"),
            None => (src.len(), src.len(), b""),
        };
        out.push(Physical {
            content: start..end,
            eol,
        });
        start = next;
    }
    out
}

fn decode_caret(s: &[u8]) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'^' && i + 1 < s.len() {
            match s[i + 1] {
                b'n' | b'N' => out.push(b'\n'),
                b'^' => out.push(b'^'),
                b'\'' => out.push(b'"'),
                other => out.extend_from_slice(&[b'^', other]),
            }
            i += 2;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

type Head = (Option<String>, String, Vec<Param>, usize);

/// Splits `[group.]name *(;param) : value` into its parts.
pub fn parse_line(t: &[u8]) -> Result<Head, String> {
    let name_end = t
        .iter()
        .position(|&b| b == b';' || b == b':')
        .ok_or("line has no ':'")?;
    let full = String::from_utf8_lossy(&t[..name_end]);
    if full.is_empty() {
        return Err("property name is empty".into());
    }
    let (group, name) = match full.rfind('.') {
        Some(dot) => (
            Some(full[..dot].to_string()),
            full[dot + 1..].to_ascii_uppercase(),
        ),
        None => (None, full.to_ascii_uppercase()),
    };
    let mut params = Vec::new();
    let mut i = name_end;
    while t[i] == b';' {
        let start = i + 1;
        i = start;
        while i < t.len() && !matches!(t[i], b'=' | b';' | b':') {
            i += 1;
        }
        if i == t.len() {
            return Err("line has no ':'".into());
        }
        let pname = String::from_utf8_lossy(&t[start..i]).to_ascii_uppercase();
        let mut values = Vec::new();
        if t[i] != b'=' {
            params.push(Param {
                name: String::new(),
                values: vec![pname],
                span: start..i,
            });
            continue;
        }
        i += 1;
        loop {
            if i < t.len() && t[i] == b'"' {
                let close = t[i + 1..]
                    .iter()
                    .position(|&b| b == b'"')
                    .ok_or("unterminated quoted parameter value")?;
                values.push(decode_caret(&t[i + 1..i + 1 + close]));
                i += close + 2;
            } else {
                let s = i;
                while i < t.len() && !matches!(t[i], b',' | b';' | b':') {
                    i += 1;
                }
                values.push(decode_caret(&t[s..i]));
            }
            if i >= t.len() {
                return Err("line has no ':'".into());
            }
            if t[i] == b',' {
                i += 1;
                continue;
            }
            break;
        }
        if t[i] != b';' && t[i] != b':' {
            return Err("unexpected character after a quoted parameter value".into());
        }
        params.push(Param {
            name: pname,
            values,
            span: start..i,
        });
    }
    Ok((group, name, params, i))
}

/// Parses a whole file into properties and a BEGIN/END component tree.
pub fn parse(src: Vec<u8>) -> Document {
    let phys = physical_lines(&src);
    let mut props = Vec::new();
    let mut errors = Vec::new();
    let mut idx = 0;
    while idx < phys.len() {
        let p = &phys[idx];
        let first_byte = src.get(p.content.start).copied();
        if p.content.is_empty() {
            idx += 1;
            continue;
        }
        if idx > 0 && matches!(first_byte, Some(b' ' | b'\t')) {
            errors.push((
                idx + 1,
                "continuation line without a property before it".into(),
            ));
            idx += 1;
            continue;
        }
        let mut text = src[p.content.clone()].to_vec();
        let mut last = idx;
        while last + 1 < phys.len() {
            let n = &phys[last + 1];
            if n.content.is_empty() || !matches!(src[n.content.start], b' ' | b'\t') {
                break;
            }
            text.extend_from_slice(&src[n.content.start + 1..n.content.end]);
            last += 1;
        }
        let end = phys[last].content.end + phys[last].eol.len();
        match parse_line(&text) {
            Ok((group, name, params, colon)) => props.push(Prop {
                line: idx + 1,
                raw: p.content.start..end,
                first: p.content.clone(),
                eol: if p.eol.is_empty() { b"\n" } else { p.eol },
                terminated: !phys[last].eol.is_empty(),
                text,
                group,
                name,
                params,
                colon,
            }),
            Err(e) => errors.push((idx + 1, e)),
        }
        idx = last + 1;
    }
    let roots = build_tree(&props, &mut errors);
    Document {
        src,
        props,
        roots,
        errors,
    }
}

fn build_tree(props: &[Prop], errors: &mut Vec<(usize, String)>) -> Vec<Component> {
    let mut roots = Vec::new();
    let mut stack: Vec<Component> = Vec::new();
    for (i, p) in props.iter().enumerate() {
        let v = p.value().trim().to_ascii_uppercase();
        match p.name.as_str() {
            "BEGIN" => stack.push(Component {
                name: v,
                begin: i,
                end: i,
                props: Vec::new(),
                children: Vec::new(),
            }),
            "END" => {
                let Some(pos) = stack.iter().rposition(|c| c.name == v) else {
                    errors.push((p.line, format!("END:{v} without a matching BEGIN")));
                    continue;
                };
                while stack.len() > pos + 1 {
                    let c = stack.pop().unwrap();
                    errors.push((
                        props[c.begin].line,
                        format!("BEGIN:{} is not closed", c.name),
                    ));
                    close(c, &mut stack, &mut roots);
                }
                let mut c = stack.pop().unwrap();
                c.end = i;
                close(c, &mut stack, &mut roots);
            }
            _ => match stack.last_mut() {
                Some(c) => c.props.push(i),
                None => errors.push((p.line, format!("{} outside of any BEGIN/END", p.name))),
            },
        }
    }
    while let Some(c) = stack.pop() {
        errors.push((
            props[c.begin].line,
            format!("BEGIN:{} is not closed", c.name),
        ));
        close(c, &mut stack, &mut roots);
    }
    roots
}

fn close(mut c: Component, stack: &mut [Component], roots: &mut Vec<Component>) {
    if c.end == c.begin {
        let last_prop = c.props.last().copied().unwrap_or(c.begin);
        let last_child = c.children.last().map_or(c.begin, |l| l.end);
        c.end = last_prop.max(last_child);
    }
    match stack.last_mut() {
        Some(parent) => parent.children.push(c),
        None => roots.push(c),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(s: &str) -> Document {
        parse(s.as_bytes().to_vec())
    }

    #[test]
    fn unfolds_space_and_tab() {
        let d = doc("BEGIN:VCARD\r\nNOTE:ab\r\n c\r\n\tde\r\nEND:VCARD\r\n");
        assert!(d.errors.is_empty());
        let n = &d.props[1];
        assert_eq!(n.value(), "abcde");
        assert_eq!(n.line, 2);
        assert_eq!(d.props[2].line, 5);
        assert_eq!(&d.src[n.raw.clone()], b"NOTE:ab\r\n c\r\n\tde\r\n");
    }

    #[test]
    fn quoted_params_with_colon_and_semicolon() {
        let d = doc("X;A=\"x:y;z\";B=1,\"2,3\":val:ue\n");
        let p = &d.props[0];
        assert_eq!(p.param("A").unwrap().values, vec!["x:y;z"]);
        assert_eq!(p.param("B").unwrap().values, vec!["1", "2,3"]);
        assert_eq!(p.value(), "val:ue");
    }

    #[test]
    fn caret_encoding() {
        let d = doc("ADR;LABEL=\"a^nb ^'q^' ^^\":;;\n");
        assert_eq!(
            d.props[0].param("LABEL").unwrap().values,
            vec!["a\nb \"q\" ^"]
        );
    }

    #[test]
    fn group_prefix_and_bare_param() {
        let d = doc("item1.EMAIL;type=INTERNET:a@example.org\nPHOTO;JPEG;ENCODING=BASE64:x\n");
        assert_eq!(d.props[0].group.as_deref(), Some("item1"));
        assert_eq!(d.props[0].name, "EMAIL");
        assert_eq!(d.props[1].params[0].name, "");
        assert_eq!(d.props[1].params[0].values, vec!["JPEG"]);
    }

    #[test]
    fn lf_only_and_nesting() {
        let d = doc(
            "BEGIN:VCALENDAR\nBEGIN:VEVENT\nUID:1\nBEGIN:VALARM\nACTION:DISPLAY\nEND:VALARM\nEND:VEVENT\nEND:VCALENDAR",
        );
        assert!(d.errors.is_empty(), "{:?}", d.errors);
        let ev = &d.roots[0].children[0];
        assert_eq!(ev.name, "VEVENT");
        assert_eq!(ev.children[0].name, "VALARM");
        assert_eq!(d.props[0].eol, b"\n");
        assert!(!d.props.last().unwrap().terminated);
    }

    #[test]
    fn reports_syntax_errors() {
        let d = doc("BEGIN:VCARD\nnocolon\nEND:VEVENT\n");
        assert_eq!(d.errors.len(), 3);
    }
}
