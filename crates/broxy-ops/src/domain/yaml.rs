//! Compose canonical node IDs from parser events. A collection stores one ID per
//! edge, so aliases need neither recursive expansion nor subtree cloning.
mod scalar;

use saphyr_parser::{Event, Marker, Parser, Span, Tag};
use std::collections::{BTreeMap, HashMap};

type Id = usize;

#[derive(Debug, PartialEq, Eq, Hash)]
enum Node {
    Scalar(String, String),
    Sequence(String, Vec<Id>),
    Mapping(String, BTreeMap<Id, Id>),
    // YAML leaves equality of recursive nodes implementation-defined. Back
    // edges use anchor identity, so repeated aliases always compare equal.
    OpenAnchor(usize),
}

enum Slot {
    Key,
    ValueFor(Id),
}

enum Children {
    Sequence(Vec<Id>),
    Mapping {
        entries: BTreeMap<Id, Id>,
        next: Slot,
    },
}

struct Frame {
    tag: String,
    anchor: usize,
    start: Marker,
    children: Children,
}

#[derive(Default)]
struct Document {
    stack: Vec<Frame>,
    ids: HashMap<Node, Id>,
    anchors: HashMap<usize, Id>,
}

enum KeyError {
    Duplicate(Span),
    Invalid(String),
}

pub(super) fn validate(input: &str) -> Result<(), String> {
    let mut doc = Document::default();
    for event in Parser::new_from_str(input) {
        let (event, span) = event.map_err(|e| e.to_string())?;
        if let Err(error) = doc.event(event, span) {
            return Err(match error {
                KeyError::Duplicate(mark) => duplicate(input, mark),
                KeyError::Invalid(problem) => format!(
                    "{problem} at line {} column {}",
                    span.start.line(),
                    span.start.col() + 1
                ),
            });
        }
    }
    Ok(())
}

fn duplicate(input: &str, span: Span) -> String {
    let mark = span.start;
    let key: String = input
        .chars()
        .skip(mark.index())
        .take(span.len().min(48))
        .collect();
    format!(
        "duplicate mapping key {key:?} at line {} column {}",
        mark.line(),
        mark.col() + 1
    )
}

fn tag_uri(tag: &Tag) -> String {
    format!("{}{}", tag.handle, tag.suffix)
}

impl Document {
    fn id(&mut self, node: Node) -> Id {
        let fresh = self.ids.len();
        *self.ids.entry(node).or_insert(fresh)
    }

    fn anchor(&mut self, anchor: usize, id: Id) {
        if anchor != 0 {
            self.anchors.insert(anchor, id);
        }
    }

    fn event(&mut self, event: Event<'_>, span: Span) -> Result<(), KeyError> {
        let mark = span.start;
        match event {
            Event::MappingStart(anchor, tag) => self.open(
                anchor,
                tag.as_deref(),
                mark,
                Children::Mapping {
                    entries: BTreeMap::new(),
                    next: Slot::Key,
                },
            ),
            Event::SequenceStart(anchor, tag) => {
                self.open(anchor, tag.as_deref(), mark, Children::Sequence(Vec::new()))
            }
            Event::MappingEnd | Event::SequenceEnd => return self.close(span.end),
            Event::Scalar(value, style, anchor, tag) => {
                let (tag, value) = scalar::resolve(&value, style, tag.as_deref().map(tag_uri))
                    .map_err(KeyError::Invalid)?;
                let id = self.id(Node::Scalar(tag, value));
                self.anchor(anchor, id);
                return self.child(id, span);
            }
            Event::Alias(anchor) => {
                let id = self
                    .anchors
                    .get(&anchor)
                    .ok_or_else(|| KeyError::Invalid("unknown anchor".into()))?;
                return self.child(*id, span);
            }
            Event::DocumentEnd => *self = Self::default(),
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentStart(_) => (),
        }
        Ok(())
    }

    fn open(&mut self, anchor: usize, tag: Option<&Tag>, start: Marker, children: Children) {
        if anchor != 0 {
            let id = self.id(Node::OpenAnchor(anchor));
            self.anchor(anchor, id);
        }
        let default = match children {
            Children::Sequence(_) => "seq",
            Children::Mapping { .. } => "map",
        };
        let tag = tag
            .map(tag_uri)
            .filter(|s| s != "!")
            .unwrap_or_else(|| format!("{}{default}", scalar::CORE));
        self.stack.push(Frame {
            tag,
            anchor,
            start,
            children,
        });
    }

    fn close(&mut self, end: Marker) -> Result<(), KeyError> {
        let frame = self
            .stack
            .pop()
            .ok_or_else(|| KeyError::Invalid("unmatched collection end".into()))?;
        let node = match frame.children {
            Children::Sequence(items) => Node::Sequence(frame.tag, items),
            Children::Mapping {
                entries,
                next: Slot::Key,
            } => Node::Mapping(frame.tag, entries),
            Children::Mapping {
                next: Slot::ValueFor(_),
                ..
            } => return Err(KeyError::Invalid("missing mapping value".into())),
        };
        let id = self.id(node);
        self.anchor(frame.anchor, id);
        self.child(id, Span::new(frame.start, end))
    }

    fn child(&mut self, id: Id, span: Span) -> Result<(), KeyError> {
        let Some(parent) = self.stack.last_mut() else {
            return Ok(());
        };
        match &mut parent.children {
            Children::Sequence(items) => items.push(id),
            Children::Mapping { entries, next } => match *next {
                Slot::Key => {
                    if entries.contains_key(&id) {
                        return Err(KeyError::Duplicate(span));
                    }
                    *next = Slot::ValueFor(id);
                }
                Slot::ValueFor(key) => {
                    entries.insert(key, id);
                    *next = Slot::Key;
                }
            },
        }
        Ok(())
    }
}
