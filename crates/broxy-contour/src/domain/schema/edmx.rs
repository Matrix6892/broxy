//! Deterministic 1C OData `$metadata` (EDMX/XML) scanner without external XML deps.
use crate::domain::error::ContourError;
use crate::domain::schema::{EntitySchema, FieldDescriptor, FieldType, SchemaSource};

const MAX_METADATA_BYTES: usize = 4 * 1024 * 1024;

/// Parses `<EntityType>` and `<Property>` definitions from a 1C OData `$metadata` XML document.
pub fn parse_odata_metadata(xml: &str) -> Result<Vec<EntitySchema>, ContourError> {
    if xml.len() > MAX_METADATA_BYTES {
        return Err(ContourError::MalformedMetadata(
            "metadata exceeds 4 MiB limit".into(),
        ));
    }
    if xml.contains('\0') {
        return Err(ContourError::MalformedMetadata(
            "metadata contains NUL byte".into(),
        ));
    }
    let mut entities = Vec::new();
    let mut current: Option<EntitySchema> = None;
    let mut pos = 0;

    while let Some(rel_start) = xml.get(pos..).and_then(|s| s.find('<')) {
        let tag_start = pos + rel_start;
        let rest = xml
            .get(tag_start..)
            .ok_or_else(|| ContourError::MalformedMetadata("invalid tag boundary".into()))?;
        if rest.starts_with("<!--") {
            let end_comment = rest
                .find("-->")
                .ok_or_else(|| ContourError::MalformedMetadata("unterminated XML comment".into()))?;
            pos = tag_start + end_comment + 3;
            continue;
        }
        let end_rel = find_tag_end(rest)?;
        let raw_tag = rest
            .get(1..end_rel)
            .ok_or_else(|| ContourError::MalformedMetadata("empty XML tag".into()))?
            .trim();
        pos = tag_start + end_rel + 1;
        process_tag(raw_tag, &mut current, &mut entities)?;
    }

    if current.is_some() {
        return Err(ContourError::MalformedMetadata(
            "unclosed <EntityType> element".into(),
        ));
    }
    if entities.is_empty() {
        return Err(ContourError::MalformedMetadata(
            "no <EntityType> definitions found in metadata".into(),
        ));
    }
    Ok(entities)
}

fn process_tag(
    raw_tag: &str,
    current: &mut Option<EntitySchema>,
    entities: &mut Vec<EntitySchema>,
) -> Result<(), ContourError> {
    if raw_tag.is_empty() || raw_tag.starts_with('?') || raw_tag.starts_with('!') {
        return Ok(());
    }
    if let Some(closing) = raw_tag.strip_prefix('/') {
        let local = local_name(closing.trim());
        if local == "EntityType" {
            let finished = current.take().ok_or_else(|| {
                ContourError::MalformedMetadata("stray </EntityType> closing tag".into())
            })?;
            entities.push(finished);
        }
        return Ok(());
    }
    let self_closing = raw_tag.ends_with('/');
    let body = raw_tag.strip_suffix('/').map_or(raw_tag, str::trim_end);
    let (tag_name, attr_str) = split_tag_name(body);
    let local = local_name(tag_name);

    if local == "EntityType" {
        if current.is_some() {
            return Err(ContourError::MalformedMetadata(
                "nested <EntityType> is not valid EDMX".into(),
            ));
        }
        let attrs = parse_attrs(attr_str)?;
        let name = find_attr(&attrs, "Name")
            .ok_or_else(|| ContourError::MalformedMetadata("<EntityType> missing Name".into()))?;
        let entity = EntitySchema {
            name: name.to_owned(),
            source: SchemaSource::OneCOData,
            fields: Vec::new(),
        };
        if self_closing {
            entities.push(entity);
        } else {
            *current = Some(entity);
        }
    } else if local == "Property"
        && let Some(entity) = current.as_mut()
    {
        let attrs = parse_attrs(attr_str)?;
        let prop_name = find_attr(&attrs, "Name")
            .ok_or_else(|| ContourError::MalformedMetadata("<Property> missing Name".into()))?;
        let type_name = find_attr(&attrs, "Type").unwrap_or("Unknown");
        let max_len = find_attr(&attrs, "MaxLength").and_then(|v| v.parse::<u32>().ok());
        let nullable = find_attr(&attrs, "Nullable")
            .is_none_or(|v| !v.eq_ignore_ascii_case("false"));
        let field = FieldDescriptor::new(
            prop_name,
            FieldType::from_type_name(type_name, max_len),
            nullable,
        )?;
        entity.fields.push(field);
    }
    Ok(())
}

fn find_tag_end(rest: &str) -> Result<usize, ContourError> {
    let mut quote: Option<char> = None;
    for (idx, ch) in rest.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Ok(idx),
            None => {}
        }
    }
    Err(ContourError::MalformedMetadata(
        "unterminated XML tag".into(),
    ))
}

fn split_tag_name(body: &str) -> (&str, &str) {
    match body.find(char::is_whitespace) {
        Some(idx) => {
            let name = body.get(..idx).unwrap_or(body);
            let attrs = body.get(idx..).unwrap_or("");
            (name, attrs)
        }
        None => (body, ""),
    }
}

fn local_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

fn find_attr<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn parse_attrs(input: &str) -> Result<Vec<(String, String)>, ContourError> {
    let mut attrs = Vec::new();
    let mut rest = input.trim_start();
    while !rest.is_empty() {
        let eq = rest
            .find('=')
            .ok_or_else(|| ContourError::MalformedMetadata("malformed XML attribute".into()))?;
        let key = rest
            .get(..eq)
            .ok_or_else(|| ContourError::MalformedMetadata("attribute key slice".into()))?
            .trim();
        let after_eq = rest
            .get(eq + 1..)
            .ok_or_else(|| ContourError::MalformedMetadata("attribute value slice".into()))?
            .trim_start();
        let mut chars = after_eq.chars();
        let quote = chars
            .next()
            .filter(|c| *c == '"' || *c == '\'')
            .ok_or_else(|| ContourError::MalformedMetadata("unquoted XML attribute".into()))?;
        let body = chars.as_str();
        let end_q = body
            .find(quote)
            .ok_or_else(|| ContourError::MalformedMetadata("unterminated XML attribute".into()))?;
        let val = body
            .get(..end_q)
            .ok_or_else(|| ContourError::MalformedMetadata("attribute value bounds".into()))?;
        attrs.push((key.to_owned(), val.to_owned()));
        rest = body.get(end_q + 1..).unwrap_or("").trim_start();
    }
    Ok(attrs)
}
