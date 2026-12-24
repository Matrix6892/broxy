//! Full object-graph PDF structural inspector: reachable `/Root -> /Pages -> /Kids` page counting,
//! cycle-safe indirect-reference depth enforcement (`<= 16`), and fail-closed stream decoding.

use crate::{
    Failure, Result,
    domain::pdf_audit::{PdfThreat, PdfThreatReport, count_subslice, is_text_show_operator},
};
use lopdf::{Dictionary, Document, Object, ObjectId, Stream, content::Content};
use std::collections::BTreeSet;

const MAX_OBJECT_DEPTH: usize = 16;
const MAX_GRAPH_VISITS: usize = 16_384;
const MAX_DECOMPRESSED_STREAM_BYTES: usize = 16 * 1024 * 1024;

struct GraphWalkState {
    ancestors: BTreeSet<ObjectId>,
    visits: usize,
}

/// Inspects raw PDF bytes across the object graph for active content, hidden text, cycles,
/// depth `> 16`, reachable page count mismatches, orphan pages, and stream decode errors.
pub fn inspect_pdf(raw: &[u8]) -> Result<PdfThreatReport> {
    let doc = Document::load_mem(raw).map_err(|_| Failure::Ocr)?;
    let mut rep = PdfThreatReport {
        startxref_count: count_subslice(raw, b"startxref"),
        eof_count: count_subslice(raw, b"%%EOF"),
        ..PdfThreatReport::default()
    };
    if doc.trailer.has(b"Info") {
        rep.mark(PdfThreat::Info);
    }
    if let Ok(cat) = doc.catalog() {
        inspect_catalog_threats(&doc, cat, &mut rep);
    }
    let reachable_pages = count_reachable_pages(&doc, &mut rep);
    rep.page_count = reachable_pages.len();
    for (&id, obj) in &doc.objects {
        if is_page_leaf_dict(obj) && !reachable_pages.contains(&id) {
            rep.mark(PdfThreat::PageCountMismatch);
        }
    }
    let page_contents_ids = collect_page_contents_ids(&doc, &reachable_pages, &mut rep);
    let mut walk = GraphWalkState {
        ancestors: BTreeSet::new(),
        visits: 0,
    };
    for (_, val) in doc.trailer.iter() {
        inspect_object_recursive(&doc, val, &mut rep, &mut walk, 0);
    }
    for (&id, obj) in &doc.objects {
        walk.ancestors.clear();
        walk.ancestors.insert(id);
        inspect_object_recursive(&doc, obj, &mut rep, &mut walk, 0);
        walk.ancestors.remove(&id);
        if let Object::Stream(stream) = obj {
            inspect_stream(stream, page_contents_ids.contains(&id), &mut rep);
        }
    }
    Ok(rep)
}

fn collect_page_contents_ids(
    doc: &Document,
    reachable_pages: &BTreeSet<ObjectId>,
    rep: &mut PdfThreatReport,
) -> BTreeSet<ObjectId> {
    let mut ids = BTreeSet::new();
    for page_id in reachable_pages {
        let Some(Object::Dictionary(page)) = doc.objects.get(page_id) else {
            continue;
        };
        let Ok(contents) = page.get(b"Contents") else {
            continue;
        };
        if let Object::Reference(id) = contents {
            if matches!(doc.objects.get(id), Some(Object::Stream(_))) {
                ids.insert(*id);
            } else if let Some(Object::Array(items)) = doc.objects.get(id) {
                collect_contents_array(doc, items, &mut ids, rep);
            } else {
                rep.mark(PdfThreat::StreamDecodeError);
            }
        } else if let Object::Array(items) = contents {
            collect_contents_array(doc, items, &mut ids, rep);
        } else {
            rep.mark(PdfThreat::StreamDecodeError);
        }
    }
    ids
}

fn collect_contents_array(
    doc: &Document,
    items: &[Object],
    ids: &mut BTreeSet<ObjectId>,
    rep: &mut PdfThreatReport,
) {
    for item in items {
        if let Object::Reference(id) = item
            && matches!(doc.objects.get(id), Some(Object::Stream(_)))
        {
            ids.insert(*id);
        } else {
            rep.mark(PdfThreat::StreamDecodeError);
        }
    }
}

fn is_page_type(dict: &Dictionary, name: &[u8]) -> bool {
    matches!(dict.get(b"Type"), Ok(Object::Name(n)) if n.as_slice() == name)
}

fn is_page_leaf_dict(obj: &Object) -> bool {
    matches!(obj, Object::Dictionary(d) if is_page_type(d, b"Page"))
}

fn is_pages_node_dict(dict: &Dictionary) -> bool {
    is_page_type(dict, b"Pages")
}

fn is_page_or_pages_dict(dict: &Dictionary) -> bool {
    is_page_type(dict, b"Page") || is_page_type(dict, b"Pages")
}

fn count_reachable_pages(doc: &Document, rep: &mut PdfThreatReport) -> BTreeSet<ObjectId> {
    let mut reachable = BTreeSet::new();
    let Some(root_pages_id) = doc
        .catalog()
        .ok()
        .and_then(|c| c.get(b"Pages").ok())
        .and_then(|r| r.as_reference().ok())
    else {
        rep.mark(PdfThreat::PageCountMismatch);
        return reachable;
    };
    let mut seen_nodes = BTreeSet::new();
    let declared = match doc.objects.get(&root_pages_id) {
        Some(Object::Dictionary(d)) if is_pages_node_dict(d) => match d.get(b"Count") {
            Ok(Object::Integer(cnt)) => usize::try_from(*cnt).ok(),
            _ => None,
        },
        _ => None,
    };
    walk_page_tree(doc, root_pages_id, 0, &mut seen_nodes, &mut reachable, rep);
    if declared != Some(reachable.len()) {
        rep.mark(PdfThreat::PageCountMismatch);
    }
    reachable
}

fn walk_page_tree(
    doc: &Document,
    node_id: ObjectId,
    depth: usize,
    seen_nodes: &mut BTreeSet<ObjectId>,
    reachable: &mut BTreeSet<ObjectId>,
    rep: &mut PdfThreatReport,
) {
    if depth > MAX_OBJECT_DEPTH {
        rep.mark(PdfThreat::DepthLimitExceeded);
        return;
    }
    if !seen_nodes.insert(node_id) {
        rep.mark(PdfThreat::CycleDetected);
        return;
    }
    let Some(Object::Dictionary(dict)) = doc.objects.get(&node_id) else {
        rep.mark(PdfThreat::PageCountMismatch);
        return;
    };
    if matches!(dict.get(b"Type"), Ok(Object::Name(n)) if n.as_slice() == b"Page") {
        reachable.insert(node_id);
        return;
    }
    if !is_pages_node_dict(dict) {
        rep.mark(PdfThreat::PageCountMismatch);
        return;
    }
    let Ok(kids_obj) = dict.get_deref(b"Kids", doc) else {
        rep.mark(PdfThreat::PageCountMismatch);
        return;
    };
    let Ok(kids) = kids_obj.as_array() else {
        rep.mark(PdfThreat::PageCountMismatch);
        return;
    };
    for kid in kids {
        if let Object::Reference(kid_id) = kid {
            walk_page_tree(doc, *kid_id, depth + 1, seen_nodes, reachable, rep);
        } else {
            rep.mark(PdfThreat::PageCountMismatch);
        }
    }
}

fn inspect_catalog_threats(doc: &Document, cat: &Dictionary, rep: &mut PdfThreatReport) {
    if cat.has(b"Metadata") {
        rep.mark(PdfThreat::Metadata);
    }
    if cat.has(b"AcroForm") {
        rep.mark(PdfThreat::AcroForm);
    }
    if cat.has(b"OpenAction") || cat.has(b"AA") {
        rep.mark(PdfThreat::JavaScript);
    }
    if let Ok(names_obj) = cat.get_deref(b"Names", doc)
        && let Ok(names) = names_obj.as_dict()
    {
        if names.has(b"EmbeddedFiles") {
            rep.mark(PdfThreat::EmbeddedFiles);
        }
        if names.has(b"JavaScript") {
            rep.mark(PdfThreat::JavaScript);
        }
    }
}

fn inspect_object_recursive(
    doc: &Document,
    obj: &Object,
    rep: &mut PdfThreatReport,
    walk: &mut GraphWalkState,
    depth: usize,
) {
    if depth > MAX_OBJECT_DEPTH || walk.visits >= MAX_GRAPH_VISITS {
        rep.mark(PdfThreat::DepthLimitExceeded);
        return;
    }
    walk.visits = walk.visits.saturating_add(1);
    match obj {
        Object::Dictionary(dict) => inspect_dict_recursive(doc, dict, rep, walk, depth),
        Object::Stream(stream) => inspect_dict_recursive(doc, &stream.dict, rep, walk, depth),
        Object::Array(items) => {
            for item in items {
                inspect_object_recursive(doc, item, rep, walk, depth + 1);
            }
        }
        Object::Reference(id) => {
            if !walk.ancestors.insert(*id) {
                rep.mark(PdfThreat::CycleDetected);
                return;
            }
            if let Some(target) = doc.objects.get(id) {
                inspect_object_recursive(doc, target, rep, walk, depth + 1);
            }
            walk.ancestors.remove(id);
        }
        Object::Null
        | Object::Boolean(_)
        | Object::Integer(_)
        | Object::Real(_)
        | Object::Name(_)
        | Object::String(_, _) => {}
    }
}

fn inspect_dict_recursive(
    doc: &Document,
    dict: &Dictionary,
    rep: &mut PdfThreatReport,
    walk: &mut GraphWalkState,
    depth: usize,
) {
    if dict.has(b"Annots") {
        rep.mark(PdfThreat::Annots);
    }
    if dict.has(b"AcroForm") {
        rep.mark(PdfThreat::AcroForm);
    }
    if dict.has(b"JS") || dict.has(b"JavaScript") || dict.has(b"OpenAction") || dict.has(b"AA") {
        rep.mark(PdfThreat::JavaScript);
    }
    if dict.has(b"EF") || dict.has(b"EmbeddedFiles") {
        rep.mark(PdfThreat::EmbeddedFiles);
    }
    if dict.has(b"Metadata") {
        rep.mark(PdfThreat::Metadata);
    }
    if dict.has(b"Font")
        || matches!(dict.get(b"Type"), Ok(Object::Name(n)) if n.as_slice() == b"Font")
    {
        rep.mark(PdfThreat::FontResource);
    }
    if matches!(dict.get(b"Subtype"), Ok(Object::Name(n)) if n.as_slice() == b"Form") {
        rep.mark(PdfThreat::FormXObject);
    }
    let page_node = is_page_or_pages_dict(dict);
    for (key, val) in dict.iter() {
        // Standard PDF `/Page -> /Parent -> /Pages` back-pointer is structural, not a hostile cycle.
        if page_node && key.as_slice() == b"Parent" && matches!(val, Object::Reference(_)) {
            continue;
        }
        inspect_object_recursive(doc, val, rep, walk, depth + 1);
    }
}

fn inspect_stream(stream: &Stream, is_page_contents: bool, rep: &mut PdfThreatReport) {
    let is_image = matches!(
        stream.dict.get(b"Subtype"),
        Ok(Object::Name(n)) if n.as_slice() == b"Image"
    );
    if is_image && !is_page_contents {
        return;
    }
    let bytes = if stream.dict.has(b"Filter") {
        match stream.decompressed_content_with_limit(MAX_DECOMPRESSED_STREAM_BYTES) {
            Ok(plain) => {
                // `lopdf::Stream::decompress_zlib` silently falls back to `Ok(vec![])` when both
                // zlib and raw-deflate fail on corrupt input; fail closed if non-empty input yields 0 B.
                if !stream.content.is_empty() && plain.is_empty() {
                    rep.mark(PdfThreat::StreamDecodeError);
                    return;
                }
                plain
            }
            Err(_) => {
                rep.mark(PdfThreat::StreamDecodeError);
                return;
            }
        }
    } else {
        stream.content.clone()
    };
    if bytes.is_empty() {
        return;
    }
    match Content::decode(&bytes) {
        Ok(content) => {
            if content.operations.is_empty() && bytes.iter().any(|b| !b.is_ascii_whitespace()) {
                rep.mark(PdfThreat::StreamDecodeError);
                return;
            }
            for op in &content.operations {
                if is_text_show_operator(&op.operator) {
                    rep.text_operator_count = rep.text_operator_count.saturating_add(1);
                }
                if op.operator == "Tr" && matches!(op.operands.first(), Some(Object::Integer(3))) {
                    rep.mark(PdfThreat::HiddenTextTr3);
                }
            }
        }
        Err(_) => {
            rep.mark(PdfThreat::StreamDecodeError);
        }
    }
}
