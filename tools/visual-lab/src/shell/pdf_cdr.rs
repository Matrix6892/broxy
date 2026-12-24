//! Pure-Rust PDF CDR (`lopdf` 0.48 MIT + `hayro` 0.10 MIT/Apache-2.0) and zero-leak post-audit.

use super::raster_clean::encode_clean_jpeg;
use crate::{
    Failure, Result,
    domain::{
        image_buf::RgbImageBuf,
        pdf_audit::{
            PdfPostAudit, PdfThreat, PdfThreatReport, count_subslice, evaluate_cdr_audit,
            is_text_show_operator,
        },
    },
};
use hayro::{
    PixmapSettings, RenderCache, RenderSettings, hayro_interpret::InterpreterSettings,
    hayro_syntax::Pdf, vello_cpu::color::palette::css::WHITE,
};
use lopdf::{Dictionary, Document, Object, Stream, content::Content, xref::XrefType};
use std::sync::Arc;

/// Inspects raw PDF bytes for metadata, annotations, embedded files, JS, hidden `Tr 3` text, and xref count.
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
        if cat.has(b"Metadata") {
            rep.mark(PdfThreat::Metadata);
        }
        if cat.has(b"AcroForm") {
            rep.mark(PdfThreat::AcroForm);
        }
        if cat.has(b"OpenAction") || cat.has(b"AA") {
            rep.mark(PdfThreat::JavaScript);
        }
        if let Ok(names_obj) = cat.get_deref(b"Names", &doc)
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
    for obj in doc.objects.values() {
        inspect_object_recursive(obj, &mut rep, 0);
        if let Object::Stream(stream) = obj {
            let is_image = matches!(
                stream.dict.get(b"Subtype"),
                Ok(Object::Name(n)) if n.as_slice() == b"Image"
            );
            if !is_image {
                let bytes = stream
                    .decompressed_content()
                    .unwrap_or_else(|_| stream.content.clone());
                scan_stream_text_ops(&bytes, &mut rep);
            }
        }
    }
    Ok(rep)
}

fn inspect_object_recursive(obj: &Object, rep: &mut PdfThreatReport, depth: usize) {
    if depth > 16 {
        rep.mark(PdfThreat::DepthLimitExceeded);
        return;
    }
    match obj {
        Object::Dictionary(dict) => inspect_dict_recursive(dict, rep, depth),
        Object::Stream(stream) => inspect_dict_recursive(&stream.dict, rep, depth),
        Object::Array(items) => {
            for item in items {
                inspect_object_recursive(item, rep, depth + 1);
            }
        }
        Object::Null
        | Object::Boolean(_)
        | Object::Integer(_)
        | Object::Real(_)
        | Object::Name(_)
        | Object::String(_, _)
        | Object::Reference(_) => {}
    }
}

fn inspect_dict_recursive(dict: &Dictionary, rep: &mut PdfThreatReport, depth: usize) {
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
    for (_, val) in dict.iter() {
        inspect_object_recursive(val, rep, depth + 1);
    }
}

fn scan_stream_text_ops(bytes: &[u8], rep: &mut PdfThreatReport) {
    if let Ok(content) = Content::decode(bytes) {
        for op in &content.operations {
            if is_text_show_operator(&op.operator) {
                rep.text_operator_count = rep.text_operator_count.saturating_add(1);
            }
            if op.operator == "Tr" && matches!(op.operands.first(), Some(Object::Integer(3))) {
                rep.mark(PdfThreat::HiddenTextTr3);
            }
        }
    }
}

/// Rasterizes every page of a PDF into clean RGB buffers using pure-Rust `hayro`.
pub fn rasterize_pdf(raw: &[u8], scale: f32) -> Result<Vec<RgbImageBuf>> {
    let pdf = Pdf::new(Arc::new(raw.to_vec())).map_err(|_| Failure::Ocr)?;
    let cache = RenderCache::new();
    let interp = InterpreterSettings::default();
    let render_cfg = RenderSettings::default();
    let pix_cfg = PixmapSettings {
        x_scale: scale,
        y_scale: scale,
        bg_color: WHITE,
    };
    let mut pages = Vec::new();
    for page in pdf.pages().iter() {
        let pixmap = hayro::render(page, &cache, &interp, &render_cfg, &pix_cfg);
        let w = u32::from(pixmap.width());
        let h = u32::from(pixmap.height());
        let cap = usize::from(pixmap.width()) * usize::from(pixmap.height()) * 3;
        let mut rgb = Vec::with_capacity(cap);
        for px in pixmap.data() {
            rgb.push(px.r);
            rgb.push(px.g);
            rgb.push(px.b);
        }
        pages.push(RgbImageBuf::from_raw(w, h, rgb)?);
    }
    if pages.is_empty() {
        return Err(Failure::Ocr);
    }
    Ok(pages)
}

/// Rebuilds a fresh image-only PDF with zero text operators, zero metadata, and a single `startxref`.
pub fn build_image_only_pdf(pages: &[RgbImageBuf]) -> Result<Vec<u8>> {
    if pages.is_empty() {
        return Err(Failure::Export);
    }
    let mut doc = Document::with_version("1.4");
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;
    let pages_id = doc.new_object_id();
    let mut kid_ids = Vec::with_capacity(pages.len());

    for img in pages {
        let jpeg = encode_clean_jpeg(img, 92)?;
        let mut img_dict = Dictionary::new();
        img_dict.set("Type", Object::Name(b"XObject".to_vec()));
        img_dict.set("Subtype", Object::Name(b"Image".to_vec()));
        img_dict.set("Width", Object::Integer(i64::from(img.width)));
        img_dict.set("Height", Object::Integer(i64::from(img.height)));
        img_dict.set("ColorSpace", Object::Name(b"DeviceRGB".to_vec()));
        img_dict.set("BitsPerComponent", Object::Integer(8));
        img_dict.set("Filter", Object::Name(b"DCTDecode".to_vec()));
        let img_id = doc.add_object(Object::Stream(Stream::new(img_dict, jpeg)));

        let w_pt = 595_i64;
        let h_pt = 842_i64;
        let content_bytes = format!("q {w_pt} 0 0 {h_pt} 0 0 cm /Im0 Do Q").into_bytes();
        let content_id = doc.add_object(Object::Stream(Stream::new(
            Dictionary::new(),
            content_bytes,
        )));

        let mut xobj_dict = Dictionary::new();
        xobj_dict.set("Im0", Object::Reference(img_id));
        let mut res_dict = Dictionary::new();
        res_dict.set("XObject", Object::Dictionary(xobj_dict));

        let mut page_dict = Dictionary::new();
        page_dict.set("Type", Object::Name(b"Page".to_vec()));
        page_dict.set("Parent", Object::Reference(pages_id));
        page_dict.set(
            "MediaBox",
            Object::Array(vec![0.into(), 0.into(), w_pt.into(), h_pt.into()]),
        );
        page_dict.set("Resources", Object::Dictionary(res_dict));
        page_dict.set("Contents", Object::Reference(content_id));
        let page_id = doc.add_object(Object::Dictionary(page_dict));
        kid_ids.push(Object::Reference(page_id));
    }

    let mut pages_dict = Dictionary::new();
    pages_dict.set("Type", Object::Name(b"Pages".to_vec()));
    pages_dict.set("Kids", Object::Array(kid_ids));
    pages_dict.set(
        "Count",
        Object::Integer(i64::try_from(pages.len()).map_err(|_| Failure::Export)?),
    );
    doc.objects.insert(pages_id, Object::Dictionary(pages_dict));

    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", Object::Reference(pages_id));
    let catalog_id = doc.add_object(Object::Dictionary(catalog));
    doc.trailer.set("Root", Object::Reference(catalog_id));

    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|_| Failure::Export)?;
    Ok(out)
}

/// Re-parses rebuilt PDF, decompresses every stream, and checks 0 threats and 0 canary bytes.
pub fn audit_cdr_pdf(raw: &[u8], canaries: &[&str]) -> Result<PdfPostAudit> {
    let structure = inspect_pdf(raw)?;
    let doc = Document::load_mem(raw).map_err(|_| Failure::Ocr)?;
    let mut streams = Vec::new();
    for obj in doc.objects.values() {
        if let Ok(stream) = obj.as_stream() {
            if let Ok(plain) = stream.decompressed_content() {
                streams.push(plain);
            } else {
                streams.push(stream.content.clone());
            }
        }
    }
    Ok(evaluate_cdr_audit(structure, raw, &streams, canaries))
}
